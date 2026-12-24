//! Time Machine 本地 APFS 快照解析、严格参数白名单校验与瘦身清理执行。

use std::collections::HashSet;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{days_since, now_epoch_secs};
use tokio::time::timeout;

const TMUTIL_BIN: &str = "/usr/bin/tmutil"; // macOS Time Machine 命令行工具绝对路径
const TMUTIL_LIST_TIMEOUT: Duration = Duration::from_secs(10); // 列举本地快照子进程超时时间
const TMUTIL_ACTION_TIMEOUT: Duration = Duration::from_secs(60); // 执行快照瘦身或删除命令超时时间
const POLL_SLEEP_MILLIS: u64 = 25; // 同步等待子进程退出的轮询间隔毫秒数
const DEFAULT_THIN_PURGE_BYTES: &str = "10000000000"; // 默认请求瘦身释放的字节上限
const DEFAULT_THIN_URGENCY: &str = "4"; // 默认快照瘦身紧急程度等级
const SNAPSHOT_PREFIX: &str = "com.apple.TimeMachine."; // 本地快照名称固定前缀
const SNAPSHOT_SUFFIX: &str = ".local"; // 本地快照名称固定后缀
const SNAPSHOT_DATE_LEN: usize = 17; // 快照日期标识 YYYY-MM-DD-HHMMSS 固定字节长度
const RESOURCE_THIN_DEFAULT: &str = "tm:thin:default"; // 瘦身全部本地快照的资源标识
const RESOURCE_DELETE_PREFIX: &str = "tm:delete:"; // 删除单个本地快照的资源标识前缀

const PRIVILEGE_ERROR_MARKERS: &[&str] = &[
    // 识别 tmutil 权限或提权不足错误的关键特征片段
    "operation not permitted",
    "permission denied",
    "root privileges",
    "requires root",
    "must be run as root",
    "requires administrator",
    "not authorized",
    "authorization",
];

/// 描述从 tmutil 输出中解析出的单个本地 Time Machine APFS 快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeMachineSnapshot {
    /// 完整本地快照名称。
    pub name: String,
    /// 通过严格校验的标准日期标识（YYYY-MM-DD-HHMMSS）。
    pub date_token: String,
    /// 按快照日期估算的 Unix 秒级时间戳。
    pub created_epoch_secs: Option<i64>,
}

/// 表示经过白名单校验的 Time Machine 本地快照清理指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeMachineCommand {
    /// 以默认参数瘦身根目录全部本地 APFS 快照。
    ThinAllDefault,
    /// 按校验后的日期标识删除单个本地 APFS 快照。
    DeleteSnapshot(String),
}

/// 扫描当前 macOS 根目录的本地 Time Machine 快照并生成可操作清理项。
pub fn scan_local_timemachine_snapshots(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(stdout) = run_tmutil_list_snapshots() else {
        return Vec::new();
    };
    let snapshots = parse_local_snapshots_output(&stdout);
    build_timemachine_items(&snapshots, config, now_epoch_secs())
}

/// 将 tmutil listlocalsnapshots 标准输出解析为去重有序的本地快照列表。
pub fn parse_local_snapshots_output(stdout: &str) -> Vec<TimeMachineSnapshot> {
    let mut seen = HashSet::new();
    let mut snapshots = Vec::new();
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        let Some(middle) = trimmed
            .strip_prefix(SNAPSHOT_PREFIX)
            .and_then(|s| s.strip_suffix(SNAPSHOT_SUFFIX))
        else {
            continue;
        };
        if !is_valid_snapshot_date(middle) || !seen.insert(middle.to_string()) {
            continue;
        }
        snapshots.push(TimeMachineSnapshot {
            name: trimmed.to_string(),
            date_token: middle.to_string(),
            created_epoch_secs: parse_snapshot_epoch_secs(middle),
        });
    }
    snapshots.sort_by(|a, b| b.date_token.cmp(&a.date_token));
    snapshots
}

/// 严格校验快照日期标识仅包含合法的 YYYY-MM-DD-HHMMSS ASCII 数字与连字符。
pub fn is_valid_snapshot_date(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != SNAPSHOT_DATE_LEN {
        return false;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'-' {
        return false;
    }
    let digit_slices = [&bytes[0..4], &bytes[5..7], &bytes[8..10], &bytes[11..17]];
    if !digit_slices
        .iter()
        .all(|slice| slice.iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    validate_calendar_components(token)
}

/// 严格解析并校验清理请求的 Time Machine 资源标识，杜绝命令与参数注入。
pub fn parse_timemachine_resource_id(resource_id: &str) -> Result<TimeMachineCommand, String> {
    if resource_id == RESOURCE_THIN_DEFAULT {
        return Ok(TimeMachineCommand::ThinAllDefault);
    }
    if let Some(date_token) = resource_id.strip_prefix(RESOURCE_DELETE_PREFIX) {
        if is_valid_snapshot_date(date_token) {
            return Ok(TimeMachineCommand::DeleteSnapshot(date_token.to_string()));
        }
        return Err(format!(
            "安全护栏拦截：非法的 Time Machine 快照日期参数（{date_token}）"
        ));
    }
    Err(format!(
        "安全护栏拦截：不支持的 Time Machine 清理指令标识（{resource_id}）"
    ))
}

/// 根据已解析的本地快照列表构造批量瘦身项与逐快照删除项。
pub fn build_timemachine_items(
    snapshots: &[TimeMachineSnapshot],
    config: &CleanupConfig,
    now: i64,
) -> Vec<CleanupItem> {
    if snapshots.is_empty() {
        return Vec::new();
    }

    let mut items = Vec::with_capacity(snapshots.len() + 1);
    if !config.is_ignored(RESOURCE_THIN_DEFAULT) {
        items.push(build_thin_all_item(snapshots));
    }
    for snapshot in snapshots {
        let resource_id = format!("{RESOURCE_DELETE_PREFIX}{}", snapshot.date_token);
        if config.is_ignored(&resource_id) {
            continue;
        }
        items.push(build_delete_snapshot_item(snapshot, resource_id, now));
    }
    items
}

/// 安全执行经过白名单校验的 Time Machine 本地快照瘦身或删除操作。
pub async fn execute_timemachine_action(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let command = match parse_timemachine_resource_id(&request.resource_id) {
        Ok(cmd) => cmd,
        Err(message) => {
            return CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: false,
                reclaimed_bytes: 0,
                message,
            };
        }
    };

    let args = build_tmutil_args(&command);
    let fut = tokio::process::Command::new(TMUTIL_BIN)
        .args(&args)
        .output();

    match timeout(TMUTIL_ACTION_TIMEOUT, fut).await {
        Ok(Ok(output)) => format_tmutil_outcome(&request.item_id, &command, &args, output),
        Ok(Err(err)) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("无法启动 /usr/bin/tmutil：{err}"),
        },
        Err(_) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: "执行 Time Machine 快照清理超时（60 秒），已安全中止".to_string(),
        },
    }
}

/// 在严格超时限制下同步调用 tmutil 列举根目录上的本地快照。
fn run_tmutil_list_snapshots() -> Option<String> {
    let mut child = Command::new(TMUTIL_BIN)
        .args(["listlocalsnapshots", "/"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + TMUTIL_LIST_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(POLL_SLEEP_MILLIS));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}

/// 构造瘦身全部本地 APFS 快照的清理候选项。
fn build_thin_all_item(snapshots: &[TimeMachineSnapshot]) -> CleanupItem {
    let count = snapshots.len();
    let preview = snapshots
        .iter()
        .take(3)
        .map(|s| s.date_token.as_str())
        .collect::<Vec<_>>()
        .join("、");

    CleanupItem {
        id: RESOURCE_THIN_DEFAULT.to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "Time Machine 本地快照".to_string(),
        title: format!("瘦身全部本地 Time Machine 快照（共 {count} 个）"),
        target_path: "timemachine://thin/default".to_string(),
        resource_id: RESOURCE_THIN_DEFAULT.to_string(),
        size_bytes: 0,
        last_modified_epoch_secs: snapshots.first().and_then(|s| s.created_epoch_secs),
        inactive_days: None,
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::TimeMachineThinSnapshots,
        recommended_selected: false,
        reason: "通过系统 `tmutil thinlocalsnapshots` 请求 APFS 立即回收本地快照占用的可清除空间，默认不勾选".to_string(),
        rebuild_hint: Some(
            "不可撤销：将清理旧的本地 APFS 快照，不影响外置 Time Machine 备份盘中的历史备份".to_string(),
        ),
        group_id: Some("tm:snapshots".to_string()),
        group_title: Some("Time Machine 本地 APFS 快照".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("快照数量：{count} 个"),
            format!("最新快照：{preview}"),
            format!(
                "执行命令：{TMUTIL_BIN} thinlocalsnapshots / {DEFAULT_THIN_PURGE_BYTES} {DEFAULT_THIN_URGENCY}"
            ),
        ],
    }
}

/// 构造删除单个指定日期本地快照的清理候选项。
fn build_delete_snapshot_item(
    snapshot: &TimeMachineSnapshot,
    resource_id: String,
    now: i64,
) -> CleanupItem {
    CleanupItem {
        id: resource_id.clone(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "Time Machine 本地快照".to_string(),
        title: format!("本地快照 · {}", snapshot.date_token),
        target_path: format!("timemachine://snapshot/{}", snapshot.date_token),
        resource_id,
        size_bytes: 0,
        last_modified_epoch_secs: snapshot.created_epoch_secs,
        inactive_days: snapshot.created_epoch_secs.map(|ts| days_since(ts, now)),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::TimeMachineThinSnapshots,
        recommended_selected: false,
        reason: format!(
            "删除单个本地 Time Machine 快照（{}），释放该时间点独占的 APFS 快照块",
            snapshot.name
        ),
        rebuild_hint: Some(
            "不可撤销：删除后无法通过该本地快照恢复文件，不影响外置备份盘".to_string(),
        ),
        group_id: Some("tm:snapshots".to_string()),
        group_title: Some("Time Machine 本地 APFS 快照".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("快照名：{}", snapshot.name),
            format!(
                "执行命令：{TMUTIL_BIN} deletelocalsnapshots {}",
                snapshot.date_token
            ),
        ],
    }
}

/// 根据校验后的快照指令构造传给 tmutil 的严格参数列表。
fn build_tmutil_args(command: &TimeMachineCommand) -> Vec<&str> {
    match command {
        TimeMachineCommand::ThinAllDefault => vec![
            "thinlocalsnapshots",
            "/",
            DEFAULT_THIN_PURGE_BYTES,
            DEFAULT_THIN_URGENCY,
        ],
        TimeMachineCommand::DeleteSnapshot(date) => vec!["deletelocalsnapshots", date.as_str()],
    }
}

/// 将 tmutil 子进程输出格式化为标准清理动作回执并识别提权失败场景。
fn format_tmutil_outcome(
    item_id: &str,
    command: &TimeMachineCommand,
    args: &[&str],
    output: std::process::Output,
) -> CleanupActionOutcome {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let detail = if !stderr.is_empty() {
        stderr
    } else {
        stdout.clone()
    };

    if output.status.success() {
        let summary = match command {
            TimeMachineCommand::ThinAllDefault => "已完成 Time Machine 本地快照瘦身".to_string(),
            TimeMachineCommand::DeleteSnapshot(date) => {
                format!("已删除 Time Machine 本地快照 {date}")
            }
        };
        let message = if stdout.is_empty() {
            summary
        } else {
            format!("{summary}（{}）", stdout.lines().next().unwrap_or_default())
        };
        return CleanupActionOutcome {
            item_id: item_id.to_string(),
            succeeded: true,
            reclaimed_bytes: 0,
            message,
        };
    }

    if is_privilege_error(&detail) {
        return CleanupActionOutcome {
            item_id: item_id.to_string(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!(
                "操作需要管理员权限（或完全磁盘访问权限），请在终端执行 `sudo {TMUTIL_BIN} {}`。原始信息：{detail}",
                args.join(" ")
            ),
        };
    }

    let fallback = format!("tmutil 退出码 {}", output.status);
    CleanupActionOutcome {
        item_id: item_id.to_string(),
        succeeded: false,
        reclaimed_bytes: 0,
        message: if detail.is_empty() {
            fallback
        } else {
            format!("执行 tmutil 失败：{detail}")
        },
    }
}

/// 判断命令错误输出是否属于权限不足或需要管理员提权。
fn is_privilege_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    PRIVILEGE_ERROR_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// 校验日期标识中月、日、时、分、秒各字段是否落在合法取值范围内。
fn validate_calendar_components(token: &str) -> bool {
    let Ok(month) = token[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = token[8..10].parse::<u32>() else {
        return false;
    };
    let Ok(hour) = token[11..13].parse::<u32>() else {
        return false;
    };
    let Ok(minute) = token[13..15].parse::<u32>() else {
        return false;
    };
    let Ok(second) = token[15..17].parse::<u32>() else {
        return false;
    };
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

/// 将标准快照日期标识估算转换为 Unix 秒级时间戳。
fn parse_snapshot_epoch_secs(token: &str) -> Option<i64> {
    if !is_valid_snapshot_date(token) {
        return None;
    }
    let year: i64 = token[0..4].parse().ok()?;
    let month: i64 = token[5..7].parse().ok()?;
    let day: i64 = token[8..10].parse().ok()?;
    let hour: i64 = token[11..13].parse().ok()?;
    let minute: i64 = token[13..15].parse().ok()?;
    let second: i64 = token[15..17].parse().ok()?;
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// 按公历年月日计算距离 1970-01-01 的整天数。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = adjusted_year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 tmutil 本地快照输出解析能提取有效记录、忽略杂项行并按最新时间倒序排列。
    #[test]
    fn parses_tmutil_local_snapshots_output_cleanly() {
        let sample = "\
Snapshots for disk /:
com.apple.TimeMachine.2026-12-22-101500.local
com.apple.TimeMachine.2026-12-24-083045.local
com.apple.TimeMachine.2026-12-24-083045.local
com.apple.os.update-123456789
com.apple.TimeMachine.2026-99-99-999999.local
com.apple.TimeMachine.2026-12-24-083045; rm -rf /.local
";
        let snaps = parse_local_snapshots_output(sample);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].date_token, "2026-12-24-083045");
        assert_eq!(snaps[1].date_token, "2026-12-22-101500");
        assert!(snaps[0].created_epoch_secs.is_some());
    }

    /// 验证快照日期与资源标识校验器放行合法参数并严格拒绝异常与注入输入。
    #[test]
    fn validates_snapshot_date_and_resource_id_strictly() {
        assert!(is_valid_snapshot_date("2026-12-24-213045"));
        assert!(!is_valid_snapshot_date("2026-13-01-000000"));
        assert!(!is_valid_snapshot_date("2026-12-24-240000"));
        assert!(!is_valid_snapshot_date("2026-12-24-213045; id"));
        assert!(!is_valid_snapshot_date(""));

        assert_eq!(
            parse_timemachine_resource_id("tm:thin:default"),
            Ok(TimeMachineCommand::ThinAllDefault)
        );
        assert_eq!(
            parse_timemachine_resource_id("tm:delete:2026-12-24-213045"),
            Ok(TimeMachineCommand::DeleteSnapshot(
                "2026-12-24-213045".to_string()
            ))
        );
        assert!(parse_timemachine_resource_id("tm:delete:--flag").is_err());
        assert!(parse_timemachine_resource_id("tm:thin:custom").is_err());
    }

    /// 验证基于快照列表构造的清理项均具备需复核且不默认勾选的安全属性。
    #[test]
    fn builds_review_required_unselected_timemachine_items() {
        let snaps = parse_local_snapshots_output(
            "Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-23-120000.local\n",
        );
        let cfg = CleanupConfig::default_macos();
        let items = build_timemachine_items(&snaps, &cfg, now_epoch_secs());

        assert_eq!(items.len(), 2);
        assert_eq!(items[0].resource_id, "tm:thin:default");
        assert_eq!(items[1].resource_id, "tm:delete:2026-12-23-120000");
        for item in &items {
            assert_eq!(item.subcategory, "Time Machine 本地快照");
            assert_eq!(item.action, CleanupActionKind::TimeMachineThinSnapshots);
            assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
            assert!(!item.recommended_selected);
        }
    }
}
