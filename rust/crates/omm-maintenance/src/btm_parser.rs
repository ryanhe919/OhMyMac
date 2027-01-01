//! 负责读取 launchctl 会话状态以及只读限时解析 macOS sfltool dumpbtm 后台任务管理清单。

use std::collections::{HashMap, HashSet};
#[cfg(target_os = "macos")]
use std::process::Stdio;
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use tokio::io::AsyncReadExt;
#[cfg(target_os = "macos")]
use tokio::process::Command;

#[cfg(target_os = "macos")]
const LAUNCHCTL_BINARY: &str = "/bin/launchctl"; // 查询用户与系统域服务状态的系统命令路径
#[cfg(target_os = "macos")]
const SFLTOOL_BINARY: &str = "/usr/bin/sfltool"; // 只读导出 macOS 13+ BTM 后台任务清单的系统命令路径
#[cfg(target_os = "macos")]
const LAUNCHCTL_TIMEOUT_MS: u64 = 1500; // 单次 launchctl 只读查询的最大等待毫秒数
#[cfg(target_os = "macos")]
const SFLTOOL_TIMEOUT_MS: u64 = 800; // 单次 sfltool dumpbtm 只读导出的最大等待毫秒数
#[cfg(target_os = "macos")]
const READONLY_DRAIN_MS: u64 = 150; // 只读子进程退出后等待输出排空的最大毫秒数

/// 汇总当前用户域与系统域 launchd 的已加载服务、活跃 PID 与禁用覆写状态快照。
#[derive(Debug, Default, Clone)]
pub struct LaunchctlSnapshot {
    /// 已在 launchd 中注册加载的服务标签集合。
    pub loaded_labels: HashSet<String>,
    /// 正在运行的服务标签到实时进程编号映射。
    pub running_pids: HashMap<String, u32>,
    /// 服务标签对应的显式禁用状态覆写表（true 表示已禁用）。
    pub disabled_overrides: HashMap<String, bool>,
}

/// 描述从 sfltool dumpbtm 输出中解析出的单条 BTM 登录或后台任务记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtmRecord {
    /// BTM 记录的服务标识或包标识符。
    pub identifier: String,
    /// BTM 记录面向用户的名称。
    pub name: String,
    /// BTM 记录类型原文（如 app、login item、agent、daemon）。
    pub item_type: String,
    /// BTM 处置状态是否处于启用且允许运行状态。
    pub is_enabled: bool,
    /// 解析后的本地路径（如 .app 或 .plist 路径）。
    pub url_path: Option<String>,
    /// 可执行文件相对或绝对路径。
    pub executable_path: Option<String>,
    /// 归属父级应用或开发者标识符。
    pub parent_identifier: Option<String>,
}

/// 异步只读采集当前用户图形会话与系统域的 launchd 服务状态快照。
pub async fn query_launchctl_snapshot_async() -> LaunchctlSnapshot {
    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::getuid() };
        let user_domain = format!("gui/{uid}");
        let user_args = ["print", user_domain.as_str()];
        let (user_out, sys_out) = tokio::join!(
            run_bounded_readonly_cmd(
                LAUNCHCTL_BINARY,
                &user_args,
                Duration::from_millis(LAUNCHCTL_TIMEOUT_MS),
            ),
            run_bounded_readonly_cmd(
                LAUNCHCTL_BINARY,
                &["print", "system"],
                Duration::from_millis(LAUNCHCTL_TIMEOUT_MS),
            ),
        );
        let mut combined = LaunchctlSnapshot::default();
        if let Some(text) = user_out {
            merge_launchctl_output(&text, &mut combined);
        }
        if let Some(text) = sys_out {
            merge_launchctl_output(&text, &mut combined);
        }
        combined
    }
    #[cfg(not(target_os = "macos"))]
    {
        LaunchctlSnapshot::default()
    }
}

/// 在有界短超时内尝试只读执行 sfltool dumpbtm，受限或超时时优雅降级返回空列表。
pub async fn query_btm_records_async() -> Vec<BtmRecord> {
    #[cfg(target_os = "macos")]
    {
        let output = run_bounded_readonly_cmd(
            SFLTOOL_BINARY,
            &["dumpbtm"],
            Duration::from_millis(SFLTOOL_TIMEOUT_MS),
        )
        .await;
        match output {
            Some(text) => parse_sfltool_dumpbtm_output(&text),
            None => Vec::new(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// 解析 launchctl print 输出中的服务运行 PID 与禁用覆写段并合并到快照对象。
pub fn merge_launchctl_output(text: &str, snapshot: &mut LaunchctlSnapshot) {
    let mut in_services = false;
    let mut in_disabled = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "services = {" {
            in_services = true;
            in_disabled = false;
            continue;
        }
        if trimmed == "disabled services = {" {
            in_disabled = true;
            in_services = false;
            continue;
        }
        if trimmed == "}" {
            in_services = false;
            in_disabled = false;
            continue;
        }
        if in_services {
            parse_launchctl_service_line(trimmed, snapshot);
        } else if in_disabled {
            parse_launchctl_disabled_line(trimmed, snapshot);
        }
    }
}

/// 解析 macOS 13+ sfltool dumpbtm 文本输出提取全部有效的登录项与后台任务记录。
pub fn parse_sfltool_dumpbtm_output(text: &str) -> Vec<BtmRecord> {
    let mut records = Vec::new();
    let mut current: Option<BtmRecordBuilder> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if is_btm_item_header(trimmed) {
            if let Some(finished) = current.take().and_then(BtmRecordBuilder::finish) {
                records.push(finished);
            }
            current = Some(BtmRecordBuilder::default());
            continue;
        }
        if let Some(ref mut builder) = current
            && let Some((key, value)) = trimmed.split_once(':')
        {
            builder.apply_field(key.trim(), value.trim());
        }
    }
    if let Some(finished) = current.and_then(BtmRecordBuilder::finish) {
        records.push(finished);
    }
    records
}

/// 累计解析单条 sfltool dumpbtm 记录字段的临时构造器。
#[derive(Default)]
struct BtmRecordBuilder {
    identifier: Option<String>,
    name: Option<String>,
    item_type: Option<String>,
    disposition: Option<String>,
    url_path: Option<String>,
    executable_path: Option<String>,
    parent_identifier: Option<String>,
}

impl BtmRecordBuilder {
    /// 按键值对填充当前 BTM 记录构造器字段。
    fn apply_field(&mut self, key: &str, value: &str) {
        if value.is_empty() || value.eq_ignore_ascii_case("(null)") {
            return;
        }
        match key {
            "Identifier" | "Bundle Identifier" => {
                if self.identifier.is_none() || key == "Bundle Identifier" {
                    self.identifier = Some(value.to_string());
                }
            }
            "Name" => self.name = Some(value.to_string()),
            "Type" => self.item_type = Some(value.to_string()),
            "Disposition" => self.disposition = Some(value.to_string()),
            "URL" => self.url_path = parse_file_url_to_path(value),
            "Executable Path" => self.executable_path = Some(value.to_string()),
            "Parent Identifier" => self.parent_identifier = Some(value.to_string()),
            _ => {}
        }
    }

    /// 校验必填字段并收尾构造标准 BTM 记录。
    fn finish(self) -> Option<BtmRecord> {
        let item_type = self.item_type?;
        let type_lower = item_type.to_ascii_lowercase();
        if type_lower.contains("developer") {
            return None;
        }
        let identifier = self
            .identifier
            .or_else(|| self.name.clone())
            .filter(|s| !s.is_empty())?;
        let name = self.name.unwrap_or_else(|| identifier.clone());
        let is_enabled = parse_btm_disposition_enabled(self.disposition.as_deref());
        Some(BtmRecord {
            identifier,
            name,
            item_type,
            is_enabled,
            url_path: self.url_path,
            executable_path: self.executable_path,
            parent_identifier: self.parent_identifier,
        })
    }
}

/// 判断文本行是否为 sfltool dumpbtm 中编号条目起始头（兼容 `#1:` 与无冒号 `#1` 格式）。
fn is_btm_item_header(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix('#') else {
        return false;
    };
    let digits = rest.strip_suffix(':').unwrap_or(rest);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

/// 从 BTM Disposition 文本中判定该条目当前是否处于启用状态（正确排除 `not enabled` / `not allowed`）。
fn parse_btm_disposition_enabled(raw: Option<&str>) -> bool {
    let Some(text) = raw else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    if lower.contains("disabled")
        || lower.contains("disallowed")
        || lower.contains("not enabled")
        || lower.contains("not allowed")
    {
        return false;
    }
    lower.contains("enabled") || lower.contains("allowed")
}

/// 将 file:// URL 文本解码转换为本地绝对路径字符串。
fn parse_file_url_to_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let decoded = percent_decode_path(rest.trim_end_matches('/'));
        if decoded.starts_with('/') {
            return Some(decoded);
        }
    }
    if trimmed.starts_with('/') {
        return Some(trimmed.trim_end_matches('/').to_string());
    }
    None
}

/// 对 file:// 路径中的十六进制百分号转义序列执行 UTF-8 解码。
fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[idx + 1..idx + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 解析 launchctl services 段单行提取服务标签与正在运行的 PID。
fn parse_launchctl_service_line(trimmed: &str, snapshot: &mut LaunchctlSnapshot) {
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let label = parts[2].to_string();
    snapshot.loaded_labels.insert(label.clone());
    if let Ok(pid) = parts[0].parse::<u32>()
        && pid > 0
    {
        snapshot.running_pids.insert(label, pid);
    }
}

/// 解析 launchctl disabled services 段单行提取禁用覆写映射。
fn parse_launchctl_disabled_line(trimmed: &str, snapshot: &mut LaunchctlSnapshot) {
    let Some((lhs, rhs)) = trimmed.split_once("=>") else {
        return;
    };
    let label = lhs.trim().trim_matches('"').to_string();
    if label.is_empty() {
        return;
    }
    let state = rhs.trim().to_ascii_lowercase();
    snapshot
        .disabled_overrides
        .insert(label, state == "disabled" || state == "true");
}

/// 以显式并发管道排空与超时强杀回收子进程方式执行只读系统命令。
#[cfg(target_os = "macos")]
pub(crate) async fn run_bounded_readonly_cmd(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd.spawn().ok()?;
    let mut stdout_pipe = child.stdout.take()?;
    let reader_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    });

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        _ => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            reader_task.abort();
            return None;
        }
    };

    let bytes =
        match tokio::time::timeout(Duration::from_millis(READONLY_DRAIN_MS), reader_task).await {
            Ok(Ok(buf)) => buf,
            _ => Vec::new(),
        };
    if !status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 sfltool dumpbtm 解析器能提取应用登录项、后台代理状态与百分比编码路径并跳过开发者组。
    #[test]
    fn parse_sfltool_dumpbtm_extracts_login_and_background_items() {
        let sample = "\
========================
 Records for UID 501
========================

 #1:
                  Name: Raycast Technologies Inc
                  Type: developer (0x10)
           Disposition: [enabled, allowed, visible] (11)

 #2:
                  Name: Raycast
                  Type: app (0x2)
           Disposition: [enabled, allowed, visible, notified] (11)
            Identifier: com.raycast.macos
                   URL: file:///Applications/My%20Raycast.app/
       Executable Path: Contents/MacOS/Raycast

 #3:
                  Name: Old Updater Agent
                  Type: legacy agent (0x8)
           Disposition: [disabled, disallowed, visible] (2)
            Identifier: com.deleted.oldtool.updater
                   URL: file:///Users/demo/Library/LaunchAgents/com.deleted.oldtool.updater.plist
       Executable Path: /Applications/OldTool.app/Contents/MacOS/Updater
";
        let records = parse_sfltool_dumpbtm_output(sample);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].identifier, "com.raycast.macos");
        assert!(records[0].is_enabled);
        assert_eq!(
            records[0].url_path.as_deref(),
            Some("/Applications/My Raycast.app")
        );
        assert_eq!(records[1].identifier, "com.deleted.oldtool.updater");
        assert!(!records[1].is_enabled);
    }

    /// 验证 launchctl print 输出解析准确提取运行中 PID 与禁用覆写表。
    #[test]
    fn merge_launchctl_output_extracts_running_pids_and_disabled_overrides() {
        let sample = "\
\tservices = {
\t\t   1424      0 \tcom.example.running
\t\t      0      - \tcom.example.idle
\t}
\tdisabled services = {
\t\t\"com.example.stopped\" => disabled
\t\t\"com.example.running\" => enabled
\t}
";
        let mut snap = LaunchctlSnapshot::default();
        merge_launchctl_output(sample, &mut snap);
        assert_eq!(snap.running_pids.get("com.example.running"), Some(&1424));
        assert!(!snap.running_pids.contains_key("com.example.idle"));
        assert!(snap.loaded_labels.contains("com.example.idle"));
        assert_eq!(
            snap.disabled_overrides.get("com.example.stopped"),
            Some(&true)
        );
        assert_eq!(
            snap.disabled_overrides.get("com.example.running"),
            Some(&false)
        );
    }
}
