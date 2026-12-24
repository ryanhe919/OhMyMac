//! 启动盘与全部已挂载外置卷废纸篓检测及带严格规范路径护栏的清倒实现。

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    calculate_path_size_bytes, days_since, file_disk_bytes, mtime_epoch_secs, now_epoch_secs,
};

const VOLUMES_ROOT_PATH: &str = "/Volumes"; // macOS 已挂载外置卷根目录路径
const MAX_FAILED_PREVIEW_ITEMS: usize = 3; // 错误提示中最多展开的受阻条目数量

/// 封装全卷废纸篓扫描结果与权限受限告警信息。
#[derive(Debug, Default)]
pub struct TrashBinScanResult {
    /// 发现的非空废纸篓清理条目列表。
    pub items: Vec<CleanupItem>,
    /// 扫描过程中因权限不足跳过的废纸篓目录数量。
    pub restricted_dirs: u32,
    /// 面向用户展示的非致命权限告警信息列表。
    pub warnings: Vec<String>,
}

/// 描述单次废纸篓安全清倒执行后的条目与空间回收统计。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EmptyTrashResult {
    /// 成功永久移除的文件与符号链接条目计数。
    pub removed_count: u64,
    /// 实际回收的物理磁盘字节总数。
    pub reclaimed_bytes: u64,
    /// 因文件被锁定或权限不足而未能移除的错误描述列表。
    pub failed_entries: Vec<String>,
}

/// 封装单个废纸篓扫描结果的中间统计信息。
struct TrashBinStats {
    item_count: u64,
    size_bytes: u64,
}

/// 描述待检查废纸篓卷的标识与展示标签信息。
struct TrashBinSpec<'a> {
    item_id: &'a str,
    volume_label: &'a str,
    title_prefix: &'a str,
}

/// 获取当前进程的有效用户标识。
pub fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 扫描当前用户启动盘与所有外置卷的非空废纸篓。
pub fn scan_trash_bins(config: &CleanupConfig) -> TrashBinScanResult {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return TrashBinScanResult::default();
    };
    scan_trash_bins_for_home(&home, config)
}

/// 针对指定用户主目录与默认卷挂载目录扫描非空废纸篓。
pub fn scan_trash_bins_for_home(home: &Path, config: &CleanupConfig) -> TrashBinScanResult {
    scan_trash_bins_in(
        home,
        Path::new(VOLUMES_ROOT_PATH),
        current_effective_uid(),
        config,
    )
}

/// 在指定主目录、卷根目录与用户标识下扫描启动盘及外置卷的非空废纸篓。
pub fn scan_trash_bins_in(
    home: &Path,
    volumes_root: &Path,
    uid: u32,
    config: &CleanupConfig,
) -> TrashBinScanResult {
    let now = now_epoch_secs();
    let mut result = TrashBinScanResult::default();

    let startup_trash = home.join(".Trash");
    let startup_spec = TrashBinSpec {
        item_id: "trash:volume:startup",
        volume_label: "启动盘",
        title_prefix: "系统盘废纸篓",
    };
    if let Some(item) = inspect_trash_bin(
        &startup_trash,
        &startup_spec,
        config,
        now,
        &mut result.restricted_dirs,
    ) {
        result.items.push(item);
    }

    scan_external_volume_trashes(volumes_root, uid, config, now, &mut result);

    if result.restricted_dirs > 0 {
        result.warnings.push(format!(
            "有 {} 个废纸篓目录受权限限制无法读取，请在「系统设置 › 隐私与安全性 › 完全磁盘访问权限」中授予权限后重试",
            result.restricted_dirs
        ));
    }

    result.items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    result
}

/// 计算指定用户与卷挂载根目录下所有合法的规范废纸篓路径白名单。
pub fn allowed_trash_roots(home: &Path, volumes_root: &Path, uid: u32) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let startup_trash = home.join(".Trash");
    if let Some(canon) = canonical_real_dir(&startup_trash) {
        roots.push(canon);
    }

    let Ok(entries) = fs::read_dir(volumes_root) else {
        return roots;
    };
    let uid_str = uid.to_string();
    for entry in entries.flatten() {
        let vol_path = entry.path();
        if !is_external_volume_dir(&vol_path) {
            continue;
        }
        let trashes_dir = vol_path.join(".Trashes");
        if canonical_real_dir(&trashes_dir).is_none() {
            continue;
        }
        let user_trash = trashes_dir.join(&uid_str);
        if let Some(canon) = canonical_real_dir(&user_trash) {
            roots.push(canon);
        }
    }
    roots
}

/// 异步执行单卷废纸篓安全清倒请求并返回实际释放空间与结果说明。
pub async fn execute_empty_trash_volume(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let item_id = request.item_id.clone();
    let target_raw = request.target_path.clone();

    match tokio::task::spawn_blocking(move || execute_empty_trash_sync(&target_raw)).await {
        Ok(Ok(report)) => format_empty_trash_outcome(item_id, report),
        Ok(Err(message)) => CleanupActionOutcome {
            item_id,
            succeeded: false,
            reclaimed_bytes: 0,
            message,
        },
        Err(err) => CleanupActionOutcome {
            item_id,
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("清倒废纸篓任务执行异常：{err}"),
        },
    }
}

/// 在严格校验目标路径归属允许废纸篓根目录白名单后清倒目录内所有子项。
pub fn empty_trash_dir_checked(
    trash_dir: &Path,
    allowed_roots: &[PathBuf],
) -> Result<EmptyTrashResult, String> {
    validate_trash_target_against_roots(trash_dir, allowed_roots)?;
    let canon_target =
        fs::canonicalize(trash_dir).map_err(|err| format!("无法规范化废纸篓路径：{err}"))?;
    let entries =
        fs::read_dir(&canon_target).map_err(|err| format!("无法读取废纸篓目录内容：{err}"))?;

    let mut report = EmptyTrashResult::default();
    for entry in entries {
        match entry {
            Ok(dir_entry) => remove_entry_best_effort(&dir_entry.path(), &mut report),
            Err(err) => report
                .failed_entries
                .push(format!("读取废纸篓条目失败：{err}")),
        }
    }
    Ok(report)
}

/// 同步校验当前用户环境的废纸篓合法性并执行清倒。
fn execute_empty_trash_sync(target_raw: &str) -> Result<EmptyTrashResult, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "无法解析当前用户主目录，已中止清倒废纸篓".to_string())?;
    let uid = current_effective_uid();
    let target = Path::new(target_raw);

    if has_unsafe_path_syntax(target) {
        return Err(format!("拒绝清倒非法或包含路径穿越的目标：{target_raw}"));
    }
    if !matches_trash_lexical_contract(target, &home, Path::new(VOLUMES_ROOT_PATH), uid) {
        return Err(format!(
            "安全护栏拦截：仅允许清倒当前用户的 ~/.Trash 或 /Volumes/<卷名>/.Trashes/{uid}，已拒绝 {target_raw}"
        ));
    }

    let allowed = allowed_trash_roots(&home, Path::new(VOLUMES_ROOT_PATH), uid);
    empty_trash_dir_checked(target, &allowed)
}

/// 扫描所有已挂载外置卷下的当前用户废纸篓并汇总至扫描结果。
fn scan_external_volume_trashes(
    volumes_root: &Path,
    uid: u32,
    config: &CleanupConfig,
    now: i64,
    result: &mut TrashBinScanResult,
) {
    let Ok(entries) = fs::read_dir(volumes_root) else {
        return;
    };
    let uid_str = uid.to_string();
    for entry in entries.flatten() {
        let vol_path = entry.path();
        if !is_external_volume_dir(&vol_path) {
            continue;
        }
        let Some(vol_name) = vol_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let trashes_dir = vol_path.join(".Trashes");
        if canonical_real_dir(&trashes_dir).is_none() {
            continue;
        }
        let user_trash = trashes_dir.join(&uid_str);
        let id = format!("trash:volume:{vol_name}");
        let title_prefix = format!("外置卷废纸篓 · {vol_name}");
        let spec = TrashBinSpec {
            item_id: &id,
            volume_label: vol_name,
            title_prefix: &title_prefix,
        };
        if let Some(item) =
            inspect_trash_bin(&user_trash, &spec, config, now, &mut result.restricted_dirs)
        {
            result.items.push(item);
        }
    }
}

/// 检查单个废纸篓目录的条目数与磁盘占用并构造对应的清理候选项。
fn inspect_trash_bin(
    trash_dir: &Path,
    spec: &TrashBinSpec<'_>,
    config: &CleanupConfig,
    now: i64,
    restricted_dirs: &mut u32,
) -> Option<CleanupItem> {
    match fs::symlink_metadata(trash_dir) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            *restricted_dirs = restricted_dirs.saturating_add(1);
            return None;
        }
        _ => return None,
    }

    let path_str = trash_dir.to_string_lossy().to_string();
    if config.is_ignored(&path_str) || config.is_ignored(spec.item_id) {
        return None;
    }

    let stats = measure_trash_bin(trash_dir, restricted_dirs)?;
    if stats.item_count == 0 {
        return None;
    }
    let mtime = mtime_epoch_secs(trash_dir);

    Some(CleanupItem {
        id: spec.item_id.to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "废纸篓清理".to_string(),
        title: format!("{}（{} 项）", spec.title_prefix, stats.item_count),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes: stats.size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, now)),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::EmptyTrashVolume,
        recommended_selected: false,
        reason: format!(
            "废纸篓中保留 {} 个已删除项目，清倒后将永久释放磁盘空间（默认不勾选，执行前需二次确认）",
            stats.item_count
        ),
        rebuild_hint: Some(
            "不可撤销：清倒废纸篓将永久删除所列文件，无法再从废纸篓还原".to_string(),
        ),
        group_id: Some("trash:volumes".to_string()),
        group_title: Some("全卷废纸篓".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("所属卷：{}", spec.volume_label),
            format!("项目数量：{} 项", stats.item_count),
            "安全策略：绝不默认勾选，且仅清倒废纸篓内容而不移除目录本身".to_string(),
        ],
    })
}

/// 统计单个废纸篓内的有效条目数与 APFS 真实磁盘占用。
fn measure_trash_bin(trash_dir: &Path, restricted_dirs: &mut u32) -> Option<TrashBinStats> {
    let entries = match fs::read_dir(trash_dir) {
        Ok(rd) => rd,
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                *restricted_dirs = restricted_dirs.saturating_add(1);
            }
            return None;
        }
    };

    let mut item_count = 0u64;
    let mut size_bytes = 0u64;
    for entry in entries.flatten() {
        let child = entry.path();
        if child
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == ".DS_Store")
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        item_count = item_count.saturating_add(1);
        if meta.file_type().is_symlink() {
            continue;
        }
        let child_bytes = if meta.is_dir() {
            calculate_path_size_bytes(&child)
        } else {
            file_disk_bytes(&meta)
        };
        size_bytes = size_bytes.saturating_add(child_bytes);
    }

    Some(TrashBinStats {
        item_count,
        size_bytes,
    })
}

/// 校验废纸篓清倒目标是否存在路径穿越、符号链接伪造或越出白名单根目录。
fn validate_trash_target_against_roots(
    trash_dir: &Path,
    allowed_roots: &[PathBuf],
) -> Result<(), String> {
    if has_unsafe_path_syntax(trash_dir) {
        return Err(format!(
            "安全护栏拦截：废纸篓路径非法或包含路径穿越（{}）",
            trash_dir.display()
        ));
    }
    let meta = fs::symlink_metadata(trash_dir)
        .map_err(|err| format!("目标废纸篓不存在或无法访问：{err}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "安全护栏拦截：目标必须是真实废纸篓目录而非符号链接（{}）",
            trash_dir.display()
        ));
    }
    let canon_target =
        fs::canonicalize(trash_dir).map_err(|err| format!("无法规范化目标废纸篓路径：{err}"))?;
    let canon_allowed: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|root| canonical_real_dir(root))
        .collect();
    if !canon_allowed.iter().any(|allowed| allowed == &canon_target) {
        return Err(format!(
            "安全护栏拦截：路径不在允许清倒的废纸篓白名单内（{}）",
            trash_dir.display()
        ));
    }
    Ok(())
}

/// 检查路径是否存在空串、空字节、相对路径或点号目录穿越片段。
fn has_unsafe_path_syntax(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') || !path.is_absolute() {
        return true;
    }
    raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

/// 校验目标路径在词法上严格匹配当前用户启动盘或外置卷废纸篓路径模式。
fn matches_trash_lexical_contract(
    target: &Path,
    home: &Path,
    volumes_root: &Path,
    uid: u32,
) -> bool {
    let trimmed = strip_trailing_slashes(target);
    let startup_trash = strip_trailing_slashes(&home.join(".Trash"));
    if trimmed == startup_trash {
        return true;
    }

    let vol_prefix = strip_trailing_slashes(volumes_root);
    let Ok(rel) = trimmed.strip_prefix(&vol_prefix) else {
        return false;
    };
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let uid_str = uid.to_string();
    parts.len() == 3 && !parts[0].is_empty() && parts[1] == ".Trashes" && parts[2] == uid_str
}

/// 移除非根路径末尾多余斜杠以便做严格词法比对。
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

/// 判断路径是否为未指向根目录的真实挂载外置卷目录。
fn is_external_volume_dir(path: &Path) -> bool {
    let Some(canon) = canonical_real_dir(path) else {
        return false;
    };
    canon != Path::new("/")
}

/// 仅对真实非符号链接目录执行规范化解析并返回标准路径。
fn canonical_real_dir(path: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    fs::canonicalize(path).ok()
}

/// 尽最大努力移除废纸篓内单个文件、符号链接或目录树并汇总失败项。
fn remove_entry_best_effort(entry: &Path, report: &mut EmptyTrashResult) {
    let meta = match fs::symlink_metadata(entry) {
        Ok(m) => m,
        Err(err) => {
            report
                .failed_entries
                .push(format!("{}: {err}", entry.display()));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        remove_file_recorded(entry, 0, report);
        return;
    }
    if meta.is_dir() {
        remove_dir_tree_best_effort(entry, report);
        return;
    }
    remove_file_recorded(entry, file_disk_bytes(&meta), report);
}

/// 以迭代后序方式安全删除目录树而不跟随内部任何符号链接。
fn remove_dir_tree_best_effort(root: &Path, report: &mut EmptyTrashResult) {
    let mut stack = vec![(root.to_path_buf(), false)];
    while let Some((dir, visited)) = stack.pop() {
        if visited {
            if let Err(err) = fs::remove_dir(&dir) {
                report
                    .failed_entries
                    .push(format!("{}: {err}", dir.display()));
            }
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                report
                    .failed_entries
                    .push(format!("{}: {err}", dir.display()));
                continue;
            }
        };
        stack.push((dir, true));
        for entry in entries {
            match entry {
                Ok(child_entry) => process_dir_child(&child_entry.path(), &mut stack, report),
                Err(err) => report
                    .failed_entries
                    .push(format!("读取子目录条目失败：{err}")),
            }
        }
    }
}

/// 处理废纸篓子目录中的单个节点以决定直接删除还是继续下钻。
fn process_dir_child(
    child: &Path,
    stack: &mut Vec<(PathBuf, bool)>,
    report: &mut EmptyTrashResult,
) {
    let meta = match fs::symlink_metadata(child) {
        Ok(m) => m,
        Err(err) => {
            report
                .failed_entries
                .push(format!("{}: {err}", child.display()));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        remove_file_recorded(child, 0, report);
    } else if meta.is_dir() {
        stack.push((child.to_path_buf(), false));
    } else {
        remove_file_recorded(child, file_disk_bytes(&meta), report);
    }
}

/// 移除单个文件或符号链接并累加成功计数与实际释放字节。
fn remove_file_recorded(path: &Path, bytes: u64, report: &mut EmptyTrashResult) {
    match fs::remove_file(path) {
        Ok(()) => {
            report.removed_count = report.removed_count.saturating_add(1);
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
        }
        Err(err) => {
            report
                .failed_entries
                .push(format!("{}: {err}", path.display()));
        }
    }
}

/// 将废纸篓清倒内部统计结果格式化为面向引擎与界面的标准输出。
fn format_empty_trash_outcome(item_id: String, report: EmptyTrashResult) -> CleanupActionOutcome {
    if report.failed_entries.is_empty() {
        return CleanupActionOutcome {
            item_id,
            succeeded: true,
            reclaimed_bytes: report.reclaimed_bytes,
            message: format!("已永久清倒废纸篓（共移除 {} 项）", report.removed_count),
        };
    }

    let preview = report
        .failed_entries
        .iter()
        .take(MAX_FAILED_PREVIEW_ITEMS)
        .cloned()
        .collect::<Vec<_>>()
        .join("；");
    CleanupActionOutcome {
        item_id,
        succeeded: false,
        reclaimed_bytes: report.reclaimed_bytes,
        message: format!(
            "废纸篓部分清空（已移除 {} 项，{} 项因被占用或权限受限未能移除）：{}",
            report.removed_count,
            report.failed_entries.len(),
            preview
        ),
    }
}
