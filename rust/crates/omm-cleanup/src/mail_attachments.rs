//! Apple Mail 本地下载缓存附件与邮箱只读附件的扫描及权限受限优雅降级。

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{days_since, file_disk_bytes, mtime_epoch_secs, now_epoch_secs};

pub const MIN_MAIL_ATTACHMENT_BYTES: u64 = 512 * 1024; // 邮件附件默认纳入扫描的最小字节阈值
const MAX_MAIL_WALK_DEPTH: usize = 12; // 邮箱目录遍历允许的最大递归深度
const MAX_MAIL_ITEMS_PER_SOURCE: usize = 200; // 单类邮件附件来源最多返回的条目上限
const MAIL_DOWNLOADS_REL_PATH: &str =
    "Library/Containers/com.apple.mail/Data/Library/Mail Downloads"; // Apple Mail 下载附件缓存相对路径
const MAIL_FDA_ADVISORY_ID: &str = "advisory:mail_fda_restricted"; // 缺少完全磁盘访问权限提示条目的稳定标识
const MAIL_ROOT_REL_PATH: &str = "Library/Mail"; // Apple Mail 本地邮箱数据根目录相对路径

const PROTECTED_MAIL_DIRS: &[&str] = &[
    // 严禁进入扫描的邮件核心数据与正文目录名集合
    "maildata", "messages", ".git",
];

const PROTECTED_MAIL_EXTENSIONS: &[&str] = &[
    // 严禁纳入清理候选的邮件正文、索引与数据库后缀列表
    ".emlx",
    ".emlxpart",
    ".mbox",
    ".plist",
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".db",
    ".db-wal",
    ".db-shm",
    ".index",
    ".lock",
];

const PROTECTED_MAIL_EXACT_NAMES: &[&str] = &[
    // 严禁纳入清理候选的 Apple Mail 元数据配置文件名集合
    "info.plist",
    "accounts.plist",
    "smartmailboxes.plist",
    "rulesactive.plist",
    "messagerules.plist",
    "syncedrules.plist",
    "flaggedmailboxes.plist",
    "defaultcounts",
    "lsm_map2",
    "externalupdates.storedata",
];

/// 封装 Apple Mail 附件扫描结果及完全磁盘访问权限受限告警。
#[derive(Debug, Default)]
pub struct MailAttachmentScanResult {
    /// 发现的可清理邮件附件与权限提示条目列表。
    pub items: Vec<CleanupItem>,
    /// 遍历过程中因权限不足无法访问的目录数量。
    pub restricted_dirs: u32,
    /// 面向用户展示的权限引导或非致命告警信息。
    pub warnings: Vec<String>,
}

/// 封装扫描单类 Apple Mail 附件来源所需的上下文参数。
struct MailWalkContext<'a> {
    config: &'a CleanupConfig,
    min_bytes: u64,
    now: i64,
}

/// 表示邮箱目录树遍历过程中的单个待访问目录节点。
struct MailboxWalkNode {
    dir: PathBuf,
    in_attachments: bool,
    depth: usize,
}

/// 扫描当前用户主目录下的 Apple Mail 本地下载缓存与邮箱附件。
pub fn scan_mail_attachments(config: &CleanupConfig) -> MailAttachmentScanResult {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return MailAttachmentScanResult::default();
    };
    scan_mail_attachments_in(&home, config, MIN_MAIL_ATTACHMENT_BYTES)
}

/// 在指定主目录与体积阈值下只读扫描 Apple Mail 本地附件并捕获权限受限状态。
pub fn scan_mail_attachments_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> MailAttachmentScanResult {
    let ctx = MailWalkContext {
        config,
        min_bytes,
        now: now_epoch_secs(),
    };
    let mut result = MailAttachmentScanResult::default();

    let mut download_items = scan_mail_downloads(home, &ctx, &mut result.restricted_dirs);
    sort_and_truncate(&mut download_items);
    result.items.extend(download_items);

    let mut mailbox_items = scan_mailbox_attachments(home, &ctx, &mut result.restricted_dirs);
    sort_and_truncate(&mut mailbox_items);
    result.items.extend(mailbox_items);

    if result.restricted_dirs > 0 {
        let warning = format!(
            "Apple Mail 附件目录访问受限（{} 处目录权限不足），请在「系统设置 › 隐私与安全性 › 完全磁盘访问权限」中授予 OhMyMac 权限后重新扫描",
            result.restricted_dirs
        );
        result.warnings.push(warning);
        if !config.is_ignored(MAIL_FDA_ADVISORY_ID) {
            result
                .items
                .push(build_fda_advisory_item(result.restricted_dirs));
        }
    }

    result
}

/// 判断目标路径是否命中邮件正文、索引数据库或元数据保护规则。
pub fn is_protected_mail_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(segment) = comp {
            let lower = segment.to_string_lossy().to_ascii_lowercase();
            if PROTECTED_MAIL_DIRS.contains(&lower.as_str()) {
                return true;
            }
        }
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    is_protected_mail_filename(name)
}

/// 判断单个文件名是否为隐藏文件、邮件正文或邮箱索引元数据文件。
fn is_protected_mail_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') || lower.starts_with("envelope index") {
        return true;
    }
    if PROTECTED_MAIL_EXACT_NAMES.contains(&lower.as_str()) {
        return true;
    }
    PROTECTED_MAIL_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// 判断目录名是否为 Apple Mail 邮箱版本目录（如 V10、V11）。
fn is_mail_version_dir(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('V') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// 扫描 Apple Mail 容器内的可重下附件下载缓存目录。
fn scan_mail_downloads(
    home: &Path,
    ctx: &MailWalkContext<'_>,
    restricted_dirs: &mut u32,
) -> Vec<CleanupItem> {
    let root = home.join(MAIL_DOWNLOADS_REL_PATH);
    let Some(meta) = inspect_dir_meta(&root, restricted_dirs) else {
        return Vec::new();
    };
    if !meta.is_dir() {
        return Vec::new();
    }

    let mut items = Vec::new();
    let mut stack = vec![(root, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Some(entries) = read_dir_checked(&dir, restricted_dirs) else {
            continue;
        };
        for child in entries {
            handle_mail_download_entry(child, depth, ctx, &mut stack, &mut items);
        }
    }
    items
}

/// 处理下载缓存目录中的单个子项并按类型入栈或生成安全清理条目。
fn handle_mail_download_entry(
    child: PathBuf,
    depth: usize,
    ctx: &MailWalkContext<'_>,
    stack: &mut Vec<(PathBuf, usize)>,
    items: &mut Vec<CleanupItem>,
) {
    let Ok(meta) = fs::symlink_metadata(&child) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if depth < MAX_MAIL_WALK_DEPTH && !is_protected_dir_name(&child) {
            stack.push((child, depth + 1));
        }
        return;
    }
    if meta.is_file()
        && let Some(item) = build_download_attachment_item(&child, &meta, ctx)
    {
        items.push(item);
    }
}

/// 扫描各版本 Apple Mail 邮箱下的本地附件目录并严格隔离正文与索引文件。
fn scan_mailbox_attachments(
    home: &Path,
    ctx: &MailWalkContext<'_>,
    restricted_dirs: &mut u32,
) -> Vec<CleanupItem> {
    let mail_root = home.join(MAIL_ROOT_REL_PATH);
    let Some(meta) = inspect_dir_meta(&mail_root, restricted_dirs) else {
        return Vec::new();
    };
    if !meta.is_dir() {
        return Vec::new();
    }

    let Some(version_entries) = read_dir_checked(&mail_root, restricted_dirs) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for version_dir in version_entries {
        let Ok(vmeta) = fs::symlink_metadata(&version_dir) else {
            continue;
        };
        if vmeta.file_type().is_symlink() || !vmeta.is_dir() {
            continue;
        }
        let Some(version_name) = version_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_mail_version_dir(version_name) {
            walk_mail_version_dir(&version_dir, version_name, ctx, restricted_dirs, &mut items);
        }
    }
    items
}

/// 遍历单个邮箱版本目录并仅收集 Attachments 子树内的常规附件文件。
fn walk_mail_version_dir(
    version_dir: &Path,
    version_name: &str,
    ctx: &MailWalkContext<'_>,
    restricted_dirs: &mut u32,
    items: &mut Vec<CleanupItem>,
) {
    let mut stack = vec![MailboxWalkNode {
        dir: version_dir.to_path_buf(),
        in_attachments: false,
        depth: 0,
    }];
    while let Some(node) = stack.pop() {
        let Some(entries) = read_dir_checked(&node.dir, restricted_dirs) else {
            continue;
        };
        for child in entries {
            handle_mailbox_entry(child, version_name, &node, ctx, &mut stack, items);
        }
    }
}

/// 处理邮箱子树中的单个目录或附件文件条目。
fn handle_mailbox_entry(
    child: PathBuf,
    version_name: &str,
    parent: &MailboxWalkNode,
    ctx: &MailWalkContext<'_>,
    stack: &mut Vec<MailboxWalkNode>,
    items: &mut Vec<CleanupItem>,
) {
    let Ok(meta) = fs::symlink_metadata(&child) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if parent.depth >= MAX_MAIL_WALK_DEPTH || is_protected_dir_name(&child) {
            return;
        }
        let next_in_attachments = parent.in_attachments
            || child
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("attachments"));
        stack.push(MailboxWalkNode {
            dir: child,
            in_attachments: next_in_attachments,
            depth: parent.depth + 1,
        });
        return;
    }
    if parent.in_attachments
        && meta.is_file()
        && let Some(item) = build_mailbox_attachment_item(&child, version_name, &meta, ctx)
    {
        items.push(item);
    }
}

/// 构造单个 Apple Mail 下载缓存附件的安全可清理条目。
fn build_download_attachment_item(
    path: &Path,
    meta: &fs::Metadata,
    ctx: &MailWalkContext<'_>,
) -> Option<CleanupItem> {
    if is_protected_mail_path(path) {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) {
        return None;
    }
    let size_bytes = file_disk_bytes(meta);
    if size_bytes == 0 || size_bytes < ctx.min_bytes {
        return None;
    }
    let file_name = path.file_name()?.to_str()?;
    let mtime = mtime_epoch_secs(path);

    Some(CleanupItem {
        id: format!("mail:download:{path_str}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "Apple Mail 下载缓存".to_string(),
        title: format!("Mail 附件缓存 · {file_name}"),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, ctx.now)),
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: true,
        reason: "Apple Mail 预览附件时生成的本地临时下载副本，不修改邮件正文，清理后可随时在邮件中重新下载".to_string(),
        rebuild_hint: Some("移入废纸篓可撤销；重新在 Apple Mail 中打开附件时会自动重新下载".to_string()),
        group_id: Some("mail:downloads".to_string()),
        group_title: Some("Apple Mail 本地下载缓存附件".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            "位置：~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads".to_string(),
            "安全策略：仅移入附件下载副本，绝不触碰 .emlx 邮件正文与数据库".to_string(),
        ],
    })
}

/// 构造单个 Apple Mail 邮箱内本地附件的需复核清理条目。
fn build_mailbox_attachment_item(
    path: &Path,
    version_name: &str,
    meta: &fs::Metadata,
    ctx: &MailWalkContext<'_>,
) -> Option<CleanupItem> {
    if is_protected_mail_path(path) {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) {
        return None;
    }
    let size_bytes = file_disk_bytes(meta);
    if size_bytes == 0 || size_bytes < ctx.min_bytes {
        return None;
    }
    let file_name = path.file_name()?.to_str()?;
    let mtime = mtime_epoch_secs(path);

    Some(CleanupItem {
        id: format!("mail:mailbox:{path_str}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "Apple Mail 邮箱附件".to_string(),
        title: format!("Mail 邮箱附件 · {file_name}"),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, ctx.now)),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: "Apple Mail 本地邮箱中缓存的附件文件；清理前请确认邮件服务器仍保留原件，避免 POP3 或仅本地邮件附件丢失".to_string(),
        rebuild_hint: Some("移入废纸篓可还原；IMAP/iCloud 邮件可从服务器重新同步，绝不触碰 .emlx 与 Envelope Index".to_string()),
        group_id: Some("mail:mailbox_attachments".to_string()),
        group_title: Some("Apple Mail 本地邮箱附件（需核对服务器备份）".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("邮箱版本：{version_name}"),
            "安全策略：仅扫描 Attachments 附件文件，绝不修改 .emlx / Envelope Index / MailData".to_string(),
        ],
    })
}

/// 构造缺少完全磁盘访问权限时的只读引导提示条目。
fn build_fda_advisory_item(restricted_dirs: u32) -> CleanupItem {
    CleanupItem {
        id: MAIL_FDA_ADVISORY_ID.to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "Apple Mail 附件".to_string(),
        title: "Apple Mail 附件目录访问受限".to_string(),
        target_path: "advisory://mail-fda-restricted".to_string(),
        resource_id: MAIL_FDA_ADVISORY_ID.to_string(),
        size_bytes: 0,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Protected,
        action: CleanupActionKind::AdvisoryOnly,
        recommended_selected: false,
        reason: format!(
            "检测到 {restricted_dirs} 个 Apple Mail 目录因 macOS 隐私保护无法读取，授予「完全磁盘访问权限 (FDA)」后即可扫描并清理本地邮件附件"
        ),
        rebuild_hint: Some(
            "前往「系统设置 › 隐私与安全性 › 完全磁盘访问权限」启用 OhMyMac 后重新扫描".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: Some("缺少完全磁盘访问权限 (FDA)，已安全跳过受限邮件目录".to_string()),
        metadata_notes: vec![
            format!("受限目录数：{restricted_dirs}"),
            "权限引导：系统设置 › 隐私与安全性 › 完全磁盘访问权限".to_string(),
        ],
    }
}

/// 检查目录符号链接元数据并在权限被拒绝时累计受限目录计数。
fn inspect_dir_meta(path: &Path, restricted_dirs: &mut u32) -> Option<fs::Metadata> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() => Some(meta),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            *restricted_dirs = restricted_dirs.saturating_add(1);
            None
        }
        _ => None,
    }
}

/// 读取目录直接子项列表并在权限被拒绝时累计受限目录计数。
fn read_dir_checked(dir: &Path, restricted_dirs: &mut u32) -> Option<Vec<PathBuf>> {
    match fs::read_dir(dir) {
        Ok(entries) => Some(entries.flatten().map(|e| e.path()).collect()),
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                *restricted_dirs = restricted_dirs.saturating_add(1);
            }
            None
        }
    }
}

/// 判断目录名是否命中严禁遍历的邮件核心数据目录黑名单。
fn is_protected_dir_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|lower| PROTECTED_MAIL_DIRS.contains(&lower.as_str()))
}

/// 按体积降序排列附件列表并截断至单源上限。
fn sort_and_truncate(items: &mut Vec<CleanupItem>) {
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items.truncate(MAX_MAIL_ITEMS_PER_SOURCE);
}
