//! 扫描下载目录并解析 macOS 扩展属性以按下载来源与内容类型归类杂乱文件。

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{
    CleanupConfig, DownloadClutterItem, DownloadItemKind, DownloadSourceKind, MacOsSafetyGuard,
    SafetyGuard,
};
use omm_scanner::{
    calculate_path_size_bytes, days_since, file_disk_bytes, is_macos_package_bundle,
    mtime_epoch_secs, now_epoch_secs,
};
use rayon::prelude::*;

#[cfg(target_os = "macos")]
const XATTR_WHERE_FROMS: &str = "com.apple.metadata:kMDItemWhereFroms"; // 记录下载来源 URL 数组的 macOS 扩展属性键名
#[cfg(target_os = "macos")]
const XATTR_QUARANTINE: &str = "com.apple.quarantine"; // 记录下载隔离标志与来源应用名的 macOS 扩展属性键名
#[cfg(target_os = "macos")]
const MAX_XATTR_BYTES: usize = 65_536; // 单次读取扩展属性允许的最大缓冲区字节数
const MAX_DOWNLOAD_RESULTS: usize = 500; // 单次下载目录扫描最多返回的条目上限

/// 描述从 macOS 隔离扩展属性解析得到的下载代理与时间元信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineMetadata {
    /// 隔离属性标志十六进制串。
    pub flags: String,
    /// 下载隔离记录的 Unix 秒级时间戳。
    pub timestamp_secs: Option<i64>,
    /// 执行下载的宿主应用或进程名称。
    pub agent_name: Option<String>,
}

/// 解析二进制或 XML 属性列表格式的下载来源 URL 数组。
pub fn parse_where_froms_plist(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let Ok(value) = plist::Value::from_reader(Cursor::new(bytes)) else {
        return Vec::new();
    };
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(plist::Value::as_string)
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

/// 解析 macOS 隔离扩展属性文本并提取标志位、时间戳与下载代理名称。
pub fn parse_quarantine_xattr(raw: &str) -> Option<QuarantineMetadata> {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(';').collect();
    if parts.len() < 3 {
        return None;
    }
    let flags = parts[0].trim().to_string();
    let timestamp_secs = i64::from_str_radix(parts[1].trim(), 16)
        .ok()
        .filter(|ts| *ts > 0);
    let agent_name = parts[2]
        .trim()
        .split('\0')
        .next()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string);

    Some(QuarantineMetadata {
        flags,
        timestamp_secs,
        agent_name,
    })
}

/// 综合隔离代理名称与原始下载链接判定下载来源分类及展示标签。
pub fn classify_download_source(
    agent_name: Option<&str>,
    where_froms: &[String],
) -> (DownloadSourceKind, String) {
    if let Some(agent) = agent_name.map(str::trim).filter(|name| !name.is_empty())
        && let Some(kind) = classify_agent_name(agent)
    {
        return (kind, kind.display_name().to_string());
    }

    for url in where_froms {
        if let Some(kind) = classify_where_from_url(url) {
            return (kind, kind.display_name().to_string());
        }
    }

    if let Some(agent) = agent_name.map(str::trim).filter(|name| !name.is_empty()) {
        return (DownloadSourceKind::DirectOrUnknown, agent.to_string());
    }

    if let Some(host) = where_froms.iter().find_map(|url| extract_url_host(url)) {
        return (DownloadSourceKind::DirectOrUnknown, host);
    }

    (
        DownloadSourceKind::DirectOrUnknown,
        DownloadSourceKind::DirectOrUnknown
            .display_name()
            .to_string(),
    )
}

/// 根据文件路径与扩展名归类下载内容类型。
pub fn classify_download_item_kind(path: &Path) -> DownloadItemKind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    match ext.as_str() {
        "dmg" | "pkg" | "mpkg" | "iso" | "xip" | "app" => DownloadItemKind::Installer,
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "7z" | "rar" | "xz" | "zst" | "lz4" => {
            DownloadItemKind::Archive
        }
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "md" | "txt" | "csv" | "rtf"
        | "pages" | "numbers" | "key" | "epub" | "json" | "xml" => DownloadItemKind::Document,
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "mp3" | "wav" | "flac" | "aac" | "m4a"
        | "ogg" | "png" | "jpg" | "jpeg" | "heic" | "heif" | "webp" | "gif" | "tiff" | "svg"
        | "raw" | "cr2" | "dng" => DownloadItemKind::Media,
        _ => DownloadItemKind::Other,
    }
}

/// 扫描当前用户默认下载目录并输出按来源与类型归类的下载杂乱条目。
pub fn scan_downloads_clutter(config: &CleanupConfig) -> Vec<DownloadClutterItem> {
    scan_downloads_clutter_with_cancel(config, None)
}

/// 支持取消信号的当前用户默认下载目录归类扫描入口。
pub fn scan_downloads_clutter_with_cancel(
    config: &CleanupConfig,
    cancel: Option<&AtomicBool>,
) -> Vec<DownloadClutterItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    let downloads_dir = home.join("Downloads");
    scan_downloads_clutter_in_with_cancel(&downloads_dir, config, &MacOsSafetyGuard, cancel)
}

/// 扫描指定下载目录并校验安全防护与全局忽略规则，支持测试环境目录注入。
pub fn scan_downloads_clutter_in(
    root: &Path,
    config: &CleanupConfig,
    guard: &dyn SafetyGuard,
) -> Vec<DownloadClutterItem> {
    scan_downloads_clutter_in_with_cancel(root, config, guard, None)
}

/// 在指定下载目录下执行支持取消信号的归类扫描。
pub fn scan_downloads_clutter_in_with_cancel(
    root: &Path,
    config: &CleanupConfig,
    guard: &dyn SafetyGuard,
    cancel: Option<&AtomicBool>,
) -> Vec<DownloadClutterItem> {
    scan_downloads_entries(root, config, guard, cancel, false)
}

/// 面向外置卷或自定义目录执行安全的下载项扫描：优先扫描 Downloads 子目录，绝不把任意项目文件夹列为下载项。
pub fn scan_custom_root_downloads_in_with_cancel(
    root: &Path,
    config: &CleanupConfig,
    guard: &dyn SafetyGuard,
    cancel: Option<&AtomicBool>,
) -> Vec<DownloadClutterItem> {
    let downloads_subdir = root.join("Downloads");
    if let Ok(meta) = fs::symlink_metadata(&downloads_subdir)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
    {
        return scan_downloads_entries(&downloads_subdir, config, guard, cancel, false);
    }

    let is_named_downloads = root
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("downloads"));
    scan_downloads_entries(root, config, guard, cancel, !is_named_downloads)
}

/// 执行底层目录枚举、并发元信息解析与排序截断，按需限定仅收割安装包与带下载扩展属性的文件。
fn scan_downloads_entries(
    root: &Path,
    config: &CleanupConfig,
    guard: &dyn SafetyGuard,
    cancel: Option<&AtomicBool>,
    strict_custom_root: bool,
) -> Vec<DownloadClutterItem> {
    if is_cancelled(cancel) || !root.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let now = now_epoch_secs();
    let candidate_paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();

    let mut items: Vec<DownloadClutterItem> = candidate_paths
        .into_par_iter()
        .filter_map(|path| {
            if is_cancelled(cancel) {
                return None;
            }
            build_download_item(&path, config, guard, now, strict_custom_root)
        })
        .collect();

    if is_cancelled(cancel) {
        return Vec::new();
    }
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.downloaded_epoch_secs.cmp(&a.downloaded_epoch_secs))
            .then_with(|| a.title.cmp(&b.title))
    });
    items.truncate(MAX_DOWNLOAD_RESULTS);
    items
}

/// 构建单个下载目录子项的归类记录并读取其扩展属性与安全保护状态。
fn build_download_item(
    path: &Path,
    config: &CleanupConfig,
    guard: &dyn SafetyGuard,
    now: i64,
    strict_custom_root: bool,
) -> Option<DownloadClutterItem> {
    let raw_str = path.to_string_lossy().to_string();
    if config.is_ignored(&raw_str) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    if is_skipped_download_entry(name) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canon_str = canonical.to_string_lossy().to_string();
    if config.is_ignored(&canon_str) {
        return None;
    }

    let is_installer_bundle = meta.is_dir() && is_installer_package_bundle(path);
    if strict_custom_root && meta.is_dir() && !is_installer_bundle {
        return None;
    }

    let (where_froms, quarantine) = read_download_xattrs(path);
    let item_kind = if meta.is_dir() && !is_installer_bundle && !is_macos_package_bundle(path) {
        DownloadItemKind::Other
    } else {
        classify_download_item_kind(path)
    };
    if strict_custom_root
        && item_kind != DownloadItemKind::Installer
        && where_froms.is_empty()
        && quarantine.is_none()
    {
        return None;
    }

    let size_bytes = if meta.is_file() {
        file_disk_bytes(&meta)
    } else if meta.is_dir() {
        calculate_path_size_bytes(path)
    } else {
        return None;
    };

    let agent = quarantine.as_ref().and_then(|q| q.agent_name.as_deref());
    let (source_kind, source_label) = classify_download_source(agent, &where_froms);
    let downloaded_epoch_secs = quarantine
        .as_ref()
        .and_then(|q| q.timestamp_secs)
        .or_else(|| mtime_epoch_secs(path));
    let inactive_days = downloaded_epoch_secs.map(|ts| days_since(ts, now));
    let is_protected = guard.validate_removable(&canonical).is_err();

    Some(DownloadClutterItem {
        id: format!("dl:{canon_str}"),
        title: name.to_string(),
        path: canon_str,
        size_bytes,
        source_kind,
        source_label,
        where_from_url: where_froms.into_iter().next(),
        item_kind,
        downloaded_epoch_secs,
        inactive_days,
        is_protected,
    })
}

/// 判断目录是否属于目录形式的 macOS 安装器包（.mpkg / .pkg / .app）。
fn is_installer_package_bundle(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("mpkg")
                || ext.eq_ignore_ascii_case("pkg")
                || ext.eq_ignore_ascii_case("app")
        })
}

/// 判断可选取消标记是否已被触发。
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// 判断下载目录顶层名称是否属于应跳过的隐藏元数据或版本控制条目。
fn is_skipped_download_entry(name: &str) -> bool {
    name == ".DS_Store"
        || name == ".localized"
        || name == ".git"
        || name == ".Trash"
        || name.starts_with("._")
        || name.ends_with(".crdownload")
        || name.ends_with(".download")
        || name.ends_with(".part")
}

/// 根据隔离属性中的下载代理名称匹配来源分类。
fn classify_agent_name(agent: &str) -> Option<DownloadSourceKind> {
    let lower = agent.to_ascii_lowercase();
    if lower.contains("safari") {
        Some(DownloadSourceKind::Safari)
    } else if lower.contains("chrome") || lower.contains("chromium") || lower.contains("brave") {
        Some(DownloadSourceKind::Chrome)
    } else if lower == "arc" || lower.contains("arc browser") || lower.starts_with("arc ") {
        Some(DownloadSourceKind::Arc)
    } else if lower.contains("edge") {
        Some(DownloadSourceKind::Edge)
    } else if lower.contains("firefox") || lower.contains("zen") {
        Some(DownloadSourceKind::Firefox)
    } else if lower.contains("slack") {
        Some(DownloadSourceKind::Slack)
    } else if lower.contains("wechat") || lower.contains("weixin") || agent.contains("微信") {
        Some(DownloadSourceKind::WeChat)
    } else if lower.contains("mail")
        || lower.contains("outlook")
        || lower.contains("spark")
        || lower.contains("thunderbird")
    {
        Some(DownloadSourceKind::Mail)
    } else if lower.contains("airdrop") || lower.contains("sharingd") {
        Some(DownloadSourceKind::AirDrop)
    } else if lower.contains("appstore")
        || lower.contains("app store")
        || lower.contains("installer")
        || lower.contains("storedownloadd")
    {
        Some(DownloadSourceKind::AppStoreOrInstaller)
    } else {
        None
    }
}

/// 根据原始下载链接的协议或主机名推断来源分类。
fn classify_where_from_url(url: &str) -> Option<DownloadSourceKind> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("airdrop:") {
        return Some(DownloadSourceKind::AirDrop);
    }
    if lower.starts_with("message:") || lower.starts_with("mailto:") {
        return Some(DownloadSourceKind::Mail);
    }
    let host = extract_url_host(&lower)?;
    if host.contains("slack-files.com")
        || host.contains("files.slack.com")
        || host == "slack.com"
        || host.ends_with(".slack.com")
    {
        Some(DownloadSourceKind::Slack)
    } else if host.contains("wechat.com")
        || host.contains("weixin.qq.com")
        || host.contains("wx.qq.com")
        || host.contains("qpic.cn")
    {
        Some(DownloadSourceKind::WeChat)
    } else if host.contains("mail.google.com")
        || host.contains("mail.icloud.com")
        || host.contains("outlook.live.com")
        || host.contains("outlook.office.com")
    {
        Some(DownloadSourceKind::Mail)
    } else if host.contains("apps.apple.com")
        || host.contains("mzstatic.com")
        || host.contains("updates.cdn-apple.com")
    {
        Some(DownloadSourceKind::AppStoreOrInstaller)
    } else {
        None
    }
}

/// 从标准 URL 文本中提取主机名部分用于兜底展示或来源归类。
fn extract_url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, after)| after)?;
    let authority = rest.split('/').next()?;
    let without_user = authority.rsplit('@').next()?;
    let host = without_user.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// 在 macOS 上通过不跟随符号链接的系统调用读取下载来源与隔离扩展属性。
#[cfg(target_os = "macos")]
fn read_download_xattrs(path: &Path) -> (Vec<String>, Option<QuarantineMetadata>) {
    let where_froms = read_xattr_bytes(path, XATTR_WHERE_FROMS)
        .map(|bytes| parse_where_froms_plist(&bytes))
        .unwrap_or_default();
    let quarantine = read_xattr_bytes(path, XATTR_QUARANTINE)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|raw| parse_quarantine_xattr(&raw));
    (where_froms, quarantine)
}

/// 在非 macOS 平台上返回空扩展属性以保证跨平台编译通过。
#[cfg(not(target_os = "macos"))]
fn read_download_xattrs(_path: &Path) -> (Vec<String>, Option<QuarantineMetadata>) {
    (Vec::new(), None)
}

/// 使用 libc getxattr 接口读取单个 macOS 扩展属性的原始字节内容。
#[cfg(target_os = "macos")]
fn read_xattr_bytes(path: &Path, attr_name: &str) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let c_name = CString::new(attr_name).ok()?;
    let size = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    if size <= 0 || (size as usize) > MAX_XATTR_BYTES {
        return None;
    }

    let mut buffer = vec![0u8; size as usize];
    let read_len = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    if read_len <= 0 {
        return None;
    }
    buffer.truncate(read_len as usize);
    Some(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 验证二进制属性列表格式的 kMDItemWhereFroms 元数据可被准确解析。
    #[test]
    fn parses_binary_plist_where_froms() -> TestResult {
        let plist_val = plist::Value::Array(vec![
            plist::Value::String("https://files.slack.com/files-pri/T1/spec.pdf".to_string()),
            plist::Value::String("https://app.slack.com/client/T1/C1".to_string()),
        ]);
        let mut bytes = Vec::new();
        plist::to_writer_binary(&mut bytes, &plist_val)?;

        let urls = parse_where_froms_plist(&bytes);
        assert_eq!(
            urls,
            vec![
                "https://files.slack.com/files-pri/T1/spec.pdf".to_string(),
                "https://app.slack.com/client/T1/C1".to_string(),
            ]
        );
        Ok(())
    }

    /// 验证隔离属性字符串解析、目录形式 .mpkg 安装包识别及自定义外置根目录不列举项目文件夹。
    #[test]
    fn custom_root_skips_project_dirs_and_recognizes_mpkg_bundle() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        fs::create_dir_all(root.join("Projects/MegaRepo"))?;
        fs::write(root.join("Projects/MegaRepo/main.rs"), vec![1u8; 4096])?;
        fs::create_dir_all(root.join("DriverSuite.mpkg/Contents"))?;
        fs::write(
            root.join("DriverSuite.mpkg/Contents/Info.plist"),
            b"<plist/>",
        )?;
        fs::write(root.join("notes.txt"), vec![2u8; 2048])?;

        let cfg = CleanupConfig::default_macos();
        let items = scan_custom_root_downloads_in_with_cancel(&root, &cfg, &MacOsSafetyGuard, None);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "DriverSuite.mpkg");
        assert_eq!(items[0].item_kind, DownloadItemKind::Installer);
        assert!(!items.iter().any(|i| i.title == "Projects"));
        assert!(!items.iter().any(|i| i.title == "notes.txt"));
        Ok(())
    }
}
