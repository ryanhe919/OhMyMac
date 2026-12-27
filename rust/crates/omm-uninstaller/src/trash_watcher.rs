//! 安全解析废纸篓中新增 `.app` 应用包的 Info.plist 并联动发现可安全清理的非受保护关联残留。

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    ArtifactCategory, AssociatedArtifact, BinaryArchitecture, CodeSignStatus, ConfidenceLevel,
    DomainError, InstallSource, MacOsSafetyGuard, NotarizationStatus, SafetyGuard, SoftwareItem,
    TrashAppLeftoverOffer,
};

use crate::UninstallerService;

const MAX_INFO_PLIST_BYTES: u64 = 1_048_576; // 单个应用 Info.plist 允许读取的最大字节上限（1 MiB）
const GENERIC_BUNDLE_ROOT_SEGMENTS: &[&str] = &[
    "com",
    "org",
    "net",
    "io",
    "app",
    "dev",
    "co",
    "me",
    "edu",
    "gov",
    "apple",
    "google",
    "microsoft",
    "adobe",
    "meta",
]; // 禁止作为废纸篓两段式伪造 Bundle ID 顶层的泛化域名与大厂前缀集合

/// 解析废纸篓应用包 `Contents/Info.plist` 后提取的应用名称与 Bundle Identifier。
struct TrashedBundleMetadata {
    app_name: String,
    bundle_id: Option<String>,
}

/// 校验用户主目录默认 `~/.Trash` 中拖入的 `.app` 应用包并返回非受保护关联残留清理提议。
pub fn inspect_trashed_app_leftovers(
    trashed_app_path: &Path,
    installed_peers: &[SoftwareItem],
    home_dir: &Path,
) -> Result<Option<TrashAppLeftoverOffer>, DomainError> {
    let trash_dir = home_dir.join(".Trash");
    inspect_trashed_app_leftovers_in_trash(trashed_app_path, &trash_dir, installed_peers, home_dir)
}

/// 校验指定废纸篓目录中的 `.app` 应用包并安全发现该应用在主目录资源库中的可清理关联残留。
pub fn inspect_trashed_app_leftovers_in_trash(
    trashed_app_path: &Path,
    trash_dir: &Path,
    installed_peers: &[SoftwareItem],
    home_dir: &Path,
) -> Result<Option<TrashAppLeftoverOffer>, DomainError> {
    validate_candidate_app_input(trashed_app_path)?;
    if !has_app_extension(trashed_app_path) {
        return Ok(None);
    }

    let guard = MacOsSafetyGuard;
    guard.validate_removable(trashed_app_path)?;

    let canonical_trash = validate_trash_directory(trash_dir)?;
    let Some(canonical_app) = validate_trashed_app_entry(trashed_app_path, &canonical_trash)?
    else {
        return Ok(None);
    };

    let metadata = read_trashed_bundle_metadata(&canonical_app)?;
    let Some(ref bundle_id) = metadata.bundle_id else {
        return Ok(None);
    };
    if !is_trustworthy_trashed_bundle_id(bundle_id) {
        return Ok(None);
    }
    if is_bundle_still_installed(&metadata.bundle_id, &canonical_app, installed_peers) {
        return Ok(None);
    }

    let synthetic = build_synthetic_software_item(&canonical_app, &metadata);
    let include_system_library = matches_host_home_dir(home_dir);
    let service = UninstallerService::default();
    let breakdown = service.inspect_app_storage_with_peers_in_home(
        &synthetic,
        installed_peers,
        home_dir,
        include_system_library,
    );

    let leftover_paths = filter_safe_leftovers(
        &guard,
        breakdown.artifacts,
        &canonical_app,
        trashed_app_path,
    );
    if leftover_paths.is_empty() {
        return Ok(None);
    }

    let total_leftover_bytes = leftover_paths.iter().fold(0u64, |acc, item| {
        acc.saturating_add(item.size_bytes.unwrap_or(0))
    });
    let canonical_str = canonical_app.to_string_lossy().to_string();
    Ok(Some(TrashAppLeftoverOffer {
        id: format!("trashoffer:{canonical_str}"),
        app_name: metadata.app_name,
        bundle_id: metadata.bundle_id,
        trashed_app_path: canonical_str,
        leftover_paths,
        total_leftover_bytes,
        detected_at_epoch_secs: now_epoch_secs(),
        dismissed: false,
    }))
}

/// 扫描指定应用目录顶层 `.app` 并以防符号链接方式提取存活软件元数据供去重判定使用。
pub fn scan_live_installed_apps_in_dir(apps_dir: &Path) -> Vec<SoftwareItem> {
    let Ok(entries) = fs::read_dir(apps_dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !has_app_extension(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(bundle_meta) = read_trashed_bundle_metadata(&path) else {
            continue;
        };
        if bundle_meta.bundle_id.is_none() {
            continue;
        }
        items.push(build_synthetic_software_item(&path, &bundle_meta));
    }
    items
}

/// 校验传入应用路径为绝对路径且不含上级目录遍历或当前目录段。
fn validate_candidate_app_input(path: &Path) -> Result<(), DomainError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || !path.is_absolute() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "trashed app path must be an absolute path".to_string(),
        });
    }
    if raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "path traversal is forbidden in trashed app inspection".to_string(),
        });
    }
    Ok(())
}

/// 判断路径文件名后缀是否为 `.app`（忽略大小写）。
pub(crate) fn has_app_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
}

/// 校验目标废纸篓目录存在且自身非符号链接，返回规范绝对路径。
fn validate_trash_directory(trash_dir: &Path) -> Result<PathBuf, DomainError> {
    let meta = fs::symlink_metadata(trash_dir).map_err(|source| DomainError::Io {
        path: trash_dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DomainError::ProtectedPath {
            path: trash_dir.to_path_buf(),
            reason: "trash directory must be a real non-symlink directory".to_string(),
        });
    }
    fs::canonicalize(trash_dir).map_err(|source| DomainError::Io {
        path: trash_dir.to_path_buf(),
        source,
    })
}

/// 校验废纸篓中的 `.app` 条目是非符号链接目录且其规范父目录严格等于目标废纸篓。
fn validate_trashed_app_entry(
    trashed_app_path: &Path,
    canonical_trash: &Path,
) -> Result<Option<PathBuf>, DomainError> {
    let meta = match fs::symlink_metadata(trashed_app_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(DomainError::Io {
                path: trashed_app_path.to_path_buf(),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: trashed_app_path.to_path_buf(),
            reason: "symlink .app inside Trash is rejected".to_string(),
        });
    }
    if !meta.is_dir() {
        return Ok(None);
    }
    let canonical_app = fs::canonicalize(trashed_app_path).map_err(|source| DomainError::Io {
        path: trashed_app_path.to_path_buf(),
        source,
    })?;
    if canonical_app.parent() != Some(canonical_trash) {
        return Err(DomainError::ProtectedPath {
            path: trashed_app_path.to_path_buf(),
            reason: "trashed app path must reside directly inside the target Trash directory"
                .to_string(),
        });
    }
    Ok(Some(canonical_app))
}

/// 通过 `open(O_DIRECTORY|O_NOFOLLOW)` 与 `openat(O_NOFOLLOW|O_NONBLOCK)` 安全读取 `Contents/Info.plist`。
fn read_trashed_bundle_metadata(
    canonical_app: &Path,
) -> Result<TrashedBundleMetadata, DomainError> {
    let fallback_name = canonical_app
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Unknown App")
        .to_string();

    let Some(app_fd) = open_dir_nofollow(canonical_app)? else {
        return Ok(TrashedBundleMetadata {
            app_name: fallback_name,
            bundle_id: None,
        });
    };
    let contents_path = canonical_app.join("Contents");
    let Some(contents_fd) = openat_dir_nofollow(&app_fd, c"Contents", &contents_path)? else {
        return Ok(TrashedBundleMetadata {
            app_name: fallback_name,
            bundle_id: None,
        });
    };
    let info_path = contents_path.join("Info.plist");
    let Some(bytes) = read_bounded_regular_file_at(
        &contents_fd,
        c"Info.plist",
        &info_path,
        MAX_INFO_PLIST_BYTES,
    )?
    else {
        return Ok(TrashedBundleMetadata {
            app_name: fallback_name,
            bundle_id: None,
        });
    };

    let Ok(value) = plist::Value::from_reader(Cursor::new(bytes.as_slice())) else {
        return Ok(TrashedBundleMetadata {
            app_name: fallback_name,
            bundle_id: None,
        });
    };
    let Some(dict) = value.as_dictionary() else {
        return Ok(TrashedBundleMetadata {
            app_name: fallback_name,
            bundle_id: None,
        });
    };

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let app_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(fallback_name);

    Ok(TrashedBundleMetadata {
        app_name,
        bundle_id,
    })
}

/// 以 `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` 打开目录句柄，遇到符号链接时返回受保护错误。
fn open_dir_nofollow(path: &Path) -> Result<Option<OwnedFd>, DomainError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| DomainError::InvalidArgument("path contains interior NUL byte".to_string()))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw_fd >= 0 {
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(raw_fd) }));
    }
    let err = std::io::Error::last_os_error();
    classify_dir_open_error(path, err)
}

/// 相对于已打开父目录句柄以 `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` 打开直接子目录。
fn openat_dir_nofollow(
    parent_fd: &OwnedFd,
    name: &std::ffi::CStr,
    display_path: &Path,
) -> Result<Option<OwnedFd>, DomainError> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::openat(parent_fd.as_raw_fd(), name.as_ptr(), flags) };
    if raw_fd >= 0 {
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(raw_fd) }));
    }
    let err = std::io::Error::last_os_error();
    classify_dir_open_error(display_path, err)
}

/// 区分目录不存在、符号链接拒绝与其他 I/O 失败错误。
fn classify_dir_open_error(
    path: &Path,
    source: std::io::Error,
) -> Result<Option<OwnedFd>, DomainError> {
    match source.raw_os_error() {
        Some(libc::ENOENT) => Ok(None),
        Some(libc::ELOOP) => Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "symlink directory inside trashed .app is rejected via O_NOFOLLOW".to_string(),
        }),
        Some(libc::ENOTDIR) => {
            if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: "symlink directory inside trashed .app is rejected via O_NOFOLLOW"
                        .to_string(),
                });
            }
            Ok(None)
        }
        _ => Err(DomainError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// 相对于已验证的 `Contents` 目录句柄以 `openat(O_NOFOLLOW|O_NONBLOCK)` 安全读取常规文件。
fn read_bounded_regular_file_at(
    dir_fd: &OwnedFd,
    name: &std::ffi::CStr,
    display_path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, DomainError> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::openat(dir_fd.as_raw_fd(), name.as_ptr(), flags) };
    if raw_fd < 0 {
        let source = std::io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(map_open_error(display_path, source));
    }
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file.metadata().map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "Info.plist must be a regular file".to_string(),
        });
    }
    if meta.len() > max_bytes {
        return Err(DomainError::InvalidArgument(format!(
            "Info.plist exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| DomainError::Io {
            path: display_path.to_path_buf(),
            source,
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(DomainError::InvalidArgument(format!(
            "Info.plist exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(Some(buf))
}

/// 将 `O_NOFOLLOW` 打开符号链接触发的 `ELOOP` 错误映射为受保护路径拒绝错误。
fn map_open_error(path: &Path, source: std::io::Error) -> DomainError {
    if source.raw_os_error() == Some(libc::ELOOP) {
        return DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "symlink target rejected via O_NOFOLLOW".to_string(),
        };
    }
    DomainError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// 判断待检测废纸篓应用对应的 Bundle ID 是否仍在磁盘另一存活安装路径存在，防止误判已卸载或重复副本。
fn is_bundle_still_installed(
    bundle_id: &Option<String>,
    canonical_app: &Path,
    installed_peers: &[SoftwareItem],
) -> bool {
    let Some(bid) = bundle_id.as_deref() else {
        return false;
    };
    installed_peers.iter().any(|peer| {
        if !peer
            .bundle_id
            .as_deref()
            .is_some_and(|peer_bid| peer_bid.eq_ignore_ascii_case(bid))
        {
            return false;
        }
        let peer_path = Path::new(&peer.install_path);
        if peer_path == canonical_app {
            return false;
        }
        let Ok(meta) = fs::symlink_metadata(peer_path) else {
            return false;
        };
        if meta.file_type().is_symlink() && fs::metadata(peer_path).is_err() {
            return false;
        }
        match fs::canonicalize(peer_path) {
            Ok(canon_peer) => canon_peer != canonical_app,
            Err(_) => false,
        }
    })
}

/// 为废纸篓中的应用构造供卸载分析服务检索关联残留的合成软件描述对象。
fn build_synthetic_software_item(
    canonical_app: &Path,
    metadata: &TrashedBundleMetadata,
) -> SoftwareItem {
    let path_str = canonical_app.to_string_lossy().to_string();
    SoftwareItem {
        id: format!("trashed_app:{path_str}"),
        name: metadata.app_name.clone(),
        bundle_id: metadata.bundle_id.clone(),
        version: None,
        bundle_version: None,
        source: InstallSource::AppBundle,
        install_path: path_str,
        resolved_path: None,
        architecture: BinaryArchitecture::Unknown,
        disk_bytes: None,
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 过滤掉应用本体、启发式猜测项、Apple/自身前缀项、受保护项、需提权项、符号链接项以及未通过安全守卫校验的候选残留路径。
fn filter_safe_leftovers(
    guard: &dyn SafetyGuard,
    artifacts: Vec<AssociatedArtifact>,
    canonical_app: &Path,
    raw_app: &Path,
) -> Vec<AssociatedArtifact> {
    artifacts
        .into_iter()
        .filter(|artifact| {
            if artifact.category == ArtifactCategory::AppBinary
                || artifact.confidence != ConfidenceLevel::Exact
                || artifact.is_protected
                || artifact.requires_admin
            {
                return false;
            }
            let path = Path::new(&artifact.path);
            if is_protected_apple_or_self_artifact_path(path) {
                return false;
            }
            if path == canonical_app
                || path == raw_app
                || path.starts_with(canonical_app)
                || path.starts_with(raw_app)
            {
                return false;
            }
            if guard.validate_removable(path).is_err() {
                return false;
            }
            match fs::symlink_metadata(path) {
                Ok(meta) => !meta.file_type().is_symlink(),
                Err(_) => false,
            }
        })
        .collect()
}

/// 校验废纸篓中不可信 `.app` 声明的 Bundle ID 具备足够粒度且不属于 Apple 或 OhMyMac 命名空间。
fn is_trustworthy_trashed_bundle_id(raw_id: &str) -> bool {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "com.apple"
        || lower.starts_with("com.apple.")
        || lower == "dev.ohmymac"
        || lower.starts_with("dev.ohmymac.")
    {
        return false;
    }
    let segments: Vec<&str> = lower.split('.').collect();
    if segments.len() < 2
        || segments.iter().any(|seg| {
            seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return false;
    }
    if segments.len() == 2 && GENERIC_BUNDLE_ROOT_SEGMENTS.contains(&segments[0]) {
        return false;
    }
    true
}

/// 拦截路径组件中命中 `com.apple.` 或 `dev.ohmymac.` 命名空间的候选残留条目。
fn is_protected_apple_or_self_artifact_path(path: &Path) -> bool {
    path.components().any(|comp| {
        let lower = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        lower == "com.apple"
            || lower.starts_with("com.apple.")
            || lower == "dev.ohmymac"
            || lower.starts_with("dev.ohmymac.")
    })
}

/// 判断给定主目录是否等同于当前进程宿主机真实 `$HOME` 目录。
fn matches_host_home_dir(home_dir: &Path) -> bool {
    let Some(env_home) = std::env::var_os("HOME") else {
        return false;
    };
    let env_path = PathBuf::from(env_home);
    if env_path == home_dir {
        return true;
    }
    match (fs::canonicalize(&env_path), fs::canonicalize(home_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// 返回当前 Unix 秒级时间戳。
fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
