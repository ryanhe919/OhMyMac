//! 实现浏览器管家（Browser Care）0700 私有桥接目录、无 TOCTOU 0600 原子快照持久化与只读加载校验。

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{BrowserCareBrowserSnapshot, ChromiumBrowserKind, DomainError};

use crate::browser_care_host::socket_path_for_browser;
use crate::browser_care_manifest::{default_app_support_root, ensure_no_symlink_components};
use crate::browser_care_protocol::{
    MAX_NATIVE_MESSAGE_BYTES, NativeTelemetryPayload, validate_telemetry_payload,
};

pub const BROWSER_CARE_DIR_ENV: &str = "OHMYMAC_BROWSER_CARE_DIR"; // 覆盖浏览器管家私有桥接目录的环境变量名
const MAX_SNAPSHOT_FILE_BYTES: u64 = MAX_NATIVE_MESSAGE_BYTES as u64; // 单个浏览器快照 JSON 文件的最大合法字节数

static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(1); // 原子快照临时文件名的递增序号

/// 解析浏览器管家本地私有桥接目录路径（优先级：显式参数 > 环境变量 > 系统应用支持目录）。
pub fn resolve_bridge_dir(override_dir: Option<&Path>) -> Result<PathBuf, DomainError> {
    if let Some(explicit) = override_dir {
        return Ok(explicit.to_path_buf());
    }
    if let Ok(env_val) = std::env::var(BROWSER_CARE_DIR_ENV) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Ok(default_app_support_root()?
        .join("OhMyMac")
        .join("browser-care"))
}

/// 确保本地桥接目录非符号链接、归属当前有效 UID 且严格满足 0700 私有权限（妥善处理并发创建 EEXIST）。
pub fn ensure_secure_bridge_dir(dir: &Path) -> Result<PathBuf, DomainError> {
    if !dir.is_absolute() {
        return Err(DomainError::InvalidArgument(format!(
            "browser care bridge dir must be absolute: {}",
            dir.display()
        )));
    }
    ensure_no_symlink_components(dir)?;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        return validate_existing_bridge_dir(dir, &meta);
    }

    if let Some(parent) = dir.parent() {
        ensure_no_symlink_components(parent)?;
        fs::create_dir_all(parent).map_err(|source| DomainError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                DomainError::Io {
                    path: dir.to_path_buf(),
                    source,
                }
            })?;
            Ok(dir.to_path_buf())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir).map_err(|source| DomainError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            validate_existing_bridge_dir(dir, &meta)
        }
        Err(source) => Err(DomainError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// 返回指定浏览器在桥接目录中的快照 JSON 文件路径。
pub fn snapshot_path_for_browser(bridge_dir: &Path, browser: ChromiumBrowserKind) -> PathBuf {
    bridge_dir.join(format!("snapshot_{}.json", browser.id()))
}

/// 使用 0600 私有权限、O_NOFOLLOW 临时文件与原子重命名安全持久化单浏览器遥测快照。
pub fn write_snapshot_atomic(
    bridge_dir: &Path,
    payload: &NativeTelemetryPayload,
) -> Result<PathBuf, DomainError> {
    let secure_dir = ensure_secure_bridge_dir(bridge_dir)?;
    let target = snapshot_path_for_browser(&secure_dir, payload.browser);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DomainError::ProtectedPath {
            path: target,
            reason: "snapshot target must not be a symlink".to_string(),
        });
    }

    let bytes = serde_json::to_vec(payload).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to serialize telemetry snapshot: {err}"))
    })?;
    if bytes.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(DomainError::InvalidArgument(
            "serialized telemetry snapshot exceeds 256 KiB bound".to_string(),
        ));
    }

    let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = secure_dir.join(format!(
        ".snapshot_{}.tmp.{}.{seq}",
        payload.browser.id(),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|source| DomainError::Io {
            path: tmp_path.clone(),
            source,
        })?;

    if let Err(source) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::Io {
            path: target,
            source,
        });
    }
    Ok(target)
}

/// 通过 O_NOFOLLOW 无 TOCTOU 读取全部有效 0600 浏览器快照并校验浏览器身份、边界计数与套接字存活。
pub fn read_browser_snapshots(
    bridge_dir: &Path,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
) -> (Vec<BrowserCareBrowserSnapshot>, Vec<String>) {
    let mut snapshots = Vec::new();
    let mut warnings = Vec::new();
    let expected_uid = current_effective_uid();

    if fs::symlink_metadata(bridge_dir).is_err() {
        return (snapshots, warnings);
    }
    if let Err(err) = ensure_secure_bridge_dir(bridge_dir) {
        warnings.push(format!("Browser Care bridge security check failed: {err}"));
        return (snapshots, warnings);
    }

    for browser in ChromiumBrowserKind::all() {
        let path = snapshot_path_for_browser(bridge_dir, browser);
        match read_verified_snapshot_file(&path, browser, expected_uid) {
            Ok(Some(payload)) => {
                let has_socket = is_regular_socket(&socket_path_for_browser(bridge_dir, browser));
                snapshots.push(build_browser_snapshot(
                    payload,
                    now_epoch_secs,
                    stale_threshold_secs,
                    has_socket,
                ));
            }
            Ok(None) => {}
            Err(reason) => warnings.push(reason),
        }
    }
    (snapshots, warnings)
}

/// 判断给定路径是否为存在且非符号链接的 Unix 域套接字文件。
pub(crate) fn is_regular_socket(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.file_type().is_socket())
        .unwrap_or(false)
}

/// 获取当前进程的有效 Unix 用户标识（geteuid）。
pub(crate) fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 校验已存在的桥接目录为非符号链接目录、属主匹配且严格具备 0700 权限。
fn validate_existing_bridge_dir(dir: &Path, meta: &fs::Metadata) -> Result<PathBuf, DomainError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "bridge dir must be a real non-symlink directory".to_string(),
        });
    }
    if meta.uid() != current_effective_uid() {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "bridge dir owner UID mismatch".to_string(),
        });
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "bridge dir permissions must be 0700 (no group/other access)".to_string(),
        });
    }
    Ok(dir.to_path_buf())
}

/// 使用 O_NOFOLLOW 句柄无 TOCTOU 打开并校验单个 0600 浏览器快照文件。
fn read_verified_snapshot_file(
    path: &Path,
    expected_browser: ChromiumBrowserKind,
    expected_uid: u32,
) -> Result<Option<NativeTelemetryPayload>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "Skipped unsafe snapshot path {}: {err}",
                path.display()
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| format!("Failed reading snapshot metadata {}: {err}", path.display()))?;
    if !meta.file_type().is_file()
        || meta.uid() != expected_uid
        || (meta.permissions().mode() & 0o077) != 0
        || meta.len() > MAX_SNAPSHOT_FILE_BYTES
    {
        return Err(format!(
            "Skipped invalid snapshot permissions/owner/size: {}",
            path.display()
        ));
    }
    let mut raw = String::new();
    let read_bytes = file
        .take(MAX_SNAPSHOT_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|err| format!("Failed reading snapshot {}: {err}", path.display()))?;
    if read_bytes as u64 > MAX_SNAPSHOT_FILE_BYTES {
        return Err(format!(
            "Skipped oversized snapshot file: {}",
            path.display()
        ));
    }
    let mut payload: NativeTelemetryPayload = serde_json::from_str(&raw).map_err(|_| {
        format!(
            "Ignored malformed snapshot JSON for {}",
            expected_browser.display_name()
        )
    })?;
    if payload.browser != expected_browser {
        return Err(format!(
            "Rejected forged browser identity in {}",
            path.display()
        ));
    }
    validate_telemetry_payload(&mut payload)
        .map_err(|err| format!("Rejected invalid snapshot {}: {err}", path.display()))?;
    Ok(Some(payload))
}

/// 将单条协议遥测快照结合超时阈值与本地套接字存活状态转换为领域快照模型。
fn build_browser_snapshot(
    payload: NativeTelemetryPayload,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
    has_live_socket: bool,
) -> BrowserCareBrowserSnapshot {
    let age = now_epoch_secs.saturating_sub(payload.updated_epoch_secs);
    let connected = has_live_socket
        && payload.updated_epoch_secs > 0
        && age >= 0
        && (age as u64) <= stale_threshold_secs;
    BrowserCareBrowserSnapshot {
        browser: payload.browser,
        display_name: payload.browser.display_name().to_string(),
        connected,
        updated_epoch_secs: payload.updated_epoch_secs,
        total_tabs: payload.total_tabs,
        duplicate_tabs: payload.duplicate_tabs,
        inactive_tabs: payload.inactive_tabs,
        discarded_tabs: payload.discarded_tabs,
        pinned_tabs: payload.pinned_tabs,
        audible_tabs: payload.audible_tabs,
        domains: payload.domains.into_iter().map(Into::into).collect(),
    }
}
