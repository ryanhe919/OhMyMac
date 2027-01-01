//! 管理 Chromium 浏览器（Chrome/Arc/Edge/Brave）Native Messaging Host 清单的安全原子安装、查询与卸载。

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{
    BROWSER_CARE_HOST_NAME, BrowserCareHostInstallEntry, BrowserCareRegisterRequest,
    ChromiumBrowserKind, DomainError,
};
use serde::{Deserialize, Serialize};

const CHROMIUM_EXTENSION_ID_LEN: usize = 32; // Chromium 扩展 ID 固定 32 位小写字母长度
const MAX_MANIFEST_FILE_BYTES: u64 = 64 * 1024; // 读取宿主清单文件时的安全字节上限（64 KiB）
const MANIFEST_DESCRIPTION: &str = "OhMyMac Browser Care Native Messaging Host"; // 清单标准描述文本
const MANIFEST_FILE_NAME: &str = "com.ohmymac.browser_care.json"; // 宿主清单固定文件名
const OMM_CLI_BINARY_NAME: &str = "omm"; // 合法 Native Messaging 宿主命令行二进制文件名

const DEFAULT_HOMEBREW_CLI_CANDIDATES: &[&str] = &[
    // 自动探测常用 Homebrew 命令行工具的标准安装路径列表
    "/opt/homebrew/bin/omm",
    "/usr/local/bin/omm",
];

const TRUSTED_CELLAR_PREFIXES: &[&str] = &[
    // 允许 Homebrew 符号链接解析落入的受信任 Cellar 目录前缀白名单
    "/opt/homebrew/Cellar/",
    "/usr/local/Cellar/",
];

static MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1); // 宿主清单原子写入临时文件名递增序号

/// 表示写入 Chromium NativeMessagingHosts 目录的标准 JSON 清单结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NativeMessagingHostManifest {
    /// 宿主唯一注册名（必须与扩展 connectNative 名称完全一致）。
    name: String,
    /// 宿主说明文案。
    description: String,
    /// 宿主可执行文件绝对路径。
    path: String,
    /// 通信通道类型（固定为 stdio）。
    #[serde(rename = "type")]
    transport_type: String,
    /// 允许连接该宿主的扩展来源精确白名单（严禁通配符）。
    allowed_origins: Vec<String>,
}

/// 严格校验 Chromium 32 位扩展 ID（仅允许精确 32 个小写 ASCII a..=p 字符，严禁通配符与穿越字符）。
pub fn validate_chromium_extension_id(id: &str) -> Result<String, DomainError> {
    let valid_len = id.len() == CHROMIUM_EXTENSION_ID_LEN;
    let valid_chars = id.bytes().all(|b| (b'a'..=b'p').contains(&b));
    if !valid_len || !valid_chars {
        return Err(DomainError::InvalidArgument(
            "Chromium extension ID must be exactly 32 lowercase ASCII letters in 'a'..='p'"
                .to_string(),
        ));
    }
    Ok(id.to_string())
}

/// 校验宿主可执行文件为绝对路径、非符号链接常规文件、可执行、无组/他写权限且归属本人或 root。
pub fn validate_host_executable_path(path: &Path) -> Result<PathBuf, DomainError> {
    let raw_str = path.to_str().ok_or_else(|| {
        DomainError::InvalidArgument("host executable path must be valid UTF-8".to_string())
    })?;
    if raw_str.is_empty() || raw_str.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "host executable path cannot be empty or contain NUL bytes".to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(DomainError::InvalidArgument(format!(
            "host executable path must be absolute: {raw_str}"
        )));
    }
    ensure_no_symlink_components(path)?;
    validate_regular_executable_metadata(path)?;
    fs::canonicalize(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// 校验路径中不存在父目录穿越与非系统根级符号链接组件，防范路径劫持攻击。
pub fn ensure_no_symlink_components(path: &Path) -> Result<(), DomainError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => {
                current.push(Component::RootDir.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: "path traversal component is forbidden".to_string(),
                });
            }
            Component::Normal(part) => {
                current.push(part);
                if let Ok(meta) = fs::symlink_metadata(&current)
                    && meta.file_type().is_symlink()
                    && !is_allowed_macos_root_symlink(&current)
                {
                    return Err(DomainError::ProtectedPath {
                        path: current,
                        reason: "symlink component is forbidden in security-sensitive path"
                            .to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// 返回当前用户的默认浏览器应用支持根目录路径。
pub fn default_app_support_root() -> Result<PathBuf, DomainError> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        DomainError::InvalidArgument("HOME environment variable is not set".to_string())
    })?;
    #[cfg(target_os = "macos")]
    let root = PathBuf::from(home).join("Library/Application Support");
    #[cfg(not(target_os = "macos"))]
    let root = PathBuf::from(home).join(".config");
    Ok(root)
}

/// 构造指定浏览器在应用支持根目录下的宿主清单目标绝对路径。
pub fn manifest_path_for_browser(app_support_root: &Path, browser: ChromiumBrowserKind) -> PathBuf {
    app_support_root
        .join(browser.native_messaging_relative_dir())
        .join(MANIFEST_FILE_NAME)
}

/// 按给定当前进程路径、显式覆写路径及受信任 Homebrew 候选列表安全解析真实的 `omm` 宿主二进制。
pub fn resolve_host_executable_from(
    current_exe: Option<&Path>,
    explicit: Option<&str>,
    well_known: &[&Path],
) -> Result<PathBuf, DomainError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return validate_host_executable_path(Path::new(raw));
    }

    if let Some(current) = current_exe {
        if current.file_name().and_then(|n| n.to_str()) == Some(OMM_CLI_BINARY_NAME)
            && let Ok(valid) = validate_host_executable_path(current)
        {
            return Ok(valid);
        }
        if let Some(parent) = current.parent() {
            let sibling = parent.join(OMM_CLI_BINARY_NAME);
            if let Ok(valid) = validate_host_executable_path(&sibling) {
                return Ok(valid);
            }
            if let Some(contents_dir) = parent.parent() {
                let helper = contents_dir.join("Helpers").join(OMM_CLI_BINARY_NAME);
                if let Ok(valid) = validate_host_executable_path(&helper) {
                    return Ok(valid);
                }
            }
        }
    }

    for candidate in well_known {
        if let Ok(valid) = validate_well_known_cli_candidate(candidate) {
            return Ok(valid);
        }
    }

    Err(DomainError::InvalidArgument(
        "Could not locate an installed 'omm' CLI binary for Native Messaging Host. Install 'omm' or specify the omm executable path explicitly."
            .to_string(),
    ))
}

/// 只读检查全部四款 Chromium 浏览器的 Native Messaging Host 清单注册现状。
pub fn inspect_host_installations_in(app_support_root: &Path) -> Vec<BrowserCareHostInstallEntry> {
    inspect_host_installations_with_warnings_in(app_support_root).0
}

/// 只读检查全部四款 Chromium 浏览器的宿主清单注册现状并返回失效宿主二进制诊断告警。
pub(crate) fn inspect_host_installations_with_warnings_in(
    app_support_root: &Path,
) -> (Vec<BrowserCareHostInstallEntry>, Vec<String>) {
    let mut entries = Vec::with_capacity(4);
    let mut warnings = Vec::new();
    for browser in ChromiumBrowserKind::all() {
        let (entry, warning) = inspect_single_browser_manifest(app_support_root, browser);
        entries.push(entry);
        if let Some(msg) = warning {
            warnings.push(msg);
        }
    }
    (entries, warnings)
}

/// 为请求指定的 Chromium 浏览器集合原子写入严格白名单绑定的 Native Messaging Host 清单。
pub fn register_browser_care_host_in(
    app_support_root: &Path,
    request: &BrowserCareRegisterRequest,
) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
    let extension_id = validate_chromium_extension_id(&request.extension_id)?;
    let current = std::env::current_exe().ok();
    let well_known: Vec<&Path> = DEFAULT_HOMEBREW_CLI_CANDIDATES
        .iter()
        .map(Path::new)
        .collect();
    let host_exec = resolve_host_executable_from(
        current.as_deref(),
        request.host_executable_path.as_deref(),
        &well_known,
    )?;
    ensure_no_symlink_components(app_support_root)?;

    let targets = if request.browsers.is_empty() {
        ChromiumBrowserKind::all()
    } else {
        request.browsers.clone()
    };

    let manifest = NativeMessagingHostManifest {
        name: BROWSER_CARE_HOST_NAME.to_string(),
        description: MANIFEST_DESCRIPTION.to_string(),
        path: host_exec.to_string_lossy().into_owned(),
        transport_type: "stdio".to_string(),
        allowed_origins: vec![format!("chrome-extension://{extension_id}/")],
    };
    let encoded = serde_json::to_vec_pretty(&manifest).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to serialize host manifest: {err}"))
    })?;

    for browser in targets {
        let dir_rel = Path::new(browser.native_messaging_relative_dir());
        let host_dir = create_dirs_nofollow(app_support_root, dir_rel)?;
        let manifest_path = host_dir.join(MANIFEST_FILE_NAME);
        write_manifest_atomic(&host_dir, &manifest_path, &encoded)?;
    }

    Ok(inspect_host_installations_in(app_support_root))
}

/// 仅安全删除目标浏览器下非符号链接的 com.ohmymac.browser_care.json 宿主清单文件。
pub fn unregister_browser_care_host_in(
    app_support_root: &Path,
    browsers: &[ChromiumBrowserKind],
) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
    ensure_no_symlink_components(app_support_root)?;
    let targets = if browsers.is_empty() {
        ChromiumBrowserKind::all()
    } else {
        browsers.to_vec()
    };

    for browser in targets {
        let manifest_path = manifest_path_for_browser(app_support_root, browser);
        ensure_no_symlink_components(&manifest_path)?;
        let meta = match fs::symlink_metadata(&manifest_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(DomainError::Io {
                    path: manifest_path,
                    source,
                });
            }
        };
        let file_name = manifest_path.file_name().and_then(|n| n.to_str());
        if file_name != Some(MANIFEST_FILE_NAME) {
            return Err(DomainError::ProtectedPath {
                path: manifest_path,
                reason: "unexpected manifest filename".to_string(),
            });
        }
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DomainError::ProtectedPath {
                path: manifest_path,
                reason: "refusing to remove symlink or non-regular manifest target".to_string(),
            });
        }
        match fs::remove_file(&manifest_path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(DomainError::Io {
                    path: manifest_path,
                    source,
                });
            }
        }
    }

    Ok(inspect_host_installations_in(app_support_root))
}

/// 校验非符号链接常规可执行文件的权限位（可执行且无组/他写）与属主（当前用户或 root）。
fn validate_regular_executable_metadata(path: &Path) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "host executable must be a regular non-symlink file".to_string(),
        });
    }
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 {
        return Err(DomainError::InvalidArgument(format!(
            "host executable is not marked executable: {}",
            path.display()
        )));
    }
    if mode & 0o022 != 0 {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "host executable must not be group- or world-writable".to_string(),
        });
    }
    let current_uid = unsafe { libc::geteuid() };
    if meta.uid() != current_uid && meta.uid() != 0 {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "host executable must be owned by current user or root".to_string(),
        });
    }
    Ok(())
}

/// 校验受信任标准 CLI 路径（允许指向 Homebrew Cellar 内部真实可执行 `omm` 二进制的符号链接）。
pub(crate) fn validate_well_known_cli_candidate(candidate: &Path) -> Result<PathBuf, DomainError> {
    let meta = fs::symlink_metadata(candidate).map_err(|source| DomainError::Io {
        path: candidate.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_symlink() {
        return validate_host_executable_path(candidate);
    }
    let canonical = fs::canonicalize(candidate).map_err(|source| DomainError::Io {
        path: candidate.to_path_buf(),
        source,
    })?;
    let canonical_str = canonical.to_string_lossy();
    let in_trusted_cellar = TRUSTED_CELLAR_PREFIXES
        .iter()
        .any(|prefix| canonical_str.starts_with(prefix));
    let is_omm_name = canonical.file_name().and_then(|n| n.to_str()) == Some(OMM_CLI_BINARY_NAME);
    if !in_trusted_cellar || !is_omm_name {
        return Err(DomainError::ProtectedPath {
            path: canonical,
            reason: "symlinked CLI candidate resolves outside trusted Homebrew Cellar".to_string(),
        });
    }
    validate_regular_executable_metadata(&canonical)?;
    Ok(canonical)
}

/// 判断路径是否为 macOS 系统根级只读符号链接（/var、/tmp、/etc 指向 /private/*）。
fn is_allowed_macos_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var") | Some("/tmp") | Some("/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// 逐级校验非符号链接并以 0700 安全模式创建浏览器 NativeMessagingHosts 目标目录树。
fn create_dirs_nofollow(root: &Path, relative: &Path) -> Result<PathBuf, DomainError> {
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(DomainError::ProtectedPath {
                path: root.to_path_buf(),
                reason: "application support root must be a regular directory".to_string(),
            });
        }
    } else {
        fs::create_dir_all(root).map_err(|source| DomainError::Io {
            path: root.to_path_buf(),
            source,
        })?;
    }

    let mut cursor = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(DomainError::ProtectedPath {
                path: relative.to_path_buf(),
                reason: "invalid relative browser directory component".to_string(),
            });
        };
        cursor.push(part);
        create_or_verify_dir_nofollow(&cursor)?;
    }
    Ok(cursor)
}

/// 安全创建单个 0700 目录或复验并发创建后的已存在目录非符号链接。
fn create_or_verify_dir_nofollow(dir: &Path) -> Result<(), DomainError> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir).map_err(|source| DomainError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DomainError::ProtectedPath {
                    path: dir.to_path_buf(),
                    reason: "symlink detected in NativeMessagingHosts path".to_string(),
                });
            }
            Ok(())
        }
        Err(source) => Err(DomainError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// 使用 O_NOFOLLOW 私有临时文件与原子重命名安全写入宿主 JSON 清单。
fn write_manifest_atomic(
    host_dir: &Path,
    manifest_path: &Path,
    bytes: &[u8],
) -> Result<(), DomainError> {
    if let Ok(meta) = fs::symlink_metadata(manifest_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DomainError::ProtectedPath {
            path: manifest_path.to_path_buf(),
            reason: "existing manifest path is a symlink or non-regular file".to_string(),
        });
    }

    let seq = MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{MANIFEST_FILE_NAME}.tmp.{}.{seq}", std::process::id());
    let tmp_path = host_dir.join(tmp_name);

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

    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::Io {
            path: tmp_path,
            source,
        });
    }

    if let Err(source) = fs::rename(&tmp_path, manifest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::Io {
            path: manifest_path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// 通过 O_NOFOLLOW 句柄无 TOCTOU 读取单个浏览器的宿主清单并核验来源白名单与宿主二进制可执行性。
fn inspect_single_browser_manifest(
    app_support_root: &Path,
    browser: ChromiumBrowserKind,
) -> (BrowserCareHostInstallEntry, Option<String>) {
    let manifest_path = manifest_path_for_browser(app_support_root, browser);
    let mut entry = BrowserCareHostInstallEntry {
        browser,
        display_name: browser.display_name().to_string(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        installed: false,
        executable_path: None,
        allowed_extension_ids: Vec::new(),
    };

    if ensure_no_symlink_components(&manifest_path).is_err() {
        return (entry, None);
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&manifest_path)
    else {
        return (entry, None);
    };
    let Ok(meta) = file.metadata() else {
        return (entry, None);
    };
    if !meta.file_type().is_file() || meta.len() > MAX_MANIFEST_FILE_BYTES {
        return (entry, None);
    }
    let mut raw = String::new();
    let Ok(read_len) = file
        .take(MAX_MANIFEST_FILE_BYTES + 1)
        .read_to_string(&mut raw)
    else {
        return (entry, None);
    };
    if read_len as u64 > MAX_MANIFEST_FILE_BYTES {
        return (entry, None);
    }
    let Ok(parsed) = serde_json::from_str::<NativeMessagingHostManifest>(&raw) else {
        return (entry, None);
    };
    if parsed.name != BROWSER_CARE_HOST_NAME
        || parsed.transport_type != "stdio"
        || parsed.allowed_origins.is_empty()
    {
        return (entry, None);
    }

    let mut extension_ids = Vec::with_capacity(parsed.allowed_origins.len());
    for origin in &parsed.allowed_origins {
        let Some(id_part) = origin
            .strip_prefix("chrome-extension://")
            .and_then(|rest| rest.strip_suffix('/'))
        else {
            return (entry, None);
        };
        let Ok(valid_id) = validate_chromium_extension_id(id_part) else {
            return (entry, None);
        };
        extension_ids.push(valid_id);
    }

    let trimmed_path = parsed.path.trim();
    if !trimmed_path.is_empty() {
        entry.executable_path = Some(parsed.path.clone());
    }
    entry.allowed_extension_ids = extension_ids;
    if let Err(warning) = verify_manifest_host_executable(browser, &parsed.path) {
        return (entry, Some(warning));
    }

    entry.installed = true;
    (entry, None)
}

/// 校验宿主清单声明的可执行文件存在、解析为常规文件且具备 Unix 可执行权限位。
pub(crate) fn verify_manifest_host_executable(
    browser: ChromiumBrowserKind,
    raw_path: &str,
) -> Result<(), String> {
    let trimmed = raw_path.trim();
    let exec_path = Path::new(trimmed);
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || !exec_path.is_absolute()
        || exec_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "Native Messaging host manifest for {} specifies an invalid executable path '{}'",
            browser.display_name(),
            raw_path
        ));
    }
    let exec_meta = fs::metadata(exec_path).map_err(|err| {
        format!(
            "Native Messaging host binary for {} is missing or inaccessible at '{}': {err}",
            browser.display_name(),
            trimmed
        )
    })?;
    if !exec_meta.file_type().is_file() {
        return Err(format!(
            "Native Messaging host path for {} is not a regular file: '{}'",
            browser.display_name(),
            trimmed
        ));
    }
    if exec_meta.permissions().mode() & 0o111 == 0 {
        return Err(format!(
            "Native Messaging host binary for {} is not executable: '{}'",
            browser.display_name(),
            trimmed
        ));
    }
    Ok(())
}
