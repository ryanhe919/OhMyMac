//! 管理 Chromium 浏览器（Chrome/Arc/Edge/Brave）Native Messaging Host 清单的安全原子安装、查询与卸载。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    BROWSER_CARE_HOST_NAME, BrowserCareHostInstallEntry, BrowserCareRegisterRequest,
    ChromiumBrowserKind, DomainError,
};
use serde::{Deserialize, Serialize};

const CHROMIUM_EXTENSION_ID_LEN: usize = 32; // Chromium 扩展 ID 固定 32 位小写字母长度
const MAX_MANIFEST_FILE_BYTES: u64 = 64 * 1024; // 读取宿主清单文件时的安全字节上限（64 KiB）
const MANIFEST_DESCRIPTION: &str = "OhMyMac Browser Care Native Messaging Host"; // 清单标准描述文本
const MANIFEST_FILE_NAME: &str = "com.ohmymac.browser_care.json"; // 宿主清单固定文件名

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

/// 校验 Native Messaging 宿主可执行文件路径为绝对路径、非符号链接、常规文件且具备可执行权限。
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
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(DomainError::InvalidArgument(format!(
            "host executable is not marked executable: {}",
            path.display()
        )));
    }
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

/// 只读检查全部四款 Chromium 浏览器的 Native Messaging Host 清单注册现状。
pub fn inspect_host_installations_in(app_support_root: &Path) -> Vec<BrowserCareHostInstallEntry> {
    ChromiumBrowserKind::all()
        .into_iter()
        .map(|browser| inspect_single_browser_manifest(app_support_root, browser))
        .collect()
}

/// 为请求指定的 Chromium 浏览器集合原子写入严格白名单绑定的 Native Messaging Host 清单。
pub fn register_browser_care_host_in(
    app_support_root: &Path,
    request: &BrowserCareRegisterRequest,
) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
    let extension_id = validate_chromium_extension_id(&request.extension_id)?;
    let host_exec = resolve_host_executable(request.host_executable_path.as_deref())?;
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
        if fs::symlink_metadata(&manifest_path).is_err() {
            continue;
        }
        let file_name = manifest_path.file_name().and_then(|n| n.to_str());
        if file_name != Some(MANIFEST_FILE_NAME) {
            return Err(DomainError::ProtectedPath {
                path: manifest_path,
                reason: "unexpected manifest filename".to_string(),
            });
        }
        let meta = fs::symlink_metadata(&manifest_path).map_err(|source| DomainError::Io {
            path: manifest_path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DomainError::ProtectedPath {
                path: manifest_path,
                reason: "refusing to remove symlink or non-regular manifest target".to_string(),
            });
        }
        fs::remove_file(&manifest_path).map_err(|source| DomainError::Io {
            path: manifest_path,
            source,
        })?;
    }

    Ok(inspect_host_installations_in(app_support_root))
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

/// 解析并校验最终写入宿主清单的 omm 可执行文件绝对路径。
fn resolve_host_executable(explicit: Option<&str>) -> Result<PathBuf, DomainError> {
    if let Some(raw) = explicit {
        return validate_host_executable_path(Path::new(raw));
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(current) = std::env::current_exe() {
        if current.file_name().and_then(|n| n.to_str()) == Some("omm") {
            candidates.push(current.clone());
        } else if let Some(parent) = current.parent() {
            candidates.push(parent.join("omm"));
        }
        candidates.push(current);
    }
    candidates.push(PathBuf::from("/opt/homebrew/bin/omm"));
    candidates.push(PathBuf::from("/usr/local/bin/omm"));

    for candidate in candidates {
        if let Ok(valid) = validate_host_executable_path(&candidate) {
            return Ok(valid);
        }
    }

    Err(DomainError::InvalidArgument(
        "could not locate a valid non-symlink executable for Native Messaging host; pass host_executable_path explicitly"
            .to_string(),
    ))
}

/// 逐级校验非符号链接并安全创建浏览器 NativeMessagingHosts 目标目录树。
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
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(DomainError::ProtectedPath {
                        path: cursor,
                        reason: "symlink detected in NativeMessagingHosts path".to_string(),
                    });
                }
            }
            Err(_) => {
                fs::create_dir(&cursor).map_err(|source| DomainError::Io {
                    path: cursor.clone(),
                    source,
                })?;
            }
        }
    }
    Ok(cursor)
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

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{MANIFEST_FILE_NAME}.tmp.{}.{nanos}", std::process::id());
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

/// 读取并解析单个浏览器的宿主清单状态（跳过符号链接与超限异常文件）。
fn inspect_single_browser_manifest(
    app_support_root: &Path,
    browser: ChromiumBrowserKind,
) -> BrowserCareHostInstallEntry {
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
        return entry;
    }
    let Ok(meta) = fs::symlink_metadata(&manifest_path) else {
        return entry;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_MANIFEST_FILE_BYTES
    {
        return entry;
    }
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return entry;
    };
    let Ok(parsed) = serde_json::from_str::<NativeMessagingHostManifest>(&raw) else {
        return entry;
    };
    if parsed.name != BROWSER_CARE_HOST_NAME || parsed.transport_type != "stdio" {
        return entry;
    }

    let extension_ids: Vec<String> = parsed
        .allowed_origins
        .iter()
        .filter_map(|origin| {
            let trimmed = origin
                .strip_prefix("chrome-extension://")?
                .strip_suffix('/')?;
            validate_chromium_extension_id(trimmed).ok()
        })
        .collect();

    entry.installed = !extension_ids.is_empty();
    entry.executable_path = Some(parsed.path);
    entry.allowed_extension_ids = extension_ids;
    entry
}
