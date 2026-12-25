//! 发现并分类本机 iCloud Drive 与 `~/Library/CloudStorage/*` 第三方 FileProvider 挂载卷。

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use omm_domain::CloudProviderKind;

const ICLOUD_MOBILE_DOCS_REL: &str = "Library/Mobile Documents"; // iCloud Drive 根容器相对路径
const ICLOUD_DOCS_CONTAINER: &str = "com~apple~CloudDocs"; // iCloud Drive 主文档容器目录名
const CLOUD_STORAGE_REL: &str = "Library/CloudStorage"; // macOS FileProvider 挂载根目录相对路径
const IGNORED_ICLOUD_CONTAINERS: &[&str] = &[
    // 需跳过的系统内部 iCloud 元数据容器名集合
    "com~apple~system~spotlight",
    "com~apple~clouddocs~trash",
    "com~apple~mail",
];

/// 描述单个云盘挂载卷内部的待扫描子目录及其展示前缀。
#[derive(Debug, Clone)]
pub(crate) struct CloudScanSubroot {
    /// 子目录绝对路径。
    pub path: PathBuf,
    /// 可选的相对路径展示前缀（主目录为 `None`，应用容器为容器友好名）。
    pub relative_prefix: Option<String>,
}

/// 描述待扫描的单个云盘挂载卷元信息与入口目录列表。
#[derive(Debug, Clone)]
pub(crate) struct CloudMountRoot {
    /// 云盘提供方类别。
    pub provider: CloudProviderKind,
    /// 面向界面展示的挂载卷名称。
    pub display_name: String,
    /// 挂载卷主目录绝对路径。
    pub mount_path: PathBuf,
    /// 所属挂载卷内需要遍历的子根目录集合。
    pub subroots: Vec<CloudScanSubroot>,
    /// 该挂载卷是否支持安全本地驱逐。
    pub supports_safe_eviction: bool,
}

/// 封装挂载卷发现阶段产出的待扫描根列表与权限受限统计。
#[derive(Debug, Default)]
pub(crate) struct DiscoveredCloudRoots {
    /// 有序排列的云盘挂载卷列表。
    pub roots: Vec<CloudMountRoot>,
    /// 挂载根目录因无权限而跳过的计数。
    pub restricted_dir_count: u32,
    /// 挂载发现阶段的告警信息。
    pub warnings: Vec<String>,
}

/// 根据 `~/Library/CloudStorage/<mount>` 目录名称识别云盘提供方类别与友好展示名。
pub fn classify_file_provider_mount(folder_name: &str) -> (CloudProviderKind, String) {
    let trimmed = folder_name.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("googledrive") || lower.contains("google drive") {
        return (
            CloudProviderKind::GoogleDrive,
            format_mount_display("Google Drive", trimmed, &["googledrive", "google drive"]),
        );
    }
    if lower.starts_with("onedrive") {
        return (
            CloudProviderKind::OneDrive,
            format_mount_display("OneDrive", trimmed, &["onedrive"]),
        );
    }
    if lower.starts_with("dropbox") {
        return (
            CloudProviderKind::Dropbox,
            format_mount_display("Dropbox", trimmed, &["dropbox"]),
        );
    }
    if lower == "box"
        || lower.starts_with("box-")
        || lower.starts_with("box ")
        || lower.starts_with("box_")
    {
        let suffix = trimmed
            .get(3..)
            .map(strip_mount_suffix_wrappers)
            .unwrap_or("");
        let label = if suffix.is_empty() || suffix.eq_ignore_ascii_case("box") {
            "Box".to_string()
        } else {
            format!("Box ({suffix})")
        };
        return (CloudProviderKind::Box, label);
    }
    (CloudProviderKind::OtherFileProvider, trimmed.to_string())
}

/// 剥离挂载目录后缀中的前导分隔符与成对外层括号，防止生成双层括号展示标题。
fn strip_mount_suffix_wrappers(raw: &str) -> &str {
    let trimmed = raw.trim_start_matches(['-', ' ', '_']).trim();
    if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    }
}

/// 将常见挂载文件夹名中的账号或组织后缀格式化为清晰的展示标题。
fn format_mount_display(base_title: &str, raw_name: &str, prefixes: &[&str]) -> String {
    let lower = raw_name.to_ascii_lowercase();
    for prefix in prefixes {
        if lower.starts_with(prefix) {
            let remainder = raw_name
                .get(prefix.len()..)
                .map(strip_mount_suffix_wrappers)
                .unwrap_or("");
            if !remainder.is_empty() {
                return format!("{base_title} ({remainder})");
            }
            return base_title.to_string();
        }
    }
    base_title.to_string()
}

/// 将 iCloud 应用容器目录名转换为易读的应用名称标签。
fn format_icloud_container_label(container_name: &str) -> String {
    let trimmed = container_name.trim();
    let segments: Vec<&str> = trimmed.split('~').filter(|s| !s.is_empty()).collect();
    if let Some(last) = segments.last() {
        return (*last).to_string();
    }
    trimmed.to_string()
}

/// 仅通过目录元数据在指定用户主目录下发现全部可用的 iCloud 与 FileProvider 挂载卷。
pub(crate) fn discover_cloud_roots(
    home: &Path,
    provider_filter: Option<CloudProviderKind>,
) -> DiscoveredCloudRoots {
    let mut result = DiscoveredCloudRoots::default();
    if provider_filter.is_none() || provider_filter == Some(CloudProviderKind::ICloudDrive) {
        discover_icloud_root(home, &mut result);
    }
    discover_file_provider_roots(home, provider_filter, &mut result);
    result.roots.sort_by(|a, b| {
        a.provider
            .cmp(&b.provider)
            .then_with(|| a.display_name.cmp(&b.display_name))
            .then_with(|| a.mount_path.cmp(&b.mount_path))
    });
    result
}

/// 发现并装配 iCloud Drive 主目录及其应用通用同步容器入口。
fn discover_icloud_root(home: &Path, out: &mut DiscoveredCloudRoots) {
    let mobile_docs = home.join(ICLOUD_MOBILE_DOCS_REL);
    let Ok(meta) = fs::symlink_metadata(&mobile_docs) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }

    let entries = match fs::read_dir(&mobile_docs) {
        Ok(rd) => rd,
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                out.restricted_dir_count = out.restricted_dir_count.saturating_add(1);
                out.warnings.push(format!(
                    "Permission denied accessing iCloud Drive directory (grant Full Disk Access): {}",
                    mobile_docs.display()
                ));
            }
            return;
        }
    };

    let mut cloud_docs_path: Option<PathBuf> = None;
    let mut app_subroots: Vec<CloudScanSubroot> = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() || !cmeta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if name == ICLOUD_DOCS_CONTAINER {
            cloud_docs_path = Some(child);
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if IGNORED_ICLOUD_CONTAINERS.contains(&lower.as_str()) {
            continue;
        }
        app_subroots.push(CloudScanSubroot {
            path: child,
            relative_prefix: Some(format_icloud_container_label(&name)),
        });
    }

    app_subroots.sort_by(|a, b| a.path.cmp(&b.path));
    let mut subroots = Vec::new();
    let mount_path = if let Some(docs_dir) = cloud_docs_path {
        subroots.push(CloudScanSubroot {
            path: docs_dir.clone(),
            relative_prefix: None,
        });
        docs_dir
    } else {
        mobile_docs.clone()
    };
    subroots.extend(app_subroots);

    if !subroots.is_empty() {
        out.roots.push(CloudMountRoot {
            provider: CloudProviderKind::ICloudDrive,
            display_name: CloudProviderKind::ICloudDrive.display_name().to_string(),
            mount_path,
            subroots,
            supports_safe_eviction: true,
        });
    }
}

/// 发现并分类 `~/Library/CloudStorage/*` 下的全部第三方 FileProvider 同步挂载目录。
fn discover_file_provider_roots(
    home: &Path,
    provider_filter: Option<CloudProviderKind>,
    out: &mut DiscoveredCloudRoots,
) {
    let cloud_storage = home.join(CLOUD_STORAGE_REL);
    let Ok(meta) = fs::symlink_metadata(&cloud_storage) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }

    let entries = match fs::read_dir(&cloud_storage) {
        Ok(rd) => rd,
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                out.restricted_dir_count = out.restricted_dir_count.saturating_add(1);
                out.warnings.push(format!(
                    "Permission denied accessing CloudStorage directory (grant Full Disk Access): {}",
                    cloud_storage.display()
                ));
            }
            return;
        }
    };

    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() || !cmeta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let (provider, display_name) = classify_file_provider_mount(&name);
        if let Some(filter) = provider_filter
            && filter != provider
        {
            continue;
        }
        out.roots.push(CloudMountRoot {
            provider,
            display_name,
            mount_path: child.clone(),
            subroots: vec![CloudScanSubroot {
                path: child,
                relative_prefix: None,
            }],
            supports_safe_eviction: false,
        });
    }
}
