//! macOS 应用程序包发现与元数据扫描提供者。

use std::path::PathBuf;

use async_trait::async_trait;
use omm_domain::{
    CodeSignStatus, DomainError, InstallSource, MacOsSafetyGuard, NotarizationStatus, SafetyGuard,
    SoftwareItem, SoftwareProvider,
};
use omm_scanner::DiscoveredApp;
use rayon::prelude::*;

const DEFAULT_APP_ROOTS: &[&str] = &[
    // 默认扫描的系统级与全局应用程序根目录
    "/Applications",
    "/System/Applications",
];
const SYSTEM_PATH_PREFIX: &str = "/System/"; // 系统受保护应用路径前缀

/// 发现并扫描 macOS 应用程序包的软件包数据提供者。
#[derive(Debug, Default)]
pub struct AppBundleProvider {
    roots: Vec<PathBuf>,
}

impl AppBundleProvider {
    /// 创建包含 macOS 标准应用扫描目录的提供者实例。
    pub fn default_macos() -> Self {
        let mut roots: Vec<PathBuf> = DEFAULT_APP_ROOTS.iter().map(PathBuf::from).collect();
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home).join("Applications"));
        }
        Self { roots }
    }

    /// 使用自定义扫描根目录集合创建应用包提供者实例。
    pub fn with_roots(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }
}

#[async_trait]
impl SoftwareProvider for AppBundleProvider {
    /// 返回应用包提供者的唯一标识。
    fn id(&self) -> &'static str {
        "app_bundle"
    }

    /// 返回应用包提供者的界面展示名称。
    fn display_name(&self) -> &'static str {
        "macOS 应用程序 (.app / 系统 / App Store)"
    }

    /// 扫描已配置的目录并返回发现的所有应用程序包软件条目。
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        let roots = self.roots.clone();
        let items = tokio::task::spawn_blocking(move || {
            let discovered = omm_scanner::discover_app_bundles(&roots);
            let guard = MacOsSafetyGuard;
            discovered
                .into_par_iter()
                .map(|app| build_app_bundle_item(app, &guard))
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: self.id().to_string(),
            message: err.to_string(),
        })?;

        Ok(items)
    }
}

/// 将单个发现的应用包构建为完整的软件条目。
fn build_app_bundle_item(app: DiscoveredApp, guard: &MacOsSafetyGuard) -> SoftwareItem {
    let display_path = app.path;
    let canonical_path = app.resolved_path.as_deref().unwrap_or(&display_path);
    let meta = omm_scanner::parse_app_bundle_metadata(canonical_path);

    let fallback_name = display_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Unknown App")
        .to_string();
    let name = meta.display_name.unwrap_or(fallback_name);

    let path_str = display_path.to_string_lossy().to_string();
    let resolved_str = app
        .resolved_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());

    let is_system = path_str.starts_with(SYSTEM_PATH_PREFIX)
        || resolved_str
            .as_deref()
            .is_some_and(|r| r.starts_with(SYSTEM_PATH_PREFIX));
    let is_protected = is_system || guard.validate_removable(&display_path).is_err();

    let source = if is_system {
        InstallSource::System
    } else if meta.is_app_store {
        InstallSource::AppStore
    } else {
        InstallSource::AppBundle
    };

    let (arch, is_legacy_32bit) =
        omm_scanner::detect_app_macho_profile(canonical_path, meta.executable_name.as_deref());
    let disk_usage = omm_scanner::calculate_disk_usage(canonical_path);
    let last_used = omm_scanner::file_mtime_epoch(canonical_path);

    SoftwareItem {
        id: format!("app:{path_str}"),
        name,
        bundle_id: meta.bundle_id,
        version: meta.version,
        bundle_version: meta.bundle_version,
        source,
        install_path: path_str,
        resolved_path: resolved_str,
        architecture: arch,
        disk_bytes: Some(disk_usage.bytes),
        is_protected,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: meta.sparkle_feed_url,
        sparkle_public_ed_key: meta.sparkle_public_ed_key,
        cask_zap_paths: Vec::new(),
        last_used_epoch: last_used,
        app_group_ids: meta.app_group_ids,
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit,
    }
}
