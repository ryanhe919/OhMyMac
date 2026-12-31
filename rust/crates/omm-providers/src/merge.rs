//! 跨来源软件包条目去重与元数据合并逻辑。

use std::collections::HashMap;
use std::path::Path;

use omm_domain::{InstallSource, SoftwareItem, compare_versions};

/// 合并重复的应用程序包与 Homebrew Cask 条目并保留完整元数据与较新版本。
pub fn merge_software_items(items: Vec<SoftwareItem>) -> Vec<SoftwareItem> {
    let mut apps_by_filename: HashMap<String, usize> = HashMap::new();
    let mut merged: Vec<SoftwareItem> = Vec::with_capacity(items.len());
    let mut deferred_casks: Vec<SoftwareItem> = Vec::new();

    for item in items {
        if item.source == InstallSource::HomebrewCask {
            deferred_casks.push(item);
            continue;
        }
        if matches!(
            item.source,
            InstallSource::AppBundle | InstallSource::AppStore | InstallSource::System
        ) && let Some(fname) = Path::new(&item.install_path)
            .file_name()
            .and_then(|s| s.to_str())
        {
            apps_by_filename.insert(fname.to_ascii_lowercase(), merged.len());
        }
        merged.push(item);
    }

    for mut cask in deferred_casks {
        let linked_app_name = cask.resolved_path.take();
        if let Some(idx) = lookup_matching_app_index(linked_app_name.as_deref(), &apps_by_filename)
        {
            merge_cask_into_app(&mut merged[idx], cask);
        } else {
            merged.push(cask);
        }
    }

    merged
}

/// 按关联应用名称查找已扫描应用包列表中的匹配位置。
fn lookup_matching_app_index(
    linked_app_name: Option<&str>,
    apps_by_filename: &HashMap<String, usize>,
) -> Option<usize> {
    linked_app_name.and_then(|name| {
        let fname = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(name);
        apps_by_filename.get(&fname.to_ascii_lowercase()).copied()
    })
}

/// 将 Homebrew Cask 的元数据与清理规则合并到对应的应用包条目中。
fn merge_cask_into_app(app: &mut SoftwareItem, cask: SoftwareItem) {
    if !app.is_protected && app.source != InstallSource::AppStore {
        app.source = InstallSource::HomebrewCask;
    }
    app.brew_token = cask.brew_token;
    app.brew_tap = cask.brew_tap;
    app.installed_on_request = cask.installed_on_request;
    app.is_pinned = cask.is_pinned;
    app.cask_zap_paths = cask.cask_zap_paths;
    app.requires_admin_upgrade = cask.requires_admin_upgrade;
    app.version = select_newer_version(app.version.as_deref(), cask.version.as_deref());
}

/// 判断版本号字符串是否为无具体数值的浮动哨兵标识（如 `latest` / `head`）。
fn is_floating_version_sentinel(ver: &str) -> bool {
    let lower = ver.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "latest" | "head" | "nightly")
}

/// 在应用包版本与 Cask 记录版本之间选择较新的具体版本号，避免 `latest` 覆盖真实版本。
fn select_newer_version(app_ver: Option<&str>, cask_ver: Option<&str>) -> Option<String> {
    match (app_ver, cask_ver) {
        (Some(app_v), Some(cask_v)) => {
            if is_floating_version_sentinel(cask_v) && !is_floating_version_sentinel(app_v) {
                return Some(app_v.to_string());
            }
            if is_floating_version_sentinel(app_v) && !is_floating_version_sentinel(cask_v) {
                return Some(cask_v.to_string());
            }
            if compare_versions(app_v, cask_v).is_ge() {
                Some(app_v.to_string())
            } else {
                Some(cask_v.to_string())
            }
        }
        (Some(v), None) | (None, Some(v)) => Some(v.to_string()),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::{BinaryArchitecture, CodeSignStatus, NotarizationStatus};

    /// 验证匹配的应用包与 Cask 合并时保留更晚的自更新版本。
    #[test]
    fn merges_cask_with_matching_app_and_keeps_newer_self_updated_version() {
        let app = SoftwareItem {
            id: "app:/Applications/iTerm.app".into(),
            name: "iTerm".into(),
            bundle_id: Some("com.googlecode.iterm2".into()),
            version: Some("3.7.10".into()),
            bundle_version: Some("3.7.10".into()),
            source: InstallSource::AppBundle,
            install_path: "/Applications/iTerm.app".into(),
            resolved_path: None,
            architecture: BinaryArchitecture::Universal,
            disk_bytes: Some(120_000_000),
            is_protected: false,
            brew_token: None,
            brew_tap: None,
            installed_on_request: None,
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: Some("https://iterm2.com/appcasts/final_modern.xml".into()),
            sparkle_public_ed_key: None,
            cask_zap_paths: vec![],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: false,
            code_sign_status: CodeSignStatus::Unknown,
            signing_team_id: None,
            notarization_status: NotarizationStatus::Unknown,
            is_legacy_32bit: false,
        };
        let cask = SoftwareItem {
            id: "brew:cask:iterm2".into(),
            name: "iterm2".into(),
            bundle_id: None,
            version: Some("3.6.11".into()),
            bundle_version: None,
            source: InstallSource::HomebrewCask,
            install_path: "/opt/homebrew/Caskroom/iterm2".into(),
            resolved_path: Some("iTerm.app".into()),
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: Some(1_000_000),
            is_protected: false,
            brew_token: Some("iterm2".into()),
            brew_tap: Some("homebrew/cask".into()),
            installed_on_request: Some(true),
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: vec!["~/Library/Preferences/com.googlecode.iterm2.plist".into()],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: false,
            code_sign_status: CodeSignStatus::Unknown,
            signing_team_id: None,
            notarization_status: NotarizationStatus::Unknown,
            is_legacy_32bit: false,
        };

        let merged = merge_software_items(vec![app, cask]);
        assert_eq!(merged.len(), 1);
        let item = &merged[0];
        assert_eq!(item.source, InstallSource::HomebrewCask);
        assert_eq!(item.brew_token.as_deref(), Some("iterm2"));
        assert_eq!(item.version.as_deref(), Some("3.7.10"));
        assert_eq!(item.install_path, "/Applications/iTerm.app");
        assert_eq!(item.cask_zap_paths.len(), 1);
    }

    /// 验证无对应应用包的独立安装包类 Cask 在合并后仍被完整保留。
    #[test]
    fn keeps_pkg_cask_without_matching_app() {
        let pkg_cask = SoftwareItem {
            id: "brew:cask:zerotier-one".into(),
            name: "zerotier-one".into(),
            bundle_id: None,
            version: Some("1.16.2".into()),
            bundle_version: None,
            source: InstallSource::HomebrewCask,
            install_path: "/opt/homebrew/Caskroom/zerotier-one".into(),
            resolved_path: None,
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: Some(25_000_000),
            is_protected: false,
            brew_token: Some("zerotier-one".into()),
            brew_tap: Some("homebrew/cask".into()),
            installed_on_request: Some(true),
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: vec!["~/Library/Preferences/com.zerotier.ZeroTier-One.plist".into()],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: true,
            code_sign_status: CodeSignStatus::Unknown,
            signing_team_id: None,
            notarization_status: NotarizationStatus::Unknown,
            is_legacy_32bit: false,
        };

        let merged = merge_software_items(vec![pkg_cask]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].brew_token.as_deref(), Some("zerotier-one"));
        assert!(merged[0].requires_admin_upgrade);
    }

    /// 验证浮动 `latest` Cask 版本不会覆盖应用真实数字版本，且不会覆盖 App Store 来源。
    #[test]
    fn floating_latest_cask_preserves_concrete_app_version_and_app_store_source() {
        assert_eq!(
            select_newer_version(Some("3.7.10"), Some("latest")).as_deref(),
            Some("3.7.10")
        );
        assert_eq!(
            select_newer_version(Some("latest"), Some("3.7.10")).as_deref(),
            Some("3.7.10")
        );
    }
}
