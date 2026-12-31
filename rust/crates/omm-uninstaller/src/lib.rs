//! 应用程序卸载规划、关联文件分析与系统空间治理服务入口。

mod cache_scanner;
mod launch_items;
mod orphan_scanner;
mod path_matching;
mod storage_inspector;
mod trash_fsevents_macos;
mod trash_watcher;
mod trash_watcher_pipeline;

use std::path::Path;
use std::sync::Arc;

use omm_domain::{
    AppStorageBreakdown, AssociatedArtifact, DomainError, GlobalSpaceReport, LaunchItemRecord,
    MacOsSafetyGuard, SafetyGuard, SoftwareItem,
};
use serde::{Deserialize, Serialize};

use crate::path_matching::home_dir;

pub use trash_watcher::{
    inspect_trashed_app_leftovers, inspect_trashed_app_leftovers_in_trash,
    scan_live_installed_apps_in_dir,
};
pub use trash_watcher_pipeline::{
    InstalledPeersProvider, TrashAppWatcherConfig, TrashAppWatcherHandle, TrashOfferCallback,
};

/// 待卸载目标软件及其可清理关联文件与受保护跳过路径清单。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallPlan {
    pub target: SoftwareItem,
    pub artifacts: Vec<AssociatedArtifact>,
    pub skipped_protected_paths: Vec<String>,
}

/// 协调应用关联文件扫描、孤立残留识别、启动项检测与安全路径校验的核心服务。
pub struct UninstallerService {
    guard: Arc<dyn SafetyGuard>,
}

impl Default for UninstallerService {
    /// 创建搭载默认 macOS 安全守护策略的卸载服务实例。
    fn default() -> Self {
        Self::new(Arc::new(MacOsSafetyGuard))
    }
}

impl UninstallerService {
    /// 使用自定义安全守护策略创建卸载服务实例。
    pub fn new(guard: Arc<dyn SafetyGuard>) -> Self {
        Self { guard }
    }

    /// 校验指定路径是否满足可安全移除条件。
    pub fn validate_path(&self, path: &Path) -> Result<(), DomainError> {
        self.guard.validate_removable(path)
    }

    /// 为指定软件生成包含可移除关联文件与受保护跳过项的卸载计划。
    pub fn build_plan(&self, target: SoftwareItem) -> Result<UninstallPlan, DomainError> {
        self.build_plan_with_peers(target, &[])
    }

    /// 结合同机已安装应用列表生成安全卸载计划，保护被其他应用共用的共享容器与兄弟应用目录。
    pub fn build_plan_with_peers(
        &self,
        target: SoftwareItem,
        installed_peers: &[SoftwareItem],
    ) -> Result<UninstallPlan, DomainError> {
        self.guard
            .validate_removable(Path::new(&target.install_path))?;

        let breakdown = self.inspect_app_storage_with_peers(&target, installed_peers);
        let mut skipped_protected_paths = Vec::new();
        let mut artifacts = Vec::new();
        for artifact in breakdown.artifacts {
            if artifact.is_protected {
                skipped_protected_paths.push(artifact.path);
            } else {
                artifacts.push(artifact);
            }
        }

        Ok(UninstallPlan {
            target,
            artifacts,
            skipped_protected_paths,
        })
    }

    /// 分析单个应用的存储占用构成并发现全部关联文件。
    pub fn inspect_app_storage(&self, item: &SoftwareItem) -> AppStorageBreakdown {
        self.inspect_app_storage_with_peers(item, &[])
    }

    /// 结合同机其他已安装应用信息分析目标应用的关联文件与存储占用。
    pub fn inspect_app_storage_with_peers(
        &self,
        item: &SoftwareItem,
        installed_peers: &[SoftwareItem],
    ) -> AppStorageBreakdown {
        storage_inspector::inspect_app_storage_with_peers(
            self.guard.as_ref(),
            item,
            installed_peers,
        )
    }

    /// 在显式指定主目录与系统资源库开关的前提下分析目标应用的关联文件与存储占用。
    pub fn inspect_app_storage_with_peers_in_home(
        &self,
        item: &SoftwareItem,
        installed_peers: &[SoftwareItem],
        home_dir: &Path,
        include_system_library: bool,
    ) -> AppStorageBreakdown {
        storage_inspector::inspect_app_storage_with_peers_in_home(
            self.guard.as_ref(),
            item,
            installed_peers,
            Some(home_dir),
            include_system_library,
        )
    }

    /// 扫描全局可安全清理的应用缓存、快捷清理缓存与孤立残留目录。
    pub fn scan_global_space(&self, installed: &[SoftwareItem]) -> GlobalSpaceReport {
        let home = home_dir();
        let (app_cache_summaries, claimed_cache_paths, mut restricted_dir_count) =
            cache_scanner::scan_app_caches_batch(self.guard.as_ref(), installed, home.as_deref());
        let total_cache_bytes: u64 = app_cache_summaries.iter().map(|s| s.cache_bytes).sum();

        let (quick_clean_items, quick_restricted) = cache_scanner::scan_quick_clean_caches(
            self.guard.as_ref(),
            home.as_deref(),
            &claimed_cache_paths,
        );
        restricted_dir_count = restricted_dir_count.saturating_add(quick_restricted);
        let total_quick_clean_bytes: u64 = quick_clean_items
            .iter()
            .map(|a| a.size_bytes.unwrap_or(0))
            .sum();

        let (orphan_groups, orphan_restricted) = orphan_scanner::scan_orphan_leftovers(
            self.guard.as_ref(),
            installed,
            home.as_deref(),
            &claimed_cache_paths,
        );
        restricted_dir_count = restricted_dir_count.saturating_add(orphan_restricted);
        let total_orphan_bytes: u64 = orphan_groups.iter().map(|g| g.total_bytes).sum();

        GlobalSpaceReport {
            total_cache_bytes,
            total_orphan_bytes,
            total_quick_clean_bytes,
            app_cache_summaries,
            orphan_groups,
            quick_clean_items,
            restricted_dir_count,
        }
    }

    /// 检查与目标软件关联的后台启动项、守护进程及内嵌登录项。
    pub fn inspect_app_launch_items(&self, item: &SoftwareItem) -> Vec<LaunchItemRecord> {
        launch_items::inspect_app_launch_items(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::{BinaryArchitecture, CodeSignStatus, InstallSource, NotarizationStatus};

    /// 验证系统受保护应用在生成卸载计划时会被拒绝。
    #[test]
    fn build_plan_rejects_system_app() {
        let service = UninstallerService::default();
        let safari = SoftwareItem {
            id: "app:/System/Applications/Safari.app".into(),
            name: "Safari".into(),
            bundle_id: Some("com.apple.Safari".into()),
            version: None,
            bundle_version: None,
            source: InstallSource::System,
            install_path: "/System/Applications/Safari.app".into(),
            resolved_path: None,
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: None,
            is_protected: true,
            brew_token: None,
            brew_tap: None,
            installed_on_request: None,
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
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

        assert!(service.build_plan(safari).is_err());
    }
}
