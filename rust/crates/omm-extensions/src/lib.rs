//! 统一盘点与安全管理 macOS 应用扩展、传统系统插件、音频插件及浏览器扩展的核心服务。

mod audio_plugins;
mod browser_extensions;
mod control;
mod pluginkit;
mod system_plugins;

use std::collections::HashSet;

use omm_domain::{
    DomainError, ExtensionCategory, ExtensionInventory, ExtensionItem, ExtensionToggleResult,
};
use omm_scanner::now_epoch_secs;

pub use audio_plugins::scan_audio_plugins_in_roots;
pub use browser_extensions::{BrowserScanOutput, scan_browser_extensions_in_home};
pub use control::{
    toggle_pluginkit_extension, validate_pluginkit_identifier, validate_removable_extension,
    validate_removable_extension_with_home,
};
pub use pluginkit::{
    PluginkitScanOutput, parse_pluginkit_output, parse_pluginkit_output_with_home,
};
pub use system_plugins::{ExtensionScanRoots, PluginScanOutput, scan_system_plugins_in_roots};

/// 编排全机扩展与插件扫描、状态切换及安全移除校验的核心服务门面。
#[derive(Debug, Default, Clone)]
pub struct ExtensionsService;

impl ExtensionsService {
    /// 异步并发扫描本机全部八类扩展与插件并返回聚合汇总清单。
    pub async fn scan_inventory(&self) -> ExtensionInventory {
        let roots = ExtensionScanRoots::default_macos();
        self.scan_inventory_with_roots(roots, true).await
    }

    /// 使用指定根目录与 PlugInKit 开关执行聚合扫描以支持确定性测试。
    pub async fn scan_inventory_with_roots(
        &self,
        roots: ExtensionScanRoots,
        include_pluginkit: bool,
    ) -> ExtensionInventory {
        let home_for_pk = roots.home_dir.clone();
        let fs_roots = roots.clone();

        let pk_future = async move {
            if include_pluginkit {
                pluginkit::scan_pluginkit_extensions(Some(&home_for_pk)).await
            } else {
                PluginkitScanOutput::default()
            }
        };

        let fs_future = tokio::task::spawn_blocking(move || {
            let sys = scan_system_plugins_in_roots(&fs_roots);
            let audio = scan_audio_plugins_in_roots(&fs_roots);
            let browser = scan_browser_extensions_in_home(&fs_roots.home_dir);
            (sys, audio, browser)
        });

        let (pk_out, fs_res) = tokio::join!(pk_future, fs_future);
        let (sys_out, audio_out, browser_out) = fs_res.unwrap_or_default();

        let mut all_items = Vec::new();
        all_items.extend(pk_out.items);
        all_items.extend(sys_out.items);
        all_items.extend(audio_out.items);
        all_items.extend(browser_out.items);

        let mut warnings = Vec::new();
        warnings.extend(pk_out.warnings);
        warnings.extend(sys_out.warnings);
        warnings.extend(audio_out.warnings);
        warnings.extend(browser_out.warnings);

        build_extension_inventory(all_items, warnings)
    }

    /// 校验并切换指定第三方 PlugInKit 扩展的启用或停用状态。
    pub async fn toggle_extension(
        &self,
        extension_id: &str,
        identifier: &str,
        enabled: bool,
    ) -> Result<ExtensionToggleResult, DomainError> {
        toggle_pluginkit_extension(extension_id, identifier, enabled).await
    }

    /// 校验单条扩展是否符合用户级可移入废纸篓的安全边界。
    pub fn validate_removable(&self, item: &ExtensionItem) -> Result<(), DomainError> {
        validate_removable_extension(item)
    }
}

/// 对合并后的扩展条目执行去重、稳定排序与统计聚合以生成清单报告。
pub fn build_extension_inventory(
    raw_items: Vec<ExtensionItem>,
    warnings: Vec<String>,
) -> ExtensionInventory {
    let mut items = Vec::with_capacity(raw_items.len());
    let mut seen_ids = HashSet::new();

    for item in raw_items {
        let key = item.id.to_ascii_lowercase();
        if seen_ids.insert(key) {
            items.push(item);
        }
    }

    items.sort_by(|left, right| {
        left.is_protected
            .cmp(&right.is_protected)
            .then_with(|| {
                category_sort_rank(left.category).cmp(&category_sort_rank(right.category))
            })
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            .then_with(|| left.path.cmp(&right.path))
    });

    let total_size_bytes = items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let enabled_count = items.iter().filter(|item| item.is_enabled).count() as u32;
    let removable_count = items
        .iter()
        .filter(|item| item.can_remove && !item.is_protected)
        .count() as u32;

    ExtensionInventory {
        items,
        total_size_bytes,
        enabled_count,
        removable_count,
        warnings,
        scanned_at_epoch_secs: now_epoch_secs(),
    }
}

/// 返回各扩展分类在列表展示中的固定排序权重。
fn category_sort_rank(category: ExtensionCategory) -> u8 {
    match category {
        ExtensionCategory::AppExtensionAndWidget => 0,
        ExtensionCategory::BrowserExtension => 1,
        ExtensionCategory::AudioPlugin => 2,
        ExtensionCategory::SpotlightImporter => 3,
        ExtensionCategory::QuickLookPlugin => 4,
        ExtensionCategory::PreferencePane => 5,
        ExtensionCategory::InputMethod => 6,
        ExtensionCategory::ScreenSaver => 7,
    }
}
