//! 扩展与插件领域模型和 FFI 传输模型之间的双向与单向转换实现。

use omm_domain::{
    ExtensionCategory, ExtensionInventory, ExtensionItem, ExtensionScope, ExtensionToggleResult,
};

use crate::models_extensions::{
    FfiExtensionCategory, FfiExtensionInventory, FfiExtensionItem, FfiExtensionScope,
    FfiExtensionToggleResult,
};

impl From<ExtensionCategory> for FfiExtensionCategory {
    /// 将领域扩展分类枚举转换为 FFI 枚举。
    fn from(value: ExtensionCategory) -> Self {
        match value {
            ExtensionCategory::AppExtensionAndWidget => Self::AppExtensionAndWidget,
            ExtensionCategory::SpotlightImporter => Self::SpotlightImporter,
            ExtensionCategory::QuickLookPlugin => Self::QuickLookPlugin,
            ExtensionCategory::PreferencePane => Self::PreferencePane,
            ExtensionCategory::InputMethod => Self::InputMethod,
            ExtensionCategory::ScreenSaver => Self::ScreenSaver,
            ExtensionCategory::AudioPlugin => Self::AudioPlugin,
            ExtensionCategory::BrowserExtension => Self::BrowserExtension,
        }
    }
}

impl From<FfiExtensionCategory> for ExtensionCategory {
    /// 将 FFI 扩展分类枚举转换为领域枚举。
    fn from(value: FfiExtensionCategory) -> Self {
        match value {
            FfiExtensionCategory::AppExtensionAndWidget => Self::AppExtensionAndWidget,
            FfiExtensionCategory::SpotlightImporter => Self::SpotlightImporter,
            FfiExtensionCategory::QuickLookPlugin => Self::QuickLookPlugin,
            FfiExtensionCategory::PreferencePane => Self::PreferencePane,
            FfiExtensionCategory::InputMethod => Self::InputMethod,
            FfiExtensionCategory::ScreenSaver => Self::ScreenSaver,
            FfiExtensionCategory::AudioPlugin => Self::AudioPlugin,
            FfiExtensionCategory::BrowserExtension => Self::BrowserExtension,
        }
    }
}

impl From<ExtensionScope> for FfiExtensionScope {
    /// 将领域扩展作用域枚举转换为 FFI 枚举。
    fn from(value: ExtensionScope) -> Self {
        match value {
            ExtensionScope::User => Self::User,
            ExtensionScope::System => Self::System,
            ExtensionScope::AppleBuiltIn => Self::AppleBuiltIn,
        }
    }
}

impl From<FfiExtensionScope> for ExtensionScope {
    /// 将 FFI 扩展作用域枚举转换为领域枚举。
    fn from(value: FfiExtensionScope) -> Self {
        match value {
            FfiExtensionScope::User => Self::User,
            FfiExtensionScope::System => Self::System,
            FfiExtensionScope::AppleBuiltIn => Self::AppleBuiltIn,
        }
    }
}

impl From<ExtensionItem> for FfiExtensionItem {
    /// 将领域扩展条目转换为 FFI 记录。
    fn from(value: ExtensionItem) -> Self {
        Self {
            id: value.id,
            name: value.name,
            identifier: value.identifier,
            category: value.category.into(),
            scope: value.scope.into(),
            path: value.path,
            host_app_name: value.host_app_name,
            host_bundle_id: value.host_bundle_id,
            browser_name: value.browser_name,
            version: value.version,
            size_bytes: value.size_bytes,
            is_enabled: value.is_enabled,
            can_toggle: value.can_toggle,
            can_remove: value.can_remove,
            is_protected: value.is_protected,
            protection_reason: value.protection_reason,
            extension_point: value.extension_point,
        }
    }
}

impl From<FfiExtensionItem> for ExtensionItem {
    /// 将 FFI 扩展条目转换为领域模型以供安全护栏校验。
    fn from(value: FfiExtensionItem) -> Self {
        Self {
            id: value.id,
            name: value.name,
            identifier: value.identifier,
            category: value.category.into(),
            scope: value.scope.into(),
            path: value.path,
            host_app_name: value.host_app_name,
            host_bundle_id: value.host_bundle_id,
            browser_name: value.browser_name,
            version: value.version,
            size_bytes: value.size_bytes,
            is_enabled: value.is_enabled,
            can_toggle: value.can_toggle,
            can_remove: value.can_remove,
            is_protected: value.is_protected,
            protection_reason: value.protection_reason,
            extension_point: value.extension_point,
        }
    }
}

impl From<ExtensionInventory> for FfiExtensionInventory {
    /// 将领域扩展汇总清单转换为 FFI 清单记录。
    fn from(value: ExtensionInventory) -> Self {
        Self {
            items: value.items.into_iter().map(Into::into).collect(),
            total_size_bytes: value.total_size_bytes,
            enabled_count: value.enabled_count,
            removable_count: value.removable_count,
            warnings: value.warnings,
            scanned_at_epoch_secs: value.scanned_at_epoch_secs,
        }
    }
}

impl From<ExtensionToggleResult> for FfiExtensionToggleResult {
    /// 将领域扩展状态切换回执转换为 FFI 记录。
    fn from(value: ExtensionToggleResult) -> Self {
        Self {
            extension_id: value.extension_id,
            identifier: value.identifier,
            enabled: value.enabled,
            succeeded: value.succeeded,
            message: value.message,
        }
    }
}
