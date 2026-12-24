//! 面向 Swift 宿主的 macOS 扩展、插件与浏览器扩展 FFI 模型定义。

/// 跨 FFI 传输的八大扩展与插件分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiExtensionCategory {
    AppExtensionAndWidget,
    SpotlightImporter,
    QuickLookPlugin,
    PreferencePane,
    InputMethod,
    ScreenSaver,
    AudioPlugin,
    BrowserExtension,
}

/// 跨 FFI 传输的扩展安装归属与保护作用域枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiExtensionScope {
    User,
    System,
    AppleBuiltIn,
}

/// 跨 FFI 传输的单条扩展或插件完整元数据记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExtensionItem {
    pub id: String,
    pub name: String,
    pub identifier: Option<String>,
    pub category: FfiExtensionCategory,
    pub scope: FfiExtensionScope,
    pub path: String,
    pub host_app_name: Option<String>,
    pub host_bundle_id: Option<String>,
    pub browser_name: Option<String>,
    pub version: Option<String>,
    pub size_bytes: u64,
    pub is_enabled: bool,
    pub can_toggle: bool,
    pub can_remove: bool,
    pub is_protected: bool,
    pub protection_reason: Option<String>,
    pub extension_point: Option<String>,
}

/// 跨 FFI 传输的全机扩展与插件扫描汇总报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExtensionInventory {
    pub items: Vec<FfiExtensionItem>,
    pub total_size_bytes: u64,
    pub enabled_count: u32,
    pub removable_count: u32,
    pub warnings: Vec<String>,
    pub scanned_at_epoch_secs: i64,
}

/// 跨 FFI 传输的扩展启停状态切换结果记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExtensionToggleResult {
    pub extension_id: String,
    pub identifier: String,
    pub enabled: bool,
    pub succeeded: bool,
    pub message: String,
}
