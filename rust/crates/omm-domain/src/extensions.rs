//! 定义 macOS 系统扩展、传统插件、音频插件与浏览器扩展的统一领域模型。

use serde::{Deserialize, Serialize};

/// 标识 macOS 扩展与插件的八大业务分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionCategory {
    /// macOS 应用扩展与小组件（源自 PlugInKit）。
    AppExtensionAndWidget,
    /// Spotlight 聚光灯索引导入器（`*.mdimporter`）。
    SpotlightImporter,
    /// Quick Look 快速查看生成器插件（`*.qlgenerator`）。
    QuickLookPlugin,
    /// 系统设置偏好面板插件（`*.prefPane`）。
    PreferencePane,
    /// 第三方输入法组件（`*.app` / `*.component`）。
    InputMethod,
    /// 屏幕保护程序插件（`*.saver`）。
    ScreenSaver,
    /// 音频单元与宿主音频插件（AU / VST / VST3）。
    AudioPlugin,
    /// 浏览器扩展（Safari / Chrome / Edge / Arc / Firefox）。
    BrowserExtension,
}

impl ExtensionCategory {
    /// 返回所有扩展分类的固定顺序列表。
    pub fn all() -> [Self; 8] {
        [
            Self::AppExtensionAndWidget,
            Self::SpotlightImporter,
            Self::QuickLookPlugin,
            Self::PreferencePane,
            Self::InputMethod,
            Self::ScreenSaver,
            Self::AudioPlugin,
            Self::BrowserExtension,
        ]
    }

    /// 返回用于命令行与接口序列化的稳定分类标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::AppExtensionAndWidget => "app_extension_and_widget",
            Self::SpotlightImporter => "spotlight_importer",
            Self::QuickLookPlugin => "quick_look_plugin",
            Self::PreferencePane => "preference_pane",
            Self::InputMethod => "input_method",
            Self::ScreenSaver => "screen_saver",
            Self::AudioPlugin => "audio_plugin",
            Self::BrowserExtension => "browser_extension",
        }
    }

    /// 按分类标识或常用简称解析对应的扩展分类枚举值。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "app_extension_and_widget" | "appex" | "app_extension" | "widget" => {
                Some(Self::AppExtensionAndWidget)
            }
            "spotlight_importer" | "spotlight" => Some(Self::SpotlightImporter),
            "quick_look_plugin" | "quicklook" | "quick_look" => Some(Self::QuickLookPlugin),
            "preference_pane" | "prefpane" | "preference_panes" => Some(Self::PreferencePane),
            "input_method" | "input_methods" | "input" => Some(Self::InputMethod),
            "screen_saver" | "screen_savers" | "screensaver" => Some(Self::ScreenSaver),
            "audio_plugin" | "audio" | "audio_plugins" => Some(Self::AudioPlugin),
            "browser_extension" | "browser" | "browser_extensions" => Some(Self::BrowserExtension),
            _ => None,
        }
    }
}

/// 标识扩展或插件的安装归属与系统保护作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionScope {
    /// 安装于当前用户主目录资源库下。
    User,
    /// 安装于全机系统级目录或第三方应用程序包内。
    System,
    /// 属于 macOS 系统内置或 Apple 官方受保护扩展。
    AppleBuiltIn,
}

impl ExtensionScope {
    /// 返回作用域对应的稳定标识字符串。
    pub fn id(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
            Self::AppleBuiltIn => "apple_built_in",
        }
    }
}

/// 描述单条已发现的 macOS 扩展、插件或浏览器扩展元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionItem {
    /// 扩展全局唯一稳定标识符。
    pub id: String,
    /// 面向用户展示的扩展或插件名称。
    pub name: String,
    /// 扩展包标识符或浏览器扩展唯一编号。
    pub identifier: Option<String>,
    /// 扩展所属的业务分类。
    pub category: ExtensionCategory,
    /// 扩展所属的安装与保护作用域。
    pub scope: ExtensionScope,
    /// 扩展或插件所在的文件系统绝对路径。
    pub path: String,
    /// 所属宿主应用程序展示名称。
    pub host_app_name: Option<String>,
    /// 所属宿主应用程序包标识符。
    pub host_bundle_id: Option<String>,
    /// 所属浏览器名称（仅浏览器扩展适用）。
    pub browser_name: Option<String>,
    /// 扩展版本号字符串。
    pub version: Option<String>,
    /// 扩展文件或包目录占用的物理磁盘字节数。
    pub size_bytes: u64,
    /// 扩展当前是否处于启用状态。
    pub is_enabled: bool,
    /// 是否支持通过 PlugInKit 在线启停切换。
    pub can_toggle: bool,
    /// 是否允许通过废纸篓安全移除。
    pub can_remove: bool,
    /// 是否受系统或只读策略保护而禁止修改。
    pub is_protected: bool,
    /// 受保护或不可直接移除时的可读原因说明。
    pub protection_reason: Option<String>,
    /// 扩展挂载点标识或音频插件格式标签。
    pub extension_point: Option<String>,
}

/// 描述全机扩展与插件盘点扫描汇总报告。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionInventory {
    /// 盘点发现的全部扩展与插件条目列表。
    pub items: Vec<ExtensionItem>,
    /// 全部已发现扩展的累计磁盘占用字节数。
    pub total_size_bytes: u64,
    /// 当前处于启用状态的扩展总数。
    pub enabled_count: u32,
    /// 允许直接移入废纸篓的用户级插件总数。
    pub removable_count: u32,
    /// 扫描期间产生的权限受限或部分降级告警信息。
    pub warnings: Vec<String>,
    /// 盘点完成时的 Unix 秒级时间戳。
    pub scanned_at_epoch_secs: i64,
}

/// 描述通过 PlugInKit 切换扩展启停状态后的执行回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionToggleResult {
    /// 目标扩展条目唯一标识符。
    pub extension_id: String,
    /// 传递给 PlugInKit 的扩展包标识符。
    pub identifier: String,
    /// 本次请求切换的目标启用状态。
    pub enabled: bool,
    /// PlugInKit 启停操作是否执行成功。
    pub succeeded: bool,
    /// 执行结果或错误详情说明文本。
    pub message: String,
}
