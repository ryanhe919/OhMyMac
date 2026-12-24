//! 定义个人杂乱文件整理模块的下载来源、重复文件保留策略、大旧文件分档与外置卷领域模型。

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cleanup::CleanupItem;

const DEFAULT_CLUTTER_LARGE_MIN_BYTES: u64 = 100_000_000; // 杂乱整理默认大文件最小体积阈值（100 MB 十进制）
const DEFAULT_CLUTTER_LARGE_MIN_DAYS: u32 = 0; // 杂乱整理默认大旧文件最小未活跃天数（全部时长）
const BYTES_100_MB: u64 = 100_000_000; // 100 MB 十进制体积分档阈值（与 Finder 一致）
const BYTES_500_MB: u64 = 500_000_000; // 500 MB 十进制体积分档阈值（与 Finder 一致）
const BYTES_1_GB: u64 = 1_000_000_000; // 1 GB 十进制体积分档阈值（与 Finder 一致）
const DAYS_1_MONTH: u32 = 30; // 1 个月未访问时间分档阈值
const DAYS_6_MONTHS: u32 = 180; // 6 个月未访问时间分档阈值
const DAYS_1_YEAR: u32 = 365; // 1 年以上未访问时间分档阈值

/// 标识重复文件分组中自动选定保留主副本的策略类型。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateRetentionPolicy {
    /// 保留最近修改时间最新的副本作为主副本。
    #[default]
    NewestModified,
    /// 保留最早创建时间对应的原始副本作为主副本。
    OldestCreated,
    /// 保留目录层级最浅且路径最短的副本作为主副本。
    ShortestPath,
    /// 优先保留位于文稿目录中的副本作为主副本。
    PreferDocuments,
}

impl DuplicateRetentionPolicy {
    /// 返回全部重复文件保留策略的有序列表。
    pub fn all() -> Vec<Self> {
        vec![
            Self::NewestModified,
            Self::OldestCreated,
            Self::ShortestPath,
            Self::PreferDocuments,
        ]
    }

    /// 返回保留策略的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::NewestModified => "newest",
            Self::OldestCreated => "oldest",
            Self::ShortestPath => "shortest",
            Self::PreferDocuments => "documents",
        }
    }

    /// 将命令行或持久化字符串解析为重复文件保留策略。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "newest" | "newest_modified" => Some(Self::NewestModified),
            "oldest" | "oldest_created" => Some(Self::OldestCreated),
            "shortest" | "shortest_path" => Some(Self::ShortestPath),
            "documents" | "prefer_documents" => Some(Self::PreferDocuments),
            _ => None,
        }
    }

    /// 返回面向用户的中文策略名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::NewestModified => "保留最新修改",
            Self::OldestCreated => "保留最早创建",
            Self::ShortestPath => "保留最短路径",
            Self::PreferDocuments => "优先保留文稿目录",
        }
    }
}

/// 标识下载目录文件的来源应用或传输通道分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadSourceKind {
    /// 经由 Safari 浏览器下载的文件。
    Safari,
    /// 经由 Google Chrome 或 Chromium 系浏览器下载的文件。
    Chrome,
    /// 经由 Arc 浏览器下载的文件。
    Arc,
    /// 经由 Microsoft Edge 浏览器下载的文件。
    Edge,
    /// 经由 Firefox 浏览器下载的文件。
    Firefox,
    /// 经由 Slack 客户端或链接下载的文件。
    Slack,
    /// 经由微信客户端或链接下载的文件。
    WeChat,
    /// 经由邮件客户端保存的附件文件。
    Mail,
    /// 经由隔空投送接收的文件。
    AirDrop,
    /// 经由应用商店或安装程序来源获取的文件。
    AppStoreOrInstaller,
    /// 直接下载、命令行拉取或无来源元数据的文件。
    DirectOrUnknown,
}

impl DownloadSourceKind {
    /// 返回下载来源分类的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Safari => "safari",
            Self::Chrome => "chrome",
            Self::Arc => "arc",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
            Self::Slack => "slack",
            Self::WeChat => "wechat",
            Self::Mail => "mail",
            Self::AirDrop => "airdrop",
            Self::AppStoreOrInstaller => "app_store_or_installer",
            Self::DirectOrUnknown => "direct_or_unknown",
        }
    }

    /// 返回面向用户的中文来源标签。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Safari => "Safari",
            Self::Chrome => "Chrome",
            Self::Arc => "Arc",
            Self::Edge => "Edge",
            Self::Firefox => "Firefox",
            Self::Slack => "Slack",
            Self::WeChat => "微信",
            Self::Mail => "邮件",
            Self::AirDrop => "隔空投送",
            Self::AppStoreOrInstaller => "商店与安装器",
            Self::DirectOrUnknown => "直接下载 / 未知",
        }
    }
}

/// 标识下载目录文件的业务内容类型分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadItemKind {
    /// 一次性磁盘映像、安装包或应用包。
    Installer,
    /// 压缩包与归档文件。
    Archive,
    /// 办公文档、表格、演示稿与纯文本资料。
    Document,
    /// 视频、音频与图片等多媒体素材。
    Media,
    /// 其他未归类下载文件。
    Other,
}

impl DownloadItemKind {
    /// 返回下载文件类型的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Installer => "installer",
            Self::Archive => "archive",
            Self::Document => "document",
            Self::Media => "media",
            Self::Other => "other",
        }
    }

    /// 返回面向用户的中文下载类型名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Installer => "安装包",
            Self::Archive => "压缩归档",
            Self::Document => "文档资料",
            Self::Media => "媒体素材",
            Self::Other => "其他文件",
        }
    }
}

/// 标识大旧文件按磁盘体积划分的筛选分档。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClutterSizeBucket {
    /// 大于等于 100 MB。
    Over100MB,
    /// 大于等于 500 MB。
    Over500MB,
    /// 大于等于 1 GB。
    Over1GB,
}

impl ClutterSizeBucket {
    /// 返回当前体积分档对应的最小字节阈值。
    pub fn min_bytes(self) -> u64 {
        match self {
            Self::Over100MB => BYTES_100_MB,
            Self::Over500MB => BYTES_500_MB,
            Self::Over1GB => BYTES_1_GB,
        }
    }

    /// 返回字节体积命中的最高体积分档（低于 100 MB 返回空）。
    pub fn from_bytes(size_bytes: u64) -> Option<Self> {
        if size_bytes >= BYTES_1_GB {
            Some(Self::Over1GB)
        } else if size_bytes >= BYTES_500_MB {
            Some(Self::Over500MB)
        } else if size_bytes >= BYTES_100_MB {
            Some(Self::Over100MB)
        } else {
            None
        }
    }
}

/// 标识大旧文件按未活跃时长划分的筛选分档。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClutterAgeBucket {
    /// 超过 1 个月未活跃。
    Over1Month,
    /// 超过 6 个月未活跃。
    Over6Months,
    /// 超过 1 年未活跃。
    Over1Year,
}

impl ClutterAgeBucket {
    /// 返回当前时间分档对应的最小未活跃天数阈值。
    pub fn min_days(self) -> u32 {
        match self {
            Self::Over1Month => DAYS_1_MONTH,
            Self::Over6Months => DAYS_6_MONTHS,
            Self::Over1Year => DAYS_1_YEAR,
        }
    }

    /// 返回未活跃天数命中的最高时间分档（低于 30 天返回空）。
    pub fn from_days(inactive_days: u32) -> Option<Self> {
        if inactive_days >= DAYS_1_YEAR {
            Some(Self::Over1Year)
        } else if inactive_days >= DAYS_6_MONTHS {
            Some(Self::Over6Months)
        } else if inactive_days >= DAYS_1_MONTH {
            Some(Self::Over1Month)
        } else {
            None
        }
    }
}

/// 标识大旧文件按媒体与格式维度归类的文件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClutterFileKind {
    /// 视频文件。
    Video,
    /// 音频文件。
    Audio,
    /// 图像与相机原片文件。
    Image,
    /// 压缩归档文件。
    Archive,
    /// 文档、表格、电子书与文稿文件。
    Document,
    /// 磁盘镜像与虚拟光盘文件。
    DiskImage,
    /// 其他文件类型。
    Other,
}

impl ClutterFileKind {
    /// 返回大旧文件类型的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Video => "video",
            Self::Audio => "audio",
            Self::Image => "image",
            Self::Archive => "archive",
            Self::Document => "document",
            Self::DiskImage => "disk_image",
            Self::Other => "other",
        }
    }

    /// 返回面向用户的中文大旧文件类型名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Video => "视频",
            Self::Audio => "音频",
            Self::Image => "图片",
            Self::Archive => "压缩包",
            Self::Document => "文档",
            Self::DiskImage => "磁盘镜像",
            Self::Other => "其他",
        }
    }

    /// 根据文件扩展名归类对应的大旧文件类型。
    pub fn from_extension(ext: &str) -> Self {
        match ext
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv" | "wmv" | "ts" | "prores" => {
                Self::Video
            }
            "mp3" | "wav" | "flac" | "aac" | "m4a" | "ogg" | "aiff" | "alac" | "opus" => {
                Self::Audio
            }
            "png" | "jpg" | "jpeg" | "heic" | "heif" | "webp" | "gif" | "tiff" | "tif" | "bmp"
            | "psd" | "raw" | "cr2" | "cr3" | "nef" | "arw" | "dng" => Self::Image,
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "7z" | "rar" | "xz" | "zst" | "lz4" | "xip" => {
                Self::Archive
            }
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "md" | "txt" | "csv"
            | "rtf" | "pages" | "numbers" | "key" | "epub" => Self::Document,
            "dmg" | "iso" | "img" | "sparseimage" | "sparsebundle" | "vmdk" | "qcow2" | "pkg"
            | "mpkg" => Self::DiskImage,
            _ => Self::Other,
        }
    }

    /// 根据文件路径扩展名推导大旧文件类型分类。
    pub fn from_path(path: &Path) -> Self {
        path.extension()
            .and_then(|ext| ext.to_str())
            .map(Self::from_extension)
            .unwrap_or(Self::Other)
    }
}

/// 描述可供杂乱整理扫描切换的本机或外置挂载磁盘卷信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClutterVolumeOption {
    /// 磁盘卷规范化绝对挂载路径。
    pub path: String,
    /// 磁盘卷展示名称。
    pub name: String,
    /// 是否为外置或非主目录挂载卷。
    pub is_external: bool,
    /// 是否为可弹出移动存储介质。
    pub is_removable: bool,
    /// 卷当前可用空间字节数。
    pub available_bytes: u64,
    /// 卷总容量字节数。
    pub total_bytes: u64,
}

/// 描述下载目录智能归类扫描产出的单条下载文件记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadClutterItem {
    /// 下载条目唯一标识。
    pub id: String,
    /// 文件或包展示名称。
    pub title: String,
    /// 目标文件系统绝对路径。
    pub path: String,
    /// 文件或目录实际磁盘占用字节数。
    pub size_bytes: u64,
    /// 解析识别出的下载来源枚举。
    pub source_kind: DownloadSourceKind,
    /// 面向用户展示的下载来源名称或站点标签。
    pub source_label: String,
    /// 从扩展属性解析得到的首个原始下载链接。
    pub where_from_url: Option<String>,
    /// 按扩展名划分的下载内容类型。
    pub item_kind: DownloadItemKind,
    /// 推断的下载时间 Unix 秒级时间戳。
    pub downloaded_epoch_secs: Option<i64>,
    /// 距离下载或最近修改经过的不活跃天数。
    pub inactive_days: Option<u32>,
    /// 是否命中系统安全保护策略而禁止移入废纸篓。
    pub is_protected: bool,
}

/// 描述发起一次个人杂乱文件综合扫描的请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClutterScanRequest {
    /// 用户指定扫描的目录或外置卷根路径集合，为空时使用默认用户目录。
    pub scan_roots: Vec<String>,
    /// 是否扫描并按来源与类型归类下载目录文件。
    pub include_downloads: bool,
    /// 是否扫描完全一致的重复文件副本。
    pub include_duplicates: bool,
    /// 是否扫描满足体积与时间阈值的大旧文件。
    pub include_large_old: bool,
    /// 是否扫描本地 AI 模型与 AI 编程工具可重建缓存。
    pub include_ai_clutter: bool,
    /// 重复文件分组选定保留主副本的策略。
    pub duplicate_policy: DuplicateRetentionPolicy,
    /// 大旧文件扫描的最小字节体积阈值。
    pub large_file_min_bytes: u64,
    /// 大旧文件扫描的最小未活跃天数阈值。
    pub large_file_min_days: u32,
    /// 可选的外部取消追踪操作编号。
    pub operation_id: Option<String>,
}

impl Default for ClutterScanRequest {
    /// 构建启用全部四个杂乱整理子维度与默认阈值的扫描请求。
    fn default() -> Self {
        Self {
            scan_roots: Vec::new(),
            include_downloads: true,
            include_duplicates: true,
            include_large_old: true,
            include_ai_clutter: true,
            duplicate_policy: DuplicateRetentionPolicy::NewestModified,
            large_file_min_bytes: DEFAULT_CLUTTER_LARGE_MIN_BYTES,
            large_file_min_days: DEFAULT_CLUTTER_LARGE_MIN_DAYS,
            operation_id: None,
        }
    }
}

/// 描述个人杂乱文件整理扫描产出的四维综合报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClutterScanReport {
    /// 本次实际扫描通过安全校验的根目录列表。
    pub scanned_roots: Vec<String>,
    /// 当前系统发现的可选外置与本地卷列表。
    pub available_volumes: Vec<ClutterVolumeOption>,
    /// 下载目录来源归类扫描结果列表。
    pub downloads: Vec<DownloadClutterItem>,
    /// 重复文件检测结果列表（含主副本与冗余副本）。
    pub duplicates: Vec<CleanupItem>,
    /// 大旧文件扫描结果列表。
    pub large_old_files: Vec<CleanupItem>,
    /// AI 模型与 AI 编程工具可重建缓存结果列表。
    pub ai_clutter: Vec<CleanupItem>,
    /// 本次扫描估算可安全回收的总字节数（不含重复主副本与受保护项）。
    pub total_reclaimable_bytes: u64,
    /// 扫描过程中记录的非致命告警信息列表。
    pub warnings: Vec<String>,
    /// 本次扫描总耗时毫秒数。
    pub duration_ms: u64,
    /// 报告生成时的 Unix 秒级时间戳。
    pub scanned_at_epoch_secs: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证重复文件保留策略的标识符双向解析与默认策略行为。
    #[test]
    fn duplicate_retention_policy_roundtrip() {
        assert_eq!(
            DuplicateRetentionPolicy::default(),
            DuplicateRetentionPolicy::NewestModified
        );
        for policy in DuplicateRetentionPolicy::all() {
            assert_eq!(DuplicateRetentionPolicy::from_id(policy.id()), Some(policy));
        }
        assert_eq!(
            DuplicateRetentionPolicy::from_id("prefer_documents"),
            Some(DuplicateRetentionPolicy::PreferDocuments)
        );
        assert_eq!(DuplicateRetentionPolicy::from_id("unknown"), None);
    }

    /// 验证大旧文件体积分档、时间分档与扩展名分类逻辑。
    #[test]
    fn clutter_buckets_and_file_kinds_classify_accurately() {
        assert_eq!(ClutterSizeBucket::from_bytes(50_000_000), None);
        assert_eq!(
            ClutterSizeBucket::from_bytes(105_000_000),
            Some(ClutterSizeBucket::Over100MB)
        );
        assert_eq!(
            ClutterSizeBucket::from_bytes(520_000_000),
            Some(ClutterSizeBucket::Over500MB)
        );
        assert_eq!(
            ClutterSizeBucket::from_bytes(1_050_000_000),
            Some(ClutterSizeBucket::Over1GB)
        );

        assert_eq!(ClutterAgeBucket::from_days(10), None);
        assert_eq!(
            ClutterAgeBucket::from_days(45),
            Some(ClutterAgeBucket::Over1Month)
        );
        assert_eq!(
            ClutterAgeBucket::from_days(200),
            Some(ClutterAgeBucket::Over6Months)
        );
        assert_eq!(
            ClutterAgeBucket::from_days(400),
            Some(ClutterAgeBucket::Over1Year)
        );

        assert_eq!(
            ClutterFileKind::from_path(Path::new("/tmp/movie.mov")),
            ClutterFileKind::Video
        );
        assert_eq!(
            ClutterFileKind::from_path(Path::new("/tmp/backup.dmg")),
            ClutterFileKind::DiskImage
        );
        assert_eq!(
            ClutterFileKind::from_path(Path::new("/tmp/report.pdf")),
            ClutterFileKind::Document
        );
        assert_eq!(
            ClutterFileKind::from_path(Path::new("/tmp/unknown.xyz")),
            ClutterFileKind::Other
        );
    }
}
