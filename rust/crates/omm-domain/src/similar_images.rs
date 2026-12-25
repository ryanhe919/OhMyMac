//! 定义相似图片混合检测引擎第一阶段所需的候选图片、分桶结果与预扫描请求/报告领域模型。

use serde::{Deserialize, Serialize};

/// 默认相似图片拍摄时间窗口秒数（24 小时）。
pub const DEFAULT_SIMILAR_TIME_WINDOW_SECS: u64 = 86_400; // 默认相似图片拍摄时间窗口秒数（24 小时）

/// 默认感知哈希第一阶段预分桶允许的最大汉明距离阈值。
pub const DEFAULT_SIMILAR_MAX_HAMMING_DISTANCE: u32 = 12; // 默认感知哈希第一阶段最大汉明距离

/// 描述经第一阶段并行解码与感知哈希提取后的单张候选图片元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarImageCandidate {
    /// 候选图片基于规范路径生成的确定性唯一标识。
    pub id: String,
    /// 图片在本地文件系统中的规范绝对路径。
    pub path: String,
    /// 图片文件名称。
    pub file_name: String,
    /// 图片文件字节大小。
    pub size_bytes: u64,
    /// 图片方向校正后的像素宽度。
    pub width: u32,
    /// 图片方向校正后的像素高度。
    pub height: u32,
    /// 64 位差值感知哈希（dHash）指纹。
    pub dhash: u64,
    /// 64 位离散余弦变换感知哈希（pHash）指纹。
    pub phash: u64,
    /// EXIF 原始拍摄时间 Unix 秒级时间戳（缺失时为空）。
    pub captured_epoch_secs: Option<i64>,
    /// 文件系统最近修改时间 Unix 秒级时间戳。
    pub modified_epoch_secs: i64,
    /// EXIF 拍摄元数据完整度评分（0 至 100）。
    pub exif_score: u32,
    /// 归一化大写图片格式标识（JPEG/PNG/HEIC/WEBP/TIFF）。
    pub format: String,
}

/// 描述第一阶段经感知哈希与时间窗口快速分桶生成的相似候选图片组（至少包含 2 张图片）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarImageBucket {
    /// 分桶唯一标识。
    pub bucket_id: String,
    /// 落入同一相似候选桶内的图片列表（不少于 2 张）。
    pub candidates: Vec<SimilarImageCandidate>,
}

/// 描述第一阶段相似图片预扫描的根目录、拍摄时间窗口与哈希汉明距离配置请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarImageScanRequest {
    /// 待扫描的目录绝对路径列表（为空时默认扫描用户图片、下载、桌面与文稿目录）。
    pub scan_roots: Vec<String>,
    /// 拍摄时间窗口最大间隔秒数（0 表示忽略时间窗口限制）。
    pub time_window_secs: u64,
    /// 第一阶段感知哈希允许的最大汉明距离（取 dHash 与 pHash 较小值）。
    pub max_hamming_distance: u32,
    /// 可选的跨语言异步任务取消追踪编号。
    pub operation_id: Option<String>,
}

impl Default for SimilarImageScanRequest {
    /// 构造默认 24 小时时间窗口与最大汉明距离 12 的相似图片预扫描请求。
    fn default() -> Self {
        Self {
            scan_roots: Vec::new(),
            time_window_secs: DEFAULT_SIMILAR_TIME_WINDOW_SECS,
            max_hamming_distance: DEFAULT_SIMILAR_MAX_HAMMING_DISTANCE,
            operation_id: None,
        }
    }
}

/// 描述第一阶段相似图片并行预扫描与快速分桶的完整输出报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarImagePreScanReport {
    /// 实际通过安全校验并参与扫描的规范根目录列表。
    pub scanned_roots: Vec<String>,
    /// 成功解码并参与感知哈希比对的图片总数。
    pub total_images_scanned: u64,
    /// 因损坏、不支持编码或读取失败被优雅跳过的图片数量。
    pub skipped_unreadable_count: u32,
    /// 第一阶段快速分桶产出的相似候选图片分组列表。
    pub buckets: Vec<SimilarImageBucket>,
    /// 扫描期间产生的非致命安全跳过或权限受限告警信息。
    pub warnings: Vec<String>,
    /// 第一阶段扫描与分桶总耗时毫秒数。
    pub duration_ms: u64,
}
