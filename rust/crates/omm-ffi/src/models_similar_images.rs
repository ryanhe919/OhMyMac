//! 相似图片第一阶段预扫描模块的 UniFFI 跨语言记录模型定义。

/// 跨语言传输的单张相似候选图片感知哈希与元数据记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSimilarImageCandidate {
    pub id: String,
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub dhash: u64,
    pub phash: u64,
    pub captured_epoch_secs: Option<i64>,
    pub modified_epoch_secs: i64,
    pub exif_score: u32,
    pub format: String,
}

/// 跨语言传输的第一阶段相似候选图片分桶记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSimilarImageBucket {
    pub bucket_id: String,
    pub candidates: Vec<FfiSimilarImageCandidate>,
}

/// 跨语言传输的相似图片第一阶段预扫描请求参数记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSimilarImageScanRequest {
    pub scan_roots: Vec<String>,
    pub time_window_secs: u64,
    pub max_hamming_distance: u32,
    pub operation_id: Option<String>,
}

/// 跨语言传输的相似图片第一阶段预扫描综合输出报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSimilarImagePreScanReport {
    pub scanned_roots: Vec<String>,
    pub total_images_scanned: u64,
    pub skipped_unreadable_count: u32,
    pub buckets: Vec<FfiSimilarImageBucket>,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}
