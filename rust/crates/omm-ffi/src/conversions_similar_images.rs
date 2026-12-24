//! 相似图片第一阶段预扫描领域模型与 UniFFI 跨语言记录的双向转换实现。

use omm_domain::{
    SimilarImageBucket, SimilarImageCandidate, SimilarImagePreScanReport, SimilarImageScanRequest,
};

use crate::models_similar_images::{
    FfiSimilarImageBucket, FfiSimilarImageCandidate, FfiSimilarImagePreScanReport,
    FfiSimilarImageScanRequest,
};

impl From<FfiSimilarImageScanRequest> for SimilarImageScanRequest {
    /// 将 FFI 相似图片预扫描请求转换为内部领域扫描请求对象。
    fn from(value: FfiSimilarImageScanRequest) -> Self {
        Self {
            scan_roots: value.scan_roots,
            time_window_secs: value.time_window_secs,
            max_hamming_distance: value.max_hamming_distance,
            operation_id: value.operation_id,
        }
    }
}

impl From<SimilarImageCandidate> for FfiSimilarImageCandidate {
    /// 将领域相似图片候选条目转换为 FFI 跨语言候选记录。
    fn from(value: SimilarImageCandidate) -> Self {
        Self {
            id: value.id,
            path: value.path,
            file_name: value.file_name,
            size_bytes: value.size_bytes,
            width: value.width,
            height: value.height,
            dhash: value.dhash,
            phash: value.phash,
            captured_epoch_secs: value.captured_epoch_secs,
            modified_epoch_secs: value.modified_epoch_secs,
            exif_score: value.exif_score,
            format: value.format,
        }
    }
}

impl From<SimilarImageBucket> for FfiSimilarImageBucket {
    /// 将领域相似图片候选桶转换为 FFI 跨语言候选桶记录。
    fn from(value: SimilarImageBucket) -> Self {
        Self {
            bucket_id: value.bucket_id,
            candidates: value.candidates.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<SimilarImagePreScanReport> for FfiSimilarImagePreScanReport {
    /// 将领域相似图片预扫描报告转换为 FFI 跨语言报告记录。
    fn from(value: SimilarImagePreScanReport) -> Self {
        Self {
            scanned_roots: value.scanned_roots,
            total_images_scanned: value.total_images_scanned,
            skipped_unreadable_count: value.skipped_unreadable_count,
            buckets: value.buckets.into_iter().map(Into::into).collect(),
            warnings: value.warnings,
            duration_ms: value.duration_ms,
        }
    }
}
