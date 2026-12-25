//! 实现云盘存储领域模型与 UniFFI 跨语言传输模型之间的双向转换。

use omm_domain::{
    CloudProviderKind, CloudProviderSummary, CloudScanReport, CloudScanRequest, CloudStorageItem,
};

use crate::models_cloud::{
    FfiCloudProviderKind, FfiCloudProviderSummary, FfiCloudScanReport, FfiCloudScanRequest,
    FfiCloudStorageItem,
};

impl From<CloudProviderKind> for FfiCloudProviderKind {
    /// 将领域云盘提供方枚举转换为 FFI 枚举。
    fn from(value: CloudProviderKind) -> Self {
        match value {
            CloudProviderKind::ICloudDrive => Self::ICloudDrive,
            CloudProviderKind::GoogleDrive => Self::GoogleDrive,
            CloudProviderKind::OneDrive => Self::OneDrive,
            CloudProviderKind::Dropbox => Self::Dropbox,
            CloudProviderKind::Box => Self::Box,
            CloudProviderKind::OtherFileProvider => Self::OtherFileProvider,
        }
    }
}

impl From<FfiCloudProviderKind> for CloudProviderKind {
    /// 将 FFI 云盘提供方枚举转换为领域枚举。
    fn from(value: FfiCloudProviderKind) -> Self {
        match value {
            FfiCloudProviderKind::ICloudDrive => Self::ICloudDrive,
            FfiCloudProviderKind::GoogleDrive => Self::GoogleDrive,
            FfiCloudProviderKind::OneDrive => Self::OneDrive,
            FfiCloudProviderKind::Dropbox => Self::Dropbox,
            FfiCloudProviderKind::Box => Self::Box,
            FfiCloudProviderKind::OtherFileProvider => Self::OtherFileProvider,
        }
    }
}

impl From<FfiCloudScanRequest> for CloudScanRequest {
    /// 将 FFI 云盘扫描请求转换为领域扫描请求。
    fn from(value: FfiCloudScanRequest) -> Self {
        Self {
            provider_filter: value.provider_filter.map(Into::into),
            min_size_bytes: value.min_size_bytes,
            min_age_days: value.min_age_days,
            include_dataless: value.include_dataless,
            max_items: value.max_items,
        }
    }
}

impl From<CloudProviderSummary> for FfiCloudProviderSummary {
    /// 将领域云盘挂载卷统计模型转换为 FFI 模型。
    fn from(value: CloudProviderSummary) -> Self {
        Self {
            provider: value.provider.into(),
            display_name: value.display_name,
            mount_path: value.mount_path,
            downloaded_file_count: value.downloaded_file_count,
            dataless_file_count: value.dataless_file_count,
            local_physical_bytes: value.local_physical_bytes,
            cloud_only_logical_bytes: value.cloud_only_logical_bytes,
            total_logical_bytes: value.total_logical_bytes,
            supports_safe_eviction: value.supports_safe_eviction,
        }
    }
}

impl From<CloudStorageItem> for FfiCloudStorageItem {
    /// 将领域单条云盘文件元数据模型转换为 FFI 模型。
    fn from(value: CloudStorageItem) -> Self {
        Self {
            id: value.id,
            provider: value.provider.into(),
            display_name: value.display_name,
            path: value.path,
            relative_path: value.relative_path,
            logical_bytes: value.logical_bytes,
            physical_bytes: value.physical_bytes,
            is_dataless: value.is_dataless,
            last_accessed_epoch_secs: value.last_accessed_epoch_secs,
            modified_epoch_secs: value.modified_epoch_secs,
            age_days: value.age_days,
            supports_safe_eviction: value.supports_safe_eviction,
        }
    }
}

impl From<CloudScanReport> for FfiCloudScanReport {
    /// 将领域云盘扫描报告转换为 FFI 报告模型。
    fn from(value: CloudScanReport) -> Self {
        Self {
            providers: value.providers.into_iter().map(Into::into).collect(),
            items: value.items.into_iter().map(Into::into).collect(),
            total_local_physical_bytes: value.total_local_physical_bytes,
            total_cloud_only_logical_bytes: value.total_cloud_only_logical_bytes,
            total_downloaded_files: value.total_downloaded_files,
            total_dataless_files: value.total_dataless_files,
            restricted_dir_count: value.restricted_dir_count,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
        }
    }
}
