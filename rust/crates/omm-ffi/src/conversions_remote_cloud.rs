//! 实现第三方云盘直连领域模型与 UniFFI 跨语言传输模型之间的双向转换。

use omm_domain::{
    OAuthProviderDescriptor, RemoteCloudAnalysisReport, RemoteCloudDuplicateGroup,
    RemoteCloudDuplicateMatchKind, RemoteCloudFile, RemoteCloudPageParseResult,
    RemoteCloudProvider, RemoteCloudQuota, RemoteCloudScanConfig,
};

use crate::models_remote_cloud::{
    FfiOAuthProviderDescriptor, FfiRemoteCloudAnalysisReport, FfiRemoteCloudDuplicateGroup,
    FfiRemoteCloudDuplicateMatchKind, FfiRemoteCloudFile, FfiRemoteCloudPageParseResult,
    FfiRemoteCloudProvider, FfiRemoteCloudQuota, FfiRemoteCloudScanConfig,
};

impl From<RemoteCloudProvider> for FfiRemoteCloudProvider {
    /// 将领域第三方云盘提供方枚举转换为 FFI 枚举。
    fn from(value: RemoteCloudProvider) -> Self {
        match value {
            RemoteCloudProvider::GoogleDrive => Self::GoogleDrive,
            RemoteCloudProvider::OneDrive => Self::OneDrive,
            RemoteCloudProvider::Dropbox => Self::Dropbox,
        }
    }
}

impl From<FfiRemoteCloudProvider> for RemoteCloudProvider {
    /// 将 FFI 第三方云盘提供方枚举转换为领域枚举。
    fn from(value: FfiRemoteCloudProvider) -> Self {
        match value {
            FfiRemoteCloudProvider::GoogleDrive => Self::GoogleDrive,
            FfiRemoteCloudProvider::OneDrive => Self::OneDrive,
            FfiRemoteCloudProvider::Dropbox => Self::Dropbox,
        }
    }
}

impl From<RemoteCloudDuplicateMatchKind> for FfiRemoteCloudDuplicateMatchKind {
    /// 将领域重复匹配模式枚举转换为 FFI 枚举。
    fn from(value: RemoteCloudDuplicateMatchKind) -> Self {
        match value {
            RemoteCloudDuplicateMatchKind::ContentHash => Self::ContentHash,
            RemoteCloudDuplicateMatchKind::NameAndSize => Self::NameAndSize,
        }
    }
}

impl From<OAuthProviderDescriptor> for FfiOAuthProviderDescriptor {
    /// 将领域 OAuth 提供方描述符转换为 FFI 模型。
    fn from(value: OAuthProviderDescriptor) -> Self {
        Self {
            provider: value.provider.into(),
            authorize_endpoint: value.authorize_endpoint,
            token_endpoint: value.token_endpoint,
            revoke_endpoint: value.revoke_endpoint,
            api_base_url: value.api_base_url,
            default_scopes: value.default_scopes,
            allowed_hosts: value.allowed_hosts,
            redirect_uri: value.redirect_uri,
            pkce_required: value.pkce_required,
        }
    }
}

impl From<RemoteCloudQuota> for FfiRemoteCloudQuota {
    /// 将领域云端配额模型转换为 FFI 模型。
    fn from(value: RemoteCloudQuota) -> Self {
        Self {
            provider: value.provider.into(),
            account_email: value.account_email,
            account_display_name: value.account_display_name,
            used_bytes: value.used_bytes,
            total_bytes: value.total_bytes,
            trash_bytes: value.trash_bytes,
        }
    }
}

impl From<FfiRemoteCloudQuota> for RemoteCloudQuota {
    /// 将 FFI 云端配额模型转换为领域模型。
    fn from(value: FfiRemoteCloudQuota) -> Self {
        Self {
            provider: value.provider.into(),
            account_email: value.account_email,
            account_display_name: value.account_display_name,
            used_bytes: value.used_bytes,
            total_bytes: value.total_bytes,
            trash_bytes: value.trash_bytes,
        }
    }
}

impl From<RemoteCloudFile> for FfiRemoteCloudFile {
    /// 将领域单条云端文件元数据转换为 FFI 模型。
    fn from(value: RemoteCloudFile) -> Self {
        Self {
            remote_id: value.remote_id,
            provider: value.provider.into(),
            name: value.name,
            path_display: value.path_display,
            size_bytes: value.size_bytes,
            modified_epoch_secs: value.modified_epoch_secs,
            age_days: value.age_days,
            content_hash: value.content_hash,
            mime_type: value.mime_type,
            is_trashed: value.is_trashed,
            web_url: value.web_url,
        }
    }
}

impl From<FfiRemoteCloudFile> for RemoteCloudFile {
    /// 将 FFI 单条云端文件元数据转换为领域模型。
    fn from(value: FfiRemoteCloudFile) -> Self {
        Self {
            remote_id: value.remote_id,
            provider: value.provider.into(),
            name: value.name,
            path_display: value.path_display,
            size_bytes: value.size_bytes,
            modified_epoch_secs: value.modified_epoch_secs,
            age_days: value.age_days,
            content_hash: value.content_hash,
            mime_type: value.mime_type,
            is_trashed: value.is_trashed,
            web_url: value.web_url,
        }
    }
}

impl From<RemoteCloudDuplicateGroup> for FfiRemoteCloudDuplicateGroup {
    /// 将领域云端重复文件分组转换为 FFI 模型。
    fn from(value: RemoteCloudDuplicateGroup) -> Self {
        Self {
            group_id: value.group_id,
            provider: value.provider.into(),
            match_kind: value.match_kind.into(),
            match_key: value.match_key,
            size_bytes: value.size_bytes,
            reclaimable_bytes: value.reclaimable_bytes,
            files: value.files.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<FfiRemoteCloudScanConfig> for RemoteCloudScanConfig {
    /// 将 FFI 云端分析配置转换为领域配置。
    fn from(value: FfiRemoteCloudScanConfig) -> Self {
        Self {
            large_file_min_bytes: value.large_file_min_bytes,
            stale_min_age_days: value.stale_min_age_days,
            max_items: value.max_items,
            now_epoch_secs: value.now_epoch_secs,
        }
    }
}

impl From<RemoteCloudAnalysisReport> for FfiRemoteCloudAnalysisReport {
    /// 将领域云端文件分析报告转换为 FFI 报告模型。
    fn from(value: RemoteCloudAnalysisReport) -> Self {
        Self {
            provider: value.provider.into(),
            quota: value.quota.into(),
            total_scanned_files: value.total_scanned_files,
            total_scanned_bytes: value.total_scanned_bytes,
            large_files: value.large_files.into_iter().map(Into::into).collect(),
            stale_files: value.stale_files.into_iter().map(Into::into).collect(),
            duplicate_groups: value.duplicate_groups.into_iter().map(Into::into).collect(),
            trashed_files: value.trashed_files.into_iter().map(Into::into).collect(),
            reclaimable_large_bytes: value.reclaimable_large_bytes,
            reclaimable_stale_bytes: value.reclaimable_stale_bytes,
            reclaimable_duplicate_bytes: value.reclaimable_duplicate_bytes,
            trash_bytes: value.trash_bytes,
            truncated: value.truncated,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
        }
    }
}

impl From<RemoteCloudPageParseResult> for FfiRemoteCloudPageParseResult {
    /// 将领域云端单页解析结果转换为 FFI 模型。
    fn from(value: RemoteCloudPageParseResult) -> Self {
        Self {
            files: value.files.into_iter().map(Into::into).collect(),
            next_cursor: value.next_cursor,
            has_more: value.has_more,
            warnings: value.warnings,
        }
    }
}
