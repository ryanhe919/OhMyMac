//! 解析 Google Drive、OneDrive 与 Dropbox 官方 REST API 的配额及分页文件列表有界 JSON 响应。

use omm_domain::{
    DomainError, RemoteCloudFile, RemoteCloudPageParseResult, RemoteCloudProvider, RemoteCloudQuota,
};

use crate::remote_oauth::validate_provider_endpoint_url;
use crate::remote_parsers_dto::{
    DropboxListFolderResponse, DropboxQuotaEnvelope, GoogleAboutResponse, GoogleFilesPageResponse,
    OneDriveFileFacet, OneDriveFilesPageResponse, OneDriveParentRef, OneDriveQuotaResponse,
    compute_age_days, parse_rfc3339_epoch_secs, parse_value_u64,
};

pub const MAX_REMOTE_JSON_BYTES: usize = 16 * 1024 * 1024; // 单页第三方云盘 JSON 响应允许的最大字节上限（16 MiB）
const GOOGLE_FOLDER_MIME: &str = "application/vnd.google-apps.folder"; // Google Drive 文件夹专用 MIME 类型
const ONEDRIVE_NEXT_LINK_PREFIXES: &[&str] = &[
    // Microsoft Graph OneDrive 分页 @odata.nextLink 允许的官方 Drive API 路径前缀集合
    "https://graph.microsoft.com/v1.0/me/drive/",
    "https://graph.microsoft.com/beta/me/drive/",
    "https://graph.microsoft.com/v1.0/drives/",
    "https://graph.microsoft.com/beta/drives/",
    "https://graph.microsoft.com/v1.0/users(",
    "https://graph.microsoft.com/beta/users(",
];

/// 解析任意受支持第三方云盘提供方的账号配额 JSON 响应。
pub fn parse_remote_cloud_quota_json(
    provider: RemoteCloudProvider,
    raw_json: &str,
) -> Result<RemoteCloudQuota, DomainError> {
    enforce_bounded_json(raw_json)?;
    match provider {
        RemoteCloudProvider::GoogleDrive => parse_google_drive_quota(raw_json),
        RemoteCloudProvider::OneDrive => parse_onedrive_quota(raw_json),
        RemoteCloudProvider::Dropbox => parse_dropbox_quota(raw_json),
    }
}

/// 解析任意受支持第三方云盘提供方的单页文件列表 JSON 响应并校验下一页游标安全性。
pub fn parse_remote_cloud_files_page_json(
    provider: RemoteCloudProvider,
    raw_json: &str,
    now_epoch_secs: i64,
) -> Result<RemoteCloudPageParseResult, DomainError> {
    enforce_bounded_json(raw_json)?;
    match provider {
        RemoteCloudProvider::GoogleDrive => parse_google_drive_page(raw_json, now_epoch_secs),
        RemoteCloudProvider::OneDrive => parse_onedrive_page(raw_json, now_epoch_secs),
        RemoteCloudProvider::Dropbox => parse_dropbox_page(raw_json, now_epoch_secs),
    }
}

/// 校验原始 JSON 字符串非空且不超过 16 MiB 防护上限。
fn enforce_bounded_json(raw_json: &str) -> Result<(), DomainError> {
    if raw_json.trim().is_empty() {
        return Err(DomainError::InvalidArgument(
            "remote cloud JSON payload is empty".to_string(),
        ));
    }
    if raw_json.len() > MAX_REMOTE_JSON_BYTES {
        return Err(DomainError::InvalidArgument(format!(
            "remote cloud JSON payload exceeds {} byte safety cap",
            MAX_REMOTE_JSON_BYTES
        )));
    }
    Ok(())
}

/// 解析 Google Drive `/drive/v3/about` 响应并构造标准云端配额模型。
fn parse_google_drive_quota(raw_json: &str) -> Result<RemoteCloudQuota, DomainError> {
    let parsed: GoogleAboutResponse =
        serde_json::from_str(raw_json).map_err(|err| DomainError::ProviderFailure {
            provider: RemoteCloudProvider::GoogleDrive.id().to_string(),
            message: format!("invalid Google Drive quota JSON: {err}"),
        })?;
    let quota = parsed
        .storage_quota
        .ok_or_else(|| DomainError::InvalidArgument("missing storageQuota object".to_string()))?;
    let used = parse_value_u64(quota.usage.as_ref())
        .or_else(|| parse_value_u64(quota.usage_in_drive.as_ref()))
        .unwrap_or(0);
    let total = parse_value_u64(quota.limit.as_ref()).unwrap_or(0);
    let trash = parse_value_u64(quota.usage_in_drive_trash.as_ref()).unwrap_or(0);
    let email = parsed
        .user
        .as_ref()
        .and_then(|u| u.email_address.clone())
        .unwrap_or_default();
    let display_name = parsed
        .user
        .as_ref()
        .and_then(|u| u.display_name.clone())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| email.clone());
    Ok(RemoteCloudQuota {
        provider: RemoteCloudProvider::GoogleDrive,
        account_email: email,
        account_display_name: display_name,
        used_bytes: used,
        total_bytes: total,
        trash_bytes: trash,
    })
}

/// 解析 Google Drive `/drive/v3/files` 单页响应并忽略文件夹项。
fn parse_google_drive_page(
    raw_json: &str,
    now_epoch_secs: i64,
) -> Result<RemoteCloudPageParseResult, DomainError> {
    let parsed: GoogleFilesPageResponse =
        serde_json::from_str(raw_json).map_err(|err| DomainError::ProviderFailure {
            provider: RemoteCloudProvider::GoogleDrive.id().to_string(),
            message: format!("invalid Google Drive files JSON: {err}"),
        })?;
    let mut files = Vec::with_capacity(parsed.files.len());
    let mut warnings = Vec::new();
    for entry in parsed.files {
        if entry.mime_type.as_deref() == Some(GOOGLE_FOLDER_MIME) {
            continue;
        }
        let Some(remote_id) = entry.id.filter(|id| !id.trim().is_empty()) else {
            warnings.push("Skipped Google Drive entry with missing file id".to_string());
            continue;
        };
        let name = entry
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| remote_id.clone());
        let size_bytes = parse_value_u64(entry.size.as_ref()).unwrap_or(0);
        let modified_epoch_secs = entry
            .modified_time
            .as_deref()
            .and_then(parse_rfc3339_epoch_secs)
            .unwrap_or(0);
        let content_hash = format_google_hash(
            entry.sha256_checksum.as_deref(),
            entry.md5_checksum.as_deref(),
        );
        files.push(RemoteCloudFile {
            remote_id,
            provider: RemoteCloudProvider::GoogleDrive,
            path_display: format!("My Drive/{name}"),
            name,
            size_bytes,
            modified_epoch_secs,
            age_days: compute_age_days(now_epoch_secs, modified_epoch_secs),
            content_hash,
            mime_type: entry.mime_type,
            is_trashed: entry.trashed.unwrap_or(false),
            web_url: entry.web_view_link,
        });
    }
    let next_cursor = parsed.next_page_token.filter(|tok| !tok.trim().is_empty());
    let has_more = next_cursor.is_some();
    Ok(RemoteCloudPageParseResult {
        files,
        next_cursor,
        has_more,
        warnings,
    })
}

/// 解析 OneDrive `/v1.0/me/drive` 响应并构造标准云端配额模型。
fn parse_onedrive_quota(raw_json: &str) -> Result<RemoteCloudQuota, DomainError> {
    let parsed: OneDriveQuotaResponse =
        serde_json::from_str(raw_json).map_err(|err| DomainError::ProviderFailure {
            provider: RemoteCloudProvider::OneDrive.id().to_string(),
            message: format!("invalid OneDrive quota JSON: {err}"),
        })?;
    let quota = parsed
        .quota
        .ok_or_else(|| DomainError::InvalidArgument("missing OneDrive quota object".to_string()))?;
    let user = parsed.owner.and_then(|o| o.user);
    let email = user
        .as_ref()
        .and_then(|u| u.email.clone().or_else(|| u.user_principal_name.clone()))
        .unwrap_or_default();
    let display_name = user
        .as_ref()
        .and_then(|u| u.display_name.clone())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| email.clone());
    Ok(RemoteCloudQuota {
        provider: RemoteCloudProvider::OneDrive,
        account_email: email,
        account_display_name: display_name,
        used_bytes: quota.used.unwrap_or(0),
        total_bytes: quota.total.unwrap_or(0),
        trash_bytes: quota.deleted.unwrap_or(0),
    })
}

/// 解析 OneDrive 分页文件响应，并在返回 `@odata.nextLink` 前强制执行 SSRF 主机白名单校验。
fn parse_onedrive_page(
    raw_json: &str,
    now_epoch_secs: i64,
) -> Result<RemoteCloudPageParseResult, DomainError> {
    let parsed: OneDriveFilesPageResponse =
        serde_json::from_str(raw_json).map_err(|err| DomainError::ProviderFailure {
            provider: RemoteCloudProvider::OneDrive.id().to_string(),
            message: format!("invalid OneDrive files JSON: {err}"),
        })?;
    let validated_next_link = match parsed.next_link.filter(|url| !url.trim().is_empty()) {
        Some(url) => Some(validate_onedrive_next_link(&url)?),
        None => None,
    };
    let mut files = Vec::with_capacity(parsed.value.len());
    let mut warnings = Vec::new();
    for entry in parsed.value {
        if entry.folder.is_some() {
            continue;
        }
        let is_deleted = entry.deleted.is_some();
        if is_deleted && entry.name.is_none() {
            continue;
        }
        let Some(remote_id) = entry.id.filter(|id| !id.trim().is_empty()) else {
            warnings.push("Skipped OneDrive entry with missing item id".to_string());
            continue;
        };
        let name = entry
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| remote_id.clone());
        let path_display = format_onedrive_path(entry.parent_reference.as_ref(), &name);
        let modified_epoch_secs = entry
            .last_modified_date_time
            .as_deref()
            .and_then(parse_rfc3339_epoch_secs)
            .unwrap_or(0);
        let content_hash = extract_onedrive_hash(entry.file.as_ref());
        let mime_type = entry.file.and_then(|f| f.mime_type);
        files.push(RemoteCloudFile {
            remote_id,
            provider: RemoteCloudProvider::OneDrive,
            name,
            path_display,
            size_bytes: entry.size.unwrap_or(0),
            modified_epoch_secs,
            age_days: compute_age_days(now_epoch_secs, modified_epoch_secs),
            content_hash,
            mime_type,
            is_trashed: is_deleted,
            web_url: entry.web_url,
        });
    }
    let has_more = validated_next_link.is_some();
    Ok(RemoteCloudPageParseResult {
        files,
        next_cursor: validated_next_link,
        has_more,
        warnings,
    })
}

/// 解析 Dropbox 空间配额与当前账号信息 JSON 响应。
fn parse_dropbox_quota(raw_json: &str) -> Result<RemoteCloudQuota, DomainError> {
    let parsed: DropboxQuotaEnvelope =
        serde_json::from_str(raw_json).map_err(|err| DomainError::ProviderFailure {
            provider: RemoteCloudProvider::Dropbox.id().to_string(),
            message: format!("invalid Dropbox quota JSON: {err}"),
        })?;
    let used = parsed
        .space_usage
        .as_ref()
        .and_then(|s| s.used)
        .or(parsed.used);
    let allocated = parsed
        .space_usage
        .as_ref()
        .and_then(|s| s.allocation.as_ref())
        .and_then(|a| a.allocated)
        .or_else(|| parsed.allocation.as_ref().and_then(|a| a.allocated));
    if used.is_none() && allocated.is_none() {
        return Err(DomainError::InvalidArgument(
            "missing Dropbox space usage fields".to_string(),
        ));
    }
    let email = parsed
        .account
        .as_ref()
        .and_then(|a| a.email.clone())
        .or(parsed.email)
        .unwrap_or_default();
    let display_name = parsed
        .account
        .as_ref()
        .and_then(|a| a.name.as_ref())
        .and_then(|n| n.display_name.clone())
        .or_else(|| parsed.name.and_then(|n| n.display_name))
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| email.clone());
    Ok(RemoteCloudQuota {
        provider: RemoteCloudProvider::Dropbox,
        account_email: email,
        account_display_name: display_name,
        used_bytes: used.unwrap_or(0),
        total_bytes: allocated.unwrap_or(0),
        trash_bytes: 0,
    })
}

/// 解析 Dropbox 文件列表分页响应并区分活跃文件与已删除条目。
fn parse_dropbox_page(
    raw_json: &str,
    now_epoch_secs: i64,
) -> Result<RemoteCloudPageParseResult, DomainError> {
    let parsed: DropboxListFolderResponse =
        serde_json::from_str(raw_json).map_err(|err| DomainError::ProviderFailure {
            provider: RemoteCloudProvider::Dropbox.id().to_string(),
            message: format!("invalid Dropbox files JSON: {err}"),
        })?;
    let mut files = Vec::with_capacity(parsed.entries.len());
    let mut warnings = Vec::new();
    for entry in parsed.entries {
        let is_trashed = match entry.tag.as_str() {
            "file" => false,
            "deleted" => true,
            _ => continue,
        };
        let path_candidate = entry
            .path_display
            .clone()
            .filter(|p| !p.trim().is_empty())
            .or_else(|| entry.path_lower.clone().filter(|p| !p.trim().is_empty()));
        let remote_id = entry
            .id
            .filter(|id| !id.trim().is_empty())
            .or_else(|| path_candidate.clone());
        let Some(remote_id) = remote_id else {
            warnings.push("Skipped Dropbox entry without id or path".to_string());
            continue;
        };
        let path_display = path_candidate.unwrap_or_else(|| {
            let fallback_name = entry.name.as_deref().unwrap_or(&remote_id);
            format!("/{fallback_name}")
        });
        let name = entry
            .name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                path_display
                    .rsplit('/')
                    .next()
                    .filter(|seg| !seg.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| remote_id.clone());
        let modified_epoch_secs = entry
            .server_modified
            .as_deref()
            .or(entry.client_modified.as_deref())
            .and_then(parse_rfc3339_epoch_secs)
            .unwrap_or(0);
        let content_hash = entry
            .content_hash
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .map(|h| format!("dropbox:{h}"));
        files.push(RemoteCloudFile {
            remote_id,
            provider: RemoteCloudProvider::Dropbox,
            name,
            path_display,
            size_bytes: entry.size.unwrap_or(0),
            modified_epoch_secs,
            age_days: compute_age_days(now_epoch_secs, modified_epoch_secs),
            content_hash,
            mime_type: None,
            is_trashed,
            web_url: None,
        });
    }
    let has_more = parsed.has_more.unwrap_or(false);
    let next_cursor = if has_more {
        parsed.cursor.filter(|c| !c.trim().is_empty())
    } else {
        None
    };
    let final_has_more = next_cursor.is_some();
    Ok(RemoteCloudPageParseResult {
        files,
        next_cursor,
        has_more: final_has_more,
        warnings,
    })
}

/// 校验 OneDrive `@odata.nextLink` 既命中白名单又严格锁定于 Microsoft Graph Drive API 路径前缀。
fn validate_onedrive_next_link(raw_url: &str) -> Result<String, DomainError> {
    let validated = validate_provider_endpoint_url(RemoteCloudProvider::OneDrive, raw_url)?;
    if !ONEDRIVE_NEXT_LINK_PREFIXES
        .iter()
        .any(|prefix| validated.starts_with(prefix))
    {
        return Err(DomainError::InvalidArgument(
            "OneDrive @odata.nextLink must stay under graph.microsoft.com Drive API paths"
                .to_string(),
        ));
    }
    Ok(validated)
}

/// 为 Google Drive SHA-256 或 MD5 校验和添加显式算法前缀并规范化十六进制小写。
fn format_google_hash(sha256: Option<&str>, md5: Option<&str>) -> Option<String> {
    if let Some(raw) = sha256.map(str::trim).filter(|h| !h.is_empty()) {
        return Some(format!("sha256:{}", raw.to_ascii_lowercase()));
    }
    if let Some(raw) = md5.map(str::trim).filter(|h| !h.is_empty()) {
        return Some(format!("md5:{}", raw.to_ascii_lowercase()));
    }
    None
}

/// 提取 OneDrive 校验和并附带算法前缀，其中 Base64 编码的 quickXorHash 严格保留原始大小写。
fn extract_onedrive_hash(facet: Option<&OneDriveFileFacet>) -> Option<String> {
    let hashes = facet?.hashes.as_ref()?;
    if let Some(raw) = hashes
        .sha256_hash
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        return Some(format!("sha256:{}", raw.to_ascii_lowercase()));
    }
    if let Some(raw) = hashes
        .quick_xor_hash
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        return Some(format!("qxh:{raw}"));
    }
    if let Some(raw) = hashes
        .sha1_hash
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        return Some(format!("sha1:{}", raw.to_ascii_lowercase()));
    }
    None
}

/// 将 OneDrive 父引用路径规整为清晰的云端逻辑展示路径。
fn format_onedrive_path(parent: Option<&OneDriveParentRef>, name: &str) -> String {
    let Some(raw_parent) = parent.and_then(|p| p.path.as_deref()) else {
        return format!("/{name}");
    };
    let trimmed = raw_parent
        .split_once(':')
        .map(|(_, after)| after)
        .unwrap_or(raw_parent)
        .trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}
