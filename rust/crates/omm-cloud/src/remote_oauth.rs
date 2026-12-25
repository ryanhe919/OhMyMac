//! 定义第三方云盘官方 OAuth 2.0 PKCE 端点注册表、SSRF 主机白名单校验与敏感令牌脱敏工具。

use std::net::Ipv4Addr;

use omm_domain::{DomainError, OAuthProviderDescriptor, RemoteCloudProvider};

const MAX_URL_LEN: usize = 4096; // 允许校验的第三方云盘 HTTPS 端点最大长度
const MIN_CLIENT_ID_LEN: usize = 8; // OAuth Client ID 允许的最小长度
const MAX_CLIENT_ID_LEN: usize = 256; // OAuth Client ID 允许的最大长度
const MIN_PKCE_VERIFIER_LEN: usize = 43; // RFC 7636 PKCE code_verifier 最小字符长度
const MAX_PKCE_VERIFIER_LEN: usize = 128; // RFC 7636 PKCE code_verifier 最大字符长度
const MAX_REMOTE_FILE_ID_LEN: usize = 1024; // 远端云盘文件唯一标识允许的最大长度
const MIN_LOOPBACK_PORT: u16 = 1024; // 本地回环 OAuth 回调允许的最小非特权端口
const REDACTED_MARKER: &str = "[REDACTED]"; // 敏感令牌与凭证脱敏占位文本

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "authorization",
]; // 需要自动脱敏的 JSON 凭证字段键名集合

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code_verifier",
    "code",
]; // 需要自动脱敏的查询参数与表单凭证键名集合

const FORBIDDEN_CLIENT_ID_PREFIXES: &[&str] = &["gocspx-", "ya29.", "sl.", "1//0", "eyj"]; // 禁止误填入 Client ID 栏位的敏感密钥或令牌前缀

const TOKEN_PREFIXES: &[&str] = &["ya29.", "1//0", "sl."]; // 常见第三方云盘 OAuth 令牌明文特征前缀

/// 返回指定第三方云盘提供方的官方 OAuth 2.0 PKCE 端点描述符与精确主机白名单。
pub fn oauth_provider_descriptor(provider: RemoteCloudProvider) -> OAuthProviderDescriptor {
    match provider {
        RemoteCloudProvider::GoogleDrive => OAuthProviderDescriptor {
            provider,
            authorize_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_endpoint: "https://oauth2.googleapis.com/token".to_string(),
            revoke_endpoint: Some("https://oauth2.googleapis.com/revoke".to_string()),
            api_base_url: "https://www.googleapis.com".to_string(),
            default_scopes: vec!["https://www.googleapis.com/auth/drive".to_string()],
            allowed_hosts: vec![
                "accounts.google.com".to_string(),
                "oauth2.googleapis.com".to_string(),
                "www.googleapis.com".to_string(),
            ],
            redirect_uri: "ohmymac://oauth/callback/google-drive".to_string(),
            pkce_required: true,
        },
        RemoteCloudProvider::OneDrive => OAuthProviderDescriptor {
            provider,
            authorize_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                .to_string(),
            token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                .to_string(),
            revoke_endpoint: None,
            api_base_url: "https://graph.microsoft.com".to_string(),
            default_scopes: vec![
                "Files.ReadWrite".to_string(),
                "offline_access".to_string(),
                "User.Read".to_string(),
            ],
            allowed_hosts: vec![
                "login.microsoftonline.com".to_string(),
                "graph.microsoft.com".to_string(),
            ],
            redirect_uri: "ohmymac://oauth/callback/onedrive".to_string(),
            pkce_required: true,
        },
        RemoteCloudProvider::Dropbox => OAuthProviderDescriptor {
            provider,
            authorize_endpoint: "https://www.dropbox.com/oauth2/authorize".to_string(),
            token_endpoint: "https://api.dropboxapi.com/oauth2/token".to_string(),
            revoke_endpoint: Some("https://api.dropboxapi.com/2/auth/token/revoke".to_string()),
            api_base_url: "https://api.dropboxapi.com".to_string(),
            default_scopes: vec![
                "account_info.read".to_string(),
                "files.metadata.read".to_string(),
                "files.content.write".to_string(),
            ],
            allowed_hosts: vec![
                "www.dropbox.com".to_string(),
                "api.dropboxapi.com".to_string(),
            ],
            redirect_uri: "ohmymac://oauth/callback/dropbox".to_string(),
            pkce_required: true,
        },
    }
}

/// 返回全部受支持第三方云盘提供方的官方 OAuth 2.0 PKCE 端点描述符列表。
pub fn all_oauth_provider_descriptors() -> Vec<OAuthProviderDescriptor> {
    RemoteCloudProvider::all()
        .into_iter()
        .map(oauth_provider_descriptor)
        .collect()
}

/// 严格校验目标 URL 满足 HTTPS、禁 IP、禁 userinfo、禁非 443 端口及官方主机白名单约束。
pub fn validate_provider_endpoint_url(
    provider: RemoteCloudProvider,
    raw_url: &str,
) -> Result<String, DomainError> {
    if raw_url.is_empty() || raw_url.len() > MAX_URL_LEN {
        return Err(DomainError::InvalidArgument(
            "remote cloud URL is empty or exceeds maximum length".to_string(),
        ));
    }
    if raw_url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(DomainError::InvalidArgument(
            "remote cloud URL contains forbidden control, whitespace, or backslash characters"
                .to_string(),
        ));
    }
    let Some(rest) = raw_url.strip_prefix("https://") else {
        return Err(DomainError::InvalidArgument(
            "remote cloud endpoint must use strict https:// scheme".to_string(),
        ));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_lower = parse_and_validate_authority(authority)?;
    let descriptor = oauth_provider_descriptor(provider);
    if !descriptor
        .allowed_hosts
        .iter()
        .any(|allowed| allowed == &host_lower)
    {
        return Err(DomainError::InvalidArgument(format!(
            "host '{host_lower}' is not allowlisted for {}",
            provider.display_name()
        )));
    }
    Ok(raw_url.to_string())
}

/// 校验用户配置的 OAuth Client ID 格式合法且不含注入字符或敏感密钥前缀。
pub fn validate_oauth_client_id(
    provider: RemoteCloudProvider,
    raw_client_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw_client_id.trim();
    if trimmed.len() < MIN_CLIENT_ID_LEN || trimmed.len() > MAX_CLIENT_ID_LEN {
        return Err(DomainError::InvalidArgument(format!(
            "OAuth client ID for {} must be between {} and {} characters",
            provider.display_name(),
            MIN_CLIENT_ID_LEN,
            MAX_CLIENT_ID_LEN
        )));
    }
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'));
    if !valid_chars {
        return Err(DomainError::InvalidArgument(
            "OAuth client ID contains disallowed characters".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_CLIENT_ID_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(DomainError::InvalidArgument(
            "secret or OAuth token detected where a public Client ID is expected".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// 按 RFC 7636 规范校验 PKCE code_verifier 的长度范围与允许字符集。
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), DomainError> {
    if verifier.len() < MIN_PKCE_VERIFIER_LEN || verifier.len() > MAX_PKCE_VERIFIER_LEN {
        return Err(DomainError::InvalidArgument(
            "PKCE verifier length must be between 43 and 128 characters".to_string(),
        ));
    }
    let valid = verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid {
        return Err(DomainError::InvalidArgument(
            "PKCE verifier contains characters outside RFC 7636 unreserved set".to_string(),
        ));
    }
    Ok(())
}

/// 校验 OAuth 回调地址仅限当前提供方的专属自定义协议或本机 127.0.0.1 高位端口回环路径。
pub fn validate_redirect_uri(
    provider: RemoteCloudProvider,
    raw_uri: &str,
) -> Result<String, DomainError> {
    if raw_uri.is_empty()
        || raw_uri
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(DomainError::InvalidArgument(
            "redirect URI contains forbidden characters".to_string(),
        ));
    }
    let descriptor = oauth_provider_descriptor(provider);
    if raw_uri == descriptor.redirect_uri {
        return Ok(raw_uri.to_string());
    }
    if let Some(rest) = raw_uri.strip_prefix("http://127.0.0.1:")
        && let Some(port_str) = rest.strip_suffix("/oauth/callback")
        && let Ok(port) = port_str.parse::<u16>()
        && port >= MIN_LOOPBACK_PORT
        && port.to_string() == port_str
    {
        return Ok(raw_uri.to_string());
    }
    Err(DomainError::InvalidArgument(format!(
        "redirect URI is not allowed for {}",
        provider.display_name()
    )))
}

/// 校验远端文件标识不含路径穿越、查询注入或非法控制字符以防 REST API 路径拼接逃逸。
pub fn validate_remote_file_id(
    provider: RemoteCloudProvider,
    remote_id: &str,
) -> Result<String, DomainError> {
    if remote_id.is_empty() || remote_id.len() > MAX_REMOTE_FILE_ID_LEN {
        return Err(DomainError::InvalidArgument(
            "remote file ID is empty or exceeds maximum length".to_string(),
        ));
    }
    if remote_id
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'%'))
    {
        return Err(DomainError::InvalidArgument(
            "remote file ID contains forbidden control or URL delimiter characters".to_string(),
        ));
    }
    if remote_id.contains("..") {
        return Err(DomainError::InvalidArgument(
            "remote file ID must not contain path traversal segments".to_string(),
        ));
    }
    match provider {
        RemoteCloudProvider::GoogleDrive | RemoteCloudProvider::OneDrive => {
            if remote_id.contains('/') || remote_id.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(DomainError::InvalidArgument(
                    "Google Drive and OneDrive remote IDs must not contain slashes or whitespace"
                        .to_string(),
                ));
            }
        }
        RemoteCloudProvider::Dropbox => {
            let valid_dropbox = remote_id.starts_with("id:") || remote_id.starts_with('/');
            if !valid_dropbox || remote_id == "/" {
                return Err(DomainError::InvalidArgument(
                    "Dropbox remote identifier must be an 'id:' handle or non-root path"
                        .to_string(),
                ));
            }
        }
    }
    Ok(remote_id.to_string())
}

/// 对任意文本中的 OAuth Bearer 令牌、JSON/查询参数凭证及调用方指定敏感串执行全量脱敏。
pub fn redact_sensitive_text(input: &str, extra_secrets: &[String]) -> String {
    let mut output = input.to_string();
    let mut sorted_secrets: Vec<&str> = extra_secrets
        .iter()
        .map(String::as_str)
        .filter(|secret| !secret.is_empty())
        .collect();
    sorted_secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for secret in sorted_secrets {
        output = output.replace(secret, REDACTED_MARKER);
    }
    output = scrub_bearer_tokens(&output);
    output = scrub_json_secret_fields(&output);
    output = scrub_query_secret_params(&output);
    scrub_known_token_prefixes(&output)
}

/// 解析并校验 URL authority 段，拒绝 userinfo、IPv4/IPv6/数字简写 IP 与非 443 端口。
fn parse_and_validate_authority(authority: &str) -> Result<String, DomainError> {
    if authority.is_empty() {
        return Err(DomainError::InvalidArgument(
            "remote cloud URL is missing host".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(DomainError::InvalidArgument(
            "remote cloud URL must not contain userinfo".to_string(),
        ));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(DomainError::InvalidArgument(
            "IPv6 literal hosts are forbidden for remote cloud endpoints".to_string(),
        ));
    }
    let host_raw = if let Some((host_part, port_part)) = authority.split_once(':') {
        if port_part != "443" {
            return Err(DomainError::InvalidArgument(
                "only standard HTTPS port 443 is permitted".to_string(),
            ));
        }
        host_part
    } else {
        authority
    };
    let host_stripped = host_raw.strip_suffix('.').unwrap_or(host_raw);
    if host_stripped.is_empty() || host_stripped.ends_with('.') || host_stripped.contains("..") {
        return Err(DomainError::InvalidArgument(
            "remote cloud URL has malformed host".to_string(),
        ));
    }
    if is_ip_or_numeric_host(host_stripped) {
        return Err(DomainError::InvalidArgument(
            "IP literal hosts are forbidden for remote cloud endpoints".to_string(),
        ));
    }
    Ok(host_stripped.to_ascii_lowercase())
}

/// 判断主机名是否为 IPv4 字面量、八进制/十六进制或纯数字简写 IP 形式。
fn is_ip_or_numeric_host(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return true;
    }
    labels.iter().all(|label| {
        if label.is_empty() {
            return true;
        }
        let lower = label.to_ascii_lowercase();
        if let Some(hex) = lower.strip_prefix("0x") {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            lower.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// 脱敏文本中不区分大小写的 `Bearer <token>` 认证头内容。
fn scrub_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("bearer ") {
        let match_start = cursor + rel;
        result.push_str(&input[cursor..match_start]);
        result.push_str("Bearer ");
        result.push_str(REDACTED_MARKER);
        let mut token_start = match_start + 7;
        while token_start < bytes.len() && bytes[token_start] == b' ' {
            token_start += 1;
        }
        let token_end = find_token_boundary(bytes, token_start);
        cursor = token_end;
    }
    result.push_str(&input[cursor..]);
    result
}

/// 脱敏 JSON 字符串中的 OAuth 敏感字段值。
fn scrub_json_secret_fields(input: &str) -> String {
    let mut current = input.to_string();
    for key in SENSITIVE_JSON_KEYS {
        current = scrub_single_json_key(&current, key);
    }
    current
}

/// 在文本中查找单个 JSON 键名并将其紧随的字符串值替换为脱敏标记。
fn scrub_single_json_key(input: &str, key: &str) -> String {
    let pattern = format!("\"{key}\"");
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(&pattern) {
        let key_start = cursor + rel;
        let mut idx = key_start + pattern.len();
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b':' {
            result.push_str(&input[cursor..key_start + pattern.len()]);
            cursor = key_start + pattern.len();
            continue;
        }
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'"' {
            result.push_str(&input[cursor..idx]);
            cursor = idx;
            continue;
        }
        result.push_str(&input[cursor..=idx]);
        result.push_str(REDACTED_MARKER);
        let val_end = find_json_string_end(bytes, idx + 1);
        cursor = val_end;
    }
    result.push_str(&input[cursor..]);
    result
}

/// 定位 JSON 双引号字符串值的结束引号位置并正确跳过转义字符。
fn find_json_string_end(bytes: &[u8], start: usize) -> usize {
    let mut idx = start;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
            idx += 2;
            continue;
        }
        if bytes[idx] == b'"' {
            return idx;
        }
        idx += 1;
    }
    bytes.len()
}

/// 脱敏 URL 查询字符串或表单键值对中的 OAuth 敏感参数值。
fn scrub_query_secret_params(input: &str) -> String {
    let mut current = input.to_string();
    for key in SENSITIVE_QUERY_KEYS {
        current = scrub_single_query_key(&current, key);
    }
    current
}

/// 定位并脱敏单个查询或表单参数键对应的明文值。
fn scrub_single_query_key(input: &str, key: &str) -> String {
    let needle = format!("{key}=");
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(&needle) {
        let match_start = cursor + rel;
        let is_boundary = match_start == 0
            || matches!(
                bytes[match_start - 1],
                b'?' | b'&' | b';' | b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\''
            );
        let val_start = match_start + needle.len();
        if !is_boundary {
            result.push_str(&input[cursor..val_start]);
            cursor = val_start;
            continue;
        }
        result.push_str(&input[cursor..val_start]);
        result.push_str(REDACTED_MARKER);
        cursor = find_token_boundary(bytes, val_start);
    }
    result.push_str(&input[cursor..]);
    result
}

/// 脱敏文本中裸露的常见 Google 与 Dropbox 令牌前缀明文。
fn scrub_known_token_prefixes(input: &str) -> String {
    let mut current = input.to_string();
    for prefix in TOKEN_PREFIXES {
        let bytes = current.as_bytes();
        let mut result = String::with_capacity(current.len());
        let mut cursor = 0;
        while let Some(rel) = current[cursor..].find(prefix) {
            let match_start = cursor + rel;
            let val_end = find_token_boundary(bytes, match_start);
            if val_end - match_start <= prefix.len() + 3 {
                result.push_str(&current[cursor..val_end]);
                cursor = val_end;
                continue;
            }
            result.push_str(&current[cursor..match_start]);
            result.push_str(REDACTED_MARKER);
            cursor = val_end;
        }
        result.push_str(&current[cursor..]);
        current = result;
    }
    current
}

/// 查找令牌值在日志或 URL 文本中的终止边界索引。
fn find_token_boundary(bytes: &[u8], start: usize) -> usize {
    let mut idx = start;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b <= 0x20
            || matches!(
                b,
                b'"' | b'\'' | b'&' | b',' | b';' | b'}' | b']' | b')' | b'>' | b'#'
            )
        {
            break;
        }
        idx += 1;
    }
    idx
}
