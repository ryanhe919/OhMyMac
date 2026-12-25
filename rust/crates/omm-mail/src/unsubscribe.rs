//! 实现 RFC 8058 一键退订头部解析、严格 HTTPS 防 SSRF URL 与公网 IP 校验及邮箱凭证全量脱敏。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use omm_domain::{DomainError, MailUnsubscribeTarget};

const MAX_UNSUBSCRIBE_URL_LEN: usize = 2048; // 退订链接允许的最大字符长度
const MAX_HOSTNAME_LEN: usize = 253; // RFC 1035 允许的最大完整域名长度
const MAX_DNS_LABEL_LEN: usize = 63; // RFC 1035 允许的单个域名标签最大长度
const RFC8058_ONE_CLICK_BODY: &str = "List-Unsubscribe=One-Click"; // RFC 8058 规范定义的一键退订表单正文
const REDACTED_MARKER: &str = "[REDACTED]"; // 邮箱凭证与敏感令牌脱敏占位文本

const RESERVED_HOST_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".localdomain",
]; // 禁止用于公网退订或自定义 IMAPS 的内网保留域名后缀

const SENSITIVE_MAIL_JSON_KEYS: &[&str] = &[
    "password",
    "app_password",
    "appPassword",
    "auth_code",
    "authCode",
    "access_token",
    "refresh_token",
    "oauthAccessToken",
    "oauthRefreshToken",
    "authorization",
    "secret",
]; // 需要强制脱敏的邮箱 JSON 凭证字段键名集合

const SENSITIVE_MAIL_KV_KEYS: &[&str] = &[
    "password",
    "passwd",
    "app_password",
    "auth_code",
    "access_token",
    "refresh_token",
    "token",
    "secret",
]; // 需要强制脱敏的查询与表单键值对凭证键名集合

/// 解析 `List-Unsubscribe` 与 `List-Unsubscribe-Post` 邮件头并仅返回通过 SSRF 校验的 HTTPS 退订目标。
pub fn parse_unsubscribe_target(
    list_unsubscribe_raw: Option<&str>,
    list_unsubscribe_post_raw: Option<&str>,
) -> Option<MailUnsubscribeTarget> {
    let raw_header = list_unsubscribe_raw?.trim();
    if raw_header.is_empty() {
        return None;
    }
    let valid_url = extract_bracketed_uris(raw_header)
        .into_iter()
        .find_map(|candidate| validate_unsubscribe_https_url(candidate).ok())?;
    let supports_one_click = list_unsubscribe_post_raw.is_some_and(is_rfc8058_one_click_header);
    Some(MailUnsubscribeTarget {
        https_url: valid_url,
        one_click_post_body: supports_one_click.then(|| RFC8058_ONE_CLICK_BODY.to_string()),
        supports_rfc8058_one_click: supports_one_click,
    })
}

/// 严格校验退订 URL：仅允许纯 ASCII `https://`、默认 443 端口、公网域名，拒绝 IP 字面量、用户信息与片段。
pub fn validate_unsubscribe_https_url(raw_url: &str) -> Result<String, DomainError> {
    if raw_url.is_empty() || raw_url.len() > MAX_UNSUBSCRIBE_URL_LEN || !raw_url.is_ascii() {
        return Err(DomainError::InvalidArgument(
            "unsubscribe URL is empty, non-ASCII, or exceeds 2048 characters".to_string(),
        ));
    }
    if raw_url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(DomainError::InvalidArgument(
            "unsubscribe URL contains forbidden control, whitespace, fragment, or backslash characters"
                .to_string(),
        ));
    }
    let Some(rest) = raw_url.strip_prefix("https://") else {
        return Err(DomainError::InvalidArgument(
            "unsubscribe target must use strict https:// scheme".to_string(),
        ));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if authority_end < rest.len() && rest.as_bytes()[authority_end] != b'/' {
        return Err(DomainError::InvalidArgument(
            "unsubscribe URL must separate authority and query with '/'".to_string(),
        ));
    }
    let authority = &rest[..authority_end];
    validate_https_authority(authority)?;
    Ok(raw_url.to_string())
}

/// 校验域名为合法的公网 FQDN（拒绝 IP 字面量、八进制/十六进制/整数简写 IP、尾部点与内网保留后缀）。
pub(crate) fn validate_public_hostname(raw_host: &str) -> Result<String, DomainError> {
    let host = raw_host.trim();
    if host.is_empty() || host.len() > MAX_HOSTNAME_LEN || !host.is_ascii() {
        return Err(DomainError::InvalidArgument(
            "hostname is empty, non-ASCII, or exceeds 253 characters".to_string(),
        ));
    }
    if host
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'[' | b']' | b':' | b'@' | b'/' | b'\\'))
    {
        return Err(DomainError::InvalidArgument(
            "hostname contains forbidden control, delimiter, or bracket characters".to_string(),
        ));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(DomainError::InvalidArgument(
            "hostname must not have leading, trailing, or consecutive dots".to_string(),
        ));
    }
    let lower = host.to_ascii_lowercase();
    if is_ip_or_shorthand_literal(&lower) {
        return Err(DomainError::InvalidArgument(
            "IP literals and numeric shorthand hosts are forbidden".to_string(),
        ));
    }
    if is_reserved_internal_host(&lower) {
        return Err(DomainError::InvalidArgument(format!(
            "local or internal hostname '{lower}' is forbidden"
        )));
    }
    validate_fqdn_labels(&lower)?;
    Ok(lower)
}

/// 校验单枚 IPv4 或 IPv6 地址严格属于公网单播地址段（拦截环回、私网、链路本地、CGNAT、ULA 与 IPv4 映射）。
pub fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_unicast_v4(v4),
        IpAddr::V6(v6) => is_public_unicast_v6(v6),
    }
}

/// 对 DNS 解析得到的全部目标 IP 列表执行 Fail-Closed 校验，任一非公网 IP 或空列表即拒绝连接。
pub fn validate_unsubscribe_resolved_ips(ips: &[String]) -> Result<(), DomainError> {
    if ips.is_empty() {
        return Err(DomainError::InvalidArgument(
            "DNS resolution returned no IP addresses for unsubscribe host".to_string(),
        ));
    }
    for raw_ip in ips {
        let trimmed = raw_ip.trim();
        let parsed = IpAddr::from_str(trimmed).map_err(|_| {
            DomainError::InvalidArgument(format!("unparseable resolved IP address '{trimmed}'"))
        })?;
        if !is_public_unicast_ip(parsed) {
            return Err(DomainError::InvalidArgument(format!(
                "resolved non-public IP address '{parsed}' blocked by SSRF guard"
            )));
        }
    }
    Ok(())
}

/// 对文本中的 IMAP 密码、`LOGIN`/`AUTHENTICATE XOAUTH2` 命令、Bearer 令牌与调用方指定密钥执行全量脱敏。
pub fn redact_mail_secrets(input: &str, extra_secrets: &[String]) -> String {
    let mut output = input.to_string();
    let mut ordered: Vec<&str> = extra_secrets
        .iter()
        .map(String::as_str)
        .filter(|secret| !secret.is_empty())
        .collect();
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for secret in ordered {
        output = output.replace(secret, REDACTED_MARKER);
    }
    output = scrub_imap_login_commands(&output);
    output = scrub_imap_authenticate_commands(&output);
    output = scrub_bearer_headers(&output);
    output = scrub_mail_json_keys(&output);
    output = scrub_mail_kv_pairs(&output);
    scrub_oauth_token_prefixes(&output)
}

/// 从 `List-Unsubscribe` 头部提取所有尖括号包裹的候选 URI 切片。
fn extract_bracketed_uris(header: &str) -> Vec<&str> {
    let mut uris = Vec::new();
    let mut rest = header;
    while let Some(open_idx) = rest.find('<') {
        let after_open = &rest[open_idx + 1..];
        let Some(close_idx) = after_open.find('>') else {
            break;
        };
        let uri = after_open[..close_idx].trim();
        if !uri.is_empty() {
            uris.push(uri);
        }
        rest = &after_open[close_idx + 1..];
    }
    uris
}

/// 判断 `List-Unsubscribe-Post` 头部是否按 RFC 8058 声明了 `List-Unsubscribe=One-Click`。
fn is_rfc8058_one_click_header(raw: &str) -> bool {
    raw.split(';').any(|part| {
        let collapsed: String = part
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        collapsed.eq_ignore_ascii_case(RFC8058_ONE_CLICK_BODY)
    })
}

/// 解析并校验 HTTPS authority 段，拒绝 userinfo、非 443 端口、IPv6 字面量与非法主机名。
fn validate_https_authority(authority: &str) -> Result<String, DomainError> {
    if authority.is_empty() {
        return Err(DomainError::InvalidArgument(
            "unsubscribe URL is missing authority host".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(DomainError::InvalidArgument(
            "unsubscribe URL must not contain userinfo".to_string(),
        ));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(DomainError::InvalidArgument(
            "IPv6 literal hosts are forbidden for unsubscribe URLs".to_string(),
        ));
    }
    let host_raw = if let Some((host_part, port_part)) = authority.split_once(':') {
        if port_part != "443" {
            return Err(DomainError::InvalidArgument(
                "only standard HTTPS port 443 is permitted for unsubscribe URLs".to_string(),
            ));
        }
        host_part
    } else {
        authority
    };
    validate_public_hostname(host_raw)
}

/// 判断主机名是否为标准 IPv4/IPv6 或十进制/八进制/十六进制简写 IP 字面量。
fn is_ip_or_shorthand_literal(host_lower: &str) -> bool {
    if host_lower.parse::<IpAddr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.is_empty() {
        return true;
    }
    labels.iter().all(|label| {
        if label.is_empty() {
            return true;
        }
        if let Some(hex) = label.strip_prefix("0x") {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// 判断域名是否为 `localhost` 或内网保留后缀域名。
fn is_reserved_internal_host(host_lower: &str) -> bool {
    host_lower == "localhost"
        || !host_lower.contains('.')
        || RESERVED_HOST_SUFFIXES
            .iter()
            .any(|suffix| host_lower.ends_with(suffix))
}

/// 校验 FQDN 各级域名标签字符合法性并拒绝纯数字顶级域。
fn validate_fqdn_labels(host_lower: &str) -> Result<(), DomainError> {
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainError::InvalidArgument(
            "hostname must be a fully qualified domain name".to_string(),
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > MAX_DNS_LABEL_LEN
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(DomainError::InvalidArgument(format!(
                "invalid DNS label '{label}' in hostname"
            )));
        }
    }
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DomainError::InvalidArgument(
            "numeric TLD hostname is forbidden".to_string(),
        ));
    }
    Ok(())
}

/// 判断单枚 IPv4 地址是否严格属于可路由公网单播地址段。
fn is_public_unicast_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_benchmark = a == 198 && (18..=19).contains(&b);
    let is_reserved = a >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || a == 0
        || is_cgnat
        || is_ietf_protocol
        || is_benchmark
        || is_reserved)
}

/// 判断单枚 IPv6 地址是否严格属于可路由全局单播地址（拦截环回、ULA、链路本地、6to4、Teredo/ORCHID、文档段与 IPv4 映射）。
fn is_public_unicast_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let is_ipv4_mapped = segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff;
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_ietf_protocol_2001 = segs[0] == 0x2001 && segs[1] < 0x0200;
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_rfc9637_doc = segs[0] == 0x3fff && segs[1] < 0x1000;
    let is_6to4 = segs[0] == 0x2002;
    let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b;
    let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    let is_global_unicast_prefix = (segs[0] & 0xe000) == 0x2000;
    is_global_unicast_prefix
        && !(ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || is_ipv4_mapped
            || is_ula
            || is_link_local
            || is_ietf_protocol_2001
            || is_documentation
            || is_rfc9637_doc
            || is_6to4
            || is_nat64
            || is_discard)
}

/// 脱敏文本中出现的 IMAP `LOGIN <user> <password>` 命令中的密码明文。
fn scrub_imap_login_commands(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("login ") {
        let start = cursor + rel;
        let boundary_ok = start == 0 || bytes[start - 1].is_ascii_whitespace();
        if !boundary_ok {
            result.push_str(&input[cursor..start + 6]);
            cursor = start + 6;
            continue;
        }
        let user_start = skip_ascii_spaces(bytes, start + 6);
        let user_end = consume_imap_atom_or_quoted(bytes, user_start);
        let pass_start = skip_ascii_spaces(bytes, user_end);
        if pass_start >= bytes.len() || matches!(bytes[pass_start], b'\r' | b'\n') {
            result.push_str(&input[cursor..user_end]);
            cursor = user_end;
            continue;
        }
        let pass_end = consume_imap_atom_or_quoted(bytes, pass_start);
        result.push_str(&input[cursor..pass_start]);
        result.push_str(REDACTED_MARKER);
        cursor = pass_end;
    }
    result.push_str(&input[cursor..]);
    result
}

/// 脱敏文本中出现的 IMAP `AUTHENTICATE XOAUTH2 <base64>` 或 `AUTHENTICATE PLAIN <base64>` 凭据。
fn scrub_imap_authenticate_commands(input: &str) -> String {
    let mut current = input.to_string();
    for needle in ["authenticate xoauth2 ", "authenticate plain "] {
        current = scrub_after_case_insensitive_prefix(&current, needle);
    }
    current
}

/// 脱敏文本中不区分大小写的 `Bearer <token>` 认证头凭据。
fn scrub_bearer_headers(input: &str) -> String {
    scrub_after_case_insensitive_prefix(input, "bearer ")
}

/// 查找指定前缀（不区分大小写）并将紧随其后的单个凭据令牌替换为脱敏标记。
fn scrub_after_case_insensitive_prefix(input: &str, needle_lower: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle_lower) {
        let start = cursor + rel;
        let token_start = skip_ascii_spaces(bytes, start + needle_lower.len());
        let token_end = find_secret_token_end(bytes, token_start);
        result.push_str(&input[cursor..token_start]);
        result.push_str(REDACTED_MARKER);
        cursor = token_end;
    }
    result.push_str(&input[cursor..]);
    result
}

/// 脱敏 JSON 字符串中的邮箱密码与 OAuth 令牌字段值。
fn scrub_mail_json_keys(input: &str) -> String {
    let mut current = input.to_string();
    for key in SENSITIVE_MAIL_JSON_KEYS {
        current = scrub_single_json_secret(&current, key);
    }
    current
}

/// 将文本中单个 JSON 敏感键的字符串值替换为脱敏标记。
fn scrub_single_json_secret(input: &str, key: &str) -> String {
    let pattern = format!("\"{}\"", key.to_ascii_lowercase());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(&pattern) {
        let key_end = cursor + rel + pattern.len();
        let mut idx = skip_ascii_spaces(bytes, key_end);
        if idx >= bytes.len() || bytes[idx] != b':' {
            result.push_str(&input[cursor..key_end]);
            cursor = key_end;
            continue;
        }
        idx = skip_ascii_spaces(bytes, idx + 1);
        if idx >= bytes.len() || bytes[idx] != b'"' {
            result.push_str(&input[cursor..idx]);
            cursor = idx;
            continue;
        }
        result.push_str(&input[cursor..=idx]);
        result.push_str(REDACTED_MARKER);
        cursor = find_json_closing_quote(bytes, idx + 1);
    }
    result.push_str(&input[cursor..]);
    result
}

/// 脱敏 `key=value` 形式中的邮箱密码、授权码与 OAuth 令牌明文。
fn scrub_mail_kv_pairs(input: &str) -> String {
    let mut current = input.to_string();
    for key in SENSITIVE_MAIL_KV_KEYS {
        let needle = format!("{key}=");
        let lower = current.to_ascii_lowercase();
        let bytes = current.as_bytes();
        let mut result = String::with_capacity(current.len());
        let mut cursor = 0;
        while let Some(rel) = lower[cursor..].find(&needle) {
            let start = cursor + rel;
            let boundary_ok = start == 0
                || matches!(
                    bytes[start - 1],
                    b'?' | b'&' | b';' | b'#' | b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\''
                );
            let val_start = start + needle.len();
            if !boundary_ok {
                result.push_str(&current[cursor..val_start]);
                cursor = val_start;
                continue;
            }
            result.push_str(&current[cursor..val_start]);
            result.push_str(REDACTED_MARKER);
            cursor = find_secret_token_end(bytes, val_start);
        }
        result.push_str(&current[cursor..]);
        current = result;
    }
    current
}

/// 脱敏裸露的 Google OAuth 令牌特征前缀（`ya29.`、`1//0`）。
fn scrub_oauth_token_prefixes(input: &str) -> String {
    let mut current = input.to_string();
    for prefix in ["ya29.", "1//0"] {
        let bytes = current.as_bytes();
        let mut result = String::with_capacity(current.len());
        let mut cursor = 0;
        while let Some(rel) = current[cursor..].find(prefix) {
            let start = cursor + rel;
            let end = find_secret_token_end(bytes, start);
            if end - start <= prefix.len() + 3 {
                result.push_str(&current[cursor..end]);
                cursor = end;
                continue;
            }
            result.push_str(&current[cursor..start]);
            result.push_str(REDACTED_MARKER);
            cursor = end;
        }
        result.push_str(&current[cursor..]);
        current = result;
    }
    current
}

/// 跳过从给定偏移开始的连续 ASCII 空格与水平制表符。
fn skip_ascii_spaces(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    idx
}

/// 扫描 IMAP 命令行中的单个带引号字符串或非空白原子标记并返回其结束偏移。
fn consume_imap_atom_or_quoted(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return start;
    }
    if bytes[start] == b'"' {
        let end_quote = find_json_closing_quote(bytes, start + 1);
        return (end_quote + 1).min(bytes.len());
    }
    find_secret_token_end(bytes, start)
}

/// 定位双引号字符串的结束引号索引并跳过反斜杠转义字符。
fn find_json_closing_quote(bytes: &[u8], mut idx: usize) -> usize {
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

/// 查找日志或命令行中敏感令牌值的结束位置。
fn find_secret_token_end(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() {
        let b = bytes[idx];
        if b <= 0x20
            || matches!(
                b,
                b'"' | b'\'' | b'&' | b',' | b';' | b'}' | b']' | b')' | b'>'
            )
        {
            break;
        }
        idx += 1;
    }
    idx
}
