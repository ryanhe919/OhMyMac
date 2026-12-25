//! 定义通用 IMAPS 993 邮箱服务商预设表、自定义服务器防 SSRF/防明文校验与防 CRLF 注入的 IMAP 指令构造器。

use omm_domain::{
    DomainError, MailAuthKind, MailProviderPresetKind, MailServerConfig, MailServerPreset,
};

use crate::unsubscribe::validate_public_hostname;

const STANDARD_IMAPS_PORT: u16 = 993; // 标准 IMAPS over TLS 端口号
const MAX_EMAIL_LEN: usize = 254; // RFC 5321 允许的最大邮箱地址长度
const MAX_MAILBOX_NAME_LEN: usize = 256; // IMAP 文件夹名称最大允许字节长度
const MAX_IMAP_TAG_LEN: usize = 32; // IMAP 指令标签最大允许长度
const MAX_UID_BATCH_COUNT: usize = 5_000; // 单条 IMAP UID 序列集合允许的最大消息数量
const FORBIDDEN_PLAINTEXT_PORTS: &[u16] = &[25, 80, 110, 143]; // 明确禁止用于邮箱连接的非加密明文协议端口

/// 返回全部受支持通用 IMAPS 993 及可选 Gmail BYO OAuth 邮箱预设列表。
pub fn list_mail_provider_presets() -> Vec<MailServerPreset> {
    MailProviderPresetKind::all()
        .into_iter()
        .map(mail_provider_preset)
        .collect()
}

/// 返回单个邮箱服务商预设的 TLS IMAPS 连接参数与默认归档/废纸篓文件夹定义。
pub fn mail_provider_preset(kind: MailProviderPresetKind) -> MailServerPreset {
    match kind {
        MailProviderPresetKind::ICloud => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: "imap.mail.me.com".to_string(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::ImapPassword,
            default_archive_mailbox: "Archive".to_string(),
            default_trash_mailbox: "Deleted Messages".to_string(),
            app_password_help_hint: "Generate an App-Specific Password at account.apple.com"
                .to_string(),
        },
        MailProviderPresetKind::Outlook => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: "outlook.office365.com".to_string(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::ImapPassword,
            default_archive_mailbox: "Archive".to_string(),
            default_trash_mailbox: "Deleted".to_string(),
            app_password_help_hint: "Enable IMAP in Outlook settings and use an App Password"
                .to_string(),
        },
        MailProviderPresetKind::QQMail => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: "imap.qq.com".to_string(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::ImapPassword,
            default_archive_mailbox: "Archive".to_string(),
            default_trash_mailbox: "Deleted Messages".to_string(),
            app_password_help_hint:
                "Enable POP3/IMAP in QQ Mail Settings -> Account and copy the 16-char Authorization Code"
                    .to_string(),
        },
        MailProviderPresetKind::NetEase163 => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: "imap.163.com".to_string(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::ImapPassword,
            default_archive_mailbox: "Archive".to_string(),
            default_trash_mailbox: "Trash".to_string(),
            app_password_help_hint:
                "Enable IMAP/SMTP in 163 Mail Settings and generate a client Authorization Password"
                    .to_string(),
        },
        MailProviderPresetKind::GmailAppPassword => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: "imap.gmail.com".to_string(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::ImapPassword,
            default_archive_mailbox: "[Gmail]/All Mail".to_string(),
            default_trash_mailbox: "[Gmail]/Trash".to_string(),
            app_password_help_hint:
                "Enable 2-Step Verification and create a 16-char Google App Password (no CASA review needed)"
                    .to_string(),
        },
        MailProviderPresetKind::GmailOAuthByo => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: "imap.gmail.com".to_string(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::GmailXOAuth2Byo,
            default_archive_mailbox: "[Gmail]/All Mail".to_string(),
            default_trash_mailbox: "[Gmail]/Trash".to_string(),
            app_password_help_hint:
                "Optional: sign in with your own Google Desktop OAuth 2.0 PKCE Client ID (XOAUTH2)"
                    .to_string(),
        },
        MailProviderPresetKind::CustomImap => MailServerPreset {
            preset: kind,
            display_name: kind.display_name().to_string(),
            imap_host: String::new(),
            imap_port: STANDARD_IMAPS_PORT,
            tls_required: true,
            auth_kind: MailAuthKind::ImapPassword,
            default_archive_mailbox: "Archive".to_string(),
            default_trash_mailbox: "Trash".to_string(),
            app_password_help_hint:
                "Enter your mail server FQDN and TLS port (default 993; plaintext IMAP 143 is blocked)"
                    .to_string(),
        },
    }
}

/// 严格校验邮箱连接配置：强制 TLS、拒绝明文端口与内网/IP 主机、规范邮箱地址与文件夹名称。
pub fn validate_mail_server_config(
    config: &MailServerConfig,
) -> Result<MailServerConfig, DomainError> {
    if !config.tls_required {
        return Err(DomainError::InvalidArgument(
            "plaintext IMAP is forbidden; TLS (IMAPS) must be enabled".to_string(),
        ));
    }
    if config.imap_port == 0 || FORBIDDEN_PLAINTEXT_PORTS.contains(&config.imap_port) {
        return Err(DomainError::InvalidArgument(format!(
            "port {} is forbidden for TLS IMAPS connections",
            config.imap_port
        )));
    }
    let email = validate_email_address(&config.email)?;
    let preset = mail_provider_preset(config.preset);
    let host_raw = if config.imap_host.trim().is_empty() && !preset.imap_host.is_empty() {
        preset.imap_host.as_str()
    } else {
        config.imap_host.trim()
    };
    let imap_host = validate_public_hostname(host_raw)?;
    if config.preset != MailProviderPresetKind::CustomImap {
        if imap_host != preset.imap_host {
            return Err(DomainError::InvalidArgument(format!(
                "preset {} requires official IMAPS host '{}'",
                config.preset.display_name(),
                preset.imap_host
            )));
        }
        if config.imap_port != STANDARD_IMAPS_PORT {
            return Err(DomainError::InvalidArgument(format!(
                "preset {} requires standard TLS port 993",
                config.preset.display_name()
            )));
        }
    }
    let archive_raw = if config.archive_mailbox.trim().is_empty() {
        preset.default_archive_mailbox.as_str()
    } else {
        config.archive_mailbox.as_str()
    };
    let trash_raw = if config.trash_mailbox.trim().is_empty() {
        preset.default_trash_mailbox.as_str()
    } else {
        config.trash_mailbox.as_str()
    };
    let archive_mailbox = validate_imap_mailbox_name(archive_raw)?;
    let trash_mailbox = validate_imap_mailbox_name(trash_raw)?;
    Ok(MailServerConfig {
        preset: config.preset,
        email,
        imap_host,
        imap_port: config.imap_port,
        tls_required: true,
        archive_mailbox,
        trash_mailbox,
    })
}

/// 校验 IMAP 文件夹名称不含 CRLF、空字节、控制字符或引号逃逸字符以阻断命令注入。
pub fn validate_imap_mailbox_name(raw_name: &str) -> Result<String, DomainError> {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MAILBOX_NAME_LEN {
        return Err(DomainError::InvalidArgument(
            "IMAP mailbox name is empty or exceeds maximum length".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\r' | '\n' | '\0' | '"' | '\\'))
    {
        return Err(DomainError::InvalidArgument(
            "IMAP mailbox name contains forbidden control or quote characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// 校验非空正整数 UID 集合、去重排序并压缩构造防注入的标准 IMAP UID 序列范围字符串。
pub fn validate_imap_uids(uids: &[u32]) -> Result<String, DomainError> {
    if uids.is_empty() || uids.len() > MAX_UID_BATCH_COUNT {
        return Err(DomainError::InvalidArgument(format!(
            "IMAP UID batch must contain between 1 and {MAX_UID_BATCH_COUNT} items"
        )));
    }
    if uids.contains(&0) {
        return Err(DomainError::InvalidArgument(
            "IMAP UID 0 is invalid per RFC 3501".to_string(),
        ));
    }
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut range_start = sorted[0];
    let mut range_end = sorted[0];
    for &uid in sorted.iter().skip(1) {
        if uid == range_end.saturating_add(1) {
            range_end = uid;
        } else {
            push_uid_range(&mut parts, range_start, range_end);
            range_start = uid;
            range_end = uid;
        }
    }
    push_uid_range(&mut parts, range_start, range_end);
    Ok(parts.join(","))
}

/// 将纯 ASCII 且不含控制字符与换行的字符串安全编码为 RFC 3501 引号字符串（阻断 CRLF 注入）。
pub fn build_imap_quoted_string(value: &str) -> Result<String, DomainError> {
    if !value.is_ascii()
        || value
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'\r' | b'\n' | b'\0'))
    {
        return Err(DomainError::InvalidArgument(
            "IMAP quoted argument must be printable ASCII without CRLF or control characters"
                .to_string(),
        ));
    }
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    Ok(escaped)
}

/// 构造仅拉取邮件头、FLAGS、尺寸与附件元数据的零正文 `BODY.PEEK` IMAP 指令（绝不请求正文）。
pub fn build_imap_header_fetch_command(tag: &str, uid_set: &str) -> Result<String, DomainError> {
    let valid_tag = validate_imap_tag(tag)?;
    let valid_uids = validate_uid_set_syntax(uid_set)?;
    Ok(format!(
        "{valid_tag} UID FETCH {valid_uids} (UID FLAGS RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE X-AUTO-RESPONSE-SUPPRESS)])"
    ))
}

/// 构造防注入的可逆 `UID MOVE` 归档或移入废纸篓指令（严禁生成永久 EXPUNGE 指令）。
pub fn build_imap_move_command(
    tag: &str,
    uid_set: &str,
    target_mailbox: &str,
) -> Result<String, DomainError> {
    let valid_tag = validate_imap_tag(tag)?;
    let valid_uids = validate_uid_set_syntax(uid_set)?;
    let valid_mailbox = validate_imap_mailbox_name(target_mailbox)?;
    let quoted_mailbox = build_imap_quoted_string(&valid_mailbox)?;
    Ok(format!(
        "{valid_tag} UID MOVE {valid_uids} {quoted_mailbox}"
    ))
}

/// 校验邮箱登录地址满足基本 RFC 5321 结构且不含空白、换行或 IMAP 控制字符。
fn validate_email_address(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_LEN || !trimmed.is_ascii() {
        return Err(DomainError::InvalidArgument(
            "email address is empty, non-ASCII, or exceeds 254 characters".to_string(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\\' | b'<' | b'>'))
    {
        return Err(DomainError::InvalidArgument(
            "email address contains forbidden whitespace or control characters".to_string(),
        ));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(DomainError::InvalidArgument(
            "email address must contain '@' separator".to_string(),
        ));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(DomainError::InvalidArgument(
            "email address has malformed local or domain part".to_string(),
        ));
    }
    let normalized_domain = validate_public_hostname(domain)?;
    Ok(format!("{local}@{normalized_domain}"))
}

/// 校验 IMAP 指令标签仅由安全 ASCII 字母数字构成。
fn validate_imap_tag(tag: &str) -> Result<&str, DomainError> {
    if tag.is_empty()
        || tag.len() > MAX_IMAP_TAG_LEN
        || !tag.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(DomainError::InvalidArgument(
            "IMAP command tag must be 1..32 ASCII alphanumeric characters".to_string(),
        ));
    }
    Ok(tag)
}

/// 严格校验每个逗号分段为合法正整数 UID 或 `start:end` 区间，拒绝连续分隔符与超限序列。
fn validate_uid_set_syntax(uid_set: &str) -> Result<&str, DomainError> {
    if uid_set.is_empty() || uid_set.len() > 65_536 {
        return Err(DomainError::InvalidArgument(
            "IMAP UID sequence set is empty or exceeds length limit".to_string(),
        ));
    }
    let mut segment_count = 0_usize;
    for segment in uid_set.split(',') {
        segment_count += 1;
        if segment.is_empty() || segment_count > MAX_UID_BATCH_COUNT {
            return Err(DomainError::InvalidArgument(
                "IMAP UID sequence set contains empty segment or exceeds batch cap".to_string(),
            ));
        }
        if let Some((start_raw, end_raw)) = segment.split_once(':') {
            let start = parse_positive_uid_token(start_raw)?;
            let end = parse_positive_uid_token(end_raw)?;
            if start > end {
                return Err(DomainError::InvalidArgument(
                    "IMAP UID range start must not exceed end".to_string(),
                ));
            }
        } else {
            let _ = parse_positive_uid_token(segment)?;
        }
    }
    Ok(uid_set)
}

/// 解析单个非零纯十进制正整数 IMAP UID 标记（拒绝前导零、符号与非数字字符）。
fn parse_positive_uid_token(token: &str) -> Result<u32, DomainError> {
    if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::InvalidArgument(
            "IMAP UID token must be a positive canonical integer".to_string(),
        ));
    }
    let uid = token.parse::<u32>().map_err(|_| {
        DomainError::InvalidArgument("IMAP UID token overflows u32 range".to_string())
    })?;
    if uid == 0 {
        return Err(DomainError::InvalidArgument(
            "IMAP UID 0 is invalid per RFC 3501".to_string(),
        ));
    }
    Ok(uid)
}

/// 将单个起止 UID 区间追加至压缩序列片段列表。
fn push_uid_range(parts: &mut Vec<String>, start: u32, end: u32) {
    if start == end {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}:{end}"));
    }
}
