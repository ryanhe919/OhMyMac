//! 纯 Rust 邮箱智能清理核心：通用 IMAPS 预设校验、零正文头部与附件解析、本地规则分类及 RFC 8058 退订防 SSRF 校验。

mod classifier;
mod imap_date;
mod imap_parser;
mod presets;
mod unsubscribe;

pub const MAX_IMAP_PAYLOAD_BYTES: usize = 16 * 1024 * 1024; // 单次 IMAP 头部或 JSON 载荷最大允许字节上限（16 MiB）

pub use classifier::analyze_mail_envelopes;
pub use imap_date::{decode_rfc2047_header_value, parse_rfc2822_date_epoch};
pub use imap_parser::{
    ImapFetchInput, parse_bodystructure_attachments, parse_imap_fetch_block,
    parse_mail_headers_json,
};
pub use presets::{
    build_imap_header_fetch_command, build_imap_move_command, build_imap_quoted_string,
    list_mail_provider_presets, mail_provider_preset, validate_imap_mailbox_name,
    validate_imap_uids, validate_mail_server_config,
};
pub use unsubscribe::{
    is_public_unicast_ip, parse_unsubscribe_target, redact_mail_secrets,
    validate_unsubscribe_https_url, validate_unsubscribe_resolved_ips,
};
