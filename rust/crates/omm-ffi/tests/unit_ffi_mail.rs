//! 验证 FFI 句柄的邮箱预设、IMAPS 安全校验、零正文头部解析、RFC 8058 防 SSRF 校验与本地分类往返契约。

use std::error::Error;

use omm_ffi::{
    FfiMailCategory, FfiMailProviderPresetKind, FfiMailScanConfig, FfiMailServerConfig,
    OhMyMacCoreHandle,
};

type TestResult = Result<(), Box<dyn Error>>;

const FIXED_FFI_MAIL_NOW: i64 = 1_766_550_000; // FFI 邮箱测试固定基准时间戳
const SAMPLE_RAW_FETCH_JSON: &str = r#"[
    {
        "uid": 101,
        "mailbox": "INBOX",
        "flags": ["\\Seen"],
        "size_bytes": 9500000,
        "raw_headers": "From: \"Studio\" <files@studio.example.com>\r\nSubject: Final cut export\r\nDate: Mon, 01 Dec 2025 08:00:00 +0000\r\nMessage-ID: <m101@studio.example.com>\r\n",
        "bodystructure": "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 512 10)(\"APPLICATION\" \"ZIP\" (\"NAME\" \"Export.zip\") NIL NIL \"BASE64\" 12000000 NIL (\"ATTACHMENT\" (\"FILENAME\" \"Export.zip\"))) \"MIXED\")"
    },
    {
        "uid": 102,
        "mailbox": "INBOX",
        "flags": [],
        "size_bytes": 180000,
        "raw_headers": "From: \"MegaDeals\" <promo@deals.example.com>\r\nSubject: =?UTF-8?B?6ZmQ5pe25L+D6ZSA?=\r\nDate: Mon, 01 Sep 2025 08:00:00 +0000\r\nMessage-ID: <m102@deals.example.com>\r\nList-Unsubscribe: <https://unsub.deals.example.com/u/102>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    }
]"#; // FFI 邮箱测试使用的原始 IMAP FETCH JSON 样本

/// 验证 FFI 邮箱预设查询、服务器配置防明文校验、退订防 SSRF URL/IP 校验与脱敏接口。
#[test]
fn unit_ffi_mail_presets_validation_and_redaction() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let presets = handle.list_mail_provider_presets();
    assert_eq!(presets.len(), 7);
    assert!(presets.iter().all(|p| p.tls_required && p.imap_port == 993));

    let validated = handle.validate_mail_server_config(FfiMailServerConfig {
        preset: FfiMailProviderPresetKind::ICloud,
        email: "user@icloud.com".to_string(),
        imap_host: String::new(),
        imap_port: 993,
        tls_required: true,
        archive_mailbox: String::new(),
        trash_mailbox: String::new(),
    })?;
    assert_eq!(validated.imap_host, "imap.mail.me.com");

    assert!(
        handle
            .validate_mail_server_config(FfiMailServerConfig {
                preset: FfiMailProviderPresetKind::CustomImap,
                email: "user@example.com".to_string(),
                imap_host: "imap.example.com".to_string(),
                imap_port: 143,
                tls_required: true,
                archive_mailbox: "Archive".to_string(),
                trash_mailbox: "Trash".to_string(),
            })
            .is_err()
    );

    assert!(
        handle
            .validate_mail_unsubscribe_url("https://unsub.example.com/optout".to_string())
            .is_ok()
    );
    assert!(
        handle
            .validate_mail_unsubscribe_url("https://169.254.169.254/latest".to_string())
            .is_err()
    );
    assert!(
        handle
            .validate_mail_unsubscribe_resolved_ips(vec!["93.184.216.34".to_string()])
            .is_ok()
    );
    assert!(
        handle
            .validate_mail_unsubscribe_resolved_ips(vec!["127.0.0.1".to_string()])
            .is_err()
    );

    let uid_set = handle.validate_imap_uids(vec![5, 2, 3, 4])?;
    assert_eq!(uid_set, "2:5");
    let quoted = handle.build_imap_quoted_string("safe\"pw\\1".to_string())?;
    assert_eq!(quoted, "\"safe\\\"pw\\\\1\"");
    assert!(
        handle
            .build_imap_quoted_string("evil\r\nA2 LOGOUT".to_string())
            .is_err()
    );
    let fetch_cmd = handle.build_imap_header_fetch_command("T1".to_string(), uid_set.clone())?;
    assert!(fetch_cmd.contains("BODY.PEEK[HEADER.FIELDS"));
    assert!(fetch_cmd.contains("X-AUTO-RESPONSE-SUPPRESS"));
    assert!(!fetch_cmd.contains("BODY[TEXT]"));
    let move_cmd = handle.build_imap_move_command(
        "T2".to_string(),
        uid_set,
        "Deleted Messages".to_string(),
    )?;
    assert_eq!(move_cmd, "T2 UID MOVE 2:5 \"Deleted Messages\"");

    let scrubbed = handle.redact_mail_secrets(
        "A1 LOGIN \"u@x.com\" \"secret-app-pw\"".to_string(),
        vec!["secret-app-pw".to_string()],
    );
    assert!(!scrubbed.contains("secret-app-pw"));
    Ok(())
}

/// 验证 FFI 句柄完整打通原始 IMAP FETCH JSON 零正文解析与异步本地五大分类聚合。
#[tokio::test]
async fn unit_ffi_mail_parse_and_analyze_roundtrip() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let envelopes = handle.parse_mail_headers_json(SAMPLE_RAW_FETCH_JSON.to_string())?;
    assert_eq!(envelopes.len(), 2);
    assert_eq!(envelopes[1].subject, "限时促销");

    let report = handle
        .analyze_mail_envelopes(
            "acct_ffi".to_string(),
            "ffi@icloud.com".to_string(),
            FfiMailProviderPresetKind::ICloud,
            envelopes,
            FfiMailScanConfig {
                promotion_min_age_days: 30,
                forgotten_min_age_days: 90,
                large_attachment_min_bytes: 5_000_000,
                max_messages: 2_000,
                now_epoch_secs: FIXED_FFI_MAIL_NOW,
            },
        )
        .await?;
    assert_eq!(report.total_scanned_messages, 2);
    assert_eq!(report.sender_groups.len(), 2);
    assert_eq!(
        report.sender_groups[0].primary_category,
        FfiMailCategory::LargeAttachments
    );
    assert_eq!(report.unsubscribable_sender_count, 1);
    Ok(())
}
