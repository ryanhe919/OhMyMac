//! 覆盖 omm-mail 预设表、RFC 2047 UTF-8 头部解码、IMAP BODYSTRUCTURE 附件解析、五大分类与发件人聚合单元测试。

use std::error::Error;

use omm_domain::{
    MailAttachmentMeta, MailAuthKind, MailCategory, MailHeaderEnvelope, MailProviderPresetKind,
    MailScanConfig, MailServerConfig,
};
use omm_mail::{
    ImapFetchInput, analyze_mail_envelopes, build_imap_header_fetch_command,
    build_imap_move_command, decode_rfc2047_header_value, list_mail_provider_presets,
    parse_bodystructure_attachments, parse_imap_fetch_block, parse_mail_headers_json,
    parse_rfc2822_date_epoch, parse_unsubscribe_target, validate_imap_uids,
    validate_mail_server_config,
};

type TestResult = Result<(), Box<dyn Error>>;

const FIXED_NOW_EPOCH: i64 = 1_766_550_000; // 单元测试统一基准 Unix 时间戳
const SECONDS_PER_DAY: i64 = 86_400; // 单日秒数常量

/// 验证全部 7 组官方 IMAPS 预设均强制启用 TLS 993 并返回规范归档与废纸篓文件夹。
#[test]
fn unit_mail_provider_presets_enforce_tls_993() -> TestResult {
    let presets = list_mail_provider_presets();
    assert_eq!(presets.len(), 7);
    assert!(presets.iter().all(|p| p.tls_required && p.imap_port == 993));
    let icloud = presets
        .iter()
        .find(|p| p.preset == MailProviderPresetKind::ICloud)
        .ok_or("missing iCloud preset")?;
    assert_eq!(icloud.imap_host, "imap.mail.me.com");
    assert_eq!(icloud.auth_kind, MailAuthKind::ImapPassword);

    let gmail_oauth = presets
        .iter()
        .find(|p| p.preset == MailProviderPresetKind::GmailOAuthByo)
        .ok_or("missing Gmail BYO OAuth preset")?;
    assert_eq!(gmail_oauth.imap_host, "imap.gmail.com");
    assert_eq!(gmail_oauth.auth_kind, MailAuthKind::GmailXOAuth2Byo);

    let validated = validate_mail_server_config(&MailServerConfig {
        preset: MailProviderPresetKind::QQMail,
        email: "  Alice@QQ.COM  ".to_string(),
        imap_host: String::new(),
        imap_port: 993,
        tls_required: true,
        archive_mailbox: String::new(),
        trash_mailbox: String::new(),
    })?;
    assert_eq!(validated.email, "Alice@qq.com");
    assert_eq!(validated.imap_host, "imap.qq.com");
    assert_eq!(validated.archive_mailbox, "Archive");
    Ok(())
}

/// 验证 RFC 2047 UTF-8 Base64 与 Q-encoding 中文主题解码及 RFC 2822 日期解析精度。
#[test]
fn unit_mail_rfc2047_and_rfc2822_parsing() -> TestResult {
    let b64_subject = "=?UTF-8?B?6ZmQ5pe25L+D6ZSA5aSn5L+D?=";
    assert_eq!(decode_rfc2047_header_value(b64_subject), "限时促销大促");

    let q_subject = "=?UTF-8?Q?Hello_World_=E4=B8=AD=E6=96=87?=";
    assert_eq!(decode_rfc2047_header_value(q_subject), "Hello World 中文");

    let epoch_utc =
        parse_rfc2822_date_epoch("Thu, 01 Jan 1970 00:00:00 +0000").ok_or("epoch parse failed")?;
    assert_eq!(epoch_utc, 0);

    let epoch_cn =
        parse_rfc2822_date_epoch("Thu, 01 Jan 1970 08:00:00 +0800").ok_or("cn tz parse failed")?;
    assert_eq!(epoch_cn, 0);

    let epoch_cst =
        parse_rfc2822_date_epoch("Thu, 01 Jan 1970 00:00:00 CST").ok_or("cst tz parse failed")?;
    assert_eq!(epoch_cst, 6 * 3_600);

    assert_eq!(
        decode_rfc2047_header_value("=?UTF-8?B?QQ==QQ==?="),
        "=?UTF-8?B?QQ==QQ==?="
    );
    assert_eq!(
        decode_rfc2047_header_value("=?UTF-8?B?====?="),
        "=?UTF-8?B?====?="
    );
    Ok(())
}

/// 验证 BODYSTRUCTURE 支持 UTF-8 引号与 IMAP 字面量文件名、`X-Auto-Response-Suppress` 及 `\Deleted` 过滤。
#[test]
fn unit_mail_utf8_bodystructure_auto_suppress_and_deleted_filter() -> TestResult {
    let utf8_name = "年度财务报表.pdf";
    let literal_bs = format!(
        "((\"APPLICATION\" \"PDF\" (\"NAME\" {{{}}}\r\n{}) NIL NIL \"BASE64\" 8000000 NIL (\"ATTACHMENT\" (\"FILENAME\" \"{}\"))) \"MIXED\")",
        utf8_name.len(),
        utf8_name,
        utf8_name
    );
    let attachments = parse_bodystructure_attachments(&literal_bs)?;
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0].filename, utf8_name);

    let raw_batch = r#"[
        {
            "uid": 91,
            "mailbox": "INBOX",
            "flags_raw": "(\\Seen \\Deleted)",
            "size_bytes": 50000,
            "raw_headers": "From: ghost@example.com\r\nSubject: Deleted phantom\r\nDate: Mon, 01 Sep 2025 00:00:00 +0000\r\n"
        },
        {
            "uid": 92,
            "mailbox": "INBOX",
            "flags_raw": "(\\Seen)",
            "size_bytes": 50000,
            "raw_headers": "From: hr@company.example.com\nSubject: Out of office\nX-Auto-Response-Suppress: OOF, AutoReply\n\nBody-Line: must-ignore\r\n\r\nLater: ignored"
        }
    ]"#;
    let parsed = parse_mail_headers_json(raw_batch)?;
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].uid, 92);
    assert_eq!(
        parsed[0].x_auto_response_suppress.as_deref(),
        Some("OOF, AutoReply")
    );
    let report = analyze_mail_envelopes(
        "acct_auto",
        "me@example.com",
        MailProviderPresetKind::Outlook,
        parsed,
        &MailScanConfig {
            now_epoch_secs: FIXED_NOW_EPOCH,
            ..MailScanConfig::default()
        },
    );
    assert_eq!(report.sender_groups.len(), 1);
    assert_eq!(
        report.sender_groups[0].primary_category,
        MailCategory::AutomatedEmails
    );
    Ok(())
}

/// 验证 IMAP BODYSTRUCTURE 附件元数据递归解析与零正文头部提取（忽略并截断任何正文）。
#[test]
fn unit_mail_imap_fetch_and_bodystructure_parsing() -> TestResult {
    let bodystructure = r#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 1200 32)("APPLICATION" "PDF" ("NAME" "=?UTF-8?B?MjAyNeW5tOW6p+WKqeaKpeWRii5wZGY=?=") NIL NIL "BASE64" 8000000 NIL ("ATTACHMENT" ("FILENAME" "Q4_Report.pdf")))("IMAGE" "PNG" ("NAME" "banner.png") NIL NIL "BASE64" 400000 NIL ("ATTACHMENT" ("FILENAME" "banner.png"))) "MIXED")"#;
    let attachments = parse_bodystructure_attachments(bodystructure)?;
    assert_eq!(attachments.len(), 2);
    assert_eq!(attachments[0].filename, "Q4_Report.pdf");
    assert_eq!(attachments[0].mime_type, "application/pdf");
    assert_eq!(attachments[0].size_bytes, 6_000_000);
    assert_eq!(attachments[1].filename, "banner.png");
    assert_eq!(attachments[1].mime_type, "image/png");

    let raw_headers_with_injected_body = concat!(
        "From: \"=?UTF-8?B?5L+D6ZSA5Lit5b+D?=\" <Deals@Shop.Example.com>\r\n",
        "Subject: =?UTF-8?B?6ZmQ5pe25L+D6ZSA5aSn5L+D?=\r\n",
        "Date: Mon, 01 Sep 2025 10:00:00 +0000\r\n",
        "Message-ID: <promo-001@shop.example.com>\r\n",
        "List-Unsubscribe: <mailto:unsub@shop.example.com>,\r\n",
        "  <https://unsub.shop.example.com/u/abc123>\r\n",
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        "\r\n",
        "SECRET BODY TEXT THAT MUST NEVER BE PARSED OR STORED"
    );
    let envelope = parse_imap_fetch_block(&ImapFetchInput {
        uid: 42,
        mailbox: "INBOX".to_string(),
        flags: vec!["\\Seen".to_string()],
        flags_raw: None,
        size_bytes: 7_200_000,
        raw_headers: raw_headers_with_injected_body.to_string(),
        bodystructure: Some(bodystructure.to_string()),
    })?;
    assert_eq!(envelope.sender_email, "deals@shop.example.com");
    assert_eq!(envelope.sender_name, "促销中心");
    assert_eq!(envelope.subject, "限时促销大促");
    assert!(envelope.is_seen);
    assert!(envelope.has_attachments);
    assert_eq!(envelope.attachments.len(), 2);

    let target = parse_unsubscribe_target(
        envelope.list_unsubscribe_raw.as_deref(),
        envelope.list_unsubscribe_post_raw.as_deref(),
    )
    .ok_or("expected valid RFC 8058 target")?;
    assert!(target.supports_rfc8058_one_click);
    assert_eq!(target.https_url, "https://unsub.shop.example.com/u/abc123");
    assert_eq!(
        target.one_click_post_body.as_deref(),
        Some("List-Unsubscribe=One-Click")
    );
    Ok(())
}

/// 验证五大优先级互斥分类、星标邮件安全保护与发件人聚合排序。
#[test]
fn unit_mail_classifier_priority_and_aggregation() {
    let report = analyze_mail_envelopes(
        "acct_1",
        "alice@icloud.com",
        MailProviderPresetKind::ICloud,
        build_six_sample_envelopes(),
        &MailScanConfig {
            promotion_min_age_days: 30,
            forgotten_min_age_days: 90,
            large_attachment_min_bytes: 5_000_000,
            max_messages: 2_000,
            now_epoch_secs: FIXED_NOW_EPOCH,
        },
    );
    assert_eq!(report.total_scanned_messages, 6);
    assert_eq!(report.sender_groups.len(), 5);
    assert_eq!(report.category_summaries.len(), 5);
    for cat in MailCategory::all() {
        let count = report
            .category_summaries
            .iter()
            .find(|s| s.category == cat)
            .map(|s| s.message_count)
            .unwrap_or(99);
        assert_eq!(count, 1);
    }
    assert_eq!(
        report.sender_groups[0].sender_email,
        "design@studio.example.com"
    );
    assert_eq!(
        report.sender_groups[0].primary_category,
        MailCategory::LargeAttachments
    );
    assert_eq!(report.unsubscribable_sender_count, 2);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("starred/flagged"))
    );
}

/// 验证 IMAP UID 序列压缩、零正文 FETCH 指令、可逆 MOVE 指令与 JSON 往返解析。
#[test]
fn unit_mail_imap_commands_and_json_roundtrip() -> TestResult {
    let uid_set = validate_imap_uids(&[9, 3, 4, 5, 1, 4])?;
    assert_eq!(uid_set, "1,3:5,9");
    let fetch_cmd = build_imap_header_fetch_command("A001", &uid_set)?;
    assert!(fetch_cmd.contains("BODY.PEEK[HEADER.FIELDS"));
    assert!(!fetch_cmd.contains("BODY[TEXT]"));
    let move_cmd = build_imap_move_command("A002", &uid_set, "[Gmail]/Trash")?;
    assert_eq!(move_cmd, "A002 UID MOVE 1,3:5,9 \"[Gmail]/Trash\"");

    let mut trashed = base_envelope(77, "Trash", "old@trash.example.com", "Trashed", 10, 1024);
    trashed.is_in_trash = true;
    let json_payload = serde_json::to_string(&vec![trashed])?;
    let roundtrip = parse_mail_headers_json(&json_payload)?;
    assert_eq!(roundtrip.len(), 1);
    assert!(roundtrip[0].is_in_trash);
    Ok(())
}

/// 构造覆盖全部五大清理分类与星标保护的 6 封样本邮件头夹具。
fn build_six_sample_envelopes() -> Vec<MailHeaderEnvelope> {
    let mut draft = base_envelope(
        1,
        "Drafts",
        "me@example.com",
        "Unfinished draft",
        10,
        200_000,
    );
    draft.is_draft = true;

    let mut large = base_envelope(
        2,
        "INBOX",
        "design@studio.example.com",
        "Final video deck",
        15,
        12_000_000,
    );
    large.has_attachments = true;
    large.attachments = vec![MailAttachmentMeta {
        filename: "deck.mov".to_string(),
        mime_type: "video/quicktime".to_string(),
        size_bytes: 11_500_000,
    }];
    large.list_unsubscribe_raw = Some("<https://unsub.studio.example.com/optout>".to_string());
    large.list_unsubscribe_post_raw = Some("List-Unsubscribe=One-Click".to_string());

    let mut promo = base_envelope(
        3,
        "INBOX",
        "newsletter@shop.example.com",
        "Flash Sale 50% off",
        45,
        300_000,
    );
    promo.is_seen = false;
    promo.list_unsubscribe_raw = Some("<https://unsub.shop.example.com/oneclick>".to_string());
    promo.list_unsubscribe_post_raw = Some("List-Unsubscribe=One-Click".to_string());

    let mut auto_msg = base_envelope(
        4,
        "INBOX",
        "no-reply@ci.example.com",
        "Build failed #992",
        5,
        90_000,
    );
    auto_msg.auto_submitted = Some("auto-generated".to_string());

    let mut forgotten = base_envelope(
        5,
        "INBOX",
        "colleague@company.example.com",
        "Old unread thread",
        140,
        150_000,
    );
    forgotten.is_seen = false;

    let mut starred = base_envelope(
        6,
        "INBOX",
        "newsletter@shop.example.com",
        "Starred important coupon",
        60,
        500_000,
    );
    starred.is_flagged = true;
    starred.list_unsubscribe_raw = Some("<https://unsub.shop.example.com/oneclick>".to_string());

    vec![draft, large, promo, auto_msg, forgotten, starred]
}

/// 构造基础零正文邮件头信封夹具供各分类分支按需定制字段。
fn base_envelope(
    uid: u32,
    mailbox: &str,
    sender_email: &str,
    subject: &str,
    age_days: i64,
    size_bytes: u64,
) -> MailHeaderEnvelope {
    MailHeaderEnvelope {
        uid,
        mailbox: mailbox.to_string(),
        message_id: format!("<msg-{uid}@example.com>"),
        sender_email: sender_email.to_string(),
        sender_name: sender_email.to_string(),
        subject: subject.to_string(),
        received_epoch_secs: FIXED_NOW_EPOCH - age_days * SECONDS_PER_DAY,
        size_bytes,
        is_seen: true,
        is_draft: false,
        is_in_trash: false,
        is_flagged: false,
        has_attachments: false,
        attachments: Vec::new(),
        list_unsubscribe_raw: None,
        list_unsubscribe_post_raw: None,
        auto_submitted: None,
        precedence: None,
        x_auto_response_suppress: None,
    }
}
