//! 补充验证 omm-mail 的 IMAP 头部与附件解析、日期解码、退订防 SSRF、凭据脱敏、预设校验与分类边界。

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use omm_domain::{
    MailCategory, MailHeaderEnvelope, MailProviderPresetKind, MailScanConfig, MailServerConfig,
};
use omm_mail::{
    ImapFetchInput, analyze_mail_envelopes, build_imap_header_fetch_command,
    build_imap_move_command, build_imap_quoted_string, decode_rfc2047_header_value,
    is_public_unicast_ip, list_mail_provider_presets, parse_bodystructure_attachments,
    parse_imap_fetch_block, parse_mail_headers_json, parse_rfc2822_date_epoch,
    parse_unsubscribe_target, redact_mail_secrets, validate_imap_mailbox_name, validate_imap_uids,
    validate_mail_server_config, validate_unsubscribe_https_url, validate_unsubscribe_resolved_ips,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 JSON 邮件头批量解析的包装对象、删除标志过滤、错误输入与 BODYSTRUCTURE 边界。
#[test]
fn unit_imap_parser_json_headers_and_bodystructure_edges() -> TestResult {
    assert!(parse_mail_headers_json("{invalid").is_err());
    assert!(parse_mail_headers_json("123").is_err());
    assert!(parse_mail_headers_json(r#"{"other":[]}"#).is_err());
    assert!(parse_mail_headers_json(r#"[{"raw_headers": 123}]"#).is_err());
    assert!(parse_mail_headers_json(r#"[{"uid": "bad"}]"#).is_err());

    let batch_json = r#"{
        "messages": [
            {"uid": 1, "mailbox": "INBOX", "flags": ["\\Deleted"], "raw_headers": "From: a@example.com\r\n"},
            {"uid": 2, "mailbox": "INBOX", "flags_raw": "(\\Seen \\Deleted)", "raw_headers": "From: b@example.com\r\n"},
            {
                "uid": 3,
                "mailbox": "[Gmail]/Trash",
                "message_id": "<m3@example.com>",
                "sender_email": "  USER@Example.COM ",
                "sender_name": "=?UTF-8?Q?Alice_Smith?=",
                "subject": "=?UTF-8?Q?Hello=20World?=",
                "received_epoch_secs": 1700000000,
                "size_bytes": 500,
                "is_seen": true,
                "is_draft": false,
                "is_in_trash": false,
                "is_flagged": false,
                "has_attachments": false,
                "attachments": [{"filename": "a.pdf", "mime_type": "application/pdf", "size_bytes": 100}]
            },
            {
                "uid": 4,
                "mailbox": "草稿箱",
                "message_id": "<m4@example.com>",
                "sender_email": "draft@example.com",
                "sender_name": "Draft",
                "subject": "WIP",
                "received_epoch_secs": 1700000000,
                "size_bytes": 100,
                "is_seen": true,
                "is_draft": false,
                "is_in_trash": false,
                "is_flagged": false,
                "has_attachments": false,
                "attachments": []
            }
        ]
    }"#;
    let parsed = parse_mail_headers_json(batch_json)?;
    assert_eq!(parsed.len(), 2);
    assert!(parsed[0].has_attachments);
    assert!(parsed[0].is_in_trash);
    assert_eq!(parsed[0].sender_email, "user@example.com");
    assert!(parsed[1].is_draft);

    let fetched = parse_imap_fetch_block(&ImapFetchInput {
        uid: 9,
        mailbox: "   ".to_string(),
        flags: vec!["\\Flagged".to_string(), "\\Recent".to_string()],
        flags_raw: Some("(\\Seen \\Draft)".to_string()),
        size_bytes: 2048,
        raw_headers: "From: <bare@example.com>\r\nSubject: First\r\n\tContinued\r\nList-Unsubscribe: <https://a.example.com/u1>\r\nList-Unsubscribe: <https://b.example.com/u2>\r\n\r\nBODY_MUST_BE_STRIPPED\n\nMORE".to_string(),
        bodystructure: Some(
            r#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 120 5)("APPLICATION" "PDF" NIL NIL NIL "7BIT" 1000 NIL ("ATTACHMENT" NIL))("IMAGE" "PNG" ("NAME" "pic\"1.png") NIL NIL "BASE64" 4000)("APPLICATION" "OCTET-STREAM" ("NAME" {10}
report.bin) NIL NIL "BASE64" 800) "MIXED")"#.to_string(),
        ),
    })?;
    assert_eq!(fetched.mailbox, "INBOX");
    assert_eq!(fetched.sender_name, "bare@example.com");
    assert_eq!(fetched.subject, "First Continued");
    assert!(fetched.is_seen && fetched.is_draft && fetched.is_flagged);
    assert_eq!(fetched.attachments.len(), 3);
    assert_eq!(fetched.attachments[0].filename, "attachment.pdf");
    assert_eq!(fetched.attachments[0].size_bytes, 1000);
    assert_eq!(fetched.attachments[1].filename, "pic\"1.png");
    assert_eq!(fetched.attachments[1].size_bytes, 3000);
    assert_eq!(fetched.attachments[2].filename, "report.bin");

    let bare_from = parse_imap_fetch_block(&ImapFetchInput {
        uid: 10,
        mailbox: "Archive".to_string(),
        flags: vec![],
        flags_raw: None,
        size_bytes: 10,
        raw_headers: "From: plain@example.com\n\nbody".to_string(),
        bodystructure: Some("   ".to_string()),
    })?;
    assert_eq!(bare_from.sender_email, "plain@example.com");
    assert!(bare_from.attachments.is_empty());

    assert!(parse_bodystructure_attachments(&"(".repeat(20)).is_err());
    assert!(parse_bodystructure_attachments(&format!("({})", "NIL ".repeat(2_100))).is_err());
    assert!(parse_bodystructure_attachments("({abc}\r\nx)").is_err());
    assert!(parse_bodystructure_attachments("({99999999}\r\nx)").is_err());
    assert!(parse_bodystructure_attachments("()")?.is_empty());
    Ok(())
}

/// 验证 RFC 2047 字符集与编码词解码、RFC 2822 日期注释、全月份与时区偏移边界。
#[test]
fn unit_imap_date_rfc2047_and_rfc2822_comprehensive_edges() {
    assert_eq!(
        decode_rfc2047_header_value("=?ISO-8859-1?B?6f//?=  =?latin1?Q?caf=e9_au=ZZ?="),
        "é\u{ff}\u{ff}café au=ZZ"
    );
    assert_eq!(
        decode_rfc2047_header_value(
            "=?UTF-8?B?aGVsbG8=?= plain =?UTF-8?X?bad?= =?UTF-8?B?a?= =?UTF-8?B?====?= =?UTF-8?B?AA=A?= =?UTF-8?B?AA==AA==?= =?UTF-8?B?A!AA?="
        ),
        "hello plain =?UTF-8?X?bad?= =?UTF-8?B?a?= =?UTF-8?B?====?= =?UTF-8?B?AA=A?= =?UTF-8?B?AA==AA==?= =?UTF-8?B?A!AA?="
    );
    assert_eq!(
        decode_rfc2047_header_value("=?UTF-8?B?SGVsbG8=?=   =?UTF-8?B?V29ybGQ=?="),
        "HelloWorld"
    );

    for month in [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ] {
        let sample = format!("15 {month} 2024 10:20:30 +0000 (UTC (comment))");
        assert!(parse_rfc2822_date_epoch(&sample).is_some(), "month {month}");
    }
    for tz in [
        "UTC", "GMT", "UT", "Z", "EST", "EDT", "CST", "CDT", "MST", "MDT", "PST", "PDT", "+0800",
        "-0530", "UNKNOWN",
    ] {
        let sample = format!("Mon, 05 Mar 24 08:15 {tz}");
        assert!(parse_rfc2822_date_epoch(&sample).is_some(), "tz {tz}");
    }
    assert!(parse_rfc2822_date_epoch("10 Jan 95 00:00:00 GMT").is_some());
    assert!(parse_rfc2822_date_epoch("01 Jan 0000 00:00:00 GMT").is_some());

    for invalid in [
        "too short",
        "10 Foo 2024 10:00:00 GMT",
        "00 Jan 2024 10:00:00 GMT",
        "32 Jan 2024 10:00:00 GMT",
        "10 Jan 2024 24:00:00 GMT",
        "10 Jan 2024 10:60:00 GMT",
        "10 Jan 2024 10:00:61 GMT",
    ] {
        assert_eq!(parse_rfc2822_date_epoch(invalid), None, "date {invalid}");
    }
    assert!(parse_rfc2822_date_epoch("10 Jan 2024 10:00:00 +2500").is_some());
}

/// 验证退订链接防 SSRF 校验、全网段 IP 判定、凭据脱敏与 IMAP 预设命令构造器边界。
#[test]
fn unit_unsubscribe_ssrf_redaction_and_presets_edges() -> TestResult {
    assert_eq!(parse_unsubscribe_target(Some("   "), None), None);
    assert_eq!(
        parse_unsubscribe_target(Some("<https://unclosed.example.com"), None),
        None
    );
    assert_eq!(parse_unsubscribe_target(Some("<>"), None), None);
    let target = parse_unsubscribe_target(
        Some("<mailto:u@example.com>, <https://unsub.example.com:443/optout>"),
        Some("List-Unsubscribe = One-Click; foo=bar"),
    )
    .ok_or("expected unsubscribe target")?;
    assert!(target.supports_rfc8058_one_click);
    assert_eq!(target.https_url, "https://unsub.example.com:443/optout");

    for bad_url in [
        "",
        "https://example.com?a=1",
        "https:///path",
        "https://user@example.com/path",
        "https://[::1]/path",
        "https://example.com:8443/path",
        "https://example.com./path",
        "https://.example.com/path",
        "https://a..b.com/path",
        "https://localhost/path",
        "https://printer.local/path",
        "https://intranet/path",
        "https://-bad.example.com/path",
        "https://bad_host.example.com/path",
        "https://foo.123/path",
        "https://0x7f.0.0.1/path",
        "https://example.com/path#frag",
        "https://example.com/测试",
        &format!("https://example.com/{}", "a".repeat(2050)),
    ] {
        assert!(
            validate_unsubscribe_https_url(bad_url).is_err(),
            "url {bad_url}"
        );
    }

    assert!(validate_unsubscribe_resolved_ips(&[]).is_err());
    assert!(validate_unsubscribe_resolved_ips(&["not-an-ip".to_string()]).is_err());
    assert!(
        validate_unsubscribe_resolved_ips(&[
            "1.1.1.1".to_string(),
            "2606:4700:4700::1111".to_string()
        ])
        .is_ok()
    );
    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fc00::1".parse()?),
        IpAddr::V6("fe80::1".parse()?),
        IpAddr::V6("2002::1".parse()?),
        IpAddr::V6("2001:db8::1".parse()?),
        IpAddr::V6("3fff::1".parse()?),
        IpAddr::V6("64:ff9b::1".parse()?),
        IpAddr::V6("100::1".parse()?),
        IpAddr::V6("::ffff:8.8.8.8".parse()?),
    ] {
        assert!(!is_public_unicast_ip(blocked_ip), "blocked {blocked_ip}");
    }
    Ok(())
}

/// 验证邮箱日志敏感凭据全量脱敏、服务商预设校验与防注入 IMAP 指令构造器边界。
#[test]
fn unit_mail_redaction_and_presets_edges() -> TestResult {
    let raw_log = concat!(
        "mylogin u p | LOGIN \"u\\\"1\" \"p\\\"2\" | LOGIN onlyuser\n",
        "AUTHENTICATE PLAIN c2VjcmV0 | Bearer btok123 | ",
        "{\"password\" \"nocolon\", \"secret\": 99, \"appPassword\": \"ap\\\"secret\"} ",
        "xtoken=keep ?token=drop ya29.ab ya29.longsecret999"
    );
    let scrubbed = redact_mail_secrets(raw_log, &[String::new(), "extra_key".to_string()]);
    assert!(scrubbed.contains("mylogin u p"));
    assert!(!scrubbed.contains("p\\\"2"));
    assert!(!scrubbed.contains("c2VjcmV0"));
    assert!(!scrubbed.contains("btok123"));
    assert!(!scrubbed.contains("ap\\\"secret"));
    assert!(scrubbed.contains("xtoken=keep"));
    assert!(!scrubbed.contains("?token=drop"));
    assert!(scrubbed.contains("ya29.ab"));
    assert!(!scrubbed.contains("ya29.longsecret999"));

    assert_eq!(list_mail_provider_presets().len(), 7);
    let cfg_ok = validate_mail_server_config(&MailServerConfig {
        preset: MailProviderPresetKind::ICloud,
        email: "user@icloud.com".to_string(),
        imap_host: String::new(),
        imap_port: 993,
        tls_required: true,
        archive_mailbox: String::new(),
        trash_mailbox: String::new(),
    })?;
    assert_eq!(cfg_ok.imap_host, "imap.mail.me.com");
    assert_eq!(cfg_ok.archive_mailbox, "Archive");

    let custom_ok = validate_mail_server_config(&MailServerConfig {
        preset: MailProviderPresetKind::CustomImap,
        email: "ops@corp.example.org".to_string(),
        imap_host: "mail.corp.example.org".to_string(),
        imap_port: 9993,
        tls_required: true,
        archive_mailbox: "MyArchive".to_string(),
        trash_mailbox: "MyTrash".to_string(),
    })?;
    assert_eq!(custom_ok.imap_port, 9993);

    for bad_cfg in [
        MailServerConfig {
            tls_required: false,
            ..cfg_ok.clone()
        },
        MailServerConfig {
            imap_port: 143,
            ..cfg_ok.clone()
        },
        MailServerConfig {
            imap_port: 9993,
            ..cfg_ok.clone()
        },
        MailServerConfig {
            imap_host: "evil.example.com".to_string(),
            ..cfg_ok.clone()
        },
        MailServerConfig {
            email: "no-at-sign".to_string(),
            ..cfg_ok.clone()
        },
        MailServerConfig {
            email: "a@b@c.com".to_string(),
            ..cfg_ok.clone()
        },
        MailServerConfig {
            email: "bad email@example.com".to_string(),
            ..cfg_ok.clone()
        },
        MailServerConfig {
            email: "".to_string(),
            ..cfg_ok.clone()
        },
    ] {
        assert!(validate_mail_server_config(&bad_cfg).is_err());
    }

    assert!(validate_imap_mailbox_name("").is_err());
    assert!(validate_imap_mailbox_name("Bad\r\nName").is_err());
    assert!(validate_imap_uids(&[]).is_err());
    assert!(validate_imap_uids(&[0, 1]).is_err());
    assert_eq!(validate_imap_uids(&[5, 1, 2, 3, 2, 10])?, "1:3,5,10");
    assert_eq!(build_imap_quoted_string("a\"b\\c")?, "\"a\\\"b\\\\c\"");
    assert!(build_imap_quoted_string("bad\nline").is_err());
    assert!(build_imap_header_fetch_command("A 1", "1:2").is_err());
    assert!(build_imap_header_fetch_command("A1", "").is_err());
    assert!(build_imap_header_fetch_command("A1", "1,,2").is_err());
    assert!(build_imap_header_fetch_command("A1", "5:2").is_err());
    assert!(build_imap_header_fetch_command("A1", "01").is_err());
    assert!(build_imap_header_fetch_command("A1", "99999999999").is_err());
    assert!(build_imap_move_command("A2", "1:3", "Archive")?.contains("UID MOVE 1:3 \"Archive\""));
    Ok(())
}

/// 验证邮件规则分类器对已入废纸篓、自动响应头、缺失发件人与默认当前时间的处理边界。
#[test]
fn unit_classifier_automated_headers_trash_and_fallback_sender() {
    let envelopes = vec![
        MailHeaderEnvelope {
            uid: 1,
            mailbox: "Trash".to_string(),
            message_id: "<1@x>".to_string(),
            sender_email: "  ".to_string(),
            sender_name: "  ".to_string(),
            subject: "Deleted".to_string(),
            received_epoch_secs: 1_700_000_000,
            size_bytes: 1_000,
            is_seen: true,
            is_draft: false,
            is_in_trash: true,
            is_flagged: false,
            has_attachments: false,
            attachments: vec![],
            list_unsubscribe_raw: None,
            list_unsubscribe_post_raw: None,
            auto_submitted: None,
            precedence: None,
            x_auto_response_suppress: None,
        },
        MailHeaderEnvelope {
            uid: 2,
            mailbox: "INBOX".to_string(),
            message_id: "<2@x>".to_string(),
            sender_email: "alerts@service.example.com".to_string(),
            sender_name: String::new(),
            subject: "Digest".to_string(),
            received_epoch_secs: 1_700_000_000,
            size_bytes: 2_000,
            is_seen: false,
            is_draft: false,
            is_in_trash: false,
            is_flagged: false,
            has_attachments: false,
            attachments: vec![],
            list_unsubscribe_raw: None,
            list_unsubscribe_post_raw: None,
            auto_submitted: None,
            precedence: Some("bulk".to_string()),
            x_auto_response_suppress: None,
        },
        MailHeaderEnvelope {
            uid: 3,
            mailbox: "INBOX".to_string(),
            message_id: "<3@x>".to_string(),
            sender_email: "bot@service.example.com".to_string(),
            sender_name: String::new(),
            subject: "Auto notice".to_string(),
            received_epoch_secs: 1_700_000_000,
            size_bytes: 2_000,
            is_seen: false,
            is_draft: false,
            is_in_trash: false,
            is_flagged: false,
            has_attachments: false,
            attachments: vec![],
            list_unsubscribe_raw: None,
            list_unsubscribe_post_raw: None,
            auto_submitted: None,
            precedence: None,
            x_auto_response_suppress: Some("All".to_string()),
        },
    ];
    let report = analyze_mail_envelopes(
        "acct-1",
        "me@example.com",
        MailProviderPresetKind::ICloud,
        envelopes,
        &MailScanConfig {
            now_epoch_secs: 0,
            ..MailScanConfig::default()
        },
    );
    let all_msgs: Vec<_> = report
        .sender_groups
        .iter()
        .flat_map(|g| g.messages.iter())
        .collect();
    assert_eq!(report.total_scanned_messages, 3);
    assert!(
        all_msgs
            .iter()
            .any(|m| m.category == MailCategory::DraftsAndTrash
                && m.reason.contains("Trash")
                && m.sender_email == "unknown@sender.invalid")
    );
    assert_eq!(
        all_msgs
            .iter()
            .filter(|m| m.category == MailCategory::AutomatedEmails)
            .count(),
        2
    );
}
