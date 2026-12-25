//! 邮箱安全对抗测试：覆盖 RFC 8058 防 SSRF URL/IP 拦截、IMAP CRLF 注入防御、载荷上限与凭证全量脱敏。

use std::error::Error;
use std::net::IpAddr;
use std::str::FromStr;

use omm_domain::{MailProviderPresetKind, MailServerConfig};
use omm_mail::{
    MAX_IMAP_PAYLOAD_BYTES, build_imap_move_command, build_imap_quoted_string,
    is_public_unicast_ip, parse_bodystructure_attachments, parse_mail_headers_json,
    parse_unsubscribe_target, redact_mail_secrets, validate_imap_mailbox_name, validate_imap_uids,
    validate_mail_server_config, validate_unsubscribe_https_url, validate_unsubscribe_resolved_ips,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 RFC 8058 退订 URL 严格拒绝非 HTTPS、内网/环回/云元数据 IP、简写八进制 IP、userinfo、片段与非 443 端口。
#[test]
fn security_mail_rfc8058_ssrf_url_rejection() {
    let blocked_urls = [
        "http://unsub.example.com/optout",
        "mailto:unsub@example.com",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "https://127.0.0.1/unsub",
        "https://10.0.0.1/unsub",
        "https://172.16.0.1/unsub",
        "https://192.168.1.1/unsub",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/unsub",
        "https://[::1]/unsub",
        "https://[fe80::1]/unsub",
        "https://[::ffff:127.0.0.1]/unsub",
        "https://2130706433/unsub",
        "https://0177.0.0.1/unsub",
        "https://0x7f.0.0.1/unsub",
        "https://127.1/unsub",
        "https://localhost/unsub",
        "https://mail.local/unsub",
        "https://metadata.internal/unsub",
        "https://user:pass@unsub.example.com/optout",
        "https://unsub.example.com/optout#fragment",
        "https://unsub.example.com:8443/optout",
        "https://unsub.example.com./optout",
        "https://unsub.example.com\\evil/optout",
        "https://unsub.example.com/opt\r\nout",
    ];
    for url in blocked_urls {
        assert!(
            validate_unsubscribe_https_url(url).is_err(),
            "SSRF guard MUST reject: {url}"
        );
    }

    assert!(validate_unsubscribe_https_url("https://unsub.example.com/one-click?id=99").is_ok());
    assert!(validate_unsubscribe_https_url("https://unsub.example.com:443/one-click").is_ok());

    let malicious_header =
        "<mailto:unsub@example.com>, <http://127.0.0.1/pwn>, <https://169.254.169.254/meta>";
    assert!(
        parse_unsubscribe_target(Some(malicious_header), Some("List-Unsubscribe=One-Click"))
            .is_none()
    );
}

/// 验证 DNS 解析 IP 列表 Fail-Closed 拦截全部私有、环回、链路本地、CGNAT、ULA 与 IPv4 映射 IPv6 地址。
#[test]
fn security_mail_resolved_ip_ssrf_guard() -> TestResult {
    let blocked_ips = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.10",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:93.184.216.34",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2002:7f00:0001::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "2001:0010::1",
        "2001:0020::1",
        "2001:01ff::1",
        "3fff::1",
        "3fff:0fff::1",
    ];
    for raw in blocked_ips {
        let parsed = IpAddr::from_str(raw)?;
        assert!(
            !is_public_unicast_ip(parsed),
            "must reject non-public IP: {raw}"
        );
        assert!(validate_unsubscribe_resolved_ips(&[raw.to_string()]).is_err());
    }
    assert!(validate_unsubscribe_resolved_ips(&[]).is_err());
    assert!(
        validate_unsubscribe_resolved_ips(&["93.184.216.34".to_string(), "10.0.0.1".to_string()])
            .is_err()
    );
    assert!(
        validate_unsubscribe_resolved_ips(&[
            "93.184.216.34".to_string(),
            "2606:2800:220:1:248:1893:25c8:1946".to_string()
        ])
        .is_ok()
    );
    Ok(())
}

/// 验证自定义 IMAPS 主机防 SSRF/防明文端口校验与 IMAP CRLF/引号命令注入拦截。
#[test]
fn security_mail_server_config_and_imap_crlf_injection_rejection() {
    let plaintext_cfg = MailServerConfig {
        preset: MailProviderPresetKind::CustomImap,
        email: "user@example.com".to_string(),
        imap_host: "imap.example.com".to_string(),
        imap_port: 143,
        tls_required: true,
        archive_mailbox: "Archive".to_string(),
        trash_mailbox: "Trash".to_string(),
    };
    assert!(validate_mail_server_config(&plaintext_cfg).is_err());

    let no_tls_cfg = MailServerConfig {
        tls_required: false,
        imap_port: 993,
        ..plaintext_cfg.clone()
    };
    assert!(validate_mail_server_config(&no_tls_cfg).is_err());

    for evil_host in [
        "127.0.0.1",
        "192.168.1.5",
        "localhost",
        "imap.local",
        "imap.example.com\r\nA2 EXPUNGE",
        "[::1]",
    ] {
        let cfg = MailServerConfig {
            imap_host: evil_host.to_string(),
            imap_port: 993,
            ..plaintext_cfg.clone()
        };
        assert!(
            validate_mail_server_config(&cfg).is_err(),
            "must reject custom host: {evil_host}"
        );
    }

    for evil_mailbox in [
        "Trash\r\nA99 EXPUNGE",
        "Archive\nLOGOUT",
        "Trash\" EXPUNGE \"",
        "Bad\\Box",
        "Null\0Box",
    ] {
        assert!(validate_imap_mailbox_name(evil_mailbox).is_err());
        assert!(build_imap_move_command("A1", "1:3", evil_mailbox).is_err());
    }
    assert!(build_imap_quoted_string("pass\r\nA2 LOGOUT").is_err());
    assert!(build_imap_quoted_string("pass\x01soh").is_err());
    assert!(build_imap_quoted_string("密码非ASCII").is_err());
    for bad_uid_set in ["1::2", "1,,2", "01", "5:2", "0:5", "1:2:3"] {
        assert!(
            build_imap_move_command("A1", bad_uid_set, "Archive").is_err(),
            "must reject malformed UID set: {bad_uid_set}"
        );
    }
    assert!(validate_imap_uids(&[]).is_err());
    assert!(validate_imap_uids(&[0, 1]).is_err());
}

/// 验证 16 MiB 载荷硬上限、BODYSTRUCTURE 过深嵌套防护与全量邮箱密码/XOAUTH2 凭据脱敏。
#[test]
fn security_mail_payload_caps_and_credential_redaction() {
    let oversized = " ".repeat(MAX_IMAP_PAYLOAD_BYTES + 1);
    assert!(parse_mail_headers_json(&oversized).is_err());

    let deep_nested = format!("{}{}", "(".repeat(64), ")".repeat(64));
    assert!(parse_bodystructure_attachments(&deep_nested).is_err());

    let raw_log = concat!(
        "C: A001 LOGIN \"alice@icloud.com\" \"app-pw-secret-9988\"\r\n",
        "C: A002 AUTHENTICATE XOAUTH2 dXNlcj1hbGljZQFhdXRoPUJlYXJlciB5YTI5LnNlY3JldAEB\r\n",
        "Authorization: Bearer ya29.live_secret_token_xyz\r\n",
        "{\"appPassword\":\"qq-auth-code-7766\",\"refresh_token\":\"1//0g_secret_refresh\"}"
    );
    let redacted = redact_mail_secrets(
        raw_log,
        &[
            "app-pw-secret-9988".to_string(),
            "qq-auth-code-7766".to_string(),
        ],
    );
    for secret in [
        "app-pw-secret-9988",
        "dXNlcj1hbGljZQFhdXRoPUJlYXJlciB5YTI5LnNlY3JldAEB",
        "ya29.live_secret_token_xyz",
        "qq-auth-code-7766",
        "1//0g_secret_refresh",
    ] {
        assert!(
            !redacted.contains(secret),
            "secret leaked after redaction: {secret}"
        );
    }
    assert!(redacted.contains("[REDACTED]"));
}
