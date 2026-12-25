//! 验证第三方云盘 OAuth SSRF 主机白名单、PKCE、Client ID、远端标识校验、载荷上限与令牌脱敏安全红线。

use std::error::Error;

use omm_cloud::{
    MAX_REMOTE_JSON_BYTES, parse_remote_cloud_files_page_json, parse_remote_cloud_quota_json,
    redact_sensitive_text, validate_oauth_client_id, validate_pkce_verifier,
    validate_provider_endpoint_url, validate_redirect_uri, validate_remote_file_id,
};
use omm_domain::RemoteCloudProvider;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 SSRF 校验拒绝 HTTP、非官方域名、后缀伪造、IPv4/IPv6/八进制 IP、userinfo 与非 443 端口。
#[test]
fn security_ssrf_url_validator_blocks_all_bypass_vectors() {
    assert!(
        validate_provider_endpoint_url(
            RemoteCloudProvider::GoogleDrive,
            "https://www.googleapis.com/drive/v3/files"
        )
        .is_ok()
    );
    assert!(
        validate_provider_endpoint_url(
            RemoteCloudProvider::GoogleDrive,
            "https://www.googleapis.com:443/drive/v3/about"
        )
        .is_ok()
    );
    assert!(
        validate_provider_endpoint_url(
            RemoteCloudProvider::OneDrive,
            "https://graph.microsoft.com./v1.0/me/drive"
        )
        .is_ok()
    );

    let malicious_urls = [
        "http://www.googleapis.com/drive/v3/files",
        "https://evil.com/drive/v3/files",
        "https://www.googleapis.com.evil.com/drive/v3/files",
        "https://evil-googleapis.com/drive/v3/files",
        "https://127.0.0.1/drive/v3/files",
        "https://169.254.169.254/latest/meta-data",
        "https://0177.0.0.1/drive/v3/files",
        "https://0x7f000001/drive/v3/files",
        "https://2130706433/drive/v3/files",
        "https://[::1]/drive/v3/files",
        "https://www.googleapis.com@evil.com/drive/v3/files",
        "https://www.googleapis.com:8443/drive/v3/files",
        "https://www.googleapis.com\\@evil.com/drive/v3/files",
        "https://www.googleapis.com/drive/v3/files\r\nX-Injected: 1",
        "https://graph.microsoft.com/v1.0/me/drive",
    ];
    for url in malicious_urls {
        assert!(
            validate_provider_endpoint_url(RemoteCloudProvider::GoogleDrive, url).is_err(),
            "expected SSRF guard to reject URL: {url}"
        );
    }
}

/// 验证 OneDrive 分页响应中恶意的 `@odata.nextLink` 被默认拒绝以阻断分页 SSRF 跳转。
#[test]
fn security_onedrive_malicious_next_link_is_rejected_fail_closed() {
    let malicious_page = r#"{
        "@odata.nextLink": "https://graph.microsoft.com.attacker.test/steal-bearer",
        "value": []
    }"#;
    let res = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::OneDrive,
        malicious_page,
        1_766_550_000,
    );
    assert!(res.is_err());

    let http_downgrade_page = r#"{
        "@odata.nextLink": "http://graph.microsoft.com/v1.0/me/drive/root/delta",
        "value": []
    }"#;
    assert!(
        parse_remote_cloud_files_page_json(
            RemoteCloudProvider::OneDrive,
            http_downgrade_page,
            1_766_550_000
        )
        .is_err()
    );
}

/// 验证 PKCE verifier、BYO Client ID、Redirect URI 与远端文件 ID 的严格边界校验。
#[test]
fn security_pkce_client_id_redirect_and_remote_file_id_guards() {
    let valid_verifier = "aB3_~-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZx";
    assert_eq!(valid_verifier.len(), 43);
    assert!(validate_pkce_verifier(valid_verifier).is_ok());
    assert!(validate_pkce_verifier("too_short_verifier").is_err());
    assert!(validate_pkce_verifier(&"a".repeat(129)).is_err());
    assert!(validate_pkce_verifier(&format!("{valid_verifier}+/=")).is_err());

    assert!(
        validate_oauth_client_id(
            RemoteCloudProvider::GoogleDrive,
            "1234567890-abcdef123456.apps.googleusercontent.com"
        )
        .is_ok()
    );
    assert!(validate_oauth_client_id(RemoteCloudProvider::GoogleDrive, "short").is_err());
    assert!(
        validate_oauth_client_id(
            RemoteCloudProvider::GoogleDrive,
            "validid&redirect_uri=evil"
        )
        .is_err()
    );
    assert!(
        validate_oauth_client_id(
            RemoteCloudProvider::GoogleDrive,
            "GOCSPX-secret_do_not_allow"
        )
        .is_err()
    );
    assert!(
        validate_oauth_client_id(RemoteCloudProvider::GoogleDrive, "ya29.fake_access_token")
            .is_err()
    );

    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::Dropbox,
            "ohmymac://oauth/callback/dropbox"
        )
        .is_ok()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::Dropbox,
            "http://127.0.0.1:48912/oauth/callback"
        )
        .is_ok()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::Dropbox,
            "ohmymac://oauth/callback/google-drive"
        )
        .is_err()
    );
    assert!(
        validate_redirect_uri(RemoteCloudProvider::Dropbox, "https://attacker.example/cb").is_err()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::Dropbox,
            "http://127.0.0.1:80/oauth/callback"
        )
        .is_err()
    );

    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "1A2b3C_valid-Id").is_ok());
    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "../etc/passwd").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "abc/permanent").is_err());
    assert!(
        validate_remote_file_id(RemoteCloudProvider::OneDrive, "id123?permanent=true").is_err()
    );
    assert!(
        validate_remote_file_id(RemoteCloudProvider::Dropbox, "id:a4ayc_80_OEAAAAAAAAAYa").is_ok()
    );
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "/Docs/../secret").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "/").is_err());
}

/// 验证超过 16 MiB 安全上限的 JSON 响应载荷被解析器以 fail-closed 方式直接拒绝。
#[test]
fn security_oversized_json_payload_rejected_fail_closed() {
    let oversized = " ".repeat(MAX_REMOTE_JSON_BYTES + 1);
    assert!(parse_remote_cloud_quota_json(RemoteCloudProvider::GoogleDrive, &oversized).is_err());
    assert!(
        parse_remote_cloud_files_page_json(RemoteCloudProvider::Dropbox, &oversized, 1_766_550_000)
            .is_err()
    );
}

/// 验证脱敏器彻底抹除 Bearer、JSON 令牌字段、查询参数、常见令牌前缀与自定义敏感值。
#[test]
fn security_token_redactor_scrubs_all_credential_surfaces() -> TestResult {
    let custom_secret = "custom_ephemeral_token_987654321".to_string();
    let raw = format!(
        "Authorization: Bearer ya29.fake_google_token_12345; body={{\"access_token\":\"ms_tok_aaa\",\"refresh_token\":\"1//0g_refresh_bbb\",\"client_secret\":\"sec_ccc\"}}; url=https://accounts.google.com/cb?code=auth_code_999&state=ok; raw={custom_secret}; dbx=sl.fake_dropbox_token_zzz"
    );
    let redacted = redact_sensitive_text(&raw, std::slice::from_ref(&custom_secret));

    for forbidden in [
        "ya29.fake_google_token_12345",
        "ms_tok_aaa",
        "1//0g_refresh_bbb",
        "sec_ccc",
        "auth_code_999",
        custom_secret.as_str(),
        "sl.fake_dropbox_token_zzz",
    ] {
        assert!(
            !redacted.contains(forbidden),
            "redacted output leaked secret '{forbidden}': {redacted}"
        );
    }
    assert!(redacted.contains("[REDACTED]"));
    Ok(())
}
