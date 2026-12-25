//! 验证第三方云盘 OAuth SSRF 主机白名单、PKCE、Client ID、远端标识校验、载荷上限与令牌脱敏安全红线。

use std::error::Error;

use omm_cloud::{
    MAX_REMOTE_JSON_BYTES, parse_remote_cloud_files_page_json, parse_remote_cloud_quota_json,
    redact_sensitive_text, validate_oauth_client_id, validate_pkce_verifier,
    validate_provider_endpoint_url, validate_redirect_uri, validate_remote_file_id,
};
use omm_domain::RemoteCloudProvider;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 SSRF 校验拒绝 HTTP、尾部点、缺斜杠、片段、非 ASCII、IP 字面量、userinfo 与非 443 端口。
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
        .is_err()
    );

    let malicious_urls = [
        "http://www.googleapis.com/drive/v3/files",
        "https://www.googleapis.com",
        "https://www.googleapis.com?foo=bar",
        "https://www.googleapis.com/drive/v3/files#frag",
        "https://www.googleapis.com./drive/v3/files",
        "https://www.googleapis.com/drive/v3/中文",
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

/// 验证 OneDrive 分页响应中恶意域名、降级协议及越界 Graph API 路径的 `@odata.nextLink` 均被拒绝。
#[test]
fn security_onedrive_malicious_next_link_is_rejected_fail_closed() {
    let blocked_links = [
        "https://graph.microsoft.com.attacker.test/steal-bearer",
        "http://graph.microsoft.com/v1.0/me/drive/root/delta",
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "https://graph.microsoft.com/v1.0/me/mailFolders",
    ];
    for link in blocked_links {
        let payload = format!(r#"{{"@odata.nextLink":"{link}","value":[]}}"#);
        assert!(
            parse_remote_cloud_files_page_json(
                RemoteCloudProvider::OneDrive,
                &payload,
                1_766_550_000
            )
            .is_err(),
            "expected OneDrive nextLink pin to reject: {link}"
        );
    }
}

/// 验证 PKCE verifier、BYO Client ID、各提供方 Redirect URI 与远端文件 ID 的严格边界校验。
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
            RemoteCloudProvider::GoogleDrive,
            "http://127.0.0.1:48912/oauth/callback"
        )
        .is_ok()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::GoogleDrive,
            "ohmymac://oauth/callback/google-drive"
        )
        .is_err()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::GoogleDrive,
            "http://127.0.0.1:80/oauth/callback"
        )
        .is_err()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::OneDrive,
            "ohmymac://oauth/callback/onedrive"
        )
        .is_ok()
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
        .is_err()
    );

    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "1A2b3C_valid-Id").is_ok());
    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, ".").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "..").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "../etc/passwd").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::GoogleDrive, "abc/permanent").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::OneDrive, ".").is_err());
    assert!(
        validate_remote_file_id(RemoteCloudProvider::OneDrive, "id123?permanent=true").is_err()
    );
    assert!(
        validate_remote_file_id(RemoteCloudProvider::Dropbox, "id:a4ayc_80_OEAAAAAAAAAYa").is_ok()
    );
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "/Docs/./a").is_err());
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

/// 验证脱敏器彻底抹除 Bearer、JSON、查询/片段参数、三段式 JWT、常见令牌前缀与自定义敏感值。
#[test]
fn security_token_redactor_scrubs_all_credential_surfaces() -> TestResult {
    let custom_secret = "custom_ephemeral_token_987654321".to_string();
    let sample_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_payload_9988";
    let raw = format!(
        "Authorization: Bearer ya29.fake_google_token_12345; body={{\"access_token\":\"ms_tok_aaa\",\"refresh_token\":\"1//0g_refresh_bbb\",\"client_secret\":\"sec_ccc\",\"code\":\"json_code_11\",\"token\":\"json_tok_22\"}}; url=https://accounts.google.com/cb?code=auth_code_999&state=csrf_state_555#access_token=frag_tok_777&token=frag_t2_888; jwt={sample_jwt}; raw={custom_secret}; dbx=sl.fake_dropbox_token_zzz"
    );
    let redacted = redact_sensitive_text(&raw, std::slice::from_ref(&custom_secret));

    for forbidden in [
        "ya29.fake_google_token_12345",
        "ms_tok_aaa",
        "1//0g_refresh_bbb",
        "sec_ccc",
        "json_code_11",
        "json_tok_22",
        "auth_code_999",
        "csrf_state_555",
        "frag_tok_777",
        "frag_t2_888",
        sample_jwt,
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
