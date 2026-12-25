//! 编排第三方云盘 OAuth 2.0 描述符查询、SSRF 校验、JSON 解析、脱敏与云端文件分析接口。

use std::path::Path;
use std::sync::Arc;

use omm_domain::{
    DomainError, OAuthProviderDescriptor, RemoteCloudAnalysisReport, RemoteCloudFile,
    RemoteCloudPageParseResult, RemoteCloudProvider, RemoteCloudQuota, RemoteCloudScanConfig,
    SoftwareProvider,
};
use omm_providers::{AppBundleProvider, HomebrewProvider};
use omm_storage::SqliteStorage;

use crate::OhMyMacEngine;

impl OhMyMacEngine {
    /// 使用指定路径的真实文件 SQLite 数据库初始化核心引擎（适用于隔离持久化测试）。
    pub fn new_with_db_path(path: &Path) -> Result<Self, DomainError> {
        let providers: Vec<Arc<dyn SoftwareProvider>> = vec![
            Arc::new(AppBundleProvider::default_macos()),
            Arc::new(HomebrewProvider::default_apple_silicon()),
        ];
        let persistent_store = Arc::new(SqliteStorage::open(path)?);
        Ok(Self::with_storage(providers, persistent_store))
    }

    /// 返回指定第三方云盘提供方的官方 OAuth 2.0 PKCE 端点描述符。
    pub fn remote_cloud_oauth_descriptor(
        &self,
        provider: RemoteCloudProvider,
    ) -> OAuthProviderDescriptor {
        omm_cloud::oauth_provider_descriptor(provider)
    }

    /// 返回全部受支持第三方云盘提供方的官方 OAuth 2.0 PKCE 端点描述符列表。
    pub fn all_remote_cloud_oauth_descriptors(&self) -> Vec<OAuthProviderDescriptor> {
        omm_cloud::all_oauth_provider_descriptors()
    }

    /// 校验目标 URL 是否符合指定第三方云盘提供方的 HTTPS 与官方主机白名单约束。
    pub fn validate_remote_cloud_url(
        &self,
        provider: RemoteCloudProvider,
        raw_url: &str,
    ) -> Result<String, DomainError> {
        omm_cloud::validate_provider_endpoint_url(provider, raw_url)
    }

    /// 校验用户输入的第三方云盘 OAuth Client ID 格式合法且未混入敏感密钥或令牌。
    pub fn validate_remote_cloud_client_id(
        &self,
        provider: RemoteCloudProvider,
        client_id: &str,
    ) -> Result<String, DomainError> {
        omm_cloud::validate_oauth_client_id(provider, client_id)
    }

    /// 校验第三方云盘 OAuth 回调地址符合桌面端自定义协议或 Google Drive 本地回环约束。
    pub fn validate_remote_cloud_redirect_uri(
        &self,
        provider: RemoteCloudProvider,
        raw_uri: &str,
    ) -> Result<String, DomainError> {
        omm_cloud::validate_redirect_uri(provider, raw_uri)
    }

    /// 校验 PKCE code_verifier 满足 RFC 7636 长度与非保留字符集要求。
    pub fn validate_remote_cloud_pkce_verifier(&self, verifier: &str) -> Result<(), DomainError> {
        omm_cloud::validate_pkce_verifier(verifier)
    }

    /// 校验远端云盘文件唯一标识不含路径穿越或查询注入字符。
    pub fn validate_remote_cloud_file_id(
        &self,
        provider: RemoteCloudProvider,
        remote_id: &str,
    ) -> Result<String, DomainError> {
        omm_cloud::validate_remote_file_id(provider, remote_id)
    }

    /// 对给定文本执行 OAuth Bearer 令牌、JSON 凭证字段、查询参数与自定义密钥的全量脱敏。
    pub fn redact_remote_cloud_text(&self, input: &str, extra_secrets: &[String]) -> String {
        omm_cloud::redact_sensitive_text(input, extra_secrets)
    }

    /// 解析第三方云盘账号配额与空间使用 JSON 响应。
    pub fn parse_remote_cloud_quota_json(
        &self,
        provider: RemoteCloudProvider,
        raw_json: &str,
    ) -> Result<RemoteCloudQuota, DomainError> {
        omm_cloud::parse_remote_cloud_quota_json(provider, raw_json)
    }

    /// 解析第三方云盘单页文件列表 JSON 响应并校验下一页链接的 SSRF 安全性。
    pub fn parse_remote_cloud_files_page_json(
        &self,
        provider: RemoteCloudProvider,
        raw_json: &str,
        now_epoch_secs: i64,
    ) -> Result<RemoteCloudPageParseResult, DomainError> {
        omm_cloud::parse_remote_cloud_files_page_json(provider, raw_json, now_epoch_secs)
    }

    /// 在阻塞线程池异步执行云端文件去重、大文件/陈旧/重复分析与回收站分离统计。
    pub async fn analyze_remote_cloud_files(
        &self,
        provider: RemoteCloudProvider,
        quota: RemoteCloudQuota,
        files: Vec<RemoteCloudFile>,
        config: RemoteCloudScanConfig,
    ) -> Result<RemoteCloudAnalysisReport, DomainError> {
        tokio::task::spawn_blocking(move || {
            omm_cloud::analyze_remote_cloud_files(provider, quota, files, &config)
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: provider.id().to_string(),
            message: format!("remote cloud analyzer join error: {err}"),
        })
    }
}
