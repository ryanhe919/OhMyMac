//! 面向 Swift 宿主暴露的第三方云盘 OAuth 2.0 校验、响应解析、脱敏与云端分析 FFI 方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_remote_cloud::{
    FfiOAuthProviderDescriptor, FfiRemoteCloudAnalysisReport, FfiRemoteCloudFile,
    FfiRemoteCloudPageParseResult, FfiRemoteCloudProvider, FfiRemoteCloudQuota,
    FfiRemoteCloudScanConfig,
};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 返回指定第三方云盘提供方的官方 OAuth 2.0 PKCE 端点描述符。
    pub fn get_remote_cloud_oauth_descriptor(
        &self,
        provider: FfiRemoteCloudProvider,
    ) -> FfiOAuthProviderDescriptor {
        self.engine
            .remote_cloud_oauth_descriptor(provider.into())
            .into()
    }

    /// 校验目标 URL 是否满足指定云盘提供方的 HTTPS 与精确主机白名单规则。
    pub fn validate_remote_cloud_url(
        &self,
        provider: FfiRemoteCloudProvider,
        raw_url: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .validate_remote_cloud_url(provider.into(), &raw_url)?)
    }

    /// 校验用户输入的第三方云盘 OAuth Client ID 格式合法性。
    pub fn validate_remote_cloud_client_id(
        &self,
        provider: FfiRemoteCloudProvider,
        client_id: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .validate_remote_cloud_client_id(provider.into(), &client_id)?)
    }

    /// 校验第三方云盘 OAuth 回调地址是否符合提供方安全白名单规则。
    pub fn validate_remote_cloud_redirect_uri(
        &self,
        provider: FfiRemoteCloudProvider,
        raw_uri: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .validate_remote_cloud_redirect_uri(provider.into(), &raw_uri)?)
    }

    /// 校验 PKCE code_verifier 是否满足 RFC 7636 长度与字符集要求。
    pub fn validate_remote_cloud_pkce_verifier(&self, verifier: String) -> Result<bool, FfiError> {
        self.engine.validate_remote_cloud_pkce_verifier(&verifier)?;
        Ok(true)
    }

    /// 校验远端云盘文件标识不含路径穿越或查询参数注入。
    pub fn validate_remote_cloud_file_id(
        &self,
        provider: FfiRemoteCloudProvider,
        remote_id: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .validate_remote_cloud_file_id(provider.into(), &remote_id)?)
    }

    /// 对错误或诊断文本中的敏感 OAuth 令牌与指定密钥执行全量脱敏。
    pub fn redact_remote_cloud_text(&self, input: String, extra_secrets: Vec<String>) -> String {
        self.engine.redact_remote_cloud_text(&input, &extra_secrets)
    }

    /// 解析第三方云盘账号存储配额 JSON 响应。
    pub fn parse_remote_cloud_quota_json(
        &self,
        provider: FfiRemoteCloudProvider,
        raw_json: String,
    ) -> Result<FfiRemoteCloudQuota, FfiError> {
        let quota = self
            .engine
            .parse_remote_cloud_quota_json(provider.into(), &raw_json)?;
        Ok(quota.into())
    }

    /// 解析第三方云盘单页文件列表 JSON 响应并校验下一页链接安全性。
    pub fn parse_remote_cloud_files_page_json(
        &self,
        provider: FfiRemoteCloudProvider,
        raw_json: String,
        now_epoch_secs: i64,
    ) -> Result<FfiRemoteCloudPageParseResult, FfiError> {
        let page = self.engine.parse_remote_cloud_files_page_json(
            provider.into(),
            &raw_json,
            now_epoch_secs,
        )?;
        Ok(page.into())
    }

    /// 异步执行第三方云盘文件去重、大文件/陈旧/重复分析与回收站分离统计。
    pub async fn analyze_remote_cloud_files(
        &self,
        provider: FfiRemoteCloudProvider,
        quota: FfiRemoteCloudQuota,
        files: Vec<FfiRemoteCloudFile>,
        config: FfiRemoteCloudScanConfig,
    ) -> Result<FfiRemoteCloudAnalysisReport, FfiError> {
        let domain_files = files.into_iter().map(Into::into).collect();
        let report = self
            .engine
            .analyze_remote_cloud_files(provider.into(), quota.into(), domain_files, config.into())
            .await?;
        Ok(report.into())
    }
}
