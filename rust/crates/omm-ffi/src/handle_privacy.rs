//! 面向 Swift 宿主暴露的隐私痕迹扫描、清理与 Cookie 站点白名单管理 FFI 方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_privacy::{FfiPrivacyCleanReport, FfiPrivacyScanReport};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步执行浏览器、系统最近记录与 Wi-Fi 历史全量只读隐私扫描。
    pub async fn scan_privacy_traces(
        &self,
        operation_id: Option<String>,
    ) -> Result<FfiPrivacyScanReport, FfiError> {
        let report = self.engine.scan_privacy_traces(operation_id).await?;
        Ok(report.into())
    }

    /// 异步执行选定隐私痕迹条目的清理或预演并保护运行中浏览器与白名单登录态。
    pub async fn clean_privacy_traces(
        &self,
        finding_ids: Vec<String>,
        dry_run: bool,
        operation_id: Option<String>,
    ) -> Result<FfiPrivacyCleanReport, FfiError> {
        let report = self
            .engine
            .clean_privacy_traces(finding_ids, dry_run, operation_id)
            .await?;
        Ok(report.into())
    }

    /// 查询持久化保存的全部 Cookie 站点白名单域名列表。
    pub fn list_cookie_whitelist(&self) -> Result<Vec<String>, FfiError> {
        Ok(self.engine.list_cookie_whitelist()?)
    }

    /// 规范化校验并添加一条 Cookie 站点白名单域名，返回最新有序白名单列表。
    pub fn add_cookie_whitelist_domain(&self, domain: String) -> Result<Vec<String>, FfiError> {
        Ok(self.engine.add_cookie_whitelist_domain(&domain)?)
    }

    /// 移除一条 Cookie 站点白名单域名并返回最新有序白名单列表。
    pub fn remove_cookie_whitelist_domain(&self, domain: String) -> Result<Vec<String>, FfiError> {
        Ok(self.engine.remove_cookie_whitelist_domain(&domain)?)
    }
}
