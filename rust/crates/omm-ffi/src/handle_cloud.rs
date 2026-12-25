//! 面向 Swift 宿主暴露的云盘本地只读元数据扫描 FFI 方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_cloud::{FfiCloudScanReport, FfiCloudScanRequest};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步执行 iCloud Drive 与本地 FileProvider 云盘的零回拉只读元数据扫描。
    pub async fn scan_cloud_storage(
        &self,
        request: FfiCloudScanRequest,
        operation_id: Option<String>,
    ) -> Result<FfiCloudScanReport, FfiError> {
        let report = self
            .engine
            .scan_cloud_storage(request.into(), operation_id)
            .await?;
        Ok(report.into())
    }
}
