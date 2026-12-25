//! 验证 FFI 句柄的云盘只读扫描、提供方过滤及预取消墓碑立即中断契约。

use std::error::Error;

use omm_ffi::{FfiCloudProviderKind, FfiCloudScanRequest, OhMyMacCoreHandle};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于 FFI 集成测试的标准云盘扫描请求。
fn sample_request(provider_filter: Option<FfiCloudProviderKind>) -> FfiCloudScanRequest {
    FfiCloudScanRequest {
        provider_filter,
        min_size_bytes: 0,
        min_age_days: 0,
        include_dataless: true,
        max_items: 200,
    }
}

/// 验证 FFI 句柄云盘只读扫描往返正常且支持基于操作编号的预取消中断。
#[tokio::test]
async fn handle_cloud_scan_and_precancel_roundtrip() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let cancelled_op = "ffi-cloud-precancel".to_string();
    let _ = handle.cancel_operation(cancelled_op.clone());
    let cancelled = handle
        .scan_cloud_storage(sample_request(None), Some(cancelled_op))
        .await;
    assert!(cancelled.is_err());

    let report = handle
        .scan_cloud_storage(
            sample_request(Some(FfiCloudProviderKind::OtherFileProvider)),
            Some("ffi-cloud-scan".to_string()),
        )
        .await?;
    assert!(
        report
            .providers
            .iter()
            .all(|summary| summary.provider == FfiCloudProviderKind::OtherFileProvider)
    );
    assert!(
        report
            .items
            .iter()
            .all(|item| item.provider == FfiCloudProviderKind::OtherFileProvider)
    );
    Ok(())
}
