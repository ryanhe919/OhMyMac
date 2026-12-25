//! 核心引擎 FFI 句柄的相似图片第一阶段并行预扫描与实时进度回调桥接方法。

use std::sync::Arc;

use omm_domain::ScanProgressEvent;

use crate::handle::OhMyMacCoreHandle;
use crate::models_similar_images::{FfiSimilarImagePreScanReport, FfiSimilarImageScanRequest};
use crate::models_software::{FfiError, ScanProgressListener};

/// 构造满足阻塞线程池跨线程生命周期要求的相似图片预扫描进度回调。
fn build_similar_images_progress_callback(
    listener: Option<Box<dyn ScanProgressListener>>,
) -> impl Fn(ScanProgressEvent) + Send + Sync + 'static {
    let shared: Option<Arc<dyn ScanProgressListener>> = listener.map(Arc::from);
    move |event| {
        if let Some(ref callback) = shared {
            callback.on_progress(event.into());
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步执行相似图片第一阶段并行解码、感知哈希分桶并通过监听器流式推送进度事件。
    pub async fn prescan_similar_images(
        &self,
        request: FfiSimilarImageScanRequest,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiSimilarImagePreScanReport, FfiError> {
        let report = self
            .engine
            .prescan_similar_images(
                request.into(),
                build_similar_images_progress_callback(listener),
            )
            .await?;
        Ok(report.into())
    }
}
