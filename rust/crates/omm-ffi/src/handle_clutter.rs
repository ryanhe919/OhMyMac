//! 核心引擎 FFI 句柄的个人杂乱文件四维扫描与外置磁盘卷发现桥接方法。

use std::sync::Arc;

use omm_domain::ScanProgressEvent;

use crate::handle::OhMyMacCoreHandle;
use crate::models_clutter::{FfiClutterScanReport, FfiClutterScanRequest, FfiClutterVolumeOption};
use crate::models_software::{FfiError, ScanProgressListener};

/// 构造满足阻塞线程池跨线程生命周期要求的杂乱整理扫描进度回调。
fn build_clutter_progress_callback(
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
    /// 异步枚举当前已挂载且可供杂乱整理扫描的外置磁盘卷列表。
    pub async fn list_clutter_volumes(&self) -> Vec<FfiClutterVolumeOption> {
        self.engine
            .list_clutter_volumes()
            .await
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// 异步执行个人杂乱文件四维扫描并通过进度监听器流式推送阶段进度。
    pub async fn scan_clutter(
        &self,
        request: FfiClutterScanRequest,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiClutterScanReport, FfiError> {
        let report = self
            .engine
            .scan_clutter(request.into(), build_clutter_progress_callback(listener))
            .await?;
        Ok(report.into())
    }
}
