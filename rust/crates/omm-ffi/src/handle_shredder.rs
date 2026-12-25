//! 面向 Swift 宿主暴露的文件粉碎机预检与不可逆执行异步 FFI 方法。

use std::path::PathBuf;

use omm_domain::ScanProgressEvent;

use crate::handle::OhMyMacCoreHandle;
use crate::models_shredder::{FfiShredExecutionReport, FfiShredOverwriteMode, FfiShredPlanReport};
use crate::models_software::{FfiError, ScanProgressListener};

/// 构造满足阻塞线程池生命周期要求的文件粉碎进度事件转发闭包。
fn build_shredder_progress_callback(
    listener: Option<Box<dyn ScanProgressListener>>,
) -> impl Fn(ScanProgressEvent) + Send + Sync + 'static {
    move |event| {
        if let Some(ref callback) = listener {
            callback.on_progress(event.into());
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步预检待粉碎目标列表，返回安全准入状态、不可变锁标志、占用进程与 APFS 限制提示。
    pub async fn inspect_shred_targets(
        &self,
        paths: Vec<String>,
    ) -> Result<FfiShredPlanReport, FfiError> {
        let path_bufs = paths.into_iter().map(PathBuf::from).collect();
        let report = self.engine.inspect_shred_targets(path_bufs).await?;
        Ok(report.into())
    }

    /// 异步执行正式不可逆文件粉碎（未显式确认时拒绝执行）并流式推送处理进度。
    pub async fn execute_shred_targets(
        &self,
        paths: Vec<String>,
        mode: FfiShredOverwriteMode,
        confirmed_irreversible: bool,
        operation_id: Option<String>,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiShredExecutionReport, FfiError> {
        let path_bufs = paths.into_iter().map(PathBuf::from).collect();
        let report = self
            .engine
            .execute_shred_targets(
                path_bufs,
                mode.into(),
                confirmed_irreversible,
                operation_id,
                build_shredder_progress_callback(listener),
            )
            .await?;
        Ok(report.into())
    }
}
