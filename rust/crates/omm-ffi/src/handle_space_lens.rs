//! 面向 Swift 宿主暴露的空间透镜扫描、单层 Top-N 懒加载查询与路径剪枝 FFI 方法。

use std::path::{Path, PathBuf};

use omm_domain::ScanProgressEvent;

use crate::handle::OhMyMacCoreHandle;
use crate::models_software::{FfiError, ScanProgressListener};
use crate::models_space_lens::{FfiSpaceLensLevelView, FfiSpaceLensSessionSummary};

/// 构造满足阻塞线程池生命周期要求的空间透镜进度事件转发闭包。
fn build_space_lens_progress_callback(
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
    /// 异步执行空间透镜并行目录树扫描并实时推送扫描进度事件。
    pub async fn scan_space_lens(
        &self,
        root_path: String,
        operation_id: Option<String>,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiSpaceLensSessionSummary, FfiError> {
        let summary = self
            .engine
            .scan_space_lens(
                PathBuf::from(root_path),
                operation_id,
                build_space_lens_progress_callback(listener),
            )
            .await?;
        Ok(summary.into())
    }

    /// 按会话标识与目录路径懒加载单层 Top-N 节点及面包屑视图。
    pub fn query_space_lens_level(
        &self,
        session_id: String,
        path: String,
        limit: u32,
    ) -> Result<FfiSpaceLensLevelView, FfiError> {
        let level =
            self.engine
                .query_space_lens_level(&session_id, Path::new(&path), limit as usize)?;
        Ok(level.into())
    }

    /// 返回当前活跃空间透镜会话的最新统计摘要，无活跃会话时返回空值。
    pub fn space_lens_session_summary(&self) -> Option<FfiSpaceLensSessionSummary> {
        self.engine.space_lens_session_summary().map(Into::into)
    }

    /// 将已安全移入废纸篓的路径从内存目录树中剪枝并按失败数准确记录操作历史状态。
    pub fn prune_space_lens_paths(
        &self,
        session_id: String,
        removed_paths: Vec<String>,
        failed_count: u32,
    ) -> Result<FfiSpaceLensSessionSummary, FfiError> {
        let summary =
            self.engine
                .prune_space_lens_paths(&session_id, removed_paths, failed_count)?;
        Ok(summary.into())
    }
}
