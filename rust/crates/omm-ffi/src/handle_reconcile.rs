//! 暴露跨模块缓存对账与智能养护实时维度同步的 UniFFI 核心引擎接口。

use crate::handle::OhMyMacCoreHandle;
use crate::models_smart_care::FfiSmartCareReport;
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 按已移除条目标识、规范路径与废纸篓清空信号统一裁剪跨模块引擎缓存。
    pub fn reconcile_removed_paths(
        &self,
        removed_ids: Vec<String>,
        removed_paths: Vec<String>,
        trash_emptied: bool,
    ) -> Result<Option<FfiSmartCareReport>, FfiError> {
        let updated =
            self.engine
                .reconcile_removed_paths(removed_ids, removed_paths, trash_emptied)?;
        Ok(updated.map(Into::into))
    }

    /// 针对 iCloud 本地物理副本驱逐裁剪深度清理、智能养护与空间透镜缓存而不误触发安全失效。
    pub fn reconcile_evicted_cloud_paths(
        &self,
        evicted_paths: Vec<String>,
    ) -> Result<Option<FfiSmartCareReport>, FfiError> {
        let updated = self.engine.reconcile_evicted_cloud_paths(evicted_paths)?;
        Ok(updated.map(Into::into))
    }

    /// 同步刷新智能养护中的安全、性能维护与更新维度卡片及最新健康评分。
    pub async fn sync_smart_care_live_dimensions(
        &self,
        invalidate_outdated_cache: bool,
        resolved_update_count: u32,
    ) -> Result<Option<FfiSmartCareReport>, FfiError> {
        let updated = self
            .engine
            .sync_smart_care_live_dimensions(invalidate_outdated_cache, resolved_update_count)
            .await?;
        Ok(updated.map(Into::into))
    }

    /// 将应用管理实时盘点得到的权威软件总数与待更新标识同步写入缓存并刷新智能养护报告与评分。
    pub async fn sync_smart_care_software_updates(
        &self,
        installed_count: u32,
        outdated_ids: Vec<String>,
    ) -> Result<Option<FfiSmartCareReport>, FfiError> {
        let engine = std::sync::Arc::clone(&self.engine);
        let updated = tokio::task::spawn_blocking(move || {
            engine.sync_smart_care_software_updates(installed_count, outdated_ids)
        })
        .await
        .map_err(|err| FfiError::OperationFailed {
            message: format!("sync_smart_care_software_updates join error: {err}"),
        })??;
        Ok(updated.map(Into::into))
    }
}
