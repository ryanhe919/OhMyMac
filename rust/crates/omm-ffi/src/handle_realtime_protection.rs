//! 面向 Swift 宿主暴露的实时恶意软件监控启停、配置读写、告警处置与后台增量扫描 FFI 方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_malware::FfiQuarantineEntry;
use crate::models_realtime_protection::{
    FfiIncrementalScanReport, FfiIncrementalScanRequest, FfiRealtimeMalwareAlert,
    FfiRealtimeProtectionConfig, FfiRealtimeProtectionStatus,
};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 读取持久化保存的实时恶意软件监控与后台定期增量查杀配置。
    pub fn get_realtime_protection_config(&self) -> Result<FfiRealtimeProtectionConfig, FfiError> {
        Ok(self.engine.realtime_protection_config()?.into())
    }

    /// 校验并持久化保存实时恶意软件监控配置，必要时同步重启或停止活跃会话。
    pub fn save_realtime_protection_config(
        &self,
        config: FfiRealtimeProtectionConfig,
    ) -> Result<FfiRealtimeProtectionConfig, FfiError> {
        Ok(self
            .engine
            .save_realtime_protection_config(config.into())?
            .into())
    }

    /// 启动实时恶意软件监控后端并返回当前运行态统计快照。
    pub fn start_realtime_protection(&self) -> Result<FfiRealtimeProtectionStatus, FfiError> {
        Ok(self.engine.start_realtime_protection()?.into())
    }

    /// 优雅停止实时恶意软件监控后端并返回最新运行态统计快照。
    pub fn stop_realtime_protection(&self) -> Result<FfiRealtimeProtectionStatus, FfiError> {
        Ok(self.engine.stop_realtime_protection()?.into())
    }

    /// 查询当前实时监控运行状态、过滤去抖统计、活跃告警数及最近增量扫描摘要。
    pub fn get_realtime_protection_status(&self) -> Result<FfiRealtimeProtectionStatus, FfiError> {
        Ok(self.engine.realtime_protection_status()?.into())
    }

    /// 按检出时间倒序查询持久化的实时恶意威胁告警列表。
    pub fn list_realtime_alerts(
        &self,
        limit: u32,
        active_only: bool,
    ) -> Result<Vec<FfiRealtimeMalwareAlert>, FfiError> {
        Ok(self
            .engine
            .list_realtime_alerts(limit, active_only)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// 将指定实时恶意威胁告警标记为已确认忽略。
    pub fn acknowledge_realtime_alert(&self, alert_id: String) -> Result<bool, FfiError> {
        Ok(self.engine.acknowledge_realtime_alert(&alert_id)?)
    }

    /// 对指定实时告警指向的威胁文件执行一键安全隔离并返回隔离区条目元信息。
    pub fn quarantine_realtime_alert(
        &self,
        alert_id: String,
    ) -> Result<FfiQuarantineEntry, FfiError> {
        Ok(self.engine.quarantine_realtime_alert(&alert_id)?.into())
    }

    /// 异步执行后台静默增量恶意软件扫描并跳过上次扫描后未修改的洁净文件。
    pub async fn scan_malware_incremental(
        &self,
        request: FfiIncrementalScanRequest,
        operation_id: Option<String>,
    ) -> Result<FfiIncrementalScanReport, FfiError> {
        Ok(self
            .engine
            .scan_malware_incremental(request.into(), operation_id)
            .await?
            .into())
    }

    /// 清空持久化增量扫描洁净文件缓存并返回移除记录条数。
    pub fn clear_incremental_scan_cache(&self) -> Result<u64, FfiError> {
        Ok(self.engine.clear_incremental_scan_cache()?)
    }
}
