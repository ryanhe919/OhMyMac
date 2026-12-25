//! 核心引擎 FFI 句柄的硬件实时指标采样与可取消按需网络测速桥接方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_metrics::{
    FfiMetricsSamplingMode, FfiNetworkSpeedTestResult, FfiSystemMetricsSnapshot,
};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步采集当前宿主机的磁盘、内存、CPU、网络、电池与外置设备实时指标快照。
    pub async fn sample_system_metrics(
        &self,
        mode: FfiMetricsSamplingMode,
    ) -> FfiSystemMetricsSnapshot {
        self.engine.sample_system_metrics(mode.into()).await.into()
    }

    /// 异步执行按需网络测速（支持通过 cancel_operation 取消）并返回吞吐与响应度结果。
    pub async fn run_network_speed_test(
        &self,
        operation_id: Option<String>,
    ) -> Result<FfiNetworkSpeedTestResult, FfiError> {
        let result = self.engine.run_network_speed_test(operation_id).await?;
        Ok(result.into())
    }
}
