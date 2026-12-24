//! 核心引擎 FFI 句柄的全局登录与后台启动项扫描、实时进程采样与安全进程终止桥接方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_processes::{
    FfiGlobalStartupInventory, FfiProcessActionResult, FfiProcessSignalKind, FfiProcessSnapshot,
};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步扫描全机登录项、后台启动代理与守护进程并关联实时运行指标。
    pub async fn scan_global_startup_items(&self) -> FfiGlobalStartupInventory {
        self.engine.scan_global_startup_items().await.into()
    }

    /// 异步采样当前全机活跃进程及高负载计数快照。
    pub async fn sample_running_processes(&self) -> Result<FfiProcessSnapshot, FfiError> {
        let snapshot = self.engine.sample_running_processes().await?;
        Ok(snapshot.into())
    }

    /// 经由不可绕过保护护栏与身份防复用复验后向目标进程发送优雅退出或强制终止信号。
    pub async fn terminate_process(
        &self,
        pid: u32,
        signal: FfiProcessSignalKind,
        expected_name: Option<String>,
        expected_executable_path: Option<String>,
    ) -> Result<FfiProcessActionResult, FfiError> {
        let result = self
            .engine
            .terminate_process(pid, signal.into(), expected_name, expected_executable_path)
            .await?;
        Ok(result.into())
    }
}
