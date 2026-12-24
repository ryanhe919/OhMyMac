//! 编排全机登录与后台项扫描、实时进程采样以及带活动历史落盘的安全进程终止。

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, GlobalStartupInventory, NewActivityEvent,
    ProcessActionResult, ProcessSignalKind, ProcessSnapshot,
};

use crate::OhMyMacEngine;

impl OhMyMacEngine {
    /// 异步扫描全机登录项、后台启动代理、守护进程与 BTM 列表并关联单次进程指标。
    pub async fn scan_global_startup_items(&self) -> GlobalStartupInventory {
        omm_maintenance::scan_global_startup_items_async().await
    }

    /// 异步采集当前全机活跃进程快照及高 CPU 与高内存负载统计。
    pub async fn sample_running_processes(&self) -> Result<ProcessSnapshot, DomainError> {
        omm_maintenance::sample_running_processes_async().await
    }

    /// 在不可绕过系统保护护栏与预期身份防复用复验后发送终止信号，并记录性能治理活动历史。
    pub async fn terminate_process(
        &self,
        pid: u32,
        signal: ProcessSignalKind,
        expected_name: Option<String>,
        expected_executable_path: Option<String>,
    ) -> Result<ProcessActionResult, DomainError> {
        let result = omm_maintenance::terminate_process(
            pid,
            signal,
            expected_name.as_deref(),
            expected_executable_path.as_deref(),
        )
        .await?;
        let action_title = match signal {
            ProcessSignalKind::GracefulTerminate => {
                format!("优雅退出进程 {} (PID {})", result.process_name, result.pid)
            }
            ProcessSignalKind::ForceKill => {
                format!("强制终止进程 {} (PID {})", result.process_name, result.pid)
            }
        };
        let event = NewActivityEvent {
            module: ActivityModule::Performance,
            action: "terminate_process".to_string(),
            title: action_title,
            detail: Some(result.message.clone()),
            reclaimed_bytes: 0,
            item_count: 1,
            status: if result.succeeded {
                ActivityStatus::Succeeded
            } else {
                ActivityStatus::Failed
            },
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist process termination activity");
        }
        Ok(result)
    }
}
