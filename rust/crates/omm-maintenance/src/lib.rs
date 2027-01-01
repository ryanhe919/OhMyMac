//! 系统性能维护核心服务，统一编排八项维护例程、流式日志、超时控制与取消安全回收。

mod btm_parser;
mod catalog;
mod disk_spotlight_tasks;
mod home_periodic_tasks;
mod login_background_items;
mod mail_backup;
mod mail_vacuum;
mod memory_disk;
mod metrics;
mod metrics_hardware_parsers;
mod metrics_iokit;
mod metrics_network;
mod metrics_parsers;
mod metrics_sensors;
mod process_control;
mod process_guard;
mod process_monitor;
mod runner;
mod spotlight_volume;
mod startup_app_index;
mod system_tasks;

use std::time::Instant;

use omm_domain::{
    MaintenanceLogEvent, MaintenanceOverview, MaintenanceRunReport, MaintenanceRunRequest,
    MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus,
};
use omm_scanner::now_epoch_secs;

pub use btm_parser::{
    BtmRecord, LaunchctlSnapshot, merge_launchctl_output, parse_sfltool_dumpbtm_output,
    query_btm_records_async, query_launchctl_snapshot_async,
};
pub use catalog::{default_task_descriptors, recommended_task_count};
pub use disk_spotlight_tasks::{parse_diskutil_verify_verdict, shell_single_quote};
pub use home_periodic_tasks::{
    DiagnosticLogSummary, HomePermissionAuditSummary, audit_and_repair_home_permissions,
    inspect_user_diagnostic_logs,
};
pub use login_background_items::{
    StartupScanConfig, scan_global_startup_items_async, scan_global_startup_items_with_config,
};
pub use mail_backup::{
    MailBackupSession, MailIndexLookup, find_mail_envelope_index, is_apple_mail_running,
    parse_ps_for_apple_mail,
};
pub use mail_vacuum::{
    execute_speed_up_mail_async, execute_speed_up_mail_in, execute_speed_up_mail_with_probe,
};
pub use memory_disk::{
    ApfsContainerCapacity, DiskSpaceSnapshot, MemorySnapshot, format_bytes_compact,
    parse_diskutil_apfs_list, parse_proc_meminfo_output, parse_tmutil_local_snapshot_count,
    parse_vm_stat_output, read_host_memory_snapshot, read_volume_space_snapshot,
};
pub use metrics::{
    SystemMetricsSampler, calculate_multi_volume_trash_bytes, calculate_trash_size_in,
    collect_external_trash_dirs_in, discover_external_disk_metrics,
    discover_external_disk_metrics_in, run_network_speed_test, sample_system_metrics_async,
};
pub use metrics_hardware_parsers::{
    RawBatteryDictionary, ThermalSensorReadings, classify_thermal_sensors,
    normalize_battery_snapshot,
};
pub use metrics_parsers::{
    CpuCoreTicks, classify_macos_pressure_level, compute_cpu_delta_percent,
    compute_network_rate_bytes_per_sec, compute_per_core_cpu_usage, extract_physical_whole_disk_id,
    normalize_whole_disk_identifier, parse_diskutil_smart_status, parse_network_quality_json,
    parse_proc_net_dev, parse_proc_stat_ticks, select_top_consumers,
};
pub use process_control::{terminate_process, verify_expected_identity};
pub use process_guard::{
    ProcessIdentity, ProcessProtectionVerdict, SelfProcessContext, evaluate_process_protection,
    validate_terminable_process, validate_terminable_process_with_context,
};
pub use process_monitor::{
    lookup_live_process_async, lookup_live_process_with_context_async, parse_ps_cpu_time_secs,
    parse_ps_output, sample_running_processes_async,
};
pub use runner::{
    CommandRunOutcome, CommandSpec, MaintenanceCancelToken, MaintenanceElevationContext,
    is_privilege_error, is_sudo_auth_cancelled, run_elevated_streaming_command,
    run_streaming_command,
};
pub use spotlight_volume::{
    discover_selectable_volumes, is_blocked_system_volume_path, parse_mdutil_status,
    validate_spotlight_volume, validate_spotlight_volume_under,
};
pub use startup_app_index::{
    InstalledAppIndex, LaunchPlistMetadata, inspect_launch_plist_metadata,
    is_apple_or_self_startup_item,
};

use crate::disk_spotlight_tasks::{
    run_free_up_purgeable_space, run_reindex_spotlight, run_verify_startup_disk,
};
use crate::home_periodic_tasks::{run_periodic_maintenance, run_repair_home_and_launch_services};
use crate::system_tasks::{cancelled_result, run_flush_dns_cache, run_free_up_ram};

/// 统筹八项 macOS 系统性能维护任务概览与异步编排执行的核心服务。
#[derive(Debug, Default, Clone)]
pub struct MaintenanceService;

impl MaintenanceService {
    /// 采集任务目录、通过安全过滤的可选卷与实时内存统计构建维护总览。
    pub fn overview(&self, last_run_epoch_secs: Option<i64>) -> MaintenanceOverview {
        let tasks = default_task_descriptors();
        let recommended = recommended_task_count(&tasks);
        let volumes = discover_selectable_volumes();
        let memory = read_host_memory_snapshot();
        MaintenanceOverview {
            tasks,
            volumes,
            ram_total_bytes: memory.total_bytes,
            ram_available_bytes: memory.available_bytes,
            last_run_epoch_secs,
            recommended_task_count: recommended,
        }
    }

    /// 在阻塞线程池中异步采集维护任务目录、安全挂载卷与实时内存统计总览。
    pub async fn overview_async(&self, last_run_epoch_secs: Option<i64>) -> MaintenanceOverview {
        let service = self.clone();
        match tokio::task::spawn_blocking(move || service.overview(last_run_epoch_secs)).await {
            Ok(overview) => overview,
            Err(_) => {
                let tasks = default_task_descriptors();
                let recommended = recommended_task_count(&tasks);
                MaintenanceOverview {
                    tasks,
                    volumes: Vec::new(),
                    ram_total_bytes: 0,
                    ram_available_bytes: 0,
                    last_run_epoch_secs,
                    recommended_task_count: recommended,
                }
            }
        }
    }

    /// 按请求顺序异步执行选定系统维护任务，流式推送日志并汇总前后对比报告。
    pub async fn run_tasks<F>(
        &self,
        request: &MaintenanceRunRequest,
        cancel: &MaintenanceCancelToken,
        on_log: F,
    ) -> MaintenanceRunReport
    where
        F: Fn(MaintenanceLogEvent) + Send + Sync,
    {
        self.run_tasks_with_elevation(
            request,
            &MaintenanceElevationContext::default(),
            cancel,
            on_log,
        )
        .await
    }

    /// 按可选管理员提权上下文依次异步执行选定系统维护任务并汇总前后对比报告。
    pub async fn run_tasks_with_elevation<F>(
        &self,
        request: &MaintenanceRunRequest,
        elevation: &MaintenanceElevationContext,
        cancel: &MaintenanceCancelToken,
        on_log: F,
    ) -> MaintenanceRunReport
    where
        F: Fn(MaintenanceLogEvent) + Send + Sync,
    {
        let started = Instant::now();
        let op_id = request
            .operation_id
            .clone()
            .unwrap_or_else(|| format!("maint:{}", now_epoch_secs()));
        let mut results = Vec::with_capacity(request.task_ids.len());

        for &task_id in &request.task_ids {
            if cancel.is_cancelled() {
                results.push(cancelled_result(
                    task_id,
                    None,
                    None,
                    Instant::now(),
                    Vec::new(),
                ));
                continue;
            }
            let result = execute_single_task(
                task_id,
                request.target_volume.as_deref(),
                &op_id,
                elevation,
                cancel,
                &on_log,
            )
            .await;
            results.push(result);
        }

        build_run_report(results, started.elapsed().as_millis() as u64)
    }
}

/// 分发并异步执行单项系统维护例程。
pub(crate) async fn execute_single_task<F>(
    task_id: MaintenanceTaskId,
    target_volume: Option<&str>,
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    match task_id {
        MaintenanceTaskId::FreeUpRam => {
            run_free_up_ram(operation_id, elevation, cancel, on_log).await
        }
        MaintenanceTaskId::FlushDnsCache => {
            run_flush_dns_cache(operation_id, elevation, cancel, on_log).await
        }
        MaintenanceTaskId::ReindexSpotlight => {
            run_reindex_spotlight(target_volume, operation_id, elevation, cancel, on_log).await
        }
        MaintenanceTaskId::FreeUpPurgeableSpace => {
            run_free_up_purgeable_space(operation_id, elevation, cancel, on_log).await
        }
        MaintenanceTaskId::SpeedUpMail => {
            execute_speed_up_mail_async(operation_id, cancel, on_log).await
        }
        MaintenanceTaskId::VerifyStartupDisk => {
            run_verify_startup_disk(operation_id, cancel, on_log).await
        }
        MaintenanceTaskId::RepairHomePermissionsAndLaunchServices => {
            run_repair_home_and_launch_services(operation_id, cancel, on_log).await
        }
        MaintenanceTaskId::PeriodicMaintenance => {
            run_periodic_maintenance(operation_id, cancel, on_log).await
        }
    }
}

/// 聚合全部单项维护任务结果并生成包含成功/失败/拦截计数的批量报告。
pub(crate) fn build_run_report(
    results: Vec<MaintenanceTaskResult>,
    duration_ms: u64,
) -> MaintenanceRunReport {
    let mut succeeded_count: u32 = 0;
    let mut failed_count: u32 = 0;
    let mut blocked_count: u32 = 0;
    let mut total_reclaimed_bytes: u64 = 0;

    for item in &results {
        total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(item.reclaimed_bytes);
        match item.status {
            MaintenanceTaskStatus::Succeeded | MaintenanceTaskStatus::Partial => {
                succeeded_count = succeeded_count.saturating_add(1);
            }
            MaintenanceTaskStatus::Failed => {
                failed_count = failed_count.saturating_add(1);
            }
            MaintenanceTaskStatus::Blocked => {
                blocked_count = blocked_count.saturating_add(1);
            }
            MaintenanceTaskStatus::Cancelled => {}
        }
    }

    MaintenanceRunReport {
        results,
        succeeded_count,
        failed_count,
        blocked_count,
        total_reclaimed_bytes,
        duration_ms,
        completed_at_epoch_secs: now_epoch_secs(),
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "maintenance_tasks_tests.rs"]
mod maintenance_tasks_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "disk_home_tasks_tests.rs"]
mod disk_home_tasks_tests;

#[cfg(test)]
#[path = "metrics_network_tests.rs"]
mod metrics_network_tests;

#[cfg(test)]
#[path = "maintenance_r2_tests.rs"]
mod maintenance_r2_tests;

#[cfg(test)]
#[path = "maintenance_r3_tests.rs"]
mod maintenance_r3_tests;
