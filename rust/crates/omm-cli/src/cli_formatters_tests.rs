//! 覆盖软件管理、深度清理、云盘、系统指标与性能维护表格渲染器的全部分支。

use omm_domain::{
    AppCacheSummary, AppStorageBreakdown, ArtifactCategory, AssociatedArtifact,
    BatteryMetricsSnapshot, BinaryArchitecture, BrewOutdatedEntry, CategorySummary,
    CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel, CleanupScanReport,
    CloudProviderKind, CloudProviderSummary, CloudScanReport, CloudStorageItem, CodeSignStatus,
    ConfidenceLevel, CpuMetricsSnapshot, DiskMetricsSnapshot, GlobalSpaceReport, InstallSource,
    MaintenanceRunReport, MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus,
    MemoryMetricsSnapshot, MemoryPressureLevel, MetricsSamplingMode, NetworkMetricsSnapshot,
    NetworkSpeedTestResult, NotarizationStatus, OrphanLeftoverGroup, SmartHealthStatus,
    SoftwareItem, SystemMetricsSnapshot, TopConsumerEntry,
};

use crate::commands_cleanup::print_cleanup_report;
use crate::commands_cloud::print_cloud_table;
use crate::commands_metrics::{print_metrics_snapshot, print_speed_test_result};
use crate::commands_perf::print_run_report;
use crate::commands_software::{
    print_brew_outdated, print_scan_table as print_software_table, print_space_report,
    print_storage_breakdown,
};

/// 构造用于表格格式化测试的通用关联产物记录。
fn sample_artifact() -> AssociatedArtifact {
    AssociatedArtifact {
        id: "art-1".to_string(),
        path: "/Users/demo/Library/Caches/com.demo.app".to_string(),
        display_name: "Demo Cache".to_string(),
        size_bytes: Some(2_048_000),
        confidence: ConfidenceLevel::Exact,
        category: ArtifactCategory::Cache,
        reason: "bundle match".to_string(),
        is_protected: false,
        requires_admin: false,
        safe_to_clean: true,
    }
}

/// 验证软件列表、应用存储明细、全局空间报告与 Brew 更新清单渲染分支。
#[test]
fn software_and_space_table_formatters_cover_all_branches() {
    let item = SoftwareItem {
        id: "app:demo".to_string(),
        name: "DemoApp".to_string(),
        bundle_id: Some("com.demo.app".to_string()),
        version: Some("1.2.3".to_string()),
        bundle_version: None,
        source: InstallSource::AppBundle,
        install_path: "/Applications/DemoApp.app".to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::Universal,
        disk_bytes: Some(12_000_000),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::SignedValid,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Notarized,
        is_legacy_32bit: false,
    };
    print_software_table(&[item.clone(), item.clone()], 1);

    let artifact = sample_artifact();
    print_storage_breakdown(
        &item,
        &AppStorageBreakdown {
            app_id: item.id.clone(),
            binary_bytes: 10_000,
            cache_bytes: 20_000,
            user_data_bytes: 30_000,
            other_bytes: 5_000,
            artifacts: vec![artifact.clone()],
            restricted_dir_count: 1,
        },
    );
    print_space_report(&GlobalSpaceReport {
        total_cache_bytes: 2_048_000,
        total_orphan_bytes: 2_048_000,
        total_quick_clean_bytes: 2_048_000,
        app_cache_summaries: vec![AppCacheSummary {
            app_id: "app:demo".to_string(),
            app_name: "DemoApp".to_string(),
            source: InstallSource::AppBundle,
            install_path: "/Applications/DemoApp.app".to_string(),
            is_protected: false,
            cache_bytes: 2_048_000,
            artifact_count: 1,
            categories_summary: "Cache".to_string(),
            artifacts: vec![artifact.clone()],
        }],
        orphan_groups: vec![OrphanLeftoverGroup {
            id: "orph-1".to_string(),
            inferred_name: "Ghost".to_string(),
            bundle_id: None,
            confidence: ConfidenceLevel::Heuristic,
            total_bytes: 2_048_000,
            artifacts: vec![artifact.clone()],
        }],
        quick_clean_items: vec![artifact],
        restricted_dir_count: 1,
    });
    print_brew_outdated(&[
        BrewOutdatedEntry {
            token: "firefox".to_string(),
            is_cask: true,
            installed_versions: vec!["120.0".to_string()],
            current_version: "121.0".to_string(),
            pinned: false,
            installed_on_request: true,
        },
        BrewOutdatedEntry {
            token: "ripgrep".to_string(),
            is_cask: false,
            installed_versions: vec!["14.0".to_string()],
            current_version: "14.1".to_string(),
            pinned: false,
            installed_on_request: true,
        },
        BrewOutdatedEntry {
            token: "pcre2".to_string(),
            is_cask: false,
            installed_versions: vec!["10.42".to_string()],
            current_version: "10.43".to_string(),
            pinned: false,
            installed_on_request: false,
        },
    ]);
}

/// 验证深度清理报告中 Docker 运行时、状态说明与三类风险等级的表格渲染分支。
#[test]
fn cleanup_table_formatter_covers_all_risks_and_notes() {
    let make_clean = |id: &str, risk: CleanupRiskLevel| CleanupItem {
        id: id.to_string(),
        category: CleanupCategory::DockerSlimming,
        subcategory: "image".to_string(),
        title: id.to_string(),
        target_path: format!("/tmp/{id}"),
        resource_id: id.to_string(),
        size_bytes: 1_000_000,
        last_modified_epoch_secs: None,
        inactive_days: Some(30),
        risk,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: risk == CleanupRiskLevel::Safe,
        reason: "unused".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    };
    print_cleanup_report(
        &CleanupScanReport {
            items: vec![
                make_clean("safe", CleanupRiskLevel::Safe),
                make_clean("review", CleanupRiskLevel::ReviewRequired),
                make_clean("prot", CleanupRiskLevel::Protected),
            ],
            category_summaries: vec![
                CategorySummary {
                    category: CleanupCategory::DockerSlimming,
                    item_count: 3,
                    reclaimable_bytes: 3_000_000,
                    protected_count: 1,
                    status_note: Some("OrbStack".to_string()),
                },
                CategorySummary {
                    category: CleanupCategory::OldInstallers,
                    item_count: 0,
                    reclaimable_bytes: 0,
                    protected_count: 0,
                    status_note: None,
                },
            ],
            total_reclaimable_bytes: 3_000_000,
            safe_reclaimable_bytes: 1_000_000,
            scanned_project_roots: Vec::new(),
            scanned_directories: Vec::new(),
            docker_runtime: Some("OrbStack".to_string()),
            docker_available: true,
            warnings: Vec::new(),
            duration_ms: 12,
        },
        2,
    );
}

/// 验证云盘表格渲染中的受限提示、驱逐模式与三类文件状态分支。
#[test]
fn cloud_table_formatter_covers_all_modes_and_states() {
    print_cloud_table(&CloudScanReport {
        providers: vec![
            CloudProviderSummary {
                provider: CloudProviderKind::ICloudDrive,
                display_name: "iCloud Drive".to_string(),
                mount_path: "/tmp/icloud".to_string(),
                downloaded_file_count: 1,
                dataless_file_count: 1,
                local_physical_bytes: 4096,
                cloud_only_logical_bytes: 8192,
                total_logical_bytes: 12288,
                supports_safe_eviction: true,
            },
            CloudProviderSummary {
                provider: CloudProviderKind::Dropbox,
                display_name: "Dropbox".to_string(),
                mount_path: "/tmp/dropbox".to_string(),
                downloaded_file_count: 1,
                dataless_file_count: 0,
                local_physical_bytes: 4096,
                cloud_only_logical_bytes: 0,
                total_logical_bytes: 4096,
                supports_safe_eviction: false,
            },
        ],
        items: vec![
            CloudStorageItem {
                id: "c1".to_string(),
                provider: CloudProviderKind::ICloudDrive,
                display_name: "a.pdf".to_string(),
                path: "/tmp/icloud/a.pdf".to_string(),
                relative_path: "a.pdf".to_string(),
                logical_bytes: 8192,
                physical_bytes: 0,
                is_dataless: true,
                last_accessed_epoch_secs: 1_750_000_000,
                modified_epoch_secs: 1_750_000_000,
                age_days: 10,
                supports_safe_eviction: false,
            },
            CloudStorageItem {
                id: "c2".to_string(),
                provider: CloudProviderKind::ICloudDrive,
                display_name: "b.pdf".to_string(),
                path: "/tmp/icloud/b.pdf".to_string(),
                relative_path: "b.pdf".to_string(),
                logical_bytes: 4096,
                physical_bytes: 4096,
                is_dataless: false,
                last_accessed_epoch_secs: 1_750_000_000,
                modified_epoch_secs: 1_750_000_000,
                age_days: 20,
                supports_safe_eviction: true,
            },
            CloudStorageItem {
                id: "c3".to_string(),
                provider: CloudProviderKind::Dropbox,
                display_name: "c.pdf".to_string(),
                path: "/tmp/dropbox/c.pdf".to_string(),
                relative_path: "c.pdf".to_string(),
                logical_bytes: 4096,
                physical_bytes: 4096,
                is_dataless: false,
                last_accessed_epoch_secs: 1_750_000_000,
                modified_epoch_secs: 1_750_000_000,
                age_days: 30,
                supports_safe_eviction: false,
            },
        ],
        total_local_physical_bytes: 8192,
        total_cloud_only_logical_bytes: 8192,
        total_downloaded_files: 2,
        total_dataless_files: 1,
        restricted_dir_count: 1,
        warnings: Vec::new(),
        duration_ms: 8,
    });
}

/// 验证实时指标、电池可用与不可用、网络测速及维护执行回执的表格渲染分支。
#[test]
fn metrics_and_perf_table_formatters_cover_all_branches() {
    print_speed_test_result(&NetworkSpeedTestResult {
        download_mbps: 450.25,
        upload_mbps: 110.5,
        responsiveness_rpm: Some(1500),
        interface_name: Some("en0".to_string()),
        duration_ms: 3000,
        measured_at_epoch_secs: 1_750_000_000,
    });
    print_speed_test_result(&NetworkSpeedTestResult {
        download_mbps: 100.0,
        upload_mbps: 50.0,
        responsiveness_rpm: None,
        interface_name: None,
        duration_ms: 1000,
        measured_at_epoch_secs: 1_750_000_000,
    });
    let mut snapshot = SystemMetricsSnapshot {
        mode: MetricsSamplingMode::ActivePopover,
        sampled_at_epoch_secs: 1_750_000_000,
        disk: DiskMetricsSnapshot {
            volume_path: "/".to_string(),
            volume_name: "Macintosh HD".to_string(),
            total_bytes: 500_000_000_000,
            used_bytes: 250_000_000_000,
            available_bytes: 250_000_000_000,
            purgeable_bytes: 1_000_000_000,
            smart_status: SmartHealthStatus::Verified,
            temperature_celsius: Some(36.5),
        },
        memory: MemoryMetricsSnapshot {
            total_bytes: 16_000_000_000,
            used_bytes: 8_000_000_000,
            active_bytes: 4_000_000_000,
            wired_bytes: 2_000_000_000,
            compressed_bytes: 1_000_000_000,
            swap_used_bytes: 0,
            pressure: MemoryPressureLevel::Normal,
            top_processes: vec![TopConsumerEntry {
                pid: 42,
                name: "demo-proc".to_string(),
                cpu_percent: 12.5,
                memory_bytes: 512_000_000,
            }],
        },
        cpu: CpuMetricsSnapshot {
            total_usage_percent: 18.2,
            per_core_usage_percent: vec![18.2],
            core_count: 8,
            uptime_secs: 3600,
            temperature_celsius: None,
            top_processes: vec![TopConsumerEntry {
                pid: 42,
                name: "demo-proc".to_string(),
                cpu_percent: 12.5,
                memory_bytes: 512_000_000,
            }],
        },
        network: NetworkMetricsSnapshot {
            interface_name: Some("en0".to_string()),
            upload_bytes_per_sec: 1024,
            download_bytes_per_sec: 2048,
            local_ip: Some("192.168.1.2".to_string()),
            public_ip: None,
            wifi_ssid: None,
            wifi_ssid_hidden_no_location_permission: false,
            wifi_rssi_dbm: None,
            link_up: true,
        },
        battery: BatteryMetricsSnapshot {
            is_available: true,
            charge_percent: Some(85),
            is_charging: false,
            is_plugged_in: true,
            max_capacity_percent: Some(96.5),
            cycle_count: Some(120),
            power_watts: Some(12.3),
            temperature_celsius: Some(31.2),
            time_remaining_mins: None,
            condition: Some("Normal".to_string()),
        },
        trash_total_bytes: 1024,
        external_devices: Vec::new(),
    };
    print_metrics_snapshot(&snapshot);
    snapshot.battery.charge_percent = None;
    snapshot.battery.max_capacity_percent = None;
    snapshot.battery.cycle_count = None;
    snapshot.battery.power_watts = None;
    print_metrics_snapshot(&snapshot);
    snapshot.battery.is_available = false;
    print_metrics_snapshot(&snapshot);
}

/// 验证系统性能维护执行报告表格渲染器覆盖成功回执。
#[test]
fn perf_run_report_formatter_covers_summary() {
    print_run_report(&MaintenanceRunReport {
        results: vec![MaintenanceTaskResult {
            task_id: MaintenanceTaskId::VerifyStartupDisk,
            status: MaintenanceTaskStatus::Succeeded,
            summary: "verified".to_string(),
            detail: String::new(),
            before_metric: None,
            after_metric: None,
            reclaimed_bytes: 0,
            duration_ms: 50,
            requires_admin_elevation: false,
            logs: Vec::new(),
        }],
        succeeded_count: 1,
        failed_count: 0,
        blocked_count: 0,
        total_reclaimed_bytes: 0,
        duration_ms: 50,
        completed_at_epoch_secs: 1_750_000_000,
    });
}
