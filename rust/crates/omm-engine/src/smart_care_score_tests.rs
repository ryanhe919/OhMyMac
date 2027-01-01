//! 覆盖物理内存二进制格式化、健康评分摘要无零值拼接及根卷探测的单元测试。

use super::*;

/// 验证理想信号下健康评分为满分且评级为极佳并包含全部五项透明因子。
#[test]
fn perfect_signals_yield_score_100_and_all_factors() {
    let signals = HealthScoreSignals {
        disk_free_bytes: Some(250_000_000_000),
        disk_total_bytes: Some(500_000_000_000),
        days_since_last_cleanup: Some(2),
        outdated_count: 0,
        reclaimable_bytes: 50_000_000,
        safe_reclaimable_bytes: 0,
        declutter_issue_count: 0,
        malware_threat_count: 0,
        has_permission_warnings: false,
    };
    let score = compute_health_score_from_signals(&signals);
    assert_eq!(score.score, 100);
    assert_eq!(score.grade, HealthGrade::Excellent);
    assert_eq!(score.factors.len(), 5);
    assert!(score.factors.iter().all(|f| f.impact == 0));
}

/// 验证极端低磁盘空间、长期未清理、大量更新与高冗余下得分受控且触发高优建议。
#[test]
fn degraded_signals_lower_score_and_generate_prioritized_recommendations() {
    let signals = HealthScoreSignals {
        disk_free_bytes: Some(15_000_000_000),
        disk_total_bytes: Some(500_000_000_000),
        days_since_last_cleanup: Some(60),
        outdated_count: 12,
        reclaimable_bytes: 25_000_000_000,
        safe_reclaimable_bytes: 5_000_000_000,
        declutter_issue_count: 6,
        malware_threat_count: 0,
        has_permission_warnings: true,
    };
    let score = compute_health_score_from_signals(&signals);
    assert!(score.score < 55);
    assert_eq!(score.grade, HealthGrade::NeedsAttention);

    let recs = build_recommendations(&signals);
    assert!(recs.len() >= 5);
    assert_eq!(recs[0].priority, RecommendationPriority::High);
    assert!(recs.iter().any(|r| r.id == "rec:low_disk_space"));
    assert!(recs.iter().any(|r| r.id == "rec:safe_cleanup"));
    assert!(recs.iter().any(|r| r.id == "rec:software_updates"));
    assert!(recs.iter().any(|r| r.id == "rec:declutter_files"));
    assert!(recs.iter().any(|r| r.id == "rec:fda_notice"));
}

/// 验证物理内存二进制格式化将 128 GiB 输出为 128 GB 并对小数与多量级保持一致口径。
#[test]
fn binary_memory_formatter_matches_macos_memory_units() {
    let gib: u64 = 1_073_741_824;
    let mib: u64 = 1_048_576;
    assert_eq!(format_memory_bytes_binary(128 * gib), "128 GB");
    assert_eq!(format_memory_bytes_binary(32 * gib), "32 GB");
    assert_eq!(format_memory_bytes_binary(16 * gib), "16 GB");
    assert_eq!(
        format_memory_bytes_binary((70.29 * (gib as f64)).round() as u64),
        "70.29 GB"
    );
    assert_eq!(
        format_memory_bytes_binary((70.5 * (gib as f64)).round() as u64),
        "70.5 GB"
    );
    assert_eq!(format_memory_bytes_binary(512 * mib), "512 MB");
    assert_eq!(format_memory_bytes_binary(1_024 * gib), "1 TB");
    assert_eq!(format_memory_bytes_binary(1_024), "1 KB");
    assert_eq!(format_memory_bytes_binary(512), "512 B");
}

/// 验证健康评分摘要在各评级与待更新/可回收零与非零组合下均不拼接 0 项或 0 B。
#[test]
fn health_summary_never_formats_zero_outdated_or_zero_bytes() {
    let grades = [
        (95, HealthGrade::Excellent),
        (80, HealthGrade::Good),
        (64, HealthGrade::Fair),
        (42, HealthGrade::NeedsAttention),
    ];
    let outdated_cases = [0u32, 3u32];
    let reclaimable_cases = [0u64, 5_000_000_000u64];

    for (score, grade) in grades {
        for outdated_count in outdated_cases {
            for reclaimable_bytes in reclaimable_cases {
                let signals = HealthScoreSignals {
                    disk_free_bytes: Some(40_000_000_000),
                    disk_total_bytes: Some(500_000_000_000),
                    days_since_last_cleanup: Some(15),
                    outdated_count,
                    reclaimable_bytes,
                    safe_reclaimable_bytes: 0,
                    declutter_issue_count: 0,
                    malware_threat_count: 0,
                    has_permission_warnings: false,
                };
                let summary = build_health_summary(score, grade, &signals);
                assert!(
                    !summary.contains("0 项"),
                    "summary must not contain '0 项': {summary}"
                );
                assert!(
                    !summary.contains("0 B"),
                    "summary must not contain '0 B': {summary}"
                );
                if outdated_count > 0 && grade != HealthGrade::Excellent {
                    assert!(
                        summary.contains("3 项待更新软件"),
                        "expected outdated count in summary for {grade:?}: {summary}"
                    );
                }
                if outdated_count == 0 {
                    assert!(
                        !summary.contains("待更新软件"),
                        "zero outdated must not mention pending updates: {summary}"
                    );
                }
            }
        }
    }

    let malware_only = HealthScoreSignals {
        malware_threat_count: 2,
        ..HealthScoreSignals::default()
    };
    let fair_malware = build_health_summary(65, HealthGrade::Fair, &malware_only);
    let attention_malware = build_health_summary(42, HealthGrade::NeedsAttention, &malware_only);
    assert!(fair_malware.contains("2 项恶意威胁"));
    assert!(attention_malware.contains("2 项恶意威胁"));
}

/// 验证 Unix 根卷容量探测返回有效非零总容量。
#[test]
fn root_volume_space_probe_returns_sane_values() {
    let space = read_root_volume_space();
    if let Some((free, total)) = space {
        assert!(total > 0);
        assert!(free <= total);
    }
}
