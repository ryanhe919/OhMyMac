//! 编排智能养护第五「安全防护」实时槽位检查与卡片构造，失败时降级不可用且不覆盖更广缓存报告。

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use omm_domain::{
    DomainError, MalwareScanMode, MalwareScanReport, MalwareScanRequest, MalwareStatusOverview,
    RealtimeMalwareAlert, SmartCareCard, SmartCareDimension, SmartCareDimensionStatus,
    normalize_reconcile_path,
};
use omm_protection::{MalwareScanConfig, scan_malware, scan_smart_care_quick_malware};

use crate::OhMyMacEngine;
use crate::malware::flatten_malware_join;

const SMART_CARE_PROTECT_HARD_TIMEOUT_SECS: u64 = 10; // 智能养护安全防护快速检查的硬超时秒数，避免受限目录或 TCC 阻塞导致卡死
const SMART_CARE_PROTECT_CANCEL_JOIN_MS: u64 = 500; // 取消智能养护安全检查时等待后台阻塞线程收尾的最大毫秒数
const ACTIVE_REALTIME_ALERT_QUERY_LIMIT: u32 = 500; // 汇总活跃实时告警参与安全卡片与健康评分的最大条数

/// 封装智能养护安全防护槽位检查产出的总览、生效扫描报告、活跃实时告警与失败降级原因。
#[derive(Debug, Clone)]
pub(crate) struct ProtectCheckOutcome {
    pub(crate) overview: MalwareStatusOverview,
    pub(crate) live_scan: Option<MalwareScanReport>,
    pub(crate) active_realtime_alerts: Vec<RealtimeMalwareAlert>,
    pub(crate) scan_error: Option<String>,
}

impl OhMyMacEngine {
    /// 为智能养护第五槽位执行有界快速恶意软件检查并汇总当前保护状态总览。
    pub(crate) async fn run_smart_care_protect_check(
        &self,
        cancel_signal: &crate::cancellation::CancellationSignal,
    ) -> Result<ProtectCheckOutcome, DomainError> {
        let whitelist = self
            .persistent_store
            .list_malware_whitelist()
            .unwrap_or_default();
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let flag = Arc::clone(&cancel_flag);
        let is_sandboxed = self.malware_sandbox.is_some();
        let rules_dir = self.resolve_malware_rules_dir()?;

        let mut handle = tokio::task::spawn_blocking(move || {
            if is_sandboxed {
                let sandbox_home = rules_dir
                    .parent()
                    .unwrap_or_else(|| Path::new("/tmp"))
                    .to_path_buf();
                let cfg = MalwareScanConfig::for_sandbox(sandbox_home, rules_dir);
                let req = MalwareScanRequest {
                    mode: MalwareScanMode::Quick,
                    custom_paths: Vec::new(),
                    include_default_targets: true,
                };
                scan_malware(&cfg, &req, &whitelist, &flag, |_| {})
            } else {
                scan_smart_care_quick_malware(&whitelist, &flag)
            }
        });

        let timeout_fut = tokio::time::timeout(
            Duration::from_secs(SMART_CARE_PROTECT_HARD_TIMEOUT_SECS),
            &mut handle,
        );
        let (live_scan, scan_error) = tokio::select! {
            timed = timeout_fut => match timed {
                Ok(res) => match flatten_malware_join(res) {
                    Ok(report) => {
                        let effective_report = if self.should_store_smart_care_scan(&report) {
                            self.store_malware_scan_report(&report);
                            report
                        } else {
                            self.last_malware_scan_report().unwrap_or(report)
                        };
                        (Some(effective_report), None)
                    }
                    Err(err) => (None, Some(err.to_string())),
                },
                Err(_) => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    tracing::warn!(
                        timeout_secs = SMART_CARE_PROTECT_HARD_TIMEOUT_SECS,
                        "Smart Care quick malware check timed out; degrading Protect card to Unavailable"
                    );
                    (
                        None,
                        Some(
                            "恶意软件快速检查超时（可能受系统目录访问权限提示或磁盘繁忙影响）"
                                .to_string(),
                        ),
                    )
                }
            },
            _ = cancel_signal.cancelled() => {
                cancel_flag.store(true, Ordering::SeqCst);
                let _ = tokio::time::timeout(
                    Duration::from_millis(SMART_CARE_PROTECT_CANCEL_JOIN_MS),
                    handle,
                )
                .await;
                return Err(DomainError::ProviderFailure {
                    provider: "smart_care".to_string(),
                    message: "Smart Care scan cancelled".to_string(),
                });
            }
        };

        let overview = self.malware_status()?;
        let active_realtime_alerts = self.active_realtime_alerts_for_scoring();
        Ok(ProtectCheckOutcome {
            overview,
            live_scan,
            active_realtime_alerts,
            scan_error,
        })
    }

    /// 读取持久化活跃实时恶意威胁告警列表，供安全卡片与健康评分统一去重统计。
    pub(crate) fn active_realtime_alerts_for_scoring(&self) -> Vec<RealtimeMalwareAlert> {
        self.persistent_store
            .list_realtime_alerts(ACTIVE_REALTIME_ALERT_QUERY_LIMIT, true)
            .unwrap_or_default()
    }

    /// 计算最近生效扫描报告与活跃实时恶意告警去重后的唯一威胁总数，保证卡片与评分口径一致。
    pub(crate) fn effective_malware_threat_count(&self) -> u32 {
        let active_alerts = self.active_realtime_alerts_for_scoring();
        if active_alerts.is_empty() {
            return self.latest_malware_threat_count();
        }
        let last_scan = self.last_malware_scan_report();
        count_unified_malware_threats(last_scan.as_ref(), &active_alerts)
    }
}

/// 合并恶意软件扫描报告与活跃实时告警并按规范路径（无路径时回退 SHA-256）去重，返回唯一活跃威胁总数。
pub(crate) fn count_unified_malware_threats(
    scan: Option<&MalwareScanReport>,
    active_alerts: &[RealtimeMalwareAlert],
) -> u32 {
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut seen_hashes: HashSet<String> = HashSet::new();
    let mut count: u32 = 0;

    if let Some(report) = scan {
        for threat in &report.threats {
            count = count.saturating_add(1);
            let norm_path = normalize_threat_path_for_dedup(&threat.file_path);
            if !norm_path.is_empty() {
                seen_paths.insert(norm_path);
            } else {
                let norm_hash = threat.sha256_hex.trim().to_ascii_lowercase();
                if !norm_hash.is_empty() {
                    seen_hashes.insert(norm_hash);
                }
            }
        }
    }

    for alert in active_alerts {
        if alert.acknowledged || alert.quarantined {
            continue;
        }
        let norm_path = normalize_threat_path_for_dedup(&alert.threat.file_path);
        let norm_hash = alert.threat.sha256_hex.trim().to_ascii_lowercase();
        let duplicated = if !norm_path.is_empty() {
            !seen_paths.insert(norm_path)
        } else {
            !norm_hash.is_empty() && !seen_hashes.insert(norm_hash)
        };
        if !duplicated {
            count = count.saturating_add(1);
        }
    }

    count
}

/// 标准化威胁文件路径用于扫描报告与实时告警去重，非绝对路径回退修剪尾斜杠。
fn normalize_threat_path_for_dedup(raw: &str) -> String {
    let normalized = normalize_reconcile_path(raw);
    if !normalized.is_empty() {
        return normalized;
    }
    raw.trim().trim_end_matches('/').to_string()
}

/// 基于统一去重后的恶意软件检测结果、活跃实时告警与规则库版本构造智能养护第五「安全防护」维度卡片。
pub(crate) fn build_live_protect_card(outcome: &ProtectCheckOutcome) -> SmartCareCard {
    let db = &outcome.overview.rule_db;
    let quarantine_count = outcome.overview.quarantine_count;

    if outcome.live_scan.is_none()
        && let Some(ref error) = outcome.scan_error
    {
        return SmartCareCard {
            dimension: SmartCareDimension::Protect,
            status: SmartCareDimensionStatus::Unavailable,
            headline: "恶意软件检查暂不可用".to_string(),
            detail: format!(
                "本次快速查杀失败：{error}（当前规则库 v{}，隔离区 {quarantine_count} 项）。",
                db.version
            ),
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            issue_count: 0,
            safe_item_count: 0,
            target_section: SmartCareDimension::Protect.target_section().to_string(),
        };
    }

    let unified_count =
        count_unified_malware_threats(outcome.live_scan.as_ref(), &outcome.active_realtime_alerts);
    let threat_count = if outcome.live_scan.is_some() || !outcome.active_realtime_alerts.is_empty()
    {
        unified_count
    } else {
        outcome.overview.last_threat_count
    };
    let scanned_files = outcome
        .live_scan
        .as_ref()
        .map_or(outcome.overview.last_scanned_file_count, |r| {
            r.scanned_file_count
        });

    let (status, headline) = if threat_count > 0 {
        (
            SmartCareDimensionStatus::Actionable,
            format!("发现 {threat_count} 项恶意威胁"),
        )
    } else {
        (
            SmartCareDimensionStatus::Clean,
            "未发现恶意软件威胁".to_string(),
        )
    };
    let active_alert_count = outcome
        .active_realtime_alerts
        .iter()
        .filter(|alert| !alert.acknowledged && !alert.quarantined)
        .count();
    let detail = if active_alert_count > 0 {
        format!(
            "已查杀 {scanned_files} 个文件；含 {active_alert_count} 项活跃实时告警；规则库 v{}（{} 条规则）；隔离区 {quarantine_count} 项。",
            db.version, db.rule_count
        )
    } else {
        format!(
            "已查杀 {scanned_files} 个文件；规则库 v{}（{} 条规则）；隔离区 {quarantine_count} 项。",
            db.version, db.rule_count
        )
    };

    SmartCareCard {
        dimension: SmartCareDimension::Protect,
        status,
        headline,
        detail,
        reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        issue_count: threat_count,
        safe_item_count: 0,
        target_section: SmartCareDimension::Protect.target_section().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::{
        MalwareDetectionLayer, MalwareRuleDbInfo, MalwareSeverity, MalwareThreat,
        MalwareWhitelistMatchKind,
    };

    /// 验证智能养护快速扫描异常时返回 `Unavailable` 卡片（绝不误报 `Clean`）。
    #[test]
    fn protect_card_reports_unavailable_when_live_scan_errors() {
        let outcome = ProtectCheckOutcome {
            overview: MalwareStatusOverview {
                rule_db: MalwareRuleDbInfo {
                    version: 2026_0401,
                    published_epoch_secs: 1_774_992_000,
                    rule_count: 7,
                    hash_count: 3,
                    source: "built-in".to_string(),
                    key_id: "omm-rules-2026-v1".to_string(),
                    bundle_sha256_hex: "0".repeat(64),
                },
                quarantine_count: 1,
                quarantine_total_bytes: 512,
                whitelist_count: 0,
                last_scan_epoch_secs: None,
                last_threat_count: 0,
                last_scanned_file_count: 0,
            },
            live_scan: None,
            active_realtime_alerts: Vec::new(),
            scan_error: Some("HOME environment variable is not set".to_string()),
        };

        let card = build_live_protect_card(&outcome);
        assert_eq!(card.dimension, SmartCareDimension::Protect);
        assert_eq!(card.status, SmartCareDimensionStatus::Unavailable);
        assert!(card.detail.contains("HOME environment variable is not set"));
    }

    /// 验证智能养护局部快速检查不会覆盖更广的深度缓存报告，且冷重启后仍可从 SQLite 快照剪枝威胁。
    #[test]
    fn smart_care_preserves_broader_scan_and_prunes_persisted_snapshot_after_cold_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;
        let threat_path = "/private/tmp/omm-cold-prune-test.bin";
        let threat_sha = "a".repeat(64);
        let deep_report = MalwareScanReport {
            mode: MalwareScanMode::Deep,
            threats: vec![MalwareThreat {
                id: "thr-cold-1".to_string(),
                rule_id: "TEST_RULE".to_string(),
                rule_name: "Test".to_string(),
                family: "Test".to_string(),
                severity: MalwareSeverity::High,
                layer: MalwareDetectionLayer::Sha256Hash,
                file_path: threat_path.to_string(),
                archive_member: None,
                sha256_hex: threat_sha.clone(),
                file_size_bytes: 68,
                description: "desc".to_string(),
                matched_indicators: vec![],
                can_quarantine: true,
                protection_reason: None,
                detected_at_epoch_secs: 1_775_000_000,
            }],
            scanned_file_count: 5_000,
            scanned_archive_entries: 120,
            skipped_whitelisted_count: 0,
            restricted_dir_count: 0,
            rule_db: MalwareRuleDbInfo {
                version: 2026_0401,
                published_epoch_secs: 1_774_992_000,
                rule_count: 7,
                hash_count: 3,
                source: "built-in".to_string(),
                key_id: "omm-rules-2026-v1".to_string(),
                bundle_sha256_hex: "b".repeat(64),
            },
            warnings: vec![],
            duration_ms: 500,
            scanned_at_epoch_secs: 1_775_000_000,
        };
        engine.store_malware_scan_report(&deep_report);

        let partial_quick = MalwareScanReport {
            mode: MalwareScanMode::Quick,
            threats: vec![],
            scanned_file_count: 12,
            scanned_at_epoch_secs: 1_775_000_010,
            ..deep_report.clone()
        };
        assert!(!engine.should_store_smart_care_scan(&partial_quick));

        if let Ok(mut guard) = engine.last_malware_scan.write() {
            *guard = None;
        }
        let _ = engine.add_malware_whitelist(
            MalwareWhitelistMatchKind::Sha256,
            &threat_sha,
            Some("cold prune".to_string()),
        )?;
        let reloaded = engine
            .last_malware_scan_report()
            .ok_or("expected persisted scan report")?;
        assert!(reloaded.threats.is_empty());
        Ok(())
    }

    /// 验证测试构造器 `with_providers` 与 `with_storage` 均自动启用临时恶意软件沙盒，绝不扫描宿主机 `~/Downloads`。
    #[tokio::test]
    async fn test_engine_constructors_isolate_malware_sandbox_from_host_downloads()
    -> Result<(), Box<dyn std::error::Error>> {
        let by_providers = OhMyMacEngine::with_providers(vec![]);
        assert!(by_providers.malware_sandbox.is_some());

        let storage = Arc::new(omm_storage::SqliteStorage::open_in_memory()?);
        let by_storage = OhMyMacEngine::with_storage(vec![], storage);
        assert!(by_storage.malware_sandbox.is_some());

        let signal = crate::cancellation::CancellationSignal::new();
        let outcome = by_storage.run_smart_care_protect_check(&signal).await?;
        let scan = outcome
            .live_scan
            .ok_or("sandboxed smart care protect check should succeed")?;
        assert_eq!(scan.scanned_file_count, 0);
        assert!(outcome.scan_error.is_none());
        Ok(())
    }

    /// 构造用于安全卡片与健康评分统一去重测试的模拟威胁条目。
    fn sample_threat(id: &str, path: &str, sha256: &str) -> MalwareThreat {
        MalwareThreat {
            id: id.to_string(),
            rule_id: "RULE_A".to_string(),
            rule_name: "Threat A".to_string(),
            family: "TestFam".to_string(),
            severity: MalwareSeverity::High,
            layer: MalwareDetectionLayer::Sha256Hash,
            file_path: path.to_string(),
            archive_member: None,
            sha256_hex: sha256.to_string(),
            file_size_bytes: 68,
            description: "desc".to_string(),
            matched_indicators: vec![],
            can_quarantine: true,
            protection_reason: None,
            detected_at_epoch_secs: 1_775_000_000,
        }
    }

    /// 验证保留更广深度扫描威胁时智能养护安全卡片与健康评分口径一致，且与活跃实时告警按路径/SHA-256 去重。
    #[tokio::test]
    async fn protect_card_and_health_score_unify_persisted_scan_and_realtime_alerts()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;
        let threat_a = sample_threat("thr-a", "/private/tmp/omm-unified-a.bin", &"1".repeat(64));
        let deep_report = MalwareScanReport {
            mode: MalwareScanMode::Deep,
            threats: vec![threat_a.clone()],
            scanned_file_count: 2_000,
            scanned_archive_entries: 10,
            skipped_whitelisted_count: 0,
            restricted_dir_count: 0,
            rule_db: MalwareRuleDbInfo {
                version: 2026_0401,
                published_epoch_secs: 1_774_992_000,
                rule_count: 7,
                hash_count: 3,
                source: "built-in".to_string(),
                key_id: "omm-rules-2026-v1".to_string(),
                bundle_sha256_hex: "b".repeat(64),
            },
            warnings: vec![],
            duration_ms: 120,
            scanned_at_epoch_secs: 1_775_000_000,
        };
        engine.store_malware_scan_report(&deep_report);

        let dup_alert = RealtimeMalwareAlert {
            id: "rta-dup".to_string(),
            source: omm_domain::RealtimeAlertSource::FSEventsRealtime,
            threat: MalwareThreat {
                file_path: "/tmp/omm-unified-a.bin".to_string(),
                ..threat_a
            },
            detected_at_epoch_secs: 1_775_000_010,
            acknowledged: false,
            quarantined: false,
        };
        let extra_alert = RealtimeMalwareAlert {
            id: "rta-extra".to_string(),
            source: omm_domain::RealtimeAlertSource::FSEventsRealtime,
            threat: sample_threat("thr-b", "/tmp/omm-unified-b.bin", &"2".repeat(64)),
            detected_at_epoch_secs: 1_775_000_020,
            acknowledged: false,
            quarantined: false,
        };
        let _ = engine.persistent_store.upsert_realtime_alert(&dup_alert)?;
        let _ = engine
            .persistent_store
            .upsert_realtime_alert(&extra_alert)?;

        let signal = crate::cancellation::CancellationSignal::new();
        let outcome = engine.run_smart_care_protect_check(&signal).await?;
        let card = build_live_protect_card(&outcome);
        assert_eq!(card.status, SmartCareDimensionStatus::Actionable);
        assert_eq!(card.issue_count, 2);
        assert_eq!(engine.effective_malware_threat_count(), 2);

        let prefs = omm_domain::SmartCarePreferences {
            include_cleanup: false,
            include_protection: true,
            include_performance: false,
            include_updates: false,
            include_clutter: false,
            deep_scan_enabled: false,
        };
        let report = engine
            .run_smart_care_scan(None, Some(prefs), |_| {})
            .await?;
        let protect_card = report
            .cards
            .iter()
            .find(|c| c.dimension == SmartCareDimension::Protect)
            .ok_or("missing protect card")?;
        assert_eq!(protect_card.status, SmartCareDimensionStatus::Actionable);
        assert_eq!(protect_card.issue_count, 2);
        let malware_factor = report
            .health_score
            .factors
            .iter()
            .find(|f| f.key == "malware_protection")
            .ok_or("missing malware factor")?;
        assert_eq!(malware_factor.impact, -45);
        assert!(malware_factor.detail.contains("2 项"));
        Ok(())
    }
}
