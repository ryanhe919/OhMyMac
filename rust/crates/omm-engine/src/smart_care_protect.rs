//! 编排智能养护第五「安全防护」实时槽位检查与卡片构造，失败时降级不可用且不覆盖更广缓存报告。

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use omm_domain::{
    DomainError, MalwareScanMode, MalwareScanReport, MalwareScanRequest, MalwareStatusOverview,
    SmartCareCard, SmartCareDimension, SmartCareDimensionStatus,
};
use omm_protection::{MalwareScanConfig, scan_malware, scan_smart_care_quick_malware};

use crate::OhMyMacEngine;
use crate::malware::flatten_malware_join;

const SMART_CARE_PROTECT_HARD_TIMEOUT_SECS: u64 = 10; // 智能养护安全防护快速检查的硬超时秒数，避免受限目录或 TCC 阻塞导致卡死
const SMART_CARE_PROTECT_CANCEL_JOIN_MS: u64 = 500; // 取消智能养护安全检查时等待后台阻塞线程收尾的最大毫秒数

/// 封装智能养护安全防护槽位检查产出的总览、实时快速扫描结果与失败降级原因。
#[derive(Debug, Clone)]
pub(crate) struct ProtectCheckOutcome {
    pub(crate) overview: MalwareStatusOverview,
    pub(crate) live_scan: Option<MalwareScanReport>,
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
                        if self.should_store_smart_care_scan(&report) {
                            self.store_malware_scan_report(&report);
                        }
                        (Some(report), None)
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
        Ok(ProtectCheckOutcome {
            overview,
            live_scan,
            scan_error,
        })
    }
}

/// 基于真实恶意软件检测结果与规则库版本构造智能养护第五「安全防护」实时维度卡片。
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

    let threat_count = outcome
        .live_scan
        .as_ref()
        .map_or(outcome.overview.last_threat_count, |r| {
            r.threats.len() as u32
        });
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
    let detail = format!(
        "已查杀 {scanned_files} 个文件；规则库 v{}（{} 条规则）；隔离区 {quarantine_count} 项。",
        db.version, db.rule_count
    );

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
}
