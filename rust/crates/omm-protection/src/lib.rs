//! 提供隐私痕迹清理核心引擎，整合六大主流浏览器选择性清理、系统最近记录与 Wi-Fi 历史治理。

mod browser_clean;
mod browser_firefox;
mod browser_privacy;
mod browser_safari;
mod browser_sqlite;
mod login_home;
mod malware_archive;
mod malware_crypto;
mod malware_fs;
mod malware_heuristics;
mod malware_net;
mod malware_rules;
mod malware_scan_io;
mod malware_scanner;
mod malware_signatures;
mod malware_targets;
mod malware_updater;
mod malware_worker;
mod path_safety;
mod process_guard;
mod quarantine;
mod quarantine_io;
pub mod realtime;
mod recent_items;
mod safari_cookies;
mod wifi_history;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use omm_domain::{
    BrowserKind, DomainError, PrivacyCategory, PrivacyCleanOutcome, PrivacyCleanReport,
    PrivacyFinding, PrivacyScanReport,
};

pub use browser_clean::PROCESS_GUARD_UNAVAILABLE_SKIP_REASON;
pub use browser_privacy::RUNNING_BROWSER_SKIP_REASON;
pub use malware_crypto::{
    Sha256Hasher, ct_eq_bytes, hex_decode, hex_encode, sha256_bytes, sha256_hex,
    sign_ed25519_with_seed, transform_quarantine_payload, verify_ed25519_signature,
};
pub use malware_rules::{
    CompiledMalwareRuleSet, MaliciousHashRecord, MalwareRule, MalwareRuleSetPayload, RuleCondition,
    RuleEvaluationMatch, validate_ruleset_payload,
};
pub use malware_scan_io::{FileReadOutcome, read_file_and_full_sha256_bounded};
pub use malware_scanner::{
    MAX_SCAN_FILE_BYTES, MalwareScanConfig, scan_malware, scan_malware_default,
    scan_smart_care_quick_malware,
};
pub use malware_signatures::{
    BASELINE_KEY_ID, BASELINE_PUBLISHED_EPOCH_SECS, BASELINE_RULESET_VERSION,
    BASELINE_TRUSTED_PUBKEY_HEX, TrustedRulePublicKey, build_baseline_ruleset_payload,
    compile_baseline_ruleset, default_trusted_rule_public_keys,
};
pub use malware_updater::{
    MAX_RULE_BUNDLE_BYTES, SignedRuleBundleEnvelope, apply_rule_bundle_from_file,
    build_rule_signing_message, default_rules_dir, load_active_ruleset,
    load_active_ruleset_default, sign_rule_bundle_with_seed, update_rules_from_https_url,
    validate_https_update_url, verify_and_apply_rule_bundle,
};
pub use path_safety::{AtomicFileBackup, is_real_login_home, validate_sqlite_sidecars_no_symlink};
pub use process_guard::{
    detect_running_browsers_strict, parse_running_browsers_from_ps_output,
    resolve_running_browsers_from_ps_result,
};
pub use quarantine::{QuarantineMetadataInput, QuarantineVault};
pub use realtime::{
    DEFAULT_EXCLUDED_DIR_NAMES, FilterDecision, INCOMPLETE_DOWNLOAD_SUFFIXES, IncrementalScanInput,
    IncrementalScanOutput, MAX_PENDING_REALTIME_EVENTS, RealtimeAlertCallback,
    RealtimeMonitorConfig, RealtimeMonitorHandle, RealtimePathFilter,
    default_high_risk_watch_paths, is_incomplete_download_path, resolve_existing_watch_roots,
    scan_malware_incremental,
};
pub use safari_cookies::{
    build_binary_cookies_bytes, inspect_binary_cookies, verify_binary_cookies_checksum,
};
pub use wifi_history::{
    build_wifi_findings, parse_preferred_wireless_networks, parse_wifi_hardware_port,
    validate_wifi_interface, validate_wifi_ssid,
};

/// 配置单次隐私扫描与清理执行的主目录范围、运行态覆写及系统子命令开关。
#[derive(Debug, Clone)]
pub struct PrivacyScanConfig {
    /// 目标用户主目录绝对路径。
    pub home_dir: PathBuf,
    /// 可选测试注入的运行中浏览器集合，为空时实时失败闭环查询宿主进程表。
    pub running_browsers_override: Option<HashSet<BrowserKind>>,
    /// 是否包含系统首选 Wi-Fi 历史记录扫描。
    pub include_wifi: bool,
    /// 清理 `.sfl3` 或访达偏好后是否向真实登录用户会话的系统守护进程发送刷新信号。
    pub refresh_daemons: bool,
}

/// 聚合批量隐私清理逐项回执计数、释放体积、告警与批尾守护进程刷新标记的具名累加器。
#[derive(Debug, Default)]
struct CleanAccumulator {
    outcomes: Vec<PrivacyCleanOutcome>,
    warnings: Vec<String>,
    cleaned_count: u32,
    skipped_count: u32,
    failed_count: u32,
    total_reclaimed_bytes: u64,
    needs_sfl_refresh: bool,
    needs_cfprefsd_flush: bool,
}

impl CleanAccumulator {
    /// 合并单条清理回执并更新成功、跳过、失败统计与告警集合。
    fn record(&mut self, outcome: PrivacyCleanOutcome) {
        if outcome.succeeded {
            self.cleaned_count = self.cleaned_count.saturating_add(1);
            self.total_reclaimed_bytes = self
                .total_reclaimed_bytes
                .saturating_add(outcome.bytes_reclaimed);
        } else if let Some(ref reason) = outcome.skipped_reason {
            self.skipped_count = self.skipped_count.saturating_add(1);
            self.warnings
                .push(format!("{}: {reason}", outcome.finding_id));
        } else {
            self.failed_count = self.failed_count.saturating_add(1);
            if let Some(ref err) = outcome.error {
                self.warnings.push(format!("{}: {err}", outcome.finding_id));
            }
        }
        self.outcomes.push(outcome);
    }
}

impl PrivacyScanConfig {
    /// 基于当前系统 `HOME` 环境变量构造默认生产隐私扫描配置。
    pub fn for_current_user() -> Result<Self, DomainError> {
        let home = std::env::var_os("HOME").ok_or_else(|| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "HOME environment variable is not set".to_string(),
        })?;
        Ok(Self {
            home_dir: PathBuf::from(home),
            running_browsers_override: None,
            include_wifi: true,
            refresh_daemons: true,
        })
    }

    /// 构造用于沙盒化单测与安全测试的隔离主目录配置。
    pub fn for_sandbox(home_dir: PathBuf, running_browsers: HashSet<BrowserKind>) -> Self {
        Self {
            home_dir,
            running_browsers_override: Some(running_browsers),
            include_wifi: false,
            refresh_daemons: false,
        }
    }

    /// 面向只读扫描阶段解析运行中浏览器集合（进程查询异常时保守锁定全部浏览器并告警）。
    pub(crate) fn resolve_running_browsers_for_scan(
        &self,
        warnings: &mut Vec<String>,
    ) -> HashSet<BrowserKind> {
        match &self.running_browsers_override {
            Some(overridden) => overridden.clone(),
            None => process_guard::detect_running_browsers_for_scan(warnings),
        }
    }

    /// 面向写入清理路径严格解析运行中浏览器集合（进程查询异常时失败闭环返回错误）。
    pub(crate) fn resolve_running_browsers_strict(
        &self,
    ) -> Result<HashSet<BrowserKind>, DomainError> {
        match &self.running_browsers_override {
            Some(overridden) => Ok(overridden.clone()),
            None => process_guard::detect_running_browsers_strict(),
        }
    }
}

/// 使用默认当前用户配置执行全量隐私痕迹只读扫描。
pub fn scan_privacy_traces_default(
    cookie_whitelist: &[String],
    cancel_flag: &AtomicBool,
) -> Result<PrivacyScanReport, DomainError> {
    let config = PrivacyScanConfig::for_current_user()?;
    scan_privacy_traces(&config, cookie_whitelist, cancel_flag)
}

/// 按指定配置执行浏览器、系统最近记录与 Wi-Fi 历史只读扫描。
pub fn scan_privacy_traces(
    config: &PrivacyScanConfig,
    cookie_whitelist: &[String],
    cancel_flag: &AtomicBool,
) -> Result<PrivacyScanReport, DomainError> {
    let started = Instant::now();
    check_cancelled(cancel_flag)?;

    let mut warnings = Vec::new();
    let running_set = config.resolve_running_browsers_for_scan(&mut warnings);
    let mut running_browsers: Vec<BrowserKind> = running_set.iter().copied().collect();
    running_browsers.sort();

    let browser_out =
        browser_privacy::scan_all_browsers(&config.home_dir, &running_set, cookie_whitelist);
    check_cancelled(cancel_flag)?;

    warnings.extend(browser_out.warnings);
    let mut findings = browser_out.findings;

    let mut recent = recent_items::scan_recent_items(&config.home_dir, &mut warnings);
    findings.append(&mut recent);
    check_cancelled(cancel_flag)?;

    if config.include_wifi {
        let mut wifi = wifi_history::scan_wifi_history(&mut warnings);
        findings.append(&mut wifi);
    }
    check_cancelled(cancel_flag)?;

    let total_size_bytes = findings
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let total_item_count = findings
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.item_count));

    Ok(PrivacyScanReport {
        findings,
        cookie_whitelist: cookie_whitelist.to_vec(),
        running_browsers,
        safari_fda_restricted: browser_out.safari_fda_restricted,
        total_size_bytes,
        total_item_count,
        warnings,
        duration_ms: started.elapsed().as_millis() as u64,
        scanned_at_epoch_secs: omm_scanner::now_epoch_secs(),
    })
}

/// 使用默认当前用户配置执行隐私痕迹批量清理或无写入预演。
pub fn clean_privacy_traces_default(
    cached_findings: &[PrivacyFinding],
    finding_ids: &[String],
    cookie_whitelist: &[String],
    dry_run: bool,
    cancel_flag: &AtomicBool,
) -> Result<PrivacyCleanReport, DomainError> {
    let config = PrivacyScanConfig::for_current_user()?;
    clean_privacy_traces(
        &config,
        cached_findings,
        finding_ids,
        cookie_whitelist,
        dry_run,
        cancel_flag,
    )
}

/// 按给定发现快照与目标标识列表执行隐私清理，逐项实时失败闭环复核浏览器运行态并在批尾统一刷新守护进程。
pub fn clean_privacy_traces(
    config: &PrivacyScanConfig,
    cached_findings: &[PrivacyFinding],
    finding_ids: &[String],
    cookie_whitelist: &[String],
    dry_run: bool,
    cancel_flag: &AtomicBool,
) -> Result<PrivacyCleanReport, DomainError> {
    if finding_ids.is_empty() {
        return Err(DomainError::InvalidArgument(
            "at least one privacy finding id is required".to_string(),
        ));
    }
    let started = Instant::now();
    check_cancelled(cancel_flag)?;

    let index: HashMap<&str, &PrivacyFinding> = cached_findings
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();

    let mut seen = HashSet::new();
    let mut acc = CleanAccumulator::default();

    for raw_id in finding_ids {
        check_cancelled(cancel_flag)?;
        let id = raw_id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        match index.get(id) {
            Some(finding) => {
                clean_single_finding(config, finding, cookie_whitelist, dry_run, &mut acc);
            }
            None => acc.record(PrivacyCleanOutcome {
                finding_id: id.to_string(),
                succeeded: false,
                items_removed: 0,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: Some(format!("unknown privacy finding id: {id}")),
            }),
        }
    }

    if !dry_run && config.refresh_daemons && is_real_login_home(&config.home_dir) {
        if acc.needs_sfl_refresh {
            recent_items::refresh_sharedfilelist_daemon();
        }
        if acc.needs_cfprefsd_flush {
            recent_items::flush_finder_preferences_daemon();
        }
    }

    Ok(PrivacyCleanReport {
        dry_run,
        outcomes: acc.outcomes,
        cleaned_count: acc.cleaned_count,
        skipped_count: acc.skipped_count,
        failed_count: acc.failed_count,
        total_reclaimed_bytes: acc.total_reclaimed_bytes,
        warnings: acc.warnings,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// 按条目隐私类别路由至对应的浏览器、系统最近记录或无线网络清理处理器并更新累加状态。
fn clean_single_finding(
    config: &PrivacyScanConfig,
    finding: &PrivacyFinding,
    cookie_whitelist: &[String],
    dry_run: bool,
    acc: &mut CleanAccumulator,
) {
    match finding.category {
        PrivacyCategory::SystemRecentItems => {
            let effect = recent_items::clean_recent_item(&config.home_dir, finding, dry_run);
            if effect.sfl_cleaned {
                acc.needs_sfl_refresh = true;
            }
            if effect.finder_plist_cleaned {
                acc.needs_cfprefsd_flush = true;
            }
            acc.record(effect.outcome);
        }
        PrivacyCategory::WifiHistory => {
            acc.record(wifi_history::clean_wifi_finding(finding, dry_run));
        }
        _ => {
            acc.record(browser_clean::clean_browser_finding(
                config,
                finding,
                cookie_whitelist,
                dry_run,
            ));
        }
    }
}

/// 检测取消标志位并在任务被取消时立即返回中断错误。
fn check_cancelled(cancel_flag: &AtomicBool) -> Result<(), DomainError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "privacy operation cancelled".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "protection_internal_tests.rs"]
mod protection_internal_tests;

#[cfg(test)]
#[path = "protection_r2_tests.rs"]
mod protection_r2_tests;

#[cfg(test)]
#[path = "protection_r3_tests.rs"]
mod protection_r3_tests;

#[cfg(test)]
#[path = "protection_r4_tests.rs"]
mod protection_r4_tests;

#[cfg(test)]
#[path = "protection_r5_tests.rs"]
mod protection_r5_tests;

#[cfg(test)]
#[path = "protection_r6_tests.rs"]
mod protection_r6_tests;

#[cfg(test)]
#[path = "protection_r7_tests.rs"]
mod protection_r7_tests;
