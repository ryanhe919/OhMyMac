//! 提供隐私痕迹清理核心引擎，整合六大主流浏览器选择性清理、系统最近记录与 Wi-Fi 历史治理。

mod browser_clean;
mod browser_privacy;
mod browser_safari;
mod browser_sqlite;
mod path_safety;
mod process_guard;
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

pub use browser_privacy::RUNNING_BROWSER_SKIP_REASON;
pub use process_guard::{detect_running_browsers, parse_running_browsers_from_ps_output};
pub use safari_cookies::{build_binary_cookies_bytes, inspect_binary_cookies};
pub use wifi_history::{
    build_wifi_findings, parse_preferred_wireless_networks, parse_wifi_hardware_port,
    validate_wifi_interface, validate_wifi_ssid,
};

/// 配置单次隐私扫描与清理执行的主目录范围、运行态覆写及系统子命令开关。
#[derive(Debug, Clone)]
pub struct PrivacyScanConfig {
    /// 目标用户主目录绝对路径。
    pub home_dir: PathBuf,
    /// 可选测试注入的运行中浏览器集合，为空时实时查询宿主进程表。
    pub running_browsers_override: Option<HashSet<BrowserKind>>,
    /// 是否包含系统首选 Wi-Fi 历史记录扫描。
    pub include_wifi: bool,
    /// 清理 `.sfl3` 后是否向 `sharedfilelistd` 发送刷新信号。
    pub refresh_daemons: bool,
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

    /// 解析当前生效的运行中浏览器集合。
    fn resolve_running_browsers(&self) -> HashSet<BrowserKind> {
        self.running_browsers_override
            .clone()
            .unwrap_or_else(detect_running_browsers)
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

    let running_set = config.resolve_running_browsers();
    let mut running_browsers: Vec<BrowserKind> = running_set.iter().copied().collect();
    running_browsers.sort();

    let browser_out =
        browser_privacy::scan_all_browsers(&config.home_dir, &running_set, cookie_whitelist);
    check_cancelled(cancel_flag)?;

    let mut warnings = browser_out.warnings;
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

/// 按给定发现快照与目标标识列表执行隐私清理，清理前实时复核浏览器运行态与白名单。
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

    let running_now = config.resolve_running_browsers();
    let index: HashMap<&str, &PrivacyFinding> = cached_findings
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();

    let mut seen = HashSet::new();
    let mut outcomes = Vec::new();
    let mut warnings = Vec::new();
    let mut cleaned_count = 0u32;
    let mut skipped_count = 0u32;
    let mut failed_count = 0u32;
    let mut total_reclaimed_bytes = 0u64;

    for raw_id in finding_ids {
        check_cancelled(cancel_flag)?;
        let id = raw_id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        let outcome = match index.get(id) {
            Some(finding) => {
                clean_single_finding(config, finding, &running_now, cookie_whitelist, dry_run)
            }
            None => PrivacyCleanOutcome {
                finding_id: id.to_string(),
                succeeded: false,
                items_removed: 0,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: Some(format!("unknown privacy finding id: {id}")),
            },
        };
        tally_outcome(
            &outcome,
            &mut cleaned_count,
            &mut skipped_count,
            &mut failed_count,
            &mut total_reclaimed_bytes,
            &mut warnings,
        );
        outcomes.push(outcome);
    }

    Ok(PrivacyCleanReport {
        dry_run,
        outcomes,
        cleaned_count,
        skipped_count,
        failed_count,
        total_reclaimed_bytes,
        warnings,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// 按条目隐私类别路由至对应的浏览器、系统最近记录或无线网络清理处理器。
fn clean_single_finding(
    config: &PrivacyScanConfig,
    finding: &PrivacyFinding,
    running_now: &HashSet<BrowserKind>,
    cookie_whitelist: &[String],
    dry_run: bool,
) -> PrivacyCleanOutcome {
    match finding.category {
        PrivacyCategory::SystemRecentItems => recent_items::clean_recent_item(
            &config.home_dir,
            finding,
            dry_run,
            config.refresh_daemons,
        ),
        PrivacyCategory::WifiHistory => wifi_history::clean_wifi_finding(finding, dry_run),
        _ => browser_clean::clean_browser_finding(
            &config.home_dir,
            finding,
            running_now,
            cookie_whitelist,
            dry_run,
        ),
    }
}

/// 累计单条清理回执的成功、跳过、失败统计及告警文本。
fn tally_outcome(
    outcome: &PrivacyCleanOutcome,
    cleaned_count: &mut u32,
    skipped_count: &mut u32,
    failed_count: &mut u32,
    total_reclaimed_bytes: &mut u64,
    warnings: &mut Vec<String>,
) {
    if outcome.succeeded {
        *cleaned_count = cleaned_count.saturating_add(1);
        *total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(outcome.bytes_reclaimed);
    } else if let Some(ref reason) = outcome.skipped_reason {
        *skipped_count = skipped_count.saturating_add(1);
        warnings.push(format!("{}: {reason}", outcome.finding_id));
    } else {
        *failed_count = failed_count.saturating_add(1);
        if let Some(ref err) = outcome.error {
            warnings.push(format!("{}: {err}", outcome.finding_id));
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
