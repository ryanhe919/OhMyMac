//! 编排隐私痕迹异步扫描、串行化清理锁、RAII 取消守卫、白名单持久化与操作历史落盘。

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, NewActivityEvent, PrivacyCategory,
    PrivacyCleanOutcome, PrivacyCleanReport, PrivacyFinding, PrivacyScanReport,
};
use omm_protection::PrivacyScanConfig;
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

static PRIVACY_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 隐私扫描与清理操作编号单调递增计数器
type PrivacyGenEntry = (Weak<tokio::sync::Mutex<()>>, Arc<AtomicU64>);
static PRIVACY_CACHE_GENERATIONS: OnceLock<Mutex<HashMap<usize, PrivacyGenEntry>>> =
    OnceLock::new(); // 按引擎实例隔离的隐私扫描缓存代际计数器映射表

/// 在作用域退出或异步任务被取消丢弃时自动置位取消标志并清理登记表的 RAII 守卫。
struct PrivacyCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for PrivacyCancellationGuard<'_> {
    /// 立即通知阻塞工作线程退出、中止桥接任务并移除取消表记录。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

/// 封装隐私任务取消令牌与自动回收 RAII 守卫的生命周期绑定。
struct PrivacyCancelBinding<'a> {
    cancel_flag: Arc<AtomicBool>,
    cancel_signal: Arc<crate::cancellation::CancellationSignal>,
    _guard: PrivacyCancellationGuard<'a>,
}

impl OhMyMacEngine {
    /// 异步扫描浏览器隐私痕迹、系统最近记录与 Wi-Fi 历史，并缓存本次发现快照。
    pub async fn scan_privacy_traces(
        &self,
        operation_id: Option<String>,
    ) -> Result<PrivacyScanReport, DomainError> {
        self.scan_privacy_traces_with_config(None, operation_id)
            .await
    }

    /// 使用可选沙盒配置执行隐私扫描，仅在扫描期间缓存代际未失效时写回内存快照。
    pub(crate) async fn scan_privacy_traces_with_config(
        &self,
        config_override: Option<PrivacyScanConfig>,
        operation_id: Option<String>,
    ) -> Result<PrivacyScanReport, DomainError> {
        let op_id = operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| next_privacy_op_id("scan"));
        let gen_counter = self.privacy_scan_generation_counter();
        let scan_gen = gen_counter.load(Ordering::SeqCst);
        let whitelist = self.persistent_store.list_cookie_whitelist()?;
        let binding = self.bind_privacy_cancellation(op_id);
        let flag = Arc::clone(&binding.cancel_flag);
        let cancel_signal = Arc::clone(&binding.cancel_signal);

        let mut handle = tokio::task::spawn_blocking(move || match config_override {
            Some(cfg) => omm_protection::scan_privacy_traces(&cfg, &whitelist, &flag),
            None => omm_protection::scan_privacy_traces_default(&whitelist, &flag),
        });
        let report = tokio::select! {
            result = &mut handle => flatten_privacy_join(result)?,
            _ = cancel_signal.cancelled() => {
                binding.cancel_flag.store(true, Ordering::SeqCst);
                let _ = handle.await;
                self.invalidate_privacy_scan_cache();
                return Err(DomainError::ProviderFailure {
                    provider: "protection".to_string(),
                    message: "Privacy trace scan cancelled".to_string(),
                });
            }
        };

        if let Ok(mut guard) = self.last_privacy_scan.write()
            && gen_counter.load(Ordering::SeqCst) == scan_gen
        {
            *guard = Some(report.clone());
        }
        Ok(report)
    }

    /// 串行化异步执行选定隐私条目清理或预演，取消竞态下不丢弃已完成结果并同步对账物理移除路径。
    pub async fn clean_privacy_traces(
        &self,
        finding_ids: Vec<String>,
        dry_run: bool,
        operation_id: Option<String>,
    ) -> Result<PrivacyCleanReport, DomainError> {
        self.clean_privacy_traces_with_config(None, finding_ids, dry_run, operation_id)
            .await
    }

    /// 使用可选沙盒配置串行执行隐私清理、落盘活动历史并对账物理移除目标路径。
    pub(crate) async fn clean_privacy_traces_with_config(
        &self,
        config_override: Option<PrivacyScanConfig>,
        finding_ids: Vec<String>,
        dry_run: bool,
        operation_id: Option<String>,
    ) -> Result<PrivacyCleanReport, DomainError> {
        if finding_ids.is_empty() {
            return Err(DomainError::InvalidArgument(
                "at least one privacy finding id is required".to_string(),
            ));
        }
        let _clean_guard = self.privacy_clean_lock.lock().await;
        let op_id = operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| next_privacy_op_id("clean"));
        let whitelist = self.persistent_store.list_cookie_whitelist()?;
        let cached_findings = self
            .last_privacy_scan
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|r| r.findings.clone()));

        let binding = self.bind_privacy_cancellation(op_id);
        let flag = Arc::clone(&binding.cancel_flag);
        let cancel_signal = Arc::clone(&binding.cancel_signal);

        let mut handle = tokio::task::spawn_blocking(move || {
            let findings = match cached_findings {
                Some(items) => items,
                None => match &config_override {
                    Some(cfg) => {
                        omm_protection::scan_privacy_traces(cfg, &whitelist, &flag)?.findings
                    }
                    None => {
                        omm_protection::scan_privacy_traces_default(&whitelist, &flag)?.findings
                    }
                },
            };
            let report = match &config_override {
                Some(cfg) => omm_protection::clean_privacy_traces(
                    cfg,
                    &findings,
                    &finding_ids,
                    &whitelist,
                    dry_run,
                    &flag,
                )?,
                None => omm_protection::clean_privacy_traces_default(
                    &findings,
                    &finding_ids,
                    &whitelist,
                    dry_run,
                    &flag,
                )?,
            };
            let removed_paths = if dry_run {
                Vec::new()
            } else {
                collect_physically_removed_privacy_paths(&findings, &report)
            };
            Ok((report, removed_paths))
        });

        let outcome = tokio::select! {
            result = &mut handle => flatten_privacy_join(result),
            _ = cancel_signal.cancelled() => {
                binding.cancel_flag.store(true, Ordering::SeqCst);
                match handle.await {
                    Ok(Ok(completed)) => Ok(completed),
                    Ok(Err(err)) => Err(err),
                    Err(join_err) => Err(DomainError::ProviderFailure {
                        provider: "protection".to_string(),
                        message: format!("Privacy trace cleanup cancelled ({join_err})"),
                    }),
                }
            }
        };

        if !dry_run {
            self.invalidate_privacy_scan_cache();
        }
        match outcome {
            Ok((report, removed_paths)) => {
                if !dry_run && (report.cleaned_count > 0 || report.failed_count > 0) {
                    self.record_privacy_clean_activity(&report);
                }
                if !dry_run && !removed_paths.is_empty() {
                    let _ = self.reconcile_removed_paths(Vec::new(), removed_paths, false);
                }
                Ok(report)
            }
            Err(err) => Err(err),
        }
    }

    /// 返回当前持久化保存的 Cookie 站点白名单域名有序列表。
    pub fn list_cookie_whitelist(&self) -> Result<Vec<String>, DomainError> {
        self.persistent_store.list_cookie_whitelist()
    }

    /// 规范化并幂等添加一条 Cookie 白名单域名，同步失效扫描缓存并返回最新完整列表。
    pub fn add_cookie_whitelist_domain(&self, domain: &str) -> Result<Vec<String>, DomainError> {
        let _ = self.persistent_store.add_cookie_whitelist_domain(domain)?;
        self.invalidate_privacy_scan_cache();
        self.persistent_store.list_cookie_whitelist()
    }

    /// 从持久化存储移除一条 Cookie 白名单域名，同步失效扫描缓存并返回最新完整列表。
    pub fn remove_cookie_whitelist_domain(&self, domain: &str) -> Result<Vec<String>, DomainError> {
        let _ = self
            .persistent_store
            .remove_cookie_whitelist_domain(domain)?;
        self.invalidate_privacy_scan_cache();
        self.persistent_store.list_cookie_whitelist()
    }

    /// 递增隐私缓存代际计数器并清除内存快照，阻断并发过期扫描回写覆盖。
    pub(crate) fn invalidate_privacy_scan_cache(&self) {
        let gen_counter = self.privacy_scan_generation_counter();
        if let Ok(mut guard) = self.last_privacy_scan.write() {
            gen_counter.fetch_add(1, Ordering::SeqCst);
            *guard = None;
        } else {
            gen_counter.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// 获取当前引擎实例独占的隐私扫描缓存单调代际计数器并顺带回收已销毁引擎条目。
    fn privacy_scan_generation_counter(&self) -> Arc<AtomicU64> {
        let map = PRIVACY_CACHE_GENERATIONS.get_or_init(|| Mutex::new(HashMap::new()));
        let key = Arc::as_ptr(&self.privacy_clean_lock) as usize;
        let weak_self = Arc::downgrade(&self.privacy_clean_lock);
        let mut guard = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((weak_existing, counter)) = guard.get(&key)
            && weak_existing.strong_count() > 0
            && weak_existing.ptr_eq(&weak_self)
        {
            return Arc::clone(counter);
        }
        if guard.len() >= 32 {
            guard.retain(|_, (weak, _)| weak.strong_count() > 0);
        }
        let counter = Arc::new(AtomicU64::new(0));
        guard.insert(key, (weak_self, Arc::clone(&counter)));
        counter
    }

    /// 为单次隐私任务注册取消信号、启动桥接任务并返回自动清理 RAII 绑定。
    fn bind_privacy_cancellation(&self, operation_id: String) -> PrivacyCancelBinding<'_> {
        let cancel_signal = self.register_cancellation(&operation_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let guard = PrivacyCancellationGuard {
            engine: self,
            operation_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };
        PrivacyCancelBinding {
            cancel_flag,
            cancel_signal,
            _guard: guard,
        }
    }

    /// 将真实隐私痕迹清理结果以准确终态持久化写入 SQLite 活动历史表。
    fn record_privacy_clean_activity(&self, report: &PrivacyCleanReport) {
        let status = if report.cleaned_count == 0 && report.failed_count > 0 {
            ActivityStatus::Failed
        } else if report.failed_count > 0 || report.skipped_count > 0 {
            ActivityStatus::Partial
        } else {
            ActivityStatus::Succeeded
        };
        let preserved_cookies: u64 = report.outcomes.iter().fold(0u64, |acc, item| {
            acc.saturating_add(item.preserved_whitelisted_cookies)
        });
        let detail = format!(
            "清理 {} 项，跳过 {} 项，失败 {} 项，保护 {} 个白名单 Cookie",
            report.cleaned_count, report.skipped_count, report.failed_count, preserved_cookies
        );
        let item_count = report
            .cleaned_count
            .saturating_add(report.failed_count)
            .saturating_add(report.skipped_count);
        let event = NewActivityEvent {
            module: ActivityModule::Protection,
            action: "clean_privacy_traces".to_string(),
            title: format!("隐私痕迹清理（{} 项）", report.cleaned_count),
            detail: Some(detail),
            reclaimed_bytes: report.total_reclaimed_bytes,
            item_count,
            status,
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist privacy cleanup activity");
        }
    }
}

/// 展平阻塞线程池任务句柄结果并将线程异常映射为领域错误。
fn flatten_privacy_join<T>(
    joined: Result<Result<T, DomainError>, tokio::task::JoinError>,
) -> Result<T, DomainError> {
    joined.map_err(|err| DomainError::ProviderFailure {
        provider: "protection".to_string(),
        message: format!("privacy worker join error: {err}"),
    })?
}

/// 收集隐私清理中已成功且在磁盘上物理移除或清空内容的路径集合，严格排除原地改写的数据库与属性列表。
fn collect_physically_removed_privacy_paths(
    findings: &[PrivacyFinding],
    report: &PrivacyCleanReport,
) -> Vec<String> {
    let finding_map: HashMap<&str, &PrivacyFinding> = findings
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let mut removed = Vec::new();
    for outcome in &report.outcomes {
        let Some(finding) = finding_map.get(outcome.finding_id.as_str()) else {
            continue;
        };
        if let Some(path) = resolve_physically_removed_target(finding, outcome) {
            removed.push(path);
        }
    }
    removed
}

/// 判定单条隐私清理回执对应的磁盘路径是否已被物理移除或清空目录内容。
fn resolve_physically_removed_target(
    finding: &PrivacyFinding,
    outcome: &PrivacyCleanOutcome,
) -> Option<String> {
    if !outcome.succeeded {
        return None;
    }
    if !matches!(
        finding.category,
        PrivacyCategory::BrowserCache
            | PrivacyCategory::BrowserSession
            | PrivacyCategory::SystemRecentItems
    ) {
        return None;
    }
    let raw_path = finding.target_path.as_deref()?.trim();
    if raw_path.is_empty() {
        return None;
    }
    let path = Path::new(raw_path);
    let file_gone = matches!(
        std::fs::symlink_metadata(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    );
    let dir_emptied = outcome.items_removed > 0
        && matches!(
            finding.category,
            PrivacyCategory::BrowserCache | PrivacyCategory::BrowserSession
        )
        && is_empty_directory(path);
    if file_gone || dir_emptied {
        Some(raw_path.to_string())
    } else {
        None
    }
}

/// 判断给定路径是否为真实非符号链接空目录。
fn is_empty_directory(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    std::fs::read_dir(path)
        .ok()
        .and_then(|mut entries| entries.next())
        .is_none()
}

/// 生成进程内单调递增的隐私保护任务唯一操作编号。
fn next_privacy_op_id(kind: &str) -> String {
    let seq = PRIVACY_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("privacy:{kind}:{}:{seq}", now_epoch_secs())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    /// 在隔离临时主目录构造物理删除类与原地修改类隐私测试夹具。
    fn seed_privacy_reconcile_home(
        home: &Path,
    ) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
        let sfl_dir = home.join("Library/Application Support/com.apple.sharedfilelist");
        let prefs_dir = home.join("Library/Preferences");
        let cookies_dir = home.join("Library/Cookies");
        let chrome_profile = home.join("Library/Application Support/Google/Chrome/Default");
        let chrome_cache = home.join("Library/Caches/Google/Chrome/Default/Cache");
        fs::create_dir_all(&sfl_dir)?;
        fs::create_dir_all(&prefs_dir)?;
        fs::create_dir_all(&cookies_dir)?;
        fs::create_dir_all(&chrome_profile)?;
        fs::create_dir_all(&chrome_cache)?;

        let sfl_file = sfl_dir.join("com.apple.LSSharedFileList.RecentDocuments.sfl3");
        fs::write(&sfl_file, vec![0x44u8; 4_096])?;

        let finder_plist = prefs_dir.join("com.apple.finder.plist");
        fs::write(
            &finder_plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>FXRecentFolders</key><array><string>/tmp/recent</string></array>
  <key>ShowStatusBar</key><true/>
</dict></plist>"#,
        )?;

        let safari_cookies = cookies_dir.join("Cookies.binarycookies");
        let cookie_bytes = omm_protection::build_binary_cookies_bytes(&[
            ("tracker.example", "ad", "drop"),
            (".github.com", "sess", "keep"),
        ]);
        fs::write(&safari_cookies, cookie_bytes)?;

        let cache_blob = chrome_cache.join("entry_01.bin");
        fs::write(&cache_blob, vec![0x55u8; 8_192])?;
        Ok((sfl_file, finder_plist, safari_cookies, chrome_cache))
    }

    /// 校验空间透镜指定父目录中是否存在预期名称的子节点。
    fn has_space_lens_child(
        engine: &OhMyMacEngine,
        session_id: &str,
        target: &Path,
        expected_name: &str,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let parent = target.parent().ok_or("missing parent directory")?;
        let level = engine.query_space_lens_level(session_id, parent, 20)?;
        Ok(level.nodes.iter().any(|node| node.name == expected_name))
    }

    /// 验证隐私扫描在并发失效发生后丢弃过时回写，且仅将物理移除或清空目录的目标送入跨模块对账。
    #[tokio::test]
    async fn privacy_scan_generation_guard_and_physical_only_reconciliation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let (sfl_file, finder_plist, safari_cookies, chrome_cache) =
            seed_privacy_reconcile_home(&home)?;

        let engine = OhMyMacEngine::new_in_memory()?;
        let _ = engine.add_cookie_whitelist_domain("github.com")?;
        let cfg = PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new());

        let report = engine
            .scan_privacy_traces_with_config(Some(cfg.clone()), None)
            .await?;
        assert_eq!(report.findings.len(), 4);
        assert!(
            engine
                .last_privacy_scan
                .read()
                .ok()
                .is_some_and(|g| g.is_some())
        );

        let gen_before = engine
            .privacy_scan_generation_counter()
            .load(Ordering::SeqCst);
        engine.invalidate_privacy_scan_cache();
        assert_eq!(
            engine
                .privacy_scan_generation_counter()
                .load(Ordering::SeqCst),
            gen_before + 1
        );
        if let Ok(mut guard) = engine.last_privacy_scan.write()
            && engine
                .privacy_scan_generation_counter()
                .load(Ordering::SeqCst)
                == gen_before
        {
            *guard = Some(report.clone());
        }
        assert!(
            engine
                .last_privacy_scan
                .read()
                .ok()
                .is_some_and(|g| g.is_none())
        );

        let space_summary = engine.scan_space_lens(home.clone(), None, |_| {}).await?;
        let all_ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
        let clean = engine
            .clean_privacy_traces_with_config(Some(cfg), all_ids, false, None)
            .await?;
        assert_eq!(clean.cleaned_count, 4);
        assert_eq!(clean.failed_count, 0);
        assert!(!sfl_file.exists());
        assert!(finder_plist.exists());
        assert!(safari_cookies.exists());
        assert!(is_empty_directory(&chrome_cache));
        assert!(
            engine
                .last_privacy_scan
                .read()
                .ok()
                .is_some_and(|g| g.is_none())
        );

        assert!(!has_space_lens_child(
            &engine,
            &space_summary.session_id,
            &sfl_file,
            "com.apple.LSSharedFileList.RecentDocuments.sfl3"
        )?);
        assert!(has_space_lens_child(
            &engine,
            &space_summary.session_id,
            &finder_plist,
            "com.apple.finder.plist"
        )?);
        assert!(has_space_lens_child(
            &engine,
            &space_summary.session_id,
            &safari_cookies,
            "Cookies.binarycookies"
        )?);
        assert!(!has_space_lens_child(
            &engine,
            &space_summary.session_id,
            &chrome_cache,
            "Cache"
        )?);
        Ok(())
    }
}
