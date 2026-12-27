//! 编排隐私痕迹异步扫描、串行化清理锁、RAII 取消守卫、白名单持久化与操作历史落盘。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, NewActivityEvent, PrivacyCleanReport,
    PrivacyScanReport,
};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

static PRIVACY_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 隐私扫描与清理操作编号单调递增计数器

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
        let op_id = operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| next_privacy_op_id("scan"));
        let whitelist = self.persistent_store.list_cookie_whitelist()?;
        let binding = self.bind_privacy_cancellation(op_id);
        let flag = Arc::clone(&binding.cancel_flag);
        let cancel_signal = Arc::clone(&binding.cancel_signal);

        let mut handle = tokio::task::spawn_blocking(move || {
            omm_protection::scan_privacy_traces_default(&whitelist, &flag)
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

        if let Ok(mut guard) = self.last_privacy_scan.write() {
            *guard = Some(report.clone());
        }
        Ok(report)
    }

    /// 串行化异步执行选定隐私条目清理或预演，取消竞态下不丢弃已完成结果并准确落盘活动历史。
    pub async fn clean_privacy_traces(
        &self,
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
                None => omm_protection::scan_privacy_traces_default(&whitelist, &flag)?.findings,
            };
            omm_protection::clean_privacy_traces_default(
                &findings,
                &finding_ids,
                &whitelist,
                dry_run,
                &flag,
            )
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
            Ok(report) => {
                if !dry_run && (report.cleaned_count > 0 || report.failed_count > 0) {
                    self.record_privacy_clean_activity(&report);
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

    /// 清除内存中的隐私扫描缓存快照，避免清理或白名单变更后复用过期数据。
    pub(crate) fn invalidate_privacy_scan_cache(&self) {
        if let Ok(mut guard) = self.last_privacy_scan.write() {
            *guard = None;
        }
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

/// 生成进程内单调递增的隐私保护任务唯一操作编号。
fn next_privacy_op_id(kind: &str) -> String {
    let seq = PRIVACY_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("privacy:{kind}:{}:{seq}", now_epoch_secs())
}
