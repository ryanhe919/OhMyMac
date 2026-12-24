//! 异步低开销采集已安装应用包的静态代码签名、Team ID 与公证状态并持久化更新缓存。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{CodeSignStatus, DomainError, InstallSource, NotarizationStatus, SoftwareItem};
use omm_scanner::SoftwareSignatureMetadata;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::OhMyMacEngine;
use crate::cancellation::CancellationSignal;

const SECURITY_INSPECT_CONCURRENCY: usize = 6; // 异步应用签名校验的最大并发任务数
static SECURITY_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 异步签名采集任务递增编号计数器

/// 在作用域退出或异步任务被提前丢弃时自动注销取消信号的 RAII 守卫。
struct CancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
}

impl Drop for CancellationGuard<'_> {
    /// 注销取消表中的当前安全采集任务记录以防取消令牌泄漏。
    fn drop(&mut self) {
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

/// 标识待执行签名采集的单个应用包目标及其实际检验路径。
struct SecurityInspectTarget {
    id: String,
    inspect_path: PathBuf,
}

impl OhMyMacEngine {
    /// 异步采集应用包的客观代码签名、Team ID 与公证状态，支持有界并发、取消与快照持久化。
    pub async fn enrich_software_security_metadata(
        &self,
        app_ids: Option<Vec<String>>,
        operation_id: Option<String>,
    ) -> Result<Vec<SoftwareItem>, DomainError> {
        let op_id = operation_id.unwrap_or_else(next_security_operation_id);
        let cancel_signal = self.register_cancellation(&op_id);
        let _cancel_guard = CancellationGuard {
            engine: self,
            operation_id: op_id,
        };

        let current = self.load_or_seed_software_items();
        if current.is_empty() {
            return Ok(current);
        }

        let targets = select_inspect_targets(&current, app_ids.as_deref());
        if targets.is_empty() {
            return Ok(current);
        }

        let collected = run_bounded_security_inspection(targets, &cancel_signal).await?;
        let updated = self.apply_and_persist_security_metadata(current, &collected);
        Ok(updated)
    }

    /// 刷新软件清单时复用未发生版本或修改时间变化的应用已缓存签名与公证元数据。
    pub(crate) fn preserve_cached_security_metadata(&self, merged: &mut [SoftwareItem]) {
        let mut previous = self.storage.list_all();
        if previous.is_empty()
            && let Ok(Some(persisted)) = self.load_persisted_software_snapshot()
        {
            previous = persisted;
        }
        if previous.is_empty() {
            return;
        }

        let previous_by_id: HashMap<String, SoftwareItem> = previous
            .into_iter()
            .filter(|item| item.code_sign_status != CodeSignStatus::Unknown)
            .map(|item| (item.id.clone(), item))
            .collect();
        if previous_by_id.is_empty() {
            return;
        }

        for item in merged {
            if let Some(cached) = previous_by_id.get(&item.id)
                && metadata_cache_still_valid(item, cached)
            {
                item.code_sign_status = cached.code_sign_status;
                item.signing_team_id = cached.signing_team_id.clone();
                item.notarization_status = cached.notarization_status;
            }
        }
    }

    /// 读取当前内存软件清单，若为空则回退加载持久化快照并回填内存仓库。
    fn load_or_seed_software_items(&self) -> Vec<SoftwareItem> {
        let cached = self.storage.list_all();
        if !cached.is_empty() {
            return cached;
        }
        if let Ok(Some(persisted)) = self.load_persisted_software_snapshot()
            && !persisted.is_empty()
        {
            self.storage.replace_all(persisted.clone());
            return persisted;
        }
        Vec::new()
    }

    /// 将新采集到的安全元数据合并至最新内存清单并持久化写入 SQLite 快照表。
    fn apply_and_persist_security_metadata(
        &self,
        fallback_items: Vec<SoftwareItem>,
        collected: &HashMap<String, SoftwareSignatureMetadata>,
    ) -> Vec<SoftwareItem> {
        let mut latest = self.storage.list_all();
        if latest.is_empty() {
            latest = fallback_items;
        }
        for item in &mut latest {
            if let Some(meta) = collected.get(&item.id) {
                item.code_sign_status = meta.code_sign_status;
                item.signing_team_id = meta.signing_team_id.clone();
                item.notarization_status = meta.notarization_status;
            }
        }
        self.storage.replace_all(latest.clone());
        self.persist_software_snapshot(&latest);
        latest
    }
}

/// 依据并发上限与取消信号异步调度全部目标应用包的代码签名与公证检测任务。
async fn run_bounded_security_inspection(
    targets: Vec<SecurityInspectTarget>,
    cancel_signal: &Arc<CancellationSignal>,
) -> Result<HashMap<String, SoftwareSignatureMetadata>, DomainError> {
    let semaphore = Arc::new(Semaphore::new(SECURITY_INSPECT_CONCURRENCY));
    let mut join_set = JoinSet::new();

    for target in targets {
        if cancel_signal.is_cancelled() {
            join_set.abort_all();
            return Err(security_cancelled_error());
        }
        let sem = Arc::clone(&semaphore);
        let cancel = Arc::clone(cancel_signal);
        join_set.spawn(async move {
            let permit = tokio::select! {
                res = sem.acquire_owned() => res.ok(),
                _ = cancel.cancelled() => None,
            };
            let _permit = permit?;
            if cancel.is_cancelled() {
                return None;
            }
            let meta = tokio::select! {
                res = omm_scanner::inspect_software_signature_metadata_async(&target.inspect_path) => Some(res),
                _ = cancel.cancelled() => None,
            }?;
            Some((target.id, meta))
        });
    }

    let mut collected = HashMap::new();
    loop {
        let next = tokio::select! {
            joined = join_set.join_next() => joined,
            _ = cancel_signal.cancelled() => {
                join_set.abort_all();
                return Err(security_cancelled_error());
            }
        };
        let Some(join_result) = next else {
            break;
        };
        if let Ok(Some((id, meta))) = join_result {
            collected.insert(id, meta);
        }
    }

    if cancel_signal.is_cancelled() {
        return Err(security_cancelled_error());
    }
    Ok(collected)
}

/// 筛选需要采集静态安全元数据的应用包目标，显式指定应用标识时强制重检。
fn select_inspect_targets(
    items: &[SoftwareItem],
    requested_ids: Option<&[String]>,
) -> Vec<SecurityInspectTarget> {
    let filter_set: Option<HashSet<&str>> =
        requested_ids.map(|ids| ids.iter().map(String::as_str).collect());
    let force_recheck = filter_set.is_some();

    items
        .iter()
        .filter(|item| is_security_inspectable_app(item))
        .filter(|item| match &filter_set {
            Some(ids) => ids.contains(item.id.as_str()),
            None => {
                item.code_sign_status == CodeSignStatus::Unknown
                    || item.notarization_status == NotarizationStatus::Unknown
            }
        })
        .filter(|item| {
            force_recheck
                || item.code_sign_status == CodeSignStatus::Unknown
                || item.notarization_status == NotarizationStatus::Unknown
        })
        .map(|item| SecurityInspectTarget {
            id: item.id.clone(),
            inspect_path: PathBuf::from(
                item.resolved_path.as_deref().unwrap_or(&item.install_path),
            ),
        })
        .collect()
}

/// 判断软件条目是否为应执行 macOS 代码签名与公证检测的应用程序包。
fn is_security_inspectable_app(item: &SoftwareItem) -> bool {
    item.source != InstallSource::HomebrewFormula && item.install_path.ends_with(".app")
}

/// 判断新扫描条目是否与缓存条目保持相同的路径、版本与修改时间以便安全复用元数据。
fn metadata_cache_still_valid(fresh: &SoftwareItem, cached: &SoftwareItem) -> bool {
    fresh.install_path == cached.install_path
        && fresh.resolved_path == cached.resolved_path
        && fresh.version == cached.version
        && fresh.bundle_version == cached.bundle_version
        && fresh.last_used_epoch == cached.last_used_epoch
}

/// 生成进程内唯一的安全元数据采集操作标识。
fn next_security_operation_id() -> String {
    let seq = SECURITY_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("software_security:{secs}:{seq}")
}

/// 构造安全元数据采集任务被取消时的统一领域错误。
fn security_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "software_security".to_string(),
        message: "Software security enrichment cancelled".to_string(),
    }
}

#[cfg(test)]
#[path = "software_security_tests.rs"]
mod tests;
