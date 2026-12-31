//! 异步低开销采集已安装应用包的静态代码签名、Team ID 与公证状态，并基于防篡改指纹持久化缓存。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    BinaryArchitecture, CodeSignStatus, DomainError, InstallSource, NotarizationStatus,
    SoftwareItem, normalize_reconcile_path,
};
use omm_scanner::SoftwareSignatureMetadata;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::OhMyMacEngine;
use crate::cancellation::{CancellationGuard, CancellationSignal};

const SECURITY_INSPECT_CONCURRENCY: usize = 6; // 异步应用签名校验的最大并发任务数
const SNAPSHOT_KEY_SECURITY_FINGERPRINTS: &str = "software_security_fingerprints"; // 应用签名防篡改指纹持久化快照键名
static SECURITY_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 异步签名采集任务递增编号计数器

/// 记录单个文件或目录用于检测内容与元数据篡改的纳秒级时间戳和尺寸。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileStatStamp {
    len: u64,
    mtime_secs: i64,
    mtime_nanos: i64,
    ctime_secs: i64,
    ctime_nanos: i64,
}

/// 记录应用包内关键子目录的条目数、总字节数及最新纳秒级修改时间摘要。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirSummaryStamp {
    dir_stamp: Option<FileStatStamp>,
    entry_count: u64,
    total_bytes: u64,
    max_mtime_secs: i64,
    max_mtime_nanos: i64,
    max_ctime_secs: i64,
    max_ctime_nanos: i64,
}

/// 聚合应用包签名敏感属性的防篡改指纹，任一可执行文件、资源或签名文件变更即令缓存失效。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BundleSecurityFingerprint {
    install_path: String,
    resolved_path: Option<String>,
    version: Option<String>,
    bundle_version: Option<String>,
    disk_bytes: Option<u64>,
    architecture: BinaryArchitecture,
    is_legacy_32bit: bool,
    info_plist: Option<FileStatStamp>,
    code_resources: Option<FileStatStamp>,
    main_executable: Option<FileStatStamp>,
    macos_dir_summary: DirSummaryStamp,
    resources_dir_summary: DirSummaryStamp,
    code_signature_dir_summary: DirSummaryStamp,
}

/// 持久化在 SQLite 快照中的单个应用签名检测结果及对应采集前指纹。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedSecurityRecord {
    fingerprint: BundleSecurityFingerprint,
    code_sign_status: CodeSignStatus,
    signing_team_id: Option<String>,
    notarization_status: NotarizationStatus,
}

/// 标识待执行签名采集的单个应用包目标及其采集前防篡改指纹。
struct SecurityInspectTarget {
    id: String,
    inspect_path: PathBuf,
    fingerprint: BundleSecurityFingerprint,
}

/// 记录单个应用包完成签名校验后的结果及其采集前指纹。
struct EnrichedSecurityEntry {
    fingerprint: BundleSecurityFingerprint,
    metadata: SoftwareSignatureMetadata,
}

/// 异步在阻塞线程池为软件清单中所有应用包批量计算签名敏感防篡改指纹。
pub(crate) async fn compute_inventory_fingerprints_async(
    items: &[SoftwareItem],
) -> HashMap<String, BundleSecurityFingerprint> {
    let candidates: Vec<SoftwareItem> = items
        .iter()
        .filter(|item| is_security_inspectable_app(item))
        .cloned()
        .collect();
    if candidates.is_empty() {
        return HashMap::new();
    }
    tokio::task::spawn_blocking(move || {
        candidates
            .par_iter()
            .map(|item| (item.id.clone(), compute_bundle_fingerprint(item)))
            .collect()
    })
    .await
    .unwrap_or_default()
}

impl OhMyMacEngine {
    /// 异步采集应用包的客观代码签名、Team ID 与公证状态，支持有界并发、取消与防篡改缓存持久化。
    pub async fn enrich_software_security_metadata(
        &self,
        app_ids: Option<Vec<String>>,
        operation_id: Option<String>,
    ) -> Result<Vec<SoftwareItem>, DomainError> {
        self.enrich_software_security_metadata_with(app_ids, operation_id, |path| async move {
            omm_scanner::inspect_software_signature_metadata_async(&path).await
        })
        .await
    }

    /// 使用可注入的异步签名探测函数执行有界并发采集、取消检查与代际安全落盘。
    pub(crate) async fn enrich_software_security_metadata_with<F, Fut>(
        &self,
        app_ids: Option<Vec<String>>,
        operation_id: Option<String>,
        inspector: F,
    ) -> Result<Vec<SoftwareItem>, DomainError>
    where
        F: Fn(PathBuf) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SoftwareSignatureMetadata> + Send,
    {
        let op_id = operation_id.unwrap_or_else(next_security_operation_id);
        let cancel_guard = CancellationGuard::register(self, op_id);
        let cancel_signal = cancel_guard.signal();

        let (start_generation, current) = self.load_or_seed_software_items_with_generation();
        if current.is_empty() {
            return Ok(current);
        }

        let selected_items = select_inspect_items(&current, app_ids.as_deref());
        if selected_items.is_empty() {
            return Ok(current);
        }

        let targets = build_targets_with_fingerprints_async(selected_items).await;
        if cancel_signal.is_cancelled() {
            return Err(security_cancelled_error());
        }

        let collected =
            run_bounded_security_inspection_with(targets, cancel_signal, Arc::new(inspector))
                .await?;
        self.commit_security_metadata(start_generation, current, collected, cancel_signal)
    }

    /// 在应用瘦身或重签后清除应用安全指纹快照并失效对应缓存软件条目的签名与体积元数据。
    pub(crate) fn invalidate_software_security_for_bundle(&self, bundle_path: &str) {
        let _ = self
            .persistent_store
            .delete_scan_snapshot(SNAPSHOT_KEY_SECURITY_FINGERPRINTS);
        let normalized_target = normalize_reconcile_path(bundle_path);
        if normalized_target.is_empty() {
            return;
        }
        let _guard = self
            .inventory_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut items = self.storage.list_all();
        let mut changed = false;
        for item in &mut items {
            let install_norm = normalize_reconcile_path(&item.install_path);
            let resolved_norm = item
                .resolved_path
                .as_deref()
                .map(normalize_reconcile_path)
                .unwrap_or_default();
            if install_norm == normalized_target || resolved_norm == normalized_target {
                item.code_sign_status = CodeSignStatus::Unknown;
                item.signing_team_id = None;
                item.notarization_status = NotarizationStatus::Unknown;
                item.disk_bytes = None;
                changed = true;
            }
        }
        if changed {
            self.inventory_generation.fetch_add(1, Ordering::SeqCst);
            self.storage.replace_all(items.clone());
            self.persist_software_snapshot(&items);
        }
    }

    /// 刷新软件清单时仅当实时应用包防篡改指纹完全匹配才复用已缓存的签名与公证结果。
    pub(crate) fn preserve_cached_security_metadata(
        &self,
        merged: &mut [SoftwareItem],
        fresh_fingerprints: &HashMap<String, BundleSecurityFingerprint>,
    ) {
        let records = self.load_security_fingerprint_records();
        if records.is_empty() {
            return;
        }
        for item in merged {
            if let Some(fresh_fp) = fresh_fingerprints.get(&item.id)
                && let Some(cached) = records.get(&item.id)
                && cached.code_sign_status != CodeSignStatus::Unknown
                && cached.fingerprint == *fresh_fp
            {
                item.code_sign_status = cached.code_sign_status;
                item.signing_team_id = cached.signing_team_id.clone();
                item.notarization_status = cached.notarization_status;
            }
        }
    }

    /// 在持锁状态下原子读取当前软件清单及扫描代际，空缓存时回退加载持久化快照。
    fn load_or_seed_software_items_with_generation(&self) -> (u64, Vec<SoftwareItem>) {
        let _guard = self
            .inventory_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cached = self.storage.list_all();
        if !cached.is_empty() {
            return (self.inventory_generation.load(Ordering::SeqCst), cached);
        }
        if let Ok(Some(persisted)) = self.load_persisted_software_snapshot()
            && !persisted.is_empty()
        {
            self.storage.replace_all(persisted.clone());
            return (self.inventory_generation.load(Ordering::SeqCst), persisted);
        }
        (self.inventory_generation.load(Ordering::SeqCst), Vec::new())
    }

    /// 校验取消状态与扫描代际后原子合并安全元数据并持久化清单与指纹快照。
    fn commit_security_metadata(
        &self,
        start_generation: u64,
        fallback_items: Vec<SoftwareItem>,
        collected: HashMap<String, EnrichedSecurityEntry>,
        cancel_signal: &CancellationSignal,
    ) -> Result<Vec<SoftwareItem>, DomainError> {
        let _guard = self
            .inventory_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cancel_signal.is_cancelled() {
            return Err(security_cancelled_error());
        }

        let current_generation = self.inventory_generation.load(Ordering::SeqCst);
        let mut latest = self.storage.list_all();
        if current_generation != start_generation {
            return Ok(latest);
        }
        if latest.is_empty() {
            latest = fallback_items;
        }

        let mut records = self.load_security_fingerprint_records();
        for item in &mut latest {
            let Some(entry) = collected.get(&item.id) else {
                continue;
            };
            item.code_sign_status = entry.metadata.code_sign_status;
            item.signing_team_id = entry.metadata.signing_team_id.clone();
            item.notarization_status = entry.metadata.notarization_status;
            if entry.metadata.code_sign_status != CodeSignStatus::Unknown {
                records.insert(
                    item.id.clone(),
                    CachedSecurityRecord {
                        fingerprint: entry.fingerprint.clone(),
                        code_sign_status: entry.metadata.code_sign_status,
                        signing_team_id: entry.metadata.signing_team_id.clone(),
                        notarization_status: entry.metadata.notarization_status,
                    },
                );
            } else {
                records.remove(&item.id);
            }
        }

        self.save_security_fingerprint_records(&records);
        self.storage.replace_all(latest.clone());
        self.persist_software_snapshot(&latest);
        Ok(latest)
    }

    /// 从 SQLite 快照表加载已持久化的应用安全元数据防篡改指纹映射。
    fn load_security_fingerprint_records(&self) -> HashMap<String, CachedSecurityRecord> {
        self.persistent_store
            .load_snapshot_value(SNAPSHOT_KEY_SECURITY_FINGERPRINTS)
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// 将更新后的应用安全元数据防篡改指纹映射写入 SQLite 快照表。
    fn save_security_fingerprint_records(&self, records: &HashMap<String, CachedSecurityRecord>) {
        if let Err(err) = self
            .persistent_store
            .save_snapshot_value(SNAPSHOT_KEY_SECURITY_FINGERPRINTS, records)
        {
            tracing::warn!(error = %err, "failed to persist software security fingerprints");
        }
    }
}

/// 在阻塞线程池中为待检测应用包预先采集 TOCTOU 安全的防篡改指纹。
async fn build_targets_with_fingerprints_async(
    items: Vec<SoftwareItem>,
) -> Vec<SecurityInspectTarget> {
    tokio::task::spawn_blocking(move || {
        items
            .par_iter()
            .map(|item| SecurityInspectTarget {
                id: item.id.clone(),
                inspect_path: PathBuf::from(
                    item.resolved_path.as_deref().unwrap_or(&item.install_path),
                ),
                fingerprint: compute_bundle_fingerprint(item),
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

/// 依据并发上限与取消信号异步调度全部目标应用包的代码签名与公证检测任务。
async fn run_bounded_security_inspection_with<F, Fut>(
    targets: Vec<SecurityInspectTarget>,
    cancel_signal: &Arc<CancellationSignal>,
    inspector: Arc<F>,
) -> Result<HashMap<String, EnrichedSecurityEntry>, DomainError>
where
    F: Fn(PathBuf) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = SoftwareSignatureMetadata> + Send,
{
    let semaphore = Arc::new(Semaphore::new(SECURITY_INSPECT_CONCURRENCY));
    let mut join_set = JoinSet::new();

    for target in targets {
        if cancel_signal.is_cancelled() {
            join_set.abort_all();
            return Err(security_cancelled_error());
        }
        let sem = Arc::clone(&semaphore);
        let cancel = Arc::clone(cancel_signal);
        let inspect_fn = Arc::clone(&inspector);
        join_set.spawn(async move {
            let permit = tokio::select! {
                res = sem.acquire_owned() => res.ok(),
                _ = cancel.cancelled() => None,
            };
            let _permit = permit?;
            if cancel.is_cancelled() {
                return None;
            }
            let metadata = tokio::select! {
                res = inspect_fn(target.inspect_path) => Some(res),
                _ = cancel.cancelled() => None,
            }?;
            Some((
                target.id,
                EnrichedSecurityEntry {
                    fingerprint: target.fingerprint,
                    metadata,
                },
            ))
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
        if let Ok(Some((id, entry))) = join_result {
            collected.insert(id, entry);
        }
    }

    if cancel_signal.is_cancelled() {
        return Err(security_cancelled_error());
    }
    Ok(collected)
}

/// 筛选需要采集静态安全元数据的应用包条目，显式指定应用标识时强制重检。
fn select_inspect_items(
    items: &[SoftwareItem],
    requested_ids: Option<&[String]>,
) -> Vec<SoftwareItem> {
    let filter_set: Option<HashSet<&str>> =
        requested_ids.map(|ids| ids.iter().map(String::as_str).collect());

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
        .cloned()
        .collect()
}

/// 计算单个应用包针对 Info.plist、签名资源、主程序与关键子目录的防篡改指纹。
fn compute_bundle_fingerprint(item: &SoftwareItem) -> BundleSecurityFingerprint {
    let bundle_path = Path::new(item.resolved_path.as_deref().unwrap_or(&item.install_path));
    let info_plist_path = bundle_path.join("Contents/Info.plist");
    let code_resources_path = bundle_path.join("Contents/_CodeSignature/CodeResources");
    let macos_dir = bundle_path.join("Contents/MacOS");
    let resources_dir = bundle_path.join("Contents/Resources");
    let code_sig_dir = bundle_path.join("Contents/_CodeSignature");

    let main_exec_stamp = omm_scanner::read_app_bundle_plist_info(bundle_path)
        .and_then(|info| info.executable_name)
        .map(|name| macos_dir.join(name))
        .and_then(|path| stat_path(&path));

    BundleSecurityFingerprint {
        install_path: item.install_path.clone(),
        resolved_path: item.resolved_path.clone(),
        version: item.version.clone(),
        bundle_version: item.bundle_version.clone(),
        disk_bytes: item.disk_bytes,
        architecture: item.architecture,
        is_legacy_32bit: item.is_legacy_32bit,
        info_plist: stat_path(&info_plist_path),
        code_resources: stat_path(&code_resources_path),
        main_executable: main_exec_stamp,
        macos_dir_summary: summarize_directory_shallow(&macos_dir),
        resources_dir_summary: summarize_directory_shallow(&resources_dir),
        code_signature_dir_summary: summarize_directory_shallow(&code_sig_dir),
    }
}

/// 读取单个文件或目录的纳秒级修改时间、状态变更时间及字节长度。
fn stat_path(path: &Path) -> Option<FileStatStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some(FileStatStamp {
        len: meta.len(),
        mtime_secs: meta.mtime(),
        mtime_nanos: meta.mtime_nsec(),
        ctime_secs: meta.ctime(),
        ctime_nanos: meta.ctime_nsec(),
    })
}

/// 汇总目标目录直接子项的条目数、总字节数及最大纳秒级时间戳以捕捉就地篡改。
fn summarize_directory_shallow(dir: &Path) -> DirSummaryStamp {
    let mut summary = DirSummaryStamp {
        dir_stamp: stat_path(dir),
        ..Default::default()
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return summary;
    };
    for entry in entries.flatten() {
        let Some(stamp) = stat_path(&entry.path()) else {
            continue;
        };
        summary.entry_count = summary.entry_count.saturating_add(1);
        summary.total_bytes = summary.total_bytes.saturating_add(stamp.len);
        if (stamp.mtime_secs, stamp.mtime_nanos) > (summary.max_mtime_secs, summary.max_mtime_nanos)
        {
            summary.max_mtime_secs = stamp.mtime_secs;
            summary.max_mtime_nanos = stamp.mtime_nanos;
        }
        if (stamp.ctime_secs, stamp.ctime_nanos) > (summary.max_ctime_secs, summary.max_ctime_nanos)
        {
            summary.max_ctime_secs = stamp.ctime_secs;
            summary.max_ctime_nanos = stamp.ctime_nanos;
        }
    }
    summary
}

/// 判断软件条目是否为应执行 macOS 代码签名与公证检测的应用程序包。
fn is_security_inspectable_app(item: &SoftwareItem) -> bool {
    item.source != InstallSource::HomebrewFormula && item.install_path.ends_with(".app")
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
