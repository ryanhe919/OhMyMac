//! 提供空间透镜扫描上下文、同卷与 Firmlink 边界判断及稀疏/iCloud 真实块计费辅助能力。

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, UNIX_EPOCH};

use omm_domain::{DomainError, ScanProgressEvent, SpaceLensSessionSummary, SpaceNodeKind};
use omm_scanner::now_epoch_secs;

use crate::tree_index::RawSubtree;
use crate::volume_stats::{ScannedVolumeHints, compute_volume_breakdown};

#[cfg(target_os = "macos")]
use std::os::macos::fs::MetadataExt as MacosMetadataExt;

const PROGRESS_THROTTLE_MS: u64 = 75; // 实时进度回调的最小节流间隔毫秒数
pub(crate) const PROGRESS_TOTAL_STEPS: u32 = 100; // 空间透镜扫描进度上报总步长刻度
const APFS_BLOCK_SIZE_BYTES: u64 = 512; // POSIX 与 APFS 磁盘块大小字节基准
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000; // macOS iCloud 仅云端无本地块文件标志位
#[cfg(target_os = "macos")]
const UF_COMPRESSED: u32 = 0x0000_0020; // macOS APFS 内联压缩文件标志位
#[cfg(target_os = "macos")]
const INLINE_COMPRESSED_MAX_BYTES: u64 = 4_096; // 内联压缩小文件保留逻辑长度的最大上限

const MACOS_VIRTUAL_ROOT_EXCLUSIONS: &[&str] = &[
    // 扫描启动卷时必须排除的 macOS Firmlink 数据卷与伪文件系统挂载根路径
    "/System/Volumes",
    "/System/Volumes/Data",
    "/Volumes",
    "/dev",
    "/net",
    "/home",
];

/// 封装扫描期间跨工作线程共享的卷边界、目录/硬链接去重表与进度节流状态。
pub(crate) struct ScanContext<F: Fn(ScanProgressEvent) + Send + Sync> {
    pub(crate) root_dev: u64,
    pub(crate) scanning_startup_root: bool,
    pub(crate) cancel_flag: Arc<AtomicBool>,
    seen_hardlinks: Mutex<HashSet<(u64, u64)>>,
    seen_dirs: Mutex<HashSet<(u64, u64)>>,
    pub(crate) files_scanned: AtomicU64,
    pub(crate) dirs_scanned: AtomicU64,
    pub(crate) app_bytes_scanned: AtomicU64,
    pub(crate) restricted_dirs: AtomicU32,
    pub(crate) hardlink_dedups: AtomicU64,
    last_progress_ms: AtomicU64,
    pub(crate) started_at: Instant,
    pub(crate) on_progress: F,
}

impl<F: Fn(ScanProgressEvent) + Send + Sync> ScanContext<F> {
    /// 创建绑定目标挂载设备号与去重集合的扫描共享上下文。
    pub(crate) fn new(
        root_dev: u64,
        root_ino: u64,
        scanning_startup_root: bool,
        cancel_flag: Arc<AtomicBool>,
        on_progress: F,
    ) -> Self {
        let mut initial_dirs = HashSet::new();
        initial_dirs.insert((root_dev, root_ino));
        Self {
            root_dev,
            scanning_startup_root,
            cancel_flag,
            seen_hardlinks: Mutex::new(HashSet::new()),
            seen_dirs: Mutex::new(initial_dirs),
            files_scanned: AtomicU64::new(0),
            dirs_scanned: AtomicU64::new(0),
            app_bytes_scanned: AtomicU64::new(0),
            restricted_dirs: AtomicU32::new(0),
            hardlink_dedups: AtomicU64::new(0),
            last_progress_ms: AtomicU64::new(0),
            started_at: Instant::now(),
            on_progress,
        }
    }

    /// 检查当前扫描任务是否已收到取消指令。
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    /// 对多硬链接文件执行 `(dev, ino)` 线程安全去重并返回是否首次计入物理占用。
    pub(crate) fn claim_hardlink_first_occurrence(&self, dev: u64, ino: u64) -> bool {
        let mut guard = self
            .seen_hardlinks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let first = guard.insert((dev, ino));
        if !first {
            self.hardlink_dedups.fetch_add(1, Ordering::Relaxed);
        }
        first
    }

    /// 登记目录 `(dev, ino)` 防止 Firmlink 或绑定挂载子树被重复遍历。
    pub(crate) fn claim_directory_visit(&self, dev: u64, ino: u64) -> bool {
        let mut guard = self
            .seen_dirs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert((dev, ino))
    }

    /// 按节流窗口向调用方推送扫描进行中的实时进度事件。
    pub(crate) fn maybe_emit_progress(&self, current_dir: &Path) {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let last = self.last_progress_ms.load(Ordering::Relaxed);
        if elapsed_ms.saturating_sub(last) < PROGRESS_THROTTLE_MS {
            return;
        }
        if self
            .last_progress_ms
            .compare_exchange(last, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let files = self.files_scanned.load(Ordering::Relaxed);
        let dirs = self.dirs_scanned.load(Ordering::Relaxed);
        let step = ((dirs / 16).min(90) as u32).max(5);
        (self.on_progress)(ScanProgressEvent {
            stage: "scanning".to_string(),
            message: format!(
                "正在扫描 {}（{} 文件）",
                display_short_name(current_dir),
                files
            ),
            completed_steps: step,
            total_steps: PROGRESS_TOTAL_STEPS,
            discovered_count: files.min(u32::MAX as u64) as u32,
        });
    }
}

/// 判断给定目录路径是否命中扫描启动卷 `/` 时需排除的 macOS Firmlink 或伪文件系统根路径。
pub fn should_skip_macos_virtual_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    MACOS_VIRTUAL_ROOT_EXCLUSIONS
        .iter()
        .any(|excluded| raw.as_ref() == *excluded)
}

/// 校验子目录是否位于同卷设备边界内、不属于排除的伪挂载点且尚未被访问过。
pub(crate) fn should_enter_subdirectory<F: Fn(ScanProgressEvent) + Send + Sync>(
    child_path: &Path,
    cmeta: &fs::Metadata,
    ctx: &ScanContext<F>,
) -> bool {
    if cmeta.dev() != ctx.root_dev {
        return false;
    }
    if ctx.scanning_startup_root && should_skip_macos_virtual_path(child_path) {
        return false;
    }
    ctx.claim_directory_visit(cmeta.dev(), cmeta.ino())
}

/// 构造符号链接叶子节点而不跟随其指向目标。
pub(crate) fn build_symlink_leaf<F: Fn(ScanProgressEvent) + Send + Sync>(
    path: &Path,
    meta: &fs::Metadata,
    ctx: &ScanContext<F>,
) -> RawSubtree {
    ctx.files_scanned.fetch_add(1, Ordering::Relaxed);
    RawSubtree {
        name: display_short_name(path).into_boxed_str(),
        kind: SpaceNodeKind::File,
        size_bytes: 0,
        apparent_size_bytes: meta.len(),
        item_count: 1,
        is_restricted: false,
        modified_epoch_secs: metadata_mtime_epoch(meta),
        children: Vec::new(),
    }
}

/// 构造常规文件叶子节点，按真实 APFS 块分配计费（排除稀疏与 iCloud 无本地块文件）并去重硬链接。
pub(crate) fn build_regular_file_leaf<F: Fn(ScanProgressEvent) + Send + Sync>(
    path: &Path,
    meta: &fs::Metadata,
    ctx: &ScanContext<F>,
) -> RawSubtree {
    let apparent = meta.len();
    let is_first = if meta.nlink() > 1 {
        ctx.claim_hardlink_first_occurrence(meta.dev(), meta.ino())
    } else {
        true
    };
    let size_bytes = if is_first {
        allocated_file_bytes(meta)
    } else {
        0
    };
    ctx.files_scanned.fetch_add(1, Ordering::Relaxed);

    RawSubtree {
        name: display_short_name(path).into_boxed_str(),
        kind: SpaceNodeKind::File,
        size_bytes,
        apparent_size_bytes: apparent,
        item_count: 1,
        is_restricted: false,
        modified_epoch_secs: metadata_mtime_epoch(meta),
        children: Vec::new(),
    }
}

/// 计算常规文件的真实物理分配字节数，正确将 macOS iCloud 仅云端与稀疏文件计为零额外块占用。
fn allocated_file_bytes(meta: &fs::Metadata) -> u64 {
    #[cfg(target_os = "macos")]
    {
        let flags = meta.st_flags();
        if (flags & SF_DATALESS) != 0 {
            return 0;
        }
        let allocated = meta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES);
        if allocated > 0 {
            return allocated;
        }
        if (flags & UF_COMPRESSED) != 0 && meta.len() <= INLINE_COMPRESSED_MAX_BYTES {
            return meta.len();
        }
        0
    }
    #[cfg(not(target_os = "macos"))]
    {
        meta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES)
    }
}

/// 汇总所有直接子节点的物理占用、逻辑大小、条目计数与受限标志。
pub(crate) fn rollup_children_metrics(children: &[RawSubtree]) -> (u64, u64, u64, bool) {
    let mut size: u64 = 0;
    let mut apparent: u64 = 0;
    let mut items: u64 = 0;
    let mut restricted = false;
    for child in children {
        size = size.saturating_add(child.size_bytes);
        apparent = apparent.saturating_add(child.apparent_size_bytes);
        items = items.saturating_add(child.item_count);
        restricted |= child.is_restricted;
    }
    (size, apparent, items, restricted)
}

/// 汇总扫描计数器与卷空间统计构造完整会话摘要对象。
pub(crate) fn build_session_summary<F: Fn(ScanProgressEvent) + Send + Sync>(
    session_id: &str,
    canonical_root: &Path,
    raw_root: &RawSubtree,
    ctx: &ScanContext<F>,
) -> SpaceLensSessionSummary {
    let root_users_bytes = raw_root
        .children
        .iter()
        .find(|child| child.name.as_ref() == "Users")
        .map(|child| child.size_bytes);
    let root_applications_bytes = raw_root
        .children
        .iter()
        .find(|child| child.name.as_ref() == "Applications")
        .map(|child| child.size_bytes);

    let hints = ScannedVolumeHints {
        total_scanned_bytes: raw_root.size_bytes,
        scanned_app_bytes: ctx.app_bytes_scanned.load(Ordering::Relaxed),
        root_users_bytes,
        root_applications_bytes,
    };
    let volume_breakdown = compute_volume_breakdown(canonical_root, hints);

    SpaceLensSessionSummary {
        session_id: session_id.to_string(),
        root_path: canonical_root.to_string_lossy().to_string(),
        total_scanned_bytes: raw_root.size_bytes,
        total_files: ctx.files_scanned.load(Ordering::Relaxed),
        total_directories: ctx.dirs_scanned.load(Ordering::Relaxed),
        restricted_dir_count: ctx.restricted_dirs.load(Ordering::Relaxed),
        hardlink_dedup_count: ctx.hardlink_dedups.load(Ordering::Relaxed),
        duration_ms: ctx.started_at.elapsed().as_millis() as u64,
        volume_breakdown,
        scanned_at_epoch_secs: now_epoch_secs(),
    }
}

/// 判断目录路径是否属于 `.app` 应用程序包或普通目录。
pub(crate) fn classify_directory_kind(path: &Path) -> SpaceNodeKind {
    let is_app = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    if is_app {
        SpaceNodeKind::AppBundle
    } else {
        SpaceNodeKind::Directory
    }
}

/// 从文件元信息中提取最近修改时间的 Unix 秒级时间戳。
pub(crate) fn metadata_mtime_epoch(meta: &fs::Metadata) -> Option<i64> {
    let modified = meta.modified().ok()?;
    let duration = modified.duration_since(UNIX_EPOCH).ok()?;
    Some(duration.as_secs() as i64)
}

/// 提取路径末尾文件名用于节点与进度展示，根目录回退为 `/`。
pub(crate) fn display_short_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string()
}

/// 构造空间透镜扫描被用户主动取消时返回的领域错误。
pub(crate) fn scan_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "space_lens".to_string(),
        message: "Space Lens scan cancelled".to_string(),
    }
}
