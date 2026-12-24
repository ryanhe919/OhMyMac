//! 实现相似图片第一阶段安全并行发现、目录边界校验与 Rayon 并行感知哈希提取入口。

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Instant, UNIX_EPOCH};

use omm_domain::{
    DomainError, MacOsSafetyGuard, SafetyGuard, ScanProgressEvent, SimilarImageBucket,
    SimilarImageCandidate, SimilarImagePreScanReport,
};
use rayon::prelude::*;

use crate::prune::validate_clean_absolute_path;
use crate::similar_images_bucket::cluster_candidates_impl;
use crate::similar_images_decoder::decode_image_for_hashing;
use crate::similar_images_hash::{
    canonical_image_format, compute_dhash_and_phash, stable_candidate_id,
};

const PROGRESS_TOTAL_STEPS: u32 = 100; // 相似图片第一阶段预扫描进度总刻度
const PROGRESS_EMIT_INTERVAL: u64 = 64; // 并行哈希阶段推送进度回调的文件间隔步长

const SKIPPED_DIR_NAMES: &[&str] = &[
    // 发现图片时必须跳过的代码仓库元数据与构建依赖目录名称
    ".git",
    "node_modules",
    "target",
    ".Trash",
];

const SKIPPED_PACKAGE_EXTENSIONS: &[&str] = &[
    // 发现图片时必须跳过的应用程序包与 Apple 托管照片图库扩展名
    "app",
    "framework",
    "photoslibrary",
    "photolibrary",
    "bundle",
    "kext",
    "xpc",
];

const BLOCKED_ROOT_EXACT: &[&str] = &[
    // 禁止作为相似图片扫描根目录的系统核心目录精确路径列表
    "/",
    "/applications",
    "/applications/utilities",
    "/library",
    "/system",
    "/system/volumes",
    "/users",
    "/volumes",
    "/bin",
    "/sbin",
    "/dev",
    "/etc",
    "/var",
    "/private",
    "/private/etc",
    "/private/var",
    "/usr",
    "/opt",
];

const BLOCKED_HOME_EXACT: &[&str] = &[
    // 禁止直接作为扫描根目录的用户主目录自身及核心资源库目录
    "",
    "library",
    "library/application support",
    "library/caches",
    "library/containers",
    "library/group containers",
    "library/keychains",
];

/// 描述第一阶段相似图片并行预扫描所需的目录、时间窗口、汉明距离与取消控制参数。
#[derive(Debug, Clone)]
pub struct SimilarImagesScanOptions {
    /// 待扫描的目录绝对路径列表（为空时自动回退至用户常见媒体目录）。
    pub scan_roots: Vec<PathBuf>,
    /// 拍摄时间窗口最大间隔秒数（0 表示忽略时间窗口限制）。
    pub time_window_secs: u64,
    /// 第一阶段允许进入同一候选桶的最大感知哈希汉明距离。
    pub max_hamming_distance: u32,
    /// 供调用方触发即时协作取消的共享原子标志。
    pub cancel_flag: Arc<AtomicBool>,
}

/// 封装文件系统遍历阶段收集到的单张待解码图片基础文件信息。
struct DiscoveredImageFile {
    path: PathBuf,
    file_name: String,
    format: &'static str,
    size_bytes: u64,
    modified_epoch_secs: i64,
}

/// 维护同卷安全目录遍历阶段的去重集合、待遍历目录栈与已发现图片列表。
struct DiscoveryState {
    seen_dirs: HashSet<(u64, u64)>,
    seen_files: HashSet<(u64, u64)>,
    stack: Vec<PathBuf>,
    discovered: Vec<DiscoveredImageFile>,
}

/// 提供相似图片第一阶段异步与同步扫描、并行哈希及快速预分桶的无状态服务门面。
#[derive(Debug, Default, Clone, Copy)]
pub struct SimilarImagesService;

impl SimilarImagesService {
    /// 在 Tokio 阻塞线程池中异步执行相似图片第一阶段并行预扫描，避免阻塞异步运行时。
    pub async fn prescan_async<F>(
        options: SimilarImagesScanOptions,
        on_progress: F,
    ) -> Result<SimilarImagePreScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        tokio::task::spawn_blocking(move || Self::prescan_blocking(options, on_progress))
            .await
            .map_err(|err| DomainError::ProviderFailure {
                provider: "similar_images".to_string(),
                message: format!("similar images worker join error: {err}"),
            })?
    }

    /// 同步执行安全目录校验、图片文件发现、Rayon 并行感知哈希提取与多波段快速分桶。
    pub fn prescan_blocking<F>(
        options: SimilarImagesScanOptions,
        on_progress: F,
    ) -> Result<SimilarImagePreScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let started = Instant::now();
        let guard = MacOsSafetyGuard;
        ensure_not_cancelled(&options.cancel_flag)?;

        emit_progress(&on_progress, "init", "正在校验相似图片扫描目录…", 0, 0);
        let (roots, mut warnings) = resolve_scan_roots(&options.scan_roots, &guard);
        ensure_not_cancelled(&options.cancel_flag)?;

        let discovered = discover_images_across_roots(&roots, &guard, &options.cancel_flag)?;
        ensure_not_cancelled(&options.cancel_flag)?;

        let total_discovered = discovered.len() as u64;
        emit_progress(
            &on_progress,
            "hashing",
            &format!("正在并行计算 {} 张图片的感知哈希…", total_discovered),
            15,
            total_discovered.min(u32::MAX as u64) as u32,
        );

        let (candidates, skipped_unreadable_count) =
            hash_discovered_images(&discovered, &options.cancel_flag, &on_progress)?;
        ensure_not_cancelled(&options.cancel_flag)?;

        emit_progress(
            &on_progress,
            "bucketing",
            "正在按感知哈希与拍摄时间窗口分桶…",
            85,
            candidates.len().min(u32::MAX as usize) as u32,
        );

        let total_images_scanned = candidates.len() as u64;
        let buckets = Self::cluster_candidates(
            candidates,
            options.time_window_secs,
            options.max_hamming_distance,
            &options.cancel_flag,
        )?;

        if roots.is_empty() && !options.scan_roots.is_empty() {
            warnings.push("指定的图片扫描目录均未通过安全校验或不存在".to_string());
        }

        emit_progress(
            &on_progress,
            "completed",
            &format!(
                "第一阶段初筛完成：{} 张图片，{} 个候选组",
                total_images_scanned,
                buckets.len()
            ),
            PROGRESS_TOTAL_STEPS,
            total_images_scanned.min(u32::MAX as u64) as u32,
        );

        Ok(SimilarImagePreScanReport {
            scanned_roots: roots
                .into_iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect(),
            total_images_scanned,
            skipped_unreadable_count,
            buckets,
            warnings,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// 使用时间窗口滑动与 8x8 位精确多索引哈希将候选图片按感知哈希距离快速分桶。
    pub fn cluster_candidates(
        candidates: Vec<SimilarImageCandidate>,
        time_window_secs: u64,
        max_hamming_distance: u32,
        cancel_flag: &AtomicBool,
    ) -> Result<Vec<SimilarImageBucket>, DomainError> {
        cluster_candidates_impl(
            candidates,
            time_window_secs,
            max_hamming_distance,
            cancel_flag,
        )
    }
}

/// 在已校验规范根目录列表中安全遍历同卷文件系统并收集全部受支持图片路径。
fn discover_images_across_roots(
    roots: &[PathBuf],
    guard: &dyn SafetyGuard,
    cancel_flag: &AtomicBool,
) -> Result<Vec<DiscoveredImageFile>, DomainError> {
    let mut state = DiscoveryState {
        seen_dirs: HashSet::new(),
        seen_files: HashSet::new(),
        stack: Vec::new(),
        discovered: Vec::new(),
    };

    for root in roots {
        ensure_not_cancelled(cancel_flag)?;
        let Ok(root_meta) = fs::symlink_metadata(root) else {
            continue;
        };
        let root_dev = root_meta.dev();
        state.seen_dirs.clear();
        state.seen_dirs.insert((root_dev, root_meta.ino()));
        state.stack.clear();
        state.stack.push(root.clone());

        while let Some(dir) = state.stack.pop() {
            ensure_not_cancelled(cancel_flag)?;
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                ensure_not_cancelled(cancel_flag)?;
                inspect_discovered_entry(&entry.path(), root_dev, guard, &mut state);
            }
        }
    }

    Ok(state.discovered)
}

/// 分类检查单个目录项，强制不跟随符号链接、同卷边界、目录 inode 去重与安全路径守卫。
fn inspect_discovered_entry(
    child: &Path,
    root_dev: u64,
    guard: &dyn SafetyGuard,
    state: &mut DiscoveryState,
) {
    let Ok(meta) = fs::symlink_metadata(child) else {
        return;
    };
    if meta.file_type().is_symlink() || meta.dev() != root_dev {
        return;
    }
    if meta.is_dir() {
        if !should_skip_directory(child) && state.seen_dirs.insert((meta.dev(), meta.ino())) {
            state.stack.push(child.to_path_buf());
        }
        return;
    }
    if !meta.is_file() {
        return;
    }
    let Some(format) = canonical_image_format(child) else {
        return;
    };
    if guard.validate_removable(child).is_err()
        || !state.seen_files.insert((meta.dev(), meta.ino()))
    {
        return;
    }
    let file_name = child
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let modified_epoch_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    state.discovered.push(DiscoveredImageFile {
        path: child.to_path_buf(),
        file_name,
        format,
        size_bytes: meta.len(),
        modified_epoch_secs,
    });
}

/// 使用 Rayon 并行解码全部已发现图片的缩略图并提取 64 位 dHash、pHash 与 EXIF 元数据。
fn hash_discovered_images<F: Fn(ScanProgressEvent) + Send + Sync>(
    files: &[DiscoveredImageFile],
    cancel_flag: &AtomicBool,
    on_progress: &F,
) -> Result<(Vec<SimilarImageCandidate>, u32), DomainError> {
    let total = files.len().max(1) as u64;
    let processed = AtomicU64::new(0);
    let skipped = AtomicU32::new(0);

    let results: Vec<Option<SimilarImageCandidate>> = files
        .par_iter()
        .map(|file| {
            if cancel_flag.load(Ordering::Relaxed) {
                return None;
            }
            let done = processed.fetch_add(1, Ordering::Relaxed) + 1;
            if done.is_multiple_of(PROGRESS_EMIT_INTERVAL) {
                let step = 15 + ((done * 68) / total).min(68) as u32;
                emit_progress(
                    on_progress,
                    "hashing",
                    &format!("已分析 {done}/{total} 张图片…"),
                    step,
                    done.min(u32::MAX as u64) as u32,
                );
            }
            let Some(decoded) = decode_image_for_hashing(&file.path) else {
                skipped.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let (dhash, phash) = compute_dhash_and_phash(&decoded.luma_32x32);
            let path_str = file.path.to_string_lossy().to_string();
            Some(SimilarImageCandidate {
                id: stable_candidate_id(&path_str),
                path: path_str,
                file_name: file.file_name.clone(),
                size_bytes: file.size_bytes,
                width: decoded.width,
                height: decoded.height,
                dhash,
                phash,
                captured_epoch_secs: decoded.captured_epoch_secs,
                modified_epoch_secs: file.modified_epoch_secs,
                exif_score: decoded.exif_score,
                format: file.format.to_string(),
            })
        })
        .collect();

    ensure_not_cancelled(cancel_flag)?;
    let candidates = results.into_iter().flatten().collect();
    Ok((candidates, skipped.load(Ordering::Relaxed)))
}

/// 校验并解析扫描根目录列表，为空时自动回退至当前用户常见图片与文档目录。
fn resolve_scan_roots(
    requested: &[PathBuf],
    guard: &dyn SafetyGuard,
) -> (Vec<PathBuf>, Vec<String>) {
    if requested.is_empty() {
        let mut defaults = Vec::new();
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            for sub in ["Pictures", "Downloads", "Desktop", "Documents"] {
                let candidate = home.join(sub);
                if let Ok(valid) = validate_similar_scan_root(&candidate, guard) {
                    defaults.push(valid);
                }
            }
        }
        return (defaults, Vec::new());
    }

    let mut validated = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = BTreeSet::new();
    for root in requested {
        match validate_similar_scan_root(root, guard) {
            Ok(canon) => {
                if seen.insert(canon.clone()) {
                    validated.push(canon);
                }
            }
            Err(err) => warnings.push(format!(
                "已跳过不安全或无效图片扫描目录（{}）：{err}",
                root.display()
            )),
        }
    }
    (validated, warnings)
}

/// 严格校验单个相似图片扫描根目录，拒绝路径穿越、符号链接根、系统受保护路径与敏感目录。
pub fn validate_similar_scan_root(
    root: &Path,
    guard: &dyn SafetyGuard,
) -> Result<PathBuf, DomainError> {
    validate_clean_absolute_path(root)?;
    let meta = fs::symlink_metadata(root).map_err(|source| DomainError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: root.to_path_buf(),
            reason: "symlink scan roots are blocked for similar image scan".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(DomainError::InvalidArgument(format!(
            "similar image scan root is not a directory: {}",
            root.display()
        )));
    }
    let canonical = fs::canonicalize(root).map_err(|source| DomainError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    ensure_safe_similar_root(&canonical, guard)?;
    Ok(canonical)
}

/// 校验规范化后的根目录不属于系统核心路径、用户主目录/Library 根或仓库元数据目录。
fn ensure_safe_similar_root(canonical: &Path, guard: &dyn SafetyGuard) -> Result<(), DomainError> {
    let lower = canonical
        .to_string_lossy()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let normalized = if lower.is_empty() { "/" } else { &lower };
    if BLOCKED_ROOT_EXACT.contains(&normalized) {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "protected system root cannot be scanned for similar images".to_string(),
        });
    }
    if canonical
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ".git"))
    {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "git metadata directory cannot be scanned".to_string(),
        });
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home_lower = PathBuf::from(home)
            .to_string_lossy()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        for sub in BLOCKED_HOME_EXACT {
            let blocked = if sub.is_empty() {
                home_lower.clone()
            } else {
                format!("{home_lower}/{sub}")
            };
            if normalized == blocked {
                return Err(DomainError::ProtectedPath {
                    path: canonical.to_path_buf(),
                    reason: "top-level Home or ~/Library root cannot be scanned directly"
                        .to_string(),
                });
            }
        }
    }
    let probe = canonical.join(".ohmymac_similar_probe.jpg");
    guard.validate_removable(&probe)
}

/// 判断给定子目录是否属于应跳过的托管包、照片图库或构建依赖目录。
fn should_skip_directory(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|s| s.to_str())
        && SKIPPED_DIR_NAMES
            .iter()
            .any(|skip| name.eq_ignore_ascii_case(skip))
    {
        return true;
    }
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            SKIPPED_PACKAGE_EXTENSIONS
                .iter()
                .any(|skip| ext.eq_ignore_ascii_case(skip))
        })
}

/// 推送统一格式的相似图片第一阶段扫描进度事件。
fn emit_progress<F: Fn(ScanProgressEvent) + Send + Sync>(
    on_progress: &F,
    stage: &str,
    message: &str,
    completed_steps: u32,
    discovered_count: u32,
) {
    on_progress(ScanProgressEvent {
        stage: stage.to_string(),
        message: message.to_string(),
        completed_steps,
        total_steps: PROGRESS_TOTAL_STEPS,
        discovered_count,
    });
}

/// 检查协作取消标记并在已取消时立即返回中断领域错误。
fn ensure_not_cancelled(flag: &AtomicBool) -> Result<(), DomainError> {
    if flag.load(Ordering::Relaxed) {
        return Err(DomainError::ProviderFailure {
            provider: "similar_images".to_string(),
            message: "similar images scan cancelled".to_string(),
        });
    }
    Ok(())
}
