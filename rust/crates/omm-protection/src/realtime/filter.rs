//! 实现实时监控高危路径解析、源码构建目录排除、未完成下载过滤、内部自排除与反符号链接路径分类器。

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_EXCLUDED_DIR_NAMES: [&str; 20] = [
    // 默认自动跳过的源码构建、依赖缓存与版本控制目录名称集合
    "target",
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    ".build",
    "DerivedData",
    "build",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    ".cargo",
    ".gradle",
    "Pods",
    ".next",
    ".nuxt",
    ".turbo",
    "cmake-build-debug",
    "cmake-build-release",
];

pub const INCOMPLETE_DOWNLOAD_SUFFIXES: [&str; 7] = [
    // 浏览器与下载工具尚未落盘完成的临时文件扩展名后缀集合
    ".crdownload",
    ".download",
    ".part",
    ".tmp",
    ".opdownload",
    ".filepart",
    ".aria2",
];

/// 表示实时监控路径过滤器对单个候选文件路径的分类判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterDecision {
    /// 通过所有排除与安全校验，允许执行内容查杀的规范绝对路径。
    Inspect(PathBuf),
    /// 命中源码构建、版本控制、缓存目录或未完成下载临时后缀而跳过。
    ExcludedBuildOrTemp,
    /// 命中 OhMyMac 自身隔离区或签名规则库目录而跳过（防自触发死循环）。
    ExcludedInternal,
    /// 目标本身为符号链接，按 `O_NOFOLLOW` 原则拒绝扫描。
    ExcludedSymlink,
    /// 目标规范路径超出受监听高危根目录边界而拒绝。
    ExcludedOutsideRoots,
    /// 目标不存在、为目录或非常规文件而忽略。
    NotRegularFile,
}

/// 封装高危根目录边界、内部自排除目录与源码构建目录排除集合的实时路径过滤器。
#[derive(Debug, Clone)]
pub struct RealtimePathFilter {
    watched_roots: Vec<PathBuf>,
    prefix_roots: Vec<PathBuf>,
    internal_excluded_dirs: Vec<PathBuf>,
    excluded_dir_names_lower: HashSet<String>,
}

impl RealtimePathFilter {
    /// 基于已规范化的监听根目录、内部自排除目录与自定义排除目录名构造路径过滤器。
    pub fn new(
        watched_roots: Vec<PathBuf>,
        internal_excluded_dirs: Vec<PathBuf>,
        custom_excluded_dir_names: &[String],
    ) -> Self {
        let mut excluded_dir_names_lower: HashSet<String> = DEFAULT_EXCLUDED_DIR_NAMES
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        for custom in custom_excluded_dir_names {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                excluded_dir_names_lower.insert(trimmed.to_ascii_lowercase());
            }
        }

        let mut canonical_roots = Vec::new();
        let mut prefix_roots = Vec::new();
        let mut seen = HashSet::new();
        for root in watched_roots {
            if seen.insert(root.clone()) {
                prefix_roots.push(root.clone());
            }
            let canon = fs::canonicalize(&root).unwrap_or(root);
            if seen.insert(canon.clone()) {
                prefix_roots.push(canon.clone());
            }
            if !canonical_roots.contains(&canon) {
                canonical_roots.push(canon);
            }
        }
        prefix_roots.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));

        let mut internal = Vec::new();
        for dir in internal_excluded_dirs {
            if !internal.contains(&dir) {
                internal.push(dir.clone());
            }
            if let Ok(canon) = fs::canonicalize(&dir)
                && !internal.contains(&canon)
            {
                internal.push(canon);
            }
        }

        Self {
            watched_roots: canonical_roots,
            prefix_roots,
            internal_excluded_dirs: internal,
            excluded_dir_names_lower,
        }
    }

    /// 返回当前生效的规范化监听根目录切片。
    pub fn watched_roots(&self) -> &[PathBuf] {
        &self.watched_roots
    }

    /// 判断单个目录组件名称是否命中默认或自定义构建/缓存目录排除集合（大小写不敏感）。
    pub fn is_excluded_dir_name(&self, name: &str) -> bool {
        self.excluded_dir_names_lower
            .contains(&name.to_ascii_lowercase())
    }

    /// 判断路径是否位于 OhMyMac 自身隔离区或规则库目录之内。
    pub fn is_internal_excluded(&self, path: &Path) -> bool {
        self.internal_excluded_dirs
            .iter()
            .any(|excluded| path == excluded || path.starts_with(excluded))
    }

    /// 在入队前以零磁盘系统调用快速识别内部目录、构建目录与未完成下载临时文件。
    pub fn fast_exclude_raw(&self, raw_path: &Path) -> Option<FilterDecision> {
        if self.is_internal_excluded(raw_path) {
            return Some(FilterDecision::ExcludedInternal);
        }
        if is_incomplete_download_path(raw_path) {
            return Some(FilterDecision::ExcludedBuildOrTemp);
        }
        if let Some(root) = self.matched_prefix_root(raw_path)
            && let Ok(relative) = raw_path.strip_prefix(root)
            && self.relative_has_excluded_dir(relative)
        {
            return Some(FilterDecision::ExcludedBuildOrTemp);
        }
        None
    }

    /// 执行包含 `symlink_metadata` 反符号链接、规范化根目录越界拦截与自目录排除的完整路径分类。
    pub fn classify_path(&self, raw_path: &Path) -> FilterDecision {
        if let Some(decision) = self.fast_exclude_raw(raw_path) {
            return decision;
        }
        let Ok(meta) = fs::symlink_metadata(raw_path) else {
            return FilterDecision::NotRegularFile;
        };
        if meta.file_type().is_symlink() {
            return FilterDecision::ExcludedSymlink;
        }
        if !meta.is_file() {
            return FilterDecision::NotRegularFile;
        }
        let Ok(canonical) = fs::canonicalize(raw_path) else {
            return FilterDecision::NotRegularFile;
        };
        if self.is_internal_excluded(&canonical) {
            return FilterDecision::ExcludedInternal;
        }
        let Some(matched_root) = self.matched_canonical_root(&canonical) else {
            return FilterDecision::ExcludedOutsideRoots;
        };
        if let Ok(relative) = canonical.strip_prefix(matched_root)
            && self.relative_has_excluded_dir(relative)
        {
            return FilterDecision::ExcludedBuildOrTemp;
        }
        FilterDecision::Inspect(canonical)
    }

    /// 在原始或规范根目录列表中寻找最长匹配的前缀根目录。
    fn matched_prefix_root(&self, path: &Path) -> Option<&PathBuf> {
        self.prefix_roots
            .iter()
            .find(|root| path == root.as_path() || path.starts_with(root))
    }

    /// 在规范监听根目录列表中寻找包含目标规范路径的根目录。
    fn matched_canonical_root(&self, canonical: &Path) -> Option<&PathBuf> {
        self.watched_roots
            .iter()
            .find(|root| canonical == root.as_path() || canonical.starts_with(root))
    }

    /// 判断相对路径的祖先目录组件是否命中排除构建目录名称集合（绝不误排同名叶常规文件）。
    fn relative_has_excluded_dir(&self, relative: &Path) -> bool {
        let Some(parent) = relative.parent() else {
            return false;
        };
        for comp in parent.components() {
            if let Component::Normal(segment) = comp
                && let Some(text) = segment.to_str()
                && self.is_excluded_dir_name(text)
            {
                return true;
            }
        }
        false
    }
}

/// 返回实时监控默认覆盖的高危投放路径列表（支持沙盒模式下排除宿主机全局系统路径）。
pub fn default_high_risk_watch_paths(
    home_dir: &Path,
    include_host_system_targets: bool,
) -> Vec<PathBuf> {
    let mut paths = vec![
        home_dir.join("Downloads"),
        home_dir.join("Applications"),
        home_dir.join("Library/LaunchAgents"),
    ];
    if include_host_system_targets {
        paths.push(PathBuf::from("/Applications"));
        paths.push(PathBuf::from("/Library/LaunchAgents"));
        paths.push(PathBuf::from("/Library/LaunchDaemons"));
    }
    paths
}

/// 解析有效且非符号链接的现存监听目录清单，自定义路径为空时自动回退至默认高危路径集合。
pub fn resolve_existing_watch_roots(
    configured_paths: &[String],
    home_dir: &Path,
    include_host_system_targets: bool,
) -> Vec<PathBuf> {
    let candidates: Vec<PathBuf> = if configured_paths.is_empty() {
        default_high_risk_watch_paths(home_dir, include_host_system_targets)
    } else {
        configured_paths
            .iter()
            .filter_map(|raw| omm_domain::validate_watch_path(raw).ok())
            .map(PathBuf::from)
            .collect()
    };

    let mut seen = HashSet::new();
    let mut resolved = Vec::new();
    for candidate in candidates {
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(&candidate) else {
            continue;
        };
        if seen.insert(canonical.clone()) {
            resolved.push(canonical);
        }
    }
    resolved
}

/// 判断给定路径文件名是否带有未完成下载临时扩展名后缀（大小写不敏感）。
pub fn is_incomplete_download_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    INCOMPLETE_DOWNLOAD_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}
