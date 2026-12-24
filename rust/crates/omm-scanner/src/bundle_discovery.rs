//! 提供 macOS 应用程序包发现、符号链接去重与目录子项枚举能力。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const PACKAGE_BUNDLE_EXTS: &[&str] = &[
    // 应作为整体处理而不向下遍历的 macOS 复合包扩展名列表
    "app",
    "appex",
    "framework",
    "bundle",
    "kext",
    "plugin",
    "xcodeproj",
    "xcworkspace",
    "playground",
    "photoslibrary",
    "photolibrary",
    "musiclibrary",
    "tvlibrary",
    "rtfd",
    "pages",
    "numbers",
    "key",
    "vmwarevm",
    "utm",
    "sparsebundle",
];

/// 描述在磁盘上发现的应用程序包及其符号链接规范路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredApp {
    /// 面向用户展示的首选应用路径。
    pub path: PathBuf,
    /// 当应用路径为符号链接时解析得到的规范路径。
    pub resolved_path: Option<PathBuf>,
}

/// 在指定应用根目录集合中发现应用包并按规范路径去重。
pub fn discover_app_bundles(roots: &[PathBuf]) -> Vec<DiscoveredApp> {
    let mut raw_paths = Vec::new();
    for root in roots {
        collect_root_app_paths(root, &mut raw_paths);
    }

    let mut deduped: HashMap<PathBuf, DiscoveredApp> = HashMap::new();
    for path in raw_paths {
        let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let resolved_path = if canonical != path {
            Some(canonical.clone())
        } else {
            None
        };

        let candidate = DiscoveredApp {
            path,
            resolved_path,
        };

        let replace = deduped
            .get(&canonical)
            .is_none_or(|existing| prefer_candidate(&candidate, existing));
        if replace {
            deduped.insert(canonical, candidate);
        }
    }

    let mut bundles: Vec<DiscoveredApp> = deduped.into_values().collect();
    bundles.sort_by(|a, b| a.path.cmp(&b.path));
    bundles
}

/// 收集单个应用根目录及其一级子目录中的全部应用包路径。
fn collect_root_app_paths(root: &Path, raw_paths: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        tracing::debug!(path = %root.display(), "skipping unreadable application directory");
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if is_app_bundle(&path) {
            raw_paths.push(path);
        } else if path.is_dir() && !path.is_symlink() {
            collect_nested_app_paths(&path, raw_paths);
        }
    }
}

/// 收集二级嵌套目录中的应用程序包路径。
fn collect_nested_app_paths(dir: &Path, raw_paths: &mut Vec<PathBuf>) {
    let Ok(sub_entries) = fs::read_dir(dir) else {
        return;
    };
    for sub in sub_entries.flatten() {
        let sub_path = sub.path();
        if is_app_bundle(&sub_path) {
            raw_paths.push(sub_path);
        }
    }
}

/// 判断候选应用路径是否比已有条目更适合作为展示路径。
fn prefer_candidate(candidate: &DiscoveredApp, existing: &DiscoveredApp) -> bool {
    let c_str = candidate.path.to_string_lossy();
    let e_str = existing.path.to_string_lossy();
    let c_sys = c_str.starts_with("/System/Applications/");
    let e_sys = e_str.starts_with("/System/Applications/");
    if c_sys != e_sys {
        return c_sys;
    }
    let c_link = candidate.path.is_symlink();
    let e_link = existing.path.is_symlink();
    if c_link != e_link {
        return !c_link;
    }
    c_str.len() < e_str.len()
}

/// 列出指定目录下按名称排序的非隐藏直接子目录。
pub fn list_child_directories(dir: &Path) -> Vec<(String, PathBuf)> {
    if !dir.exists() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        tracing::debug!(path = %dir.display(), "skipping unreadable directory");
        return Vec::new();
    };

    let mut children = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && !name.starts_with('.')
        {
            children.push((name.to_string(), path));
        }
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    children
}

/// 判断路径是否为应视为整体处理的不透明 macOS 复合包。
pub fn is_macos_package_bundle(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            PACKAGE_BUNDLE_EXTS
                .iter()
                .any(|b| ext.eq_ignore_ascii_case(b))
        })
}

/// 判断路径是否为标准应用程序包目录。
fn is_app_bundle(path: &Path) -> bool {
    path.is_dir()
        && path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证扫描不存在的根目录时返回空结果。
    #[test]
    fn non_existent_roots_return_empty() {
        let result = discover_app_bundles(&[PathBuf::from("/path/does/not/exist/ohmymac")]);
        assert!(result.is_empty());
    }

    /// 验证各类常见 macOS 复合包扩展名能够被准确识别。
    #[test]
    fn detects_macos_package_bundles() {
        assert!(is_macos_package_bundle(Path::new(
            "/Applications/Safari.app"
        )));
        assert!(is_macos_package_bundle(Path::new(
            "/Users/a/Pictures/Photos Library.photoslibrary"
        )));
        assert!(is_macos_package_bundle(Path::new(
            "/Users/a/MyApp.xcodeproj"
        )));
        assert!(!is_macos_package_bundle(Path::new(
            "/Users/a/Downloads/folder"
        )));
    }

    /// 验证系统内置应用在不同根目录下的符号链接会被正确去重。
    #[test]
    fn discovers_system_safari_without_duplicate() {
        let roots = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
        ];
        let found = discover_app_bundles(&roots);
        let safaris: Vec<_> = found
            .iter()
            .filter(|a| a.path.file_name().and_then(|s| s.to_str()) == Some("Safari.app"))
            .collect();
        if !safaris.is_empty() {
            assert_eq!(
                safaris.len(),
                1,
                "Safari symlink and System/Applications/Safari.app should deduplicate to 1 entry"
            );
            let is_system = safaris[0].path.starts_with("/System/")
                || safaris[0]
                    .resolved_path
                    .as_deref()
                    .is_some_and(|p| p.starts_with("/System/"));
            assert!(
                is_system,
                "Safari should resolve under /System/ (path={:?}, resolved={:?})",
                safaris[0].path, safaris[0].resolved_path
            );
        }
    }
}
