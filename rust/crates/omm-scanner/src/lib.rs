use std::fs;
use std::path::{Path, PathBuf};

/// Discovers top-level `.app` bundles inside the given application root directories.
///
/// M0 keeps this intentionally fast and read-only; M1 will add parallel APFS block-size
/// calculation, `Info.plist` parsing, Mach-O architecture detection, and FSEvents watching.
pub fn discover_app_bundles(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut bundles = Vec::new();
    for root in roots {
        if !root.exists() {
            continue;
        }
        let Ok(entries) = fs::read_dir(root) else {
            tracing::debug!(path = %root.display(), "skipping unreadable application directory");
            continue;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if is_app_bundle(&path) {
                bundles.push(path);
            }
        }
    }
    bundles.sort();
    bundles
}

/// Lists immediate child directory names inside a directory (used for fast Homebrew metadata discovery).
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

    #[test]
    fn non_existent_roots_return_empty() {
        let result = discover_app_bundles(&[PathBuf::from("/path/does/not/exist/ohmymac")]);
        assert!(result.is_empty());
    }
}
