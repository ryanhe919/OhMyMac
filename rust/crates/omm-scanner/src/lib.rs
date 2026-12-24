use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;

/// Discovers top-level `.app` bundles inside the given application root directories.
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

/// Returns actual on-disk bytes for a single file metadata (APFS `st_blocks * 512`, falling back to logical size).
pub fn file_disk_bytes(meta: &fs::Metadata) -> u64 {
    let allocated = meta.blocks().saturating_mul(512);
    if allocated > 0 {
        allocated
    } else {
        meta.len()
    }
}

/// Returns current Unix timestamp in seconds.
pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Returns modification time of `path` as Unix epoch seconds (without following symlinks).
pub fn mtime_epoch_secs(path: &Path) -> Option<i64> {
    let meta = fs::symlink_metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let duration = modified.duration_since(UNIX_EPOCH).ok()?;
    Some(duration.as_secs() as i64)
}

/// Returns whole days elapsed between `epoch_secs` and `now_secs`.
pub fn days_since(epoch_secs: i64, now_secs: i64) -> u32 {
    if now_secs <= epoch_secs {
        return 0;
    }
    ((now_secs - epoch_secs) / 86_400) as u32
}

/// Returns true when `path` is an opaque macOS package bundle that general file scanners should not descend into.
pub fn is_macos_package_bundle(path: &Path) -> bool {
    const BUNDLE_EXTS: &[&str] = &[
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
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| BUNDLE_EXTS.iter().any(|b| ext.eq_ignore_ascii_case(b)))
}

/// Computes total physical disk usage of a file or directory without following symlinks.
/// Parallelizes across top-level child directories using `rayon`.
pub fn calculate_path_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return file_disk_bytes(&meta);
    }
    if !meta.is_dir() {
        return 0;
    }

    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };

    let mut immediate_files_bytes: u64 = 0;
    let mut subdirs: Vec<PathBuf> = Vec::new();

    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            continue;
        }
        if cmeta.is_file() {
            immediate_files_bytes = immediate_files_bytes.saturating_add(file_disk_bytes(&cmeta));
        } else if cmeta.is_dir() {
            subdirs.push(child);
        }
    }

    let subdir_bytes: u64 = if subdirs.len() >= 4 {
        subdirs
            .par_iter()
            .map(|dir| calculate_dir_size_iterative(dir))
            .sum()
    } else {
        subdirs
            .iter()
            .map(|dir| calculate_dir_size_iterative(dir))
            .sum()
    };

    immediate_files_bytes.saturating_add(subdir_bytes)
}

fn calculate_dir_size_iterative(root: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(file_disk_bytes(&meta));
            } else if meta.is_dir() {
                stack.push(child);
            }
        }
    }
    total
}

/// Basic metadata extracted from an `.app/Contents/Info.plist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundlePlistInfo {
    pub bundle_id: Option<String>,
    pub short_version: Option<String>,
    pub display_name: Option<String>,
}

/// Reads `CFBundleIdentifier`, `CFBundleShortVersionString`, and display name from a macOS `.app` bundle.
pub fn read_app_bundle_plist_info(app_bundle: &Path) -> Option<AppBundlePlistInfo> {
    let plist_path = app_bundle.join("Contents/Info.plist");
    let value = plist::Value::from_file(&plist_path).ok()?;
    let dict = value.as_dictionary()?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string());
    let short_version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleVersion").and_then(|v| v.as_string()))
        .map(|s| s.to_string());
    let display_name = dict
        .get("CFBundleDisplayName")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleName").and_then(|v| v.as_string()))
        .map(|s| s.to_string());

    Some(AppBundlePlistInfo {
        bundle_id,
        short_version,
        display_name,
    })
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
    use std::io::Write;

    #[test]
    fn non_existent_roots_return_empty() {
        let result = discover_app_bundles(&[PathBuf::from("/path/does/not/exist/ohmymac")]);
        assert!(result.is_empty());
    }

    #[test]
    fn calculate_path_size_sums_nested_files_and_skips_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("nested");
        fs::create_dir_all(&sub).unwrap();

        let f1 = tmp.path().join("a.bin");
        let mut file1 = fs::File::create(&f1).unwrap();
        file1.write_all(&vec![42u8; 8192]).unwrap();

        let f2 = sub.join("b.bin");
        let mut file2 = fs::File::create(&f2).unwrap();
        file2.write_all(&vec![7u8; 16384]).unwrap();

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&f2, tmp.path().join("link.bin"));
        }

        let size = calculate_path_size_bytes(tmp.path());
        assert!(size >= 8192 + 16384);
        // Should not double count symlinked file
        assert!(size < 8192 + 16384 * 2);
    }

    #[test]
    fn detects_macos_package_bundles() {
        assert!(is_macos_package_bundle(Path::new("/Applications/Safari.app")));
        assert!(is_macos_package_bundle(Path::new("/Users/a/Pictures/Photos Library.photoslibrary")));
        assert!(is_macos_package_bundle(Path::new("/Users/a/MyApp.xcodeproj")));
        assert!(!is_macos_package_bundle(Path::new("/Users/a/Downloads/folder")));
    }
}
