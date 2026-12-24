use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;

use omm_domain::BinaryArchitecture;

/// Discovered `.app` bundle on disk with symlink resolution metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredApp {
    /// Preferred user-facing path (e.g., `/System/Applications/Safari.app` or `/Applications/Xcode.app`).
    pub path: PathBuf,
    /// Canonical path when `path` is a symlink (or differs from canonical location).
    pub resolved_path: Option<PathBuf>,
}

/// Parsed `Contents/Info.plist` + bundle traits for an `.app` bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppBundleMetadata {
    pub display_name: Option<String>,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub bundle_version: Option<String>,
    pub executable_name: Option<String>,
    pub sparkle_feed_url: Option<String>,
    pub sparkle_public_ed_key: Option<String>,
    pub is_app_store: bool,
    pub app_group_ids: Vec<String>,
}

/// Result of APFS physical disk usage computation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsageResult {
    pub bytes: u64,
    pub restricted_dirs: u32,
}

/// Discovers `.app` bundles in the given application roots (including 1-level nested folders
/// such as `/System/Applications/Utilities` and `~/Applications/PlayCover`), deduplicating
/// symlinks that resolve to the same canonical bundle (such as Cryptex `/Applications/Safari.app`).
pub fn discover_app_bundles(roots: &[PathBuf]) -> Vec<DiscoveredApp> {
    let mut raw_paths = Vec::new();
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
                raw_paths.push(path);
            } else if path.is_dir() && !path.is_symlink() {
                // Check 1 level deeper for nested apps (e.g. Utilities/, PlayCover/, Adobe/, Setapp/).
                if let Ok(sub_entries) = fs::read_dir(&path) {
                    for sub in sub_entries.flatten() {
                        let sub_path = sub.path();
                        if is_app_bundle(&sub_path) {
                            raw_paths.push(sub_path);
                        }
                    }
                }
            }
        }
    }

    // Deduplicate by canonical path; prefer `/System/Applications` over `/Applications` symlink for system apps,
    // and shorter/cleaner display paths otherwise.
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

        match deduped.get(&canonical) {
            None => {
                deduped.insert(canonical, candidate);
            }
            Some(existing) => {
                if prefer_candidate(&candidate, existing) {
                    deduped.insert(canonical, candidate);
                }
            }
        }
    }

    let mut bundles: Vec<DiscoveredApp> = deduped.into_values().collect();
    bundles.sort_by(|a, b| a.path.cmp(&b.path));
    bundles
}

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

/// Parses `Contents/Info.plist` (XML or binary plist) and checks MAS receipt & Sparkle feed URL.
pub fn parse_app_bundle_metadata(app_path: &Path) -> AppBundleMetadata {
    let mut meta = AppBundleMetadata {
        is_app_store: app_path.join("Contents/_MASReceipt/receipt").exists(),
        ..Default::default()
    };

    let info_plist = app_path.join("Contents/Info.plist");
    if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&info_plist) {
        let get_str = |key: &str| -> Option<String> {
            dict.get(key)
                .and_then(|v| v.as_string())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };

        meta.display_name = get_str("CFBundleDisplayName").or_else(|| get_str("CFBundleName"));
        meta.bundle_id = get_str("CFBundleIdentifier");
        meta.bundle_version = get_str("CFBundleVersion");
        meta.version =
            get_str("CFBundleShortVersionString").or_else(|| meta.bundle_version.clone());
        meta.executable_name = get_str("CFBundleExecutable");
        meta.sparkle_feed_url = get_str("SUFeedURL");
        meta.sparkle_public_ed_key = get_str("SUPublicEDKey");

        // Extract explicit application group identifiers if declared in Info.plist.
        if let Some(plist::Value::Array(groups)) = dict.get("com.apple.security.application-groups")
        {
            for g in groups {
                if let Some(s) = g.as_string()
                    && !s.trim().is_empty()
                {
                    meta.app_group_ids.push(s.trim().to_string());
                }
            }
        }
    }

    // Also parse embedded provisioning profile for App Group entitlements when present.
    let provision = app_path.join("Contents/embedded.provisionprofile");
    if provision.exists() {
        for group in extract_app_groups_from_blob(&provision) {
            if !meta.app_group_ids.contains(&group) {
                meta.app_group_ids.push(group);
            }
        }
    }

    meta
}

/// Lightweight parser for `<key>com.apple.security.application-groups</key>` inside XML plist blobs.
fn extract_app_groups_from_blob(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let Some(idx) = text.find("com.apple.security.application-groups") else {
        return Vec::new();
    };
    let slice = &text[idx..];
    let Some(arr_start) = slice.find("<array>") else {
        return Vec::new();
    };
    let Some(arr_end) = slice[arr_start..].find("</array>") else {
        return Vec::new();
    };
    let array_body = &slice[arr_start..arr_start + arr_end];
    let mut groups = Vec::new();
    let mut rest = array_body;
    while let Some(s_start) = rest.find("<string>") {
        let after = &rest[s_start + 8..];
        let Some(s_end) = after.find("</string>") else {
            break;
        };
        let value = after[..s_end].trim();
        if !value.is_empty() {
            groups.push(value.to_string());
        }
        rest = &after[s_end + 9..];
    }
    groups
}

/// Detects CPU architecture from a Mach-O executable or Universal FAT binary header.
pub fn detect_macho_architecture(binary_path: &Path) -> BinaryArchitecture {
    const MH_MAGIC: u32 = 0xFEED_FACE;
    const MH_CIGAM: u32 = 0xCEFA_EDFE;
    const MH_MAGIC_64: u32 = 0xFEED_FACF;
    const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
    const FAT_MAGIC: u32 = 0xCAFE_BABE;
    const FAT_CIGAM: u32 = 0xBEBA_FECA;
    const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
    const FAT_CIGAM_64: u32 = 0xBFBA_FECA;

    const CPU_TYPE_X86: u32 = 7;
    const CPU_TYPE_X86_64: u32 = 0x0100_0007;
    const CPU_TYPE_ARM64: u32 = 0x0100_000C;

    let Ok(mut file) = File::open(binary_path) else {
        return BinaryArchitecture::Unknown;
    };
    let mut buf = [0u8; 4096];
    let Ok(n) = file.read(&mut buf) else {
        return BinaryArchitecture::Unknown;
    };
    if n < 8 {
        return BinaryArchitecture::Unknown;
    }

    if &buf[0..2] == b"#!" {
        return BinaryArchitecture::ArchIndependent;
    }

    let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let magic_le = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);

    // Single-architecture Mach-O
    if magic_le == MH_MAGIC_64 || magic_le == MH_MAGIC {
        let cpu = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return classify_cpu_flags(
            cpu == CPU_TYPE_ARM64,
            cpu == CPU_TYPE_X86_64 || cpu == CPU_TYPE_X86,
        );
    }
    if magic_be == MH_CIGAM_64 || magic_be == MH_CIGAM {
        let cpu = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return classify_cpu_flags(
            cpu == CPU_TYPE_ARM64,
            cpu == CPU_TYPE_X86_64 || cpu == CPU_TYPE_X86,
        );
    }

    // Universal FAT Mach-O (FAT headers are always big-endian on disk)
    if magic_be == FAT_MAGIC
        || magic_be == FAT_MAGIC_64
        || magic_le == FAT_CIGAM
        || magic_le == FAT_CIGAM_64
    {
        let is_fat64 = magic_be == FAT_MAGIC_64 || magic_le == FAT_CIGAM_64;
        let stride = if is_fat64 { 32usize } else { 20usize };
        let count = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        let max_count = count.min(32);

        let mut has_arm64 = false;
        let mut has_intel = false;
        for i in 0..max_count {
            let offset = 8 + i * stride;
            if offset + 4 > n {
                break;
            }
            let cpu = u32::from_be_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            if cpu == CPU_TYPE_ARM64 {
                has_arm64 = true;
            } else if cpu == CPU_TYPE_X86_64 || cpu == CPU_TYPE_X86 {
                has_intel = true;
            }
        }
        return classify_cpu_flags(has_arm64, has_intel);
    }

    BinaryArchitecture::Unknown
}

fn classify_cpu_flags(has_arm64: bool, has_intel: bool) -> BinaryArchitecture {
    match (has_arm64, has_intel) {
        (true, true) => BinaryArchitecture::Universal,
        (true, false) => BinaryArchitecture::AppleSilicon,
        (false, true) => BinaryArchitecture::Intel,
        (false, false) => BinaryArchitecture::Unknown,
    }
}

/// Detects architecture of an `.app` bundle by inspecting its main Mach-O executable.
pub fn detect_app_architecture(
    app_path: &Path,
    executable_name: Option<&str>,
) -> BinaryArchitecture {
    let macos_dir = app_path.join("Contents/MacOS");
    if let Some(exec) = executable_name {
        let candidate = macos_dir.join(exec);
        if candidate.is_file() {
            return detect_macho_architecture(&candidate);
        }
    }
    // Fallback: inspect first regular file in Contents/MacOS.
    if let Ok(entries) = fs::read_dir(&macos_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let arch = detect_macho_architecture(&p);
                if arch != BinaryArchitecture::Unknown {
                    return arch;
                }
            }
        }
    }
    BinaryArchitecture::Unknown
}

/// Computes APFS real allocated disk usage (`st_blocks * 512`), skipping symlinks and
/// safely counting TCC `PermissionDenied` directories without failing the scan.
pub fn calculate_disk_usage(path: &Path) -> DiskUsageResult {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DiskUsageResult::default();
    };
    if meta.file_type().is_symlink() {
        return DiskUsageResult {
            bytes: meta.blocks().saturating_mul(512),
            restricted_dirs: 0,
        };
    }
    if meta.is_file() {
        return DiskUsageResult {
            bytes: meta.blocks().saturating_mul(512),
            restricted_dirs: 0,
        };
    }
    if !meta.is_dir() {
        return DiskUsageResult::default();
    }

    let entries = match fs::read_dir(path) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect::<Vec<_>>(),
        Err(err) => {
            return DiskUsageResult {
                bytes: 0,
                restricted_dirs: u32::from(err.kind() == ErrorKind::PermissionDenied),
            };
        }
    };

    let (sub_bytes, sub_restricted) = entries
        .par_iter()
        .map(|child| walk_disk_usage_serial(child))
        .reduce(
            || (0u64, 0u32),
            |(b1, r1), (b2, r2)| (b1.saturating_add(b2), r1.saturating_add(r2)),
        );

    DiskUsageResult {
        bytes: meta.blocks().saturating_mul(512).saturating_add(sub_bytes),
        restricted_dirs: sub_restricted,
    }
}

fn walk_disk_usage_serial(path: &Path) -> (u64, u32) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    let own_bytes = meta.blocks().saturating_mul(512);
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return (own_bytes, 0);
    }

    let mut stack = vec![path.to_path_buf()];
    let mut total_bytes = own_bytes;
    let mut restricted = 0u32;

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    restricted = restricted.saturating_add(1);
                }
                continue;
            }
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(cmeta) = fs::symlink_metadata(&child) else {
                continue;
            };
            total_bytes = total_bytes.saturating_add(cmeta.blocks().saturating_mul(512));
            if cmeta.is_dir() && !cmeta.file_type().is_symlink() {
                stack.push(child);
            }
        }
    }
    (total_bytes, restricted)
}

/// Returns last-modified Unix timestamp in seconds as a fast filesystem fallback.
pub fn file_mtime_epoch(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.mtime();
    if mtime > 0 { Some(mtime as u64) } else { None }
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
    if allocated > 0 { allocated } else { meta.len() }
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
        assert!(size < 8192 + 16384 * 2);
    }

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

    #[test]
    fn macho_detector_handles_current_binary_and_scripts() {
        if let Ok(exe) = std::env::current_exe() {
            let arch = detect_macho_architecture(&exe);
            assert!(
                matches!(
                    arch,
                    BinaryArchitecture::AppleSilicon
                        | BinaryArchitecture::Intel
                        | BinaryArchitecture::Universal
                ),
                "unexpected arch: {arch:?}"
            );
        }
    }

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
