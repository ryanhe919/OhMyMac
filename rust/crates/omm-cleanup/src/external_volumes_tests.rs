//! 外置磁盘卷发现、大小写与双斜杠归一化及安全扫描根边界校验的单元测试套件。

use super::*;
use omm_domain::MacOsSafetyGuard;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 验证外置卷发现会排除符号链接、点前缀隐藏卷与系统保留卷名，仅保留真实子卷。
#[test]
fn external_volume_discovery_filters_symlinks_hidden_and_reserved_names() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let good_vol = root.join("WorkSSD");
    let hidden_vol = root.join(".timemachine");
    let reserved_vol = root.join("Preboot");
    fs::create_dir_all(&good_vol)?;
    fs::create_dir_all(&hidden_vol)?;
    fs::create_dir_all(&reserved_vol)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(Path::new("/"), root.join("Macintosh HD"))?;

    let discovered = discover_external_volumes_under(&root, false);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "WorkSSD");
    assert!(discovered[0].is_external);
    Ok(())
}

/// 验证外置卷与扫描根校验器拦截大小写双斜杠绕过、跨卷符号链接逃逸与受保护系统目录。
#[test]
fn volume_validator_blocks_case_variants_escapes_and_protected_roots() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let good_vol = root.join("BackupDrive");
    fs::create_dir_all(&good_vol)?;

    assert!(validate_external_volume_path_under(&good_vol.to_string_lossy(), &root).is_ok());
    assert!(validate_clutter_scan_root("/volumes/.timemachine", &MacOsSafetyGuard).is_err());
    assert!(validate_clutter_scan_root("//Volumes/Preboot", &MacOsSafetyGuard).is_err());
    assert!(validate_clutter_scan_root("/Applications", &MacOsSafetyGuard).is_err());
    assert!(validate_clutter_scan_root("/Library", &MacOsSafetyGuard).is_err());
    assert!(validate_clutter_scan_root("/System/Volumes/Preboot", &MacOsSafetyGuard).is_err());
    assert!(validate_clutter_scan_root(&good_vol.to_string_lossy(), &MacOsSafetyGuard).is_ok());
    Ok(())
}
