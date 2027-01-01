//! 验证相似图片挂载卷守卫对隐藏卷、保留 APFS 卷与只读系统挂载卷的拦截逻辑。

use std::path::Path;

use omm_domain::MacOsSafetyGuard;

use super::*;

/// 验证挂载卷根目录校验严格拦截无效卷路径、隐藏卷、系统保留卷及只读卷。
#[test]
fn unit_mounted_volume_root_and_readonly_mount_checks() {
    let guard = MacOsSafetyGuard;
    assert!(validate_mounted_volume_root(Path::new("/Volumes")).is_err());
    assert!(validate_mounted_volume_root(Path::new("/Volumes/.timemachine")).is_err());
    assert!(validate_mounted_volume_root(Path::new("/Volumes/Preboot")).is_err());
    assert!(validate_mounted_volume_root(Path::new("/Volumes/Recovery")).is_err());
    assert!(ensure_safe_similar_root(Path::new("/Volumes/Preboot"), &guard).is_err());
    assert!(validate_mounted_volume_root(Path::new("/Volumes/NonexistentWritableVol")).is_ok());

    #[cfg(target_os = "macos")]
    {
        if Path::new("/System").exists() {
            assert!(is_readonly_mount(Path::new("/System")));
        }
        assert!(!is_readonly_mount(Path::new("/tmp")));
        assert!(!is_readonly_mount(Path::new("/nonexistent/with\0nul")));
    }
}
