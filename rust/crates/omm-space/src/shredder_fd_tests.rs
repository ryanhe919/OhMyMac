//! 验证文件粉碎底层 POSIX 文件描述符原语的错误处理、路径复验与安全防逃逸边界。

use std::error::Error;
use std::ffi::{CString, OsStr};
use std::fs;
use std::path::Path;

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证目录固定、子项无跟随打开、元数据查询、解锁与解链原语在非法参数与错误句柄下均安全报错。
#[test]
fn unit_shredder_fd_error_and_verification_boundaries() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let missing_name = CString::new("does_not_exist")?;

    assert!(name_to_cstring(OsStr::new("bad\0leaf"), Path::new("/tmp/bad")).is_err());
    assert!(pin_verified_dir(&root.join("missing_dir")).is_err());
    assert!(open_dir_nofollow(Path::new("/tmp/bad\0dir")).is_err());
    assert!(open_dir_nofollow(&root.join("missing_dir")).is_err());

    let dir_fd = pin_verified_dir(&root).map_err(|e| format!("pin failed: {e}"))?;
    assert!(open_subdir_at(dir_fd.raw(), &missing_name).is_err());
    assert!(open_entry_readonly_nofollow(dir_fd.raw(), &missing_name).is_err());
    assert!(open_file_write_nofollow(dir_fd.raw(), &missing_name).is_err());
    #[cfg(target_os = "macos")]
    assert!(open_symlink_itself_at(dir_fd.raw(), &missing_name).is_err());
    assert!(fstatat_nofollow(dir_fd.raw(), &missing_name).is_err());
    assert!(unlink_at(dir_fd.raw(), &missing_name, 0, &root.join("missing")).is_err());

    assert!(verify_fd_matches_canonical(&dir_fd, &root.join("wrong_expected")).is_err());
    assert!(fstat_fd(-1).is_err());
    assert!(clear_user_immutable_on_fd(-1, Path::new("/tmp/invalid")).is_err());
    assert!(ensure_owner_writable_fd(-1, false, Path::new("/tmp/invalid")).is_err());
    assert!(read_dir_names(-1).is_err());
    Ok(())
}
