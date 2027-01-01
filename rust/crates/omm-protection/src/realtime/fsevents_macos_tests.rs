//! 覆盖 macOS FSEvents 事件路由、溢出浅扫描、回调跳板与空监听根拦截的内部白盒测试。

use std::error::Error;
use std::ffi::{CString, c_char, c_void};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};

use super::RawPathsCallback;
use super::imp::*;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证空监听目录列表被明确拒绝且有效启动后的停止操作支持幂等调用。
#[test]
fn fsevents_backend_rejects_empty_roots_and_stops_idempotently() -> TestResult {
    let cb: RawPathsCallback = Arc::new(|_| {});
    assert!(FsEventsBackend::start(&[], Arc::clone(&cb)).is_err());

    let tmp = tempfile::tempdir()?;
    let mut backend = FsEventsBackend::start(&[tmp.path().to_path_buf()], cb)?;
    assert_eq!(backend.backend_name(), "macOS FSEvents");
    backend.stop();
    backend.stop();
    Ok(())
}

/// 验证 FSEvents 事件路由对纯删除、目录事件、常规写入与溢出有界浅重扫的分流逻辑。
#[test]
fn route_fsevent_item_handles_overflow_removal_directory_and_regular_events() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sub = tmp.path().join("lvl1");
    let deep = sub.join("lvl2").join("lvl3");
    fs::create_dir_all(&deep)?;
    let f1 = tmp.path().join("top.bin");
    let f2 = sub.join("child.bin");
    let f_too_deep = deep.join("ignored.bin");
    fs::write(&f1, b"a")?;
    fs::write(&f2, b"b")?;
    fs::write(&f_too_deep, b"c")?;
    symlink(&f1, tmp.path().join("sym.bin"))?;

    let mut batch = Vec::new();
    route_fsevent_item(f1.clone(), FS_EVENT_FLAG_ITEM_REMOVED, &mut batch);
    assert!(batch.is_empty());

    route_fsevent_item(sub.clone(), FS_EVENT_FLAG_ITEM_IS_DIR, &mut batch);
    assert!(batch.is_empty());

    route_fsevent_item(
        f1.clone(),
        FS_EVENT_FLAG_ITEM_REMOVED | FS_EVENT_FLAG_ITEM_CREATED,
        &mut batch,
    );
    assert_eq!(batch, vec![f1.clone()]);

    batch.clear();
    route_fsevent_item(
        tmp.path().to_path_buf(),
        FS_EVENT_FLAG_MUST_SCAN_SUBDIRS,
        &mut batch,
    );
    assert!(batch.contains(&f1));
    assert!(batch.contains(&f2));
    assert!(!batch.contains(&f_too_deep));
    assert!(!batch.contains(&tmp.path().join("sym.bin")));

    let mut file_overflow = Vec::new();
    route_fsevent_item(f1.clone(), FS_EVENT_FLAG_KERNEL_DROPPED, &mut file_overflow);
    assert_eq!(file_overflow, vec![f1]);

    let mut missing_overflow = Vec::new();
    route_fsevent_item(
        tmp.path().join("missing"),
        FS_EVENT_FLAG_USER_DROPPED,
        &mut missing_overflow,
    );
    assert!(missing_overflow.is_empty());
    Ok(())
}

/// 验证 FSEvents C 回调跳板对空指针、空路径、空标志切片及正常事件批次的安全防护。
#[test]
fn fs_events_trampoline_and_context_refcount_callbacks_are_safe() -> TestResult {
    let received: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = Arc::clone(&received);
    let cb: RawPathsCallback = Arc::new(move |paths| {
        if let Ok(mut guard) = recv_clone.lock() {
            guard.extend_from_slice(paths);
        }
    });
    let ctx = Arc::new(CallbackContext { on_paths: cb });
    let raw_ctx = Arc::into_raw(ctx).cast_mut();

    unsafe {
        let retained = retain_callback_context(raw_ctx.cast::<c_void>());
        assert_eq!(retained, raw_ctx.cast::<c_void>());
        release_callback_context(retained);
        assert!(retain_callback_context(ptr::null()).is_null());
        release_callback_context(ptr::null());

        fs_events_trampoline(
            ptr::null_mut(),
            ptr::null_mut(),
            1,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        );
        fs_events_trampoline(
            ptr::null_mut(),
            raw_ctx.cast::<c_void>(),
            0,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        );

        let valid = CString::new("/tmp/sample_fsevent.txt")?;
        let empty = CString::new("")?;
        let mut ptrs: [*const c_char; 3] = [ptr::null(), empty.as_ptr(), valid.as_ptr()];
        let flags: [u32; 3] = [0, 0, FS_EVENT_FLAG_ITEM_CREATED];
        fs_events_trampoline(
            ptr::null_mut(),
            raw_ctx.cast::<c_void>(),
            ptrs.len(),
            ptrs.as_mut_ptr().cast::<c_void>(),
            flags.as_ptr(),
            ptr::null(),
        );
        fs_events_trampoline(
            ptr::null_mut(),
            raw_ctx.cast::<c_void>(),
            1,
            (&raw mut ptrs[2]).cast::<c_void>(),
            ptr::null(),
            ptr::null(),
        );
        drop(Arc::from_raw(raw_ctx));
    }

    let items = received.lock().map_err(|_| "mutex poisoned")?.clone();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0], PathBuf::from("/tmp/sample_fsevent.txt"));
    Ok(())
}
