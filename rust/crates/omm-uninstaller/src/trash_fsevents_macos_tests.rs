//! 验证 macOS 原生 FSEvents 废纸篓监听回调的事件过滤、队列溢出浅扫与幂等停机行为。

use std::error::Error;
use std::ffi::{CString, c_char, c_void};
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};

use super::imp::{
    CallbackContext, FS_EVENT_FLAG_ITEM_CREATED, FS_EVENT_FLAG_ITEM_REMOVED,
    FS_EVENT_FLAG_ITEM_RENAMED, FS_EVENT_FLAG_MUST_SCAN_SUBDIRS, TrashFsEventsBackend,
    collect_trash_top_level_entries, release_callback_context, retain_callback_context,
    trash_fsevents_trampoline,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证回调分发跳板过滤纯删除与空路径、放行新增/重命名并在事件溢出时执行顶层浅重扫。
#[test]
fn fsevents_trampoline_filters_removals_and_handles_overflow_scan() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let trash = fs::canonicalize(tmp.path())?;
    let overflow_app = trash.join("Overflowed.app");
    fs::create_dir_all(&overflow_app)?;

    let received: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let received_cb = Arc::clone(&received);
    let ctx_arc = Arc::new(CallbackContext {
        trash_dir: trash.clone(),
        on_paths: Arc::new(move |paths| {
            if let Ok(mut guard) = received_cb.lock() {
                guard.extend(paths.iter().cloned());
            }
        }),
    });
    let raw_ctx = Arc::into_raw(ctx_arc).cast_mut();

    unsafe {
        let retained = retain_callback_context(raw_ctx.cast::<c_void>());
        assert_eq!(retained, raw_ctx.cast::<c_void>());
        release_callback_context(retained);
        retain_callback_context(ptr::null());
        release_callback_context(ptr::null());
    }

    unsafe {
        trash_fsevents_trampoline(
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        );
    }

    let created_path = CString::new(trash.join("Created.app").to_string_lossy().as_bytes())?;
    let removed_only_path = CString::new(trash.join("Deleted.app").to_string_lossy().as_bytes())?;
    let renamed_path = CString::new(trash.join("Renamed.app").to_string_lossy().as_bytes())?;
    let empty_path = CString::new("")?;
    let overflow_trigger = CString::new(trash.to_string_lossy().as_bytes())?;

    let mut path_ptrs: [*const c_char; 6] = [
        ptr::null(),
        empty_path.as_ptr(),
        removed_only_path.as_ptr(),
        created_path.as_ptr(),
        renamed_path.as_ptr(),
        overflow_trigger.as_ptr(),
    ];
    let flags: [u32; 6] = [
        FS_EVENT_FLAG_ITEM_CREATED,
        FS_EVENT_FLAG_ITEM_CREATED,
        FS_EVENT_FLAG_ITEM_REMOVED,
        FS_EVENT_FLAG_ITEM_CREATED,
        FS_EVENT_FLAG_ITEM_REMOVED | FS_EVENT_FLAG_ITEM_RENAMED,
        FS_EVENT_FLAG_MUST_SCAN_SUBDIRS,
    ];

    unsafe {
        trash_fsevents_trampoline(
            ptr::null_mut(),
            raw_ctx.cast::<c_void>(),
            path_ptrs.len(),
            path_ptrs.as_mut_ptr().cast::<c_void>(),
            flags.as_ptr(),
            ptr::null(),
        );
    }

    let null_flags_path = CString::new(trash.join("NullFlags.app").to_string_lossy().as_bytes())?;
    let mut single_ptr: [*const c_char; 1] = [null_flags_path.as_ptr()];
    unsafe {
        trash_fsevents_trampoline(
            ptr::null_mut(),
            raw_ctx.cast::<c_void>(),
            1,
            single_ptr.as_mut_ptr().cast::<c_void>(),
            ptr::null(),
            ptr::null(),
        );
        drop(Arc::from_raw(raw_ctx));
    }

    let paths = received.lock().map_err(|_| "lock poisoned")?.clone();
    assert!(paths.contains(&trash.join("Created.app")));
    assert!(paths.contains(&trash.join("Renamed.app")));
    assert!(paths.contains(&overflow_app));
    assert!(paths.contains(&trash.join("NullFlags.app")));
    assert!(!paths.contains(&trash.join("Deleted.app")));

    let mut missing_out = Vec::new();
    collect_trash_top_level_entries(&trash.join("nonexistent-dir"), &mut missing_out);
    assert!(missing_out.is_empty());
    Ok(())
}

/// 验证原生 FSEvents 后端启动后的名称标识与重复调用 stop 的幂等安全性。
#[test]
fn fsevents_backend_start_and_idempotent_stop_succeed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let trash = fs::canonicalize(tmp.path())?;
    let mut backend = TrashFsEventsBackend::start(&trash, Arc::new(|_| {}))?;
    assert_eq!(backend.backend_name(), "macOS FSEvents");
    backend.stop();
    backend.stop();
    Ok(())
}
