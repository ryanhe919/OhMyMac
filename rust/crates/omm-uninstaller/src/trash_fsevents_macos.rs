//! 封装原生 macOS CoreServices FSEvents 废纸篓目录监听后端与非 macOS 零依赖编译桩。

use std::path::PathBuf;
use std::sync::Arc;

/// 定义底层废纸篓事件监听回调上层去抖队列的路径批次处理器类型。
pub(crate) type RawTrashPathsCallback = Arc<dyn Fn(&[PathBuf]) + Send + Sync>;

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{CStr, c_char, c_double, c_long, c_void};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::Arc;

    use omm_domain::DomainError;

    use super::RawTrashPathsCallback;

    type CfAllocatorRef = *const c_void;
    type CfStringRef = *const c_void;
    type CfArrayRef = *const c_void;
    type FsEventStreamRef = *mut c_void;
    type DispatchQueueRef = *mut c_void;
    type DispatchQueueAttrRef = *const c_void;

    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100; // CoreFoundation UTF-8 编码常量
    const FS_EVENT_STREAM_EVENT_ID_SINCE_NOW: u64 = 0xFFFF_FFFF_FFFF_FFFF; // 从当前时刻起订阅废纸篓事件
    const FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002; // 立即派发首条事件不等待批量延迟
    const FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF: u32 = 0x0000_0008; // 忽略当前进程自身触发的废纸篓移入事件
    const FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010; // 启用文件及子目录级精细事件
    pub(super) const FS_EVENT_FLAG_MUST_SCAN_SUBDIRS: u32 = 0x0000_0001; // 内核提示重扫受影响目录子项标志
    const FS_EVENT_FLAG_USER_DROPPED: u32 = 0x0000_0002; // 用户态缓冲区溢出丢弃事件标志
    const FS_EVENT_FLAG_KERNEL_DROPPED: u32 = 0x0000_0004; // 内核事件队列溢出丢弃事件标志
    pub(super) const FS_EVENT_FLAG_ITEM_CREATED: u32 = 0x0000_0100; // 文件或目录创建标志
    pub(super) const FS_EVENT_FLAG_ITEM_REMOVED: u32 = 0x0000_0200; // 文件或目录移除标志
    pub(super) const FS_EVENT_FLAG_ITEM_RENAMED: u32 = 0x0000_0800; // 文件或目录重命名标志
    const FS_EVENT_FLAG_ITEM_MODIFIED: u32 = 0x0000_1000; // 文件或目录修改标志
    const QOS_CLASS_UTILITY: u32 = 0x11; // 后台低能耗串行 GCD 队列 QoS 等级
    const FSEVENTS_LATENCY_SECS: c_double = 0.15; // FSEvents 内核事件合并延迟秒数
    const MAX_OVERFLOW_APPS: usize = 128; // 事件溢出浅重扫单次最多采集的废纸篓顶层条目数
    const TRASH_QUEUE_LABEL: &[u8] = b"com.ohmymac.uninstaller.trash_fsevents\0"; // 专用废纸篓监听串行 GCD 队列标签

    /// 对应 `CoreFoundation` 数组回调静态符号的不透明占位类型。
    #[repr(C)]
    struct CfArrayCallBacksOpaque {
        _private: [u8; 0],
    }

    /// 对应 macOS `FSEventStreamContext` 的 C ABI 布局结构体。
    #[repr(C)]
    struct FsEventStreamContext {
        version: c_long,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    }

    type FsEventStreamCallback = unsafe extern "C" fn(
        FsEventStreamRef,
        *mut c_void,
        usize,
        *mut c_void,
        *const u32,
        *const u64,
    );

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        #[link_name = "kCFTypeArrayCallBacks"]
        static CF_TYPE_ARRAY_CALLBACKS: CfArrayCallBacksOpaque; // CoreFoundation 数组引用计数回调表

        /// 从 UTF-8 字节切片构造 CoreFoundation 字符串对象。
        #[link_name = "CFStringCreateWithBytes"]
        fn cf_string_create_with_bytes(
            alloc: CfAllocatorRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CfStringRef;

        /// 使用元素指针数组与引用计数回调表构造 CoreFoundation 数组对象。
        #[link_name = "CFArrayCreate"]
        fn cf_array_create(
            allocator: CfAllocatorRef,
            values: *const *const c_void,
            num_values: isize,
            callbacks: *const c_void,
        ) -> CfArrayRef;

        /// 递减 CoreFoundation 对象引用计数。
        #[link_name = "CFRelease"]
        fn cf_release(cf: *const c_void);
    }

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        /// 创建原生 macOS FSEvents 文件系统事件流。
        #[allow(clippy::too_many_arguments)]
        #[link_name = "FSEventStreamCreate"]
        fn fs_event_stream_create(
            allocator: CfAllocatorRef,
            callback: FsEventStreamCallback,
            context: *mut FsEventStreamContext,
            paths_to_watch: CfArrayRef,
            since_when: u64,
            latency: c_double,
            flags: u32,
        ) -> FsEventStreamRef;

        /// 将 FSEventStream 绑定至指定串行 GCD 队列。
        #[link_name = "FSEventStreamSetDispatchQueue"]
        fn fs_event_stream_set_dispatch_queue(stream: FsEventStreamRef, queue: DispatchQueueRef);

        /// 启动已绑定队列的 FSEvents 内核事件流。
        #[link_name = "FSEventStreamStart"]
        fn fs_event_stream_start(stream: FsEventStreamRef) -> u8;

        /// 暂停 FSEvents 事件流派发。
        #[link_name = "FSEventStreamStop"]
        fn fs_event_stream_stop(stream: FsEventStreamRef);

        /// 从派发队列注销并失效 FSEvents 事件流。
        #[link_name = "FSEventStreamInvalidate"]
        fn fs_event_stream_invalidate(stream: FsEventStreamRef);

        /// 释放 FSEvents 事件流底层资源。
        #[link_name = "FSEventStreamRelease"]
        fn fs_event_stream_release(stream: FsEventStreamRef);
    }

    unsafe extern "C" {
        /// 创建指定 QoS 等级的串行 GCD 队列属性对象。
        #[link_name = "dispatch_queue_attr_make_with_qos_class"]
        fn dispatch_queue_attr_make_with_qos_class(
            attr: DispatchQueueAttrRef,
            qos_class: u32,
            relative_priority: i32,
        ) -> DispatchQueueAttrRef;

        /// 创建带标签的串行 GCD 派发队列。
        #[link_name = "dispatch_queue_create"]
        fn dispatch_queue_create(
            label: *const c_char,
            attr: DispatchQueueAttrRef,
        ) -> DispatchQueueRef;

        /// 在串行 GCD 队列上同步执行栅栏以确保先前在途回调完全退出。
        #[link_name = "dispatch_sync_f"]
        fn dispatch_sync_f(
            queue: DispatchQueueRef,
            context: *mut c_void,
            work: unsafe extern "C" fn(*mut c_void),
        );

        /// 释放 GCD 派发队列对象引用。
        #[link_name = "dispatch_release"]
        fn dispatch_release(object: DispatchQueueRef);
    }

    /// 供 CoreServices 通过 `Arc` 引用计数安全托管的回调载荷。
    pub(super) struct CallbackContext {
        pub(super) trash_dir: PathBuf,
        pub(super) on_paths: RawTrashPathsCallback,
    }

    /// 持有原生 macOS 废纸篓 FSEvents 流与串行 GCD 队列的安全封装。
    pub(crate) struct TrashFsEventsBackend {
        stream: FsEventStreamRef,
        queue: DispatchQueueRef,
        stopped: bool,
    }

    unsafe impl Send for TrashFsEventsBackend {}

    impl TrashFsEventsBackend {
        /// 启动监听指定废纸篓目录的原生 macOS FSEvents 事件流。
        pub(crate) fn start(
            trash_dir: &Path,
            on_paths: RawTrashPathsCallback,
        ) -> Result<Self, DomainError> {
            let queue = create_utility_serial_queue()?;
            let cf_array = match build_single_path_cf_array(trash_dir) {
                Ok(array) => array,
                Err(err) => {
                    unsafe { dispatch_release(queue) };
                    return Err(err);
                }
            };

            let context_arc = Arc::new(CallbackContext {
                trash_dir: trash_dir.to_path_buf(),
                on_paths,
            });
            let raw_ctx = Arc::into_raw(context_arc).cast_mut();
            let mut stream_ctx = FsEventStreamContext {
                version: 0,
                info: raw_ctx.cast::<c_void>(),
                retain: Some(retain_callback_context),
                release: Some(release_callback_context),
                copy_description: None,
            };
            let flags = FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS
                | FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER
                | FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF;

            let stream = unsafe {
                fs_event_stream_create(
                    ptr::null(),
                    trash_fsevents_trampoline,
                    &raw mut stream_ctx,
                    cf_array,
                    FS_EVENT_STREAM_EVENT_ID_SINCE_NOW,
                    FSEVENTS_LATENCY_SECS,
                    flags,
                )
            };
            unsafe {
                cf_release(cf_array);
                drop(Arc::from_raw(raw_ctx));
            }
            if stream.is_null() {
                unsafe { dispatch_release(queue) };
                return Err(DomainError::ProviderFailure {
                    provider: "uninstaller".to_string(),
                    message: "FSEventStreamCreate returned null stream for Trash watcher"
                        .to_string(),
                });
            }

            unsafe { fs_event_stream_set_dispatch_queue(stream, queue) };
            let started = unsafe { fs_event_stream_start(stream) };
            if started == 0 {
                unsafe {
                    fs_event_stream_invalidate(stream);
                    dispatch_sync_f(queue, ptr::null_mut(), noop_dispatch_barrier);
                    fs_event_stream_release(stream);
                    dispatch_release(queue);
                }
                return Err(DomainError::ProviderFailure {
                    provider: "uninstaller".to_string(),
                    message: "FSEventStreamStart failed for Trash watcher".to_string(),
                });
            }

            Ok(Self {
                stream,
                queue,
                stopped: false,
            })
        }

        /// 返回原生 macOS FSEvents 监听后端标识名称。
        pub(crate) fn backend_name(&self) -> &'static str {
            "macOS FSEvents"
        }

        /// 按停止、失效、同步排空串行队列、释放流与释放队列的顺序安全停机。
        pub(crate) fn stop(&mut self) {
            if self.stopped {
                return;
            }
            self.stopped = true;
            unsafe {
                fs_event_stream_stop(self.stream);
                fs_event_stream_invalidate(self.stream);
                dispatch_sync_f(self.queue, ptr::null_mut(), noop_dispatch_barrier);
                fs_event_stream_release(self.stream);
                dispatch_release(self.queue);
            }
            self.stream = ptr::null_mut();
            self.queue = ptr::null_mut();
        }
    }

    impl Drop for TrashFsEventsBackend {
        /// 析构时确保 FSEvents 流与串行队列完整释放。
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// CoreServices 持有回调上下文时递增 `Arc` 强引用计数。
    pub(super) unsafe extern "C" fn retain_callback_context(info: *const c_void) -> *const c_void {
        if !info.is_null() {
            unsafe { Arc::increment_strong_count(info.cast::<CallbackContext>()) };
        }
        info
    }

    /// CoreServices 释放流对象时递减 `Arc` 强引用计数安全回收上下文。
    pub(super) unsafe extern "C" fn release_callback_context(info: *const c_void) {
        if !info.is_null() {
            unsafe { Arc::decrement_strong_count(info.cast::<CallbackContext>()) };
        }
    }

    /// 空操作 GCD 同步栅栏函数，用于确保失效前派发的回调已全部退出。
    unsafe extern "C" fn noop_dispatch_barrier(_context: *mut c_void) {}

    /// 将单个废纸篓目录路径封装为 `CFArrayRef<CFStringRef>`。
    fn build_single_path_cf_array(path: &Path) -> Result<CfArrayRef, DomainError> {
        let bytes = path.as_os_str().as_bytes();
        let cf_str = unsafe {
            cf_string_create_with_bytes(
                ptr::null(),
                bytes.as_ptr(),
                bytes.len() as isize,
                CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        if cf_str.is_null() {
            return Err(DomainError::ProviderFailure {
                provider: "uninstaller".to_string(),
                message: "CFStringCreateWithBytes failed for Trash watch path".to_string(),
            });
        }
        let values = [cf_str];
        let cf_array = unsafe {
            cf_array_create(
                ptr::null(),
                values.as_ptr(),
                1,
                (&raw const CF_TYPE_ARRAY_CALLBACKS).cast::<c_void>(),
            )
        };
        unsafe { cf_release(cf_str) };
        if cf_array.is_null() {
            return Err(DomainError::ProviderFailure {
                provider: "uninstaller".to_string(),
                message: "CFArrayCreate failed for Trash watch path".to_string(),
            });
        }
        Ok(cf_array)
    }

    /// 创建低能耗后台 Utility 级别串行 GCD 派发队列。
    fn create_utility_serial_queue() -> Result<DispatchQueueRef, DomainError> {
        let attr =
            unsafe { dispatch_queue_attr_make_with_qos_class(ptr::null(), QOS_CLASS_UTILITY, 0) };
        let queue =
            unsafe { dispatch_queue_create(TRASH_QUEUE_LABEL.as_ptr().cast::<c_char>(), attr) };
        if queue.is_null() {
            return Err(DomainError::ProviderFailure {
                provider: "uninstaller".to_string(),
                message: "dispatch_queue_create failed for Trash FSEvents queue".to_string(),
            });
        }
        Ok(queue)
    }

    /// 接收 macOS 内核派发的废纸篓目录及子项事件批次，过滤纯删除并处理队列溢出浅扫。
    pub(super) unsafe extern "C" fn trash_fsevents_trampoline(
        _stream_ref: FsEventStreamRef,
        client_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const u32,
        _event_ids: *const u64,
    ) {
        if client_info.is_null() || event_paths.is_null() || num_events == 0 {
            return;
        }
        let _ = std::panic::catch_unwind(|| {
            let ctx = unsafe { &*(client_info.cast::<CallbackContext>()) };
            let ptrs = unsafe {
                std::slice::from_raw_parts(event_paths.cast::<*const c_char>(), num_events)
            };
            let flags_slice = if event_flags.is_null() {
                None
            } else {
                Some(unsafe { std::slice::from_raw_parts(event_flags, num_events) })
            };
            let mut batch = Vec::with_capacity(num_events);
            let mut needs_overflow_scan = false;
            for (idx, &raw_cstr) in ptrs.iter().enumerate() {
                if raw_cstr.is_null() {
                    continue;
                }
                let bytes = unsafe { CStr::from_ptr(raw_cstr) }.to_bytes();
                if bytes.is_empty() {
                    continue;
                }
                let flags = flags_slice.and_then(|s| s.get(idx).copied()).unwrap_or(0);
                let overflow_mask = FS_EVENT_FLAG_MUST_SCAN_SUBDIRS
                    | FS_EVENT_FLAG_USER_DROPPED
                    | FS_EVENT_FLAG_KERNEL_DROPPED;
                if (flags & overflow_mask) != 0 {
                    needs_overflow_scan = true;
                    continue;
                }
                let write_mask = FS_EVENT_FLAG_ITEM_CREATED
                    | FS_EVENT_FLAG_ITEM_MODIFIED
                    | FS_EVENT_FLAG_ITEM_RENAMED;
                if (flags & FS_EVENT_FLAG_ITEM_REMOVED) != 0 && (flags & write_mask) == 0 {
                    continue;
                }
                batch.push(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)));
            }
            if needs_overflow_scan {
                collect_trash_top_level_entries(&ctx.trash_dir, &mut batch);
            }
            if !batch.is_empty() {
                (ctx.on_paths)(&batch);
            }
        });
    }

    /// 在内核事件队列溢出时对废纸篓顶层条目执行有界单层扫描以防漏报新增应用。
    pub(super) fn collect_trash_top_level_entries(trash_dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(trash_dir) else {
            return;
        };
        for entry in entries.flatten().take(MAX_OVERFLOW_APPS) {
            out.push(entry.path());
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use std::path::Path;

    use omm_domain::DomainError;

    use super::RawTrashPathsCallback;

    /// 非 macOS 平台（含 Linux Clippy 环境）的废纸篓 FSEvents 零依赖占位后端。
    pub(crate) struct TrashFsEventsBackend;

    impl TrashFsEventsBackend {
        /// 在非 macOS 平台上构造空操作监听后端以保持跨平台零警告编译。
        pub(crate) fn start(
            _trash_dir: &Path,
            _on_paths: RawTrashPathsCallback,
        ) -> Result<Self, DomainError> {
            Ok(Self)
        }

        /// 返回非 macOS 平台使用的沙盒注入监听后端标识名称。
        pub(crate) fn backend_name(&self) -> &'static str {
            "Sandbox Feeder"
        }

        /// 在非 macOS 平台上执行空操作停止。
        pub(crate) fn stop(&mut self) {}
    }
}

pub(crate) use imp::TrashFsEventsBackend;

#[cfg(all(test, target_os = "macos"))]
#[path = "trash_fsevents_macos_tests.rs"]
mod tests;
