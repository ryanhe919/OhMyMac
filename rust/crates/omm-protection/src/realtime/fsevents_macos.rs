//! 封装原生 macOS CoreServices FSEvents 实时文件变更监听后端及非 macOS 平台的零依赖编译桩。

use std::path::PathBuf;
use std::sync::Arc;

/// 定义底层文件事件监听后端回调上层去抖动管线的路径批处理函数类型。
pub type RawPathsCallback = Arc<dyn Fn(&[PathBuf]) + Send + Sync>;

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{CStr, c_char, c_double, c_long, c_void};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::Arc;

    use omm_domain::DomainError;

    use super::RawPathsCallback;

    type CfAllocatorRef = *const c_void;
    type CfStringRef = *const c_void;
    type CfArrayRef = *const c_void;
    type FsEventStreamRef = *mut c_void;
    type DispatchQueueRef = *mut c_void;
    type DispatchQueueAttrRef = *const c_void;

    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100; // CoreFoundation UTF-8 编码标识常量
    const FS_EVENT_STREAM_EVENT_ID_SINCE_NOW: u64 = 0xFFFF_FFFF_FFFF_FFFF; // 从当前时刻起开始订阅 FSEvents 事件
    const FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002; // 立即派发首条事件不等待批量延迟
    const FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF: u32 = 0x0000_0008; // 自动忽略当前进程自身写入触发的文件事件
    const FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010; // 启用文件级精细事件上报
    pub(super) const FS_EVENT_FLAG_MUST_SCAN_SUBDIRS: u32 = 0x0000_0001; // 内核提示必须重扫受影响目录子项
    pub(super) const FS_EVENT_FLAG_USER_DROPPED: u32 = 0x0000_0002; // 用户态缓冲区溢出丢弃事件标志
    pub(super) const FS_EVENT_FLAG_KERNEL_DROPPED: u32 = 0x0000_0004; // 内核事件队列溢出丢弃事件标志
    pub(super) const FS_EVENT_FLAG_ITEM_CREATED: u32 = 0x0000_0100; // 文件或目录创建标志
    pub(super) const FS_EVENT_FLAG_ITEM_REMOVED: u32 = 0x0000_0200; // 文件或目录移除标志
    const FS_EVENT_FLAG_ITEM_RENAMED: u32 = 0x0000_0800; // 文件或目录重命名标志
    const FS_EVENT_FLAG_ITEM_MODIFIED: u32 = 0x0000_1000; // 文件内容修改标志
    pub(super) const FS_EVENT_FLAG_ITEM_IS_DIR: u32 = 0x0002_0000; // 事件目标为目录的标志位
    const OVERFLOW_RESCAN_MAX_DEPTH: usize = 2; // 溢出恢复浅扫描的最大递归深度
    const OVERFLOW_RESCAN_MAX_FILES: usize = 512; // 单次溢出恢复浅扫描最多采集的文件条数上限
    const QOS_CLASS_UTILITY: u32 = 0x11; // 后台低能耗串行 GCD 队列服务质量等级
    const FSEVENTS_LATENCY_SECS: c_double = 0.15; // FSEvents 内核事件合并默认延迟秒数
    const FSEVENTS_QUEUE_LABEL: &[u8] = b"com.ohmymac.malware.fsevents\0"; // 专用串行 GCD 监听队列标签

    /// 表示 `CoreFoundation` 数组回调结构体静态符号的不透明占位类型。
    #[repr(C)]
    struct CfArrayCallBacksOpaque {
        _private: [u8; 0],
    }

    /// 对应 macOS `FSEventStreamContext` 的 C ABI 结构体布局。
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
        static CF_TYPE_ARRAY_CALLBACKS: CfArrayCallBacksOpaque; // CoreFoundation 对象引用计数数组回调表

        /// 从 UTF-8 字节切片创建不可变 CoreFoundation 字符串对象。
        #[link_name = "CFStringCreateWithBytes"]
        fn cf_string_create_with_bytes(
            alloc: CfAllocatorRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CfStringRef;

        /// 使用给定对象指针数组和引用计数回调表创建 CoreFoundation 数组对象。
        #[link_name = "CFArrayCreate"]
        fn cf_array_create(
            allocator: CfAllocatorRef,
            values: *const *const c_void,
            num_values: isize,
            callbacks: *const c_void,
        ) -> CfArrayRef;

        /// 递减 CoreFoundation 对象引用计数并在归零时释放内存。
        #[link_name = "CFRelease"]
        fn cf_release(cf: *const c_void);
    }

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        /// 直接通过编译期框架链接创建 macOS FSEvents 事件流对象。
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

        /// 将 FSEventStream 绑定至指定串行 GCD 派发队列。
        #[link_name = "FSEventStreamSetDispatchQueue"]
        fn fs_event_stream_set_dispatch_queue(stream: FsEventStreamRef, queue: DispatchQueueRef);

        /// 启动已调度至 GCD 队列的 FSEvents 内核事件流。
        #[link_name = "FSEventStreamStart"]
        fn fs_event_stream_start(stream: FsEventStreamRef) -> u8;

        /// 暂停 FSEvents 事件流并停止向回调派发新事件。
        #[link_name = "FSEventStreamStop"]
        fn fs_event_stream_stop(stream: FsEventStreamRef);

        /// 从派发队列注销并失效 FSEvents 事件流。
        #[link_name = "FSEventStreamInvalidate"]
        fn fs_event_stream_invalidate(stream: FsEventStreamRef);

        /// 释放 FSEvents 事件流持有的底层内核与 CoreFoundation 资源。
        #[link_name = "FSEventStreamRelease"]
        fn fs_event_stream_release(stream: FsEventStreamRef);
    }

    unsafe extern "C" {
        /// 构造指定 QoS 等级的串行 GCD 队列属性对象。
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

        /// 在串行 GCD 队列上同步执行栅栏函数以确保先前在途回调全部退出。
        #[link_name = "dispatch_sync_f"]
        fn dispatch_sync_f(
            queue: DispatchQueueRef,
            context: *mut c_void,
            work: unsafe extern "C" fn(*mut c_void),
        );

        /// 释放 GCD 队列对象引用。
        #[link_name = "dispatch_release"]
        fn dispatch_release(object: DispatchQueueRef);
    }

    /// 供 FSEvents 通过 `Arc` 引用计数安全持有的回调上下文载荷。
    pub(super) struct CallbackContext {
        pub(super) on_paths: RawPathsCallback,
    }

    /// 持有活跃 macOS FSEvents 事件流与专用后台 GCD 队列的安全封装（上下文由 Arc retain/release 托管）。
    pub struct FsEventsBackend {
        stream: FsEventStreamRef,
        queue: DispatchQueueRef,
        stopped: bool,
    }

    unsafe impl Send for FsEventsBackend {}

    impl FsEventsBackend {
        /// 先创建串行 GCD 队列再构建并启动原生 macOS FSEvents 文件级监听流，确保任意异常路径零泄漏。
        pub fn start(
            watch_roots: &[PathBuf],
            on_paths: RawPathsCallback,
        ) -> Result<Self, DomainError> {
            if watch_roots.is_empty() {
                return Err(DomainError::InvalidArgument(
                    "at least one watch directory is required for macOS FSEvents".to_string(),
                ));
            }
            let queue = create_utility_serial_queue()?;
            let cf_array = match build_cf_path_array(watch_roots) {
                Ok(array) => array,
                Err(err) => {
                    unsafe { dispatch_release(queue) };
                    return Err(err);
                }
            };

            let context_arc = Arc::new(CallbackContext { on_paths });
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
                    fs_events_trampoline,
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
                    provider: "protection".to_string(),
                    message: "FSEventStreamCreate returned null stream".to_string(),
                });
            }

            unsafe {
                fs_event_stream_set_dispatch_queue(stream, queue);
            }
            let started = unsafe { fs_event_stream_start(stream) };
            if started == 0 {
                unsafe {
                    fs_event_stream_invalidate(stream);
                    fs_event_stream_release(stream);
                    dispatch_sync_f(queue, ptr::null_mut(), noop_dispatch_barrier);
                    dispatch_release(queue);
                }
                return Err(DomainError::ProviderFailure {
                    provider: "protection".to_string(),
                    message: "FSEventStreamStart failed to activate file event monitoring"
                        .to_string(),
                });
            }

            Ok(Self {
                stream,
                queue,
                stopped: false,
            })
        }

        /// 返回原生 macOS FSEvents 监听后端名称。
        pub fn backend_name(&self) -> &'static str {
            "macOS FSEvents"
        }

        /// 严格按停止、注销、释放流、排空串行队列与释放队列的顺序关闭监听，由 CoreServices 自动释放 Arc 上下文。
        pub fn stop(&mut self) {
            if self.stopped {
                return;
            }
            self.stopped = true;
            unsafe {
                fs_event_stream_stop(self.stream);
                fs_event_stream_invalidate(self.stream);
                fs_event_stream_release(self.stream);
                dispatch_sync_f(self.queue, ptr::null_mut(), noop_dispatch_barrier);
                dispatch_release(self.queue);
            }
            self.stream = ptr::null_mut();
            self.queue = ptr::null_mut();
        }
    }

    impl Drop for FsEventsBackend {
        /// 析构时确保 FSEvents 流与串行队列按序释放。
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// CoreServices 持有回调上下文时递增 `Arc` 强引用计数。
    pub(super) unsafe extern "C" fn retain_callback_context(info: *const c_void) -> *const c_void {
        if !info.is_null() {
            unsafe {
                Arc::increment_strong_count(info.cast::<CallbackContext>());
            }
        }
        info
    }

    /// CoreServices 释放流对象时递减 `Arc` 强引用计数并安全回收上下文。
    pub(super) unsafe extern "C" fn release_callback_context(info: *const c_void) {
        if !info.is_null() {
            unsafe {
                Arc::decrement_strong_count(info.cast::<CallbackContext>());
            }
        }
    }

    /// 将路径切片转换为由调用方负责释放的 `CFArrayRef<CFStringRef>`。
    fn build_cf_path_array(paths: &[PathBuf]) -> Result<CfArrayRef, DomainError> {
        let mut cf_strings: Vec<CfStringRef> = Vec::with_capacity(paths.len());
        for path in paths {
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
                for existing in cf_strings {
                    unsafe { cf_release(existing) };
                }
                return Err(DomainError::ProviderFailure {
                    provider: "protection".to_string(),
                    message: "CFStringCreateWithBytes failed for watch path".to_string(),
                });
            }
            cf_strings.push(cf_str);
        }

        let cf_array = unsafe {
            cf_array_create(
                ptr::null(),
                cf_strings.as_ptr(),
                cf_strings.len() as isize,
                (&raw const CF_TYPE_ARRAY_CALLBACKS).cast::<c_void>(),
            )
        };
        for cf_str in cf_strings {
            unsafe { cf_release(cf_str) };
        }
        if cf_array.is_null() {
            return Err(DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "CFArrayCreate failed for FSEvents watch paths".to_string(),
            });
        }
        Ok(cf_array)
    }

    /// 创建用于接收 FSEvents 事件回调的后台 Utility 级别串行 GCD 队列。
    fn create_utility_serial_queue() -> Result<DispatchQueueRef, DomainError> {
        let attr =
            unsafe { dispatch_queue_attr_make_with_qos_class(ptr::null(), QOS_CLASS_UTILITY, 0) };
        let queue =
            unsafe { dispatch_queue_create(FSEVENTS_QUEUE_LABEL.as_ptr().cast::<c_char>(), attr) };
        if queue.is_null() {
            return Err(DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "dispatch_queue_create failed for FSEvents queue".to_string(),
            });
        }
        Ok(queue)
    }

    /// 空操作 GCD 同步栅栏函数，用于确保失效前派发的回调已全部退出。
    unsafe extern "C" fn noop_dispatch_barrier(_context: *mut c_void) {}

    /// 接收 macOS 内核派发的路径与标志位批次，过滤纯删除与目录事件并在溢出时触发有界浅重扫。
    pub(super) unsafe extern "C" fn fs_events_trampoline(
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
            for (idx, &raw_cstr) in ptrs.iter().enumerate() {
                if raw_cstr.is_null() {
                    continue;
                }
                let bytes = unsafe { CStr::from_ptr(raw_cstr) }.to_bytes();
                if bytes.is_empty() {
                    continue;
                }
                let path = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
                let flags = flags_slice.and_then(|s| s.get(idx).copied()).unwrap_or(0);
                route_fsevent_item(path, flags, &mut batch);
            }
            if !batch.is_empty() {
                (ctx.on_paths)(&batch);
            }
        });
    }

    /// 按 FSEvents 标志位决定忽略纯删除/非溢出目录事件、常规入队或溢出有界浅重扫。
    pub(super) fn route_fsevent_item(path: PathBuf, flags: u32, batch: &mut Vec<PathBuf>) {
        let overflow_mask = FS_EVENT_FLAG_MUST_SCAN_SUBDIRS
            | FS_EVENT_FLAG_USER_DROPPED
            | FS_EVENT_FLAG_KERNEL_DROPPED;
        if (flags & overflow_mask) != 0 {
            collect_overflow_rescan_paths(&path, 0, batch);
            return;
        }
        let write_mask =
            FS_EVENT_FLAG_ITEM_CREATED | FS_EVENT_FLAG_ITEM_MODIFIED | FS_EVENT_FLAG_ITEM_RENAMED;
        if (flags & FS_EVENT_FLAG_ITEM_REMOVED) != 0 && (flags & write_mask) == 0 {
            return;
        }
        if (flags & FS_EVENT_FLAG_ITEM_IS_DIR) != 0 {
            return;
        }
        batch.push(path);
    }

    /// 在内核或用户态 FSEvents 事件溢出时对受影响目录执行深度与条数双有界的浅扫描以防止漏报。
    fn collect_overflow_rescan_paths(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth > OVERFLOW_RESCAN_MAX_DEPTH || out.len() >= OVERFLOW_RESCAN_MAX_FILES {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_file() {
            out.push(dir.to_path_buf());
            return;
        }
        if !meta.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= OVERFLOW_RESCAN_MAX_FILES {
                break;
            }
            collect_overflow_rescan_paths(&entry.path(), depth + 1, out);
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use std::path::PathBuf;

    use omm_domain::DomainError;

    use super::RawPathsCallback;

    /// 非 macOS 平台（含 Linux CI Clippy 环境）的零依赖实时监控占位后端。
    pub struct FsEventsBackend;

    impl FsEventsBackend {
        /// 在非 macOS 平台上构造空操作后端以便保持全平台零告警编译一致性。
        pub fn start(
            _watch_roots: &[PathBuf],
            _on_paths: RawPathsCallback,
        ) -> Result<Self, DomainError> {
            Ok(Self)
        }

        /// 返回非 macOS 平台使用的沙盒注入后端标识名称。
        pub fn backend_name(&self) -> &'static str {
            "Sandbox Feeder"
        }

        /// 在非 macOS 平台上执行空操作停止。
        pub fn stop(&mut self) {}
    }
}

pub use imp::FsEventsBackend;

#[cfg(all(test, target_os = "macos"))]
#[path = "fsevents_macos_tests.rs"]
mod tests;
