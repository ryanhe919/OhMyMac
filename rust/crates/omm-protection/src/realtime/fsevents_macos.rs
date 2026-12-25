//! 封装原生 macOS CoreServices FSEvents 实时文件变更监听后端及非 macOS 平台的零依赖编译桩。

use std::path::PathBuf;
use std::sync::Arc;

/// 定义底层文件事件监听后端回调上层去抖动管线的路径批处理函数类型。
pub type RawPathsCallback = Arc<dyn Fn(&[PathBuf]) + Send + Sync>;

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{CStr, CString, c_char, c_double, c_long, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr;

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

    type FsEventStreamCreateFn = unsafe extern "C" fn(
        CfAllocatorRef,
        FsEventStreamCallback,
        *mut FsEventStreamContext,
        CfArrayRef,
        u64,
        c_double,
        u32,
    ) -> FsEventStreamRef;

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

    /// 供 FSEvents C 回调借用的堆分配上下文载荷，在流彻底释放并排空队列后安全回收。
    struct CallbackContext {
        on_paths: RawPathsCallback,
    }

    /// 持有活跃 macOS FSEvents 事件流、专用后台 GCD 队列与回调上下文指针的安全封装。
    pub struct FsEventsBackend {
        stream: FsEventStreamRef,
        queue: DispatchQueueRef,
        context_ptr: *mut CallbackContext,
        stopped: bool,
    }

    unsafe impl Send for FsEventsBackend {}

    impl FsEventsBackend {
        /// 为给定目录列表创建并启动原生 macOS FSEvents 文件级监听流。
        pub fn start(
            watch_roots: &[PathBuf],
            on_paths: RawPathsCallback,
        ) -> Result<Self, DomainError> {
            if watch_roots.is_empty() {
                return Err(DomainError::InvalidArgument(
                    "at least one watch directory is required for macOS FSEvents".to_string(),
                ));
            }
            let create_fn = resolve_fs_event_stream_create()?;
            let cf_array = build_cf_path_array(watch_roots)?;

            let context_ptr = Box::into_raw(Box::new(CallbackContext { on_paths }));
            let mut stream_ctx = FsEventStreamContext {
                version: 0,
                info: context_ptr.cast::<c_void>(),
                retain: None,
                release: None,
                copy_description: None,
            };
            let flags = FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS
                | FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER
                | FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF;

            let stream = unsafe {
                create_fn(
                    ptr::null(),
                    fs_events_trampoline,
                    &raw mut stream_ctx,
                    cf_array,
                    FS_EVENT_STREAM_EVENT_ID_SINCE_NOW,
                    FSEVENTS_LATENCY_SECS,
                    flags,
                )
            };
            unsafe { cf_release(cf_array) };

            if stream.is_null() {
                unsafe { drop(Box::from_raw(context_ptr)) };
                return Err(DomainError::ProviderFailure {
                    provider: "protection".to_string(),
                    message: "FSEventStreamCreate returned null stream".to_string(),
                });
            }

            let queue = create_utility_serial_queue()?;
            unsafe {
                fs_event_stream_set_dispatch_queue(stream, queue);
            }
            let started = unsafe { fs_event_stream_start(stream) };
            if started == 0 {
                unsafe {
                    fs_event_stream_invalidate(stream);
                    fs_event_stream_release(stream);
                    dispatch_sync_f(queue, ptr::null_mut(), noop_dispatch_barrier);
                    drop(Box::from_raw(context_ptr));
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
                context_ptr,
                stopped: false,
            })
        }

        /// 返回原生 macOS FSEvents 监听后端名称。
        pub fn backend_name(&self) -> &'static str {
            "macOS FSEvents"
        }

        /// 严格按停止、注销、释放流、排空串行队列、释放上下文指针、释放队列的顺序安全关闭监听。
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
                drop(Box::from_raw(self.context_ptr));
                dispatch_release(self.queue);
            }
            self.stream = ptr::null_mut();
            self.queue = ptr::null_mut();
            self.context_ptr = ptr::null_mut();
        }
    }

    impl Drop for FsEventsBackend {
        /// 析构时确保 FSEvents 流与回调上下文被严格按序释放，杜绝悬垂指针与资源泄漏。
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// 通过已链接的 `CoreServices` 符号表解析 `FSEventStreamCreate` 函数入口地址。
    fn resolve_fs_event_stream_create() -> Result<FsEventStreamCreateFn, DomainError> {
        let sym_name =
            CString::new("FSEventStreamCreate").map_err(|_| DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "invalid FSEventStreamCreate symbol name".to_string(),
            })?;
        let raw_ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym_name.as_ptr()) };
        if raw_ptr.is_null() {
            return Err(DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "failed to resolve CoreServices FSEventStreamCreate symbol".to_string(),
            });
        }
        let func: FsEventStreamCreateFn = unsafe { std::mem::transmute(raw_ptr) };
        Ok(func)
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

    /// 接收 macOS 内核派发的 C 字符串路径批次并安全转发至 Rust 去抖动查杀管线。
    unsafe extern "C" fn fs_events_trampoline(
        _stream_ref: FsEventStreamRef,
        client_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        _event_flags: *const u32,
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
            let mut batch = Vec::with_capacity(num_events);
            for &raw_cstr in ptrs {
                if raw_cstr.is_null() {
                    continue;
                }
                let bytes = unsafe { CStr::from_ptr(raw_cstr) }.to_bytes();
                if !bytes.is_empty() {
                    batch.push(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)));
                }
            }
            if !batch.is_empty() {
                (ctx.on_paths)(&batch);
            }
        });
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
