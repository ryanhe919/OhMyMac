//! macOS IOKit 电池健康与 Apple Silicon HID 温度传感器零内核扩展采集器（含 RAII 句柄释放）。

#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString};
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

#[cfg(target_os = "macos")]
use crate::metrics_hardware_parsers::classify_thermal_sensors;
use crate::metrics_hardware_parsers::{RawBatteryDictionary, ThermalSensorReadings};

#[cfg(target_os = "macos")]
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100; // CoreFoundation UTF-8 字符串编码常量
#[cfg(target_os = "macos")]
const CF_NUMBER_SINT64_TYPE: isize = 4; // CoreFoundation 64 位有符号整数类型常量
#[cfg(target_os = "macos")]
const CF_NUMBER_INT_TYPE: isize = 9; // CoreFoundation C int 整数类型常量
#[cfg(target_os = "macos")]
const HID_USAGE_PAGE_APPLE_VENDOR: i32 = 0xFF00; // Apple Silicon HID 厂商温度传感器页编号
#[cfg(target_os = "macos")]
const HID_USAGE_TEMPERATURE_SENSOR: i32 = 5; // Apple Silicon HID 温度传感器用途编号
#[cfg(target_os = "macos")]
const HID_EVENT_TYPE_TEMPERATURE: i64 = 15; // IOHID 温度事件类型枚举值
#[cfg(target_os = "macos")]
const HID_TEMPERATURE_FIELD: u32 = (HID_EVENT_TYPE_TEMPERATURE as u32) << 16; // IOHID 温度事件浮点读取字段键
#[cfg(target_os = "macos")]
const PRODUCT_NAME_BUF_LEN: usize = 256; // HID 传感器名称 C 字符串读取缓冲区字节长度

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    #[link_name = "kCFTypeDictionaryKeyCallBacks"]
    static CF_TYPE_DICT_KEY_CALLBACKS: libc::c_void; // CoreFoundation 字典键默认回调表
    #[link_name = "kCFTypeDictionaryValueCallBacks"]
    static CF_TYPE_DICT_VALUE_CALLBACKS: libc::c_void; // CoreFoundation 字典值默认回调表

    /// 释放持有的 CoreFoundation 对象引用。
    #[link_name = "CFRelease"]
    fn cf_release(cf: *const libc::c_void);
    /// 获取 CoreFoundation 对象的运行时类型标识。
    #[link_name = "CFGetTypeID"]
    fn cf_get_type_id(cf: *const libc::c_void) -> usize;
    /// 返回 CFNumber 运行时类型标识。
    #[link_name = "CFNumberGetTypeID"]
    fn cf_number_get_type_id() -> usize;
    /// 返回 CFBoolean 运行时类型标识。
    #[link_name = "CFBooleanGetTypeID"]
    fn cf_boolean_get_type_id() -> usize;
    /// 返回 CFDictionary 运行时类型标识。
    #[link_name = "CFDictionaryGetTypeID"]
    fn cf_dictionary_get_type_id() -> usize;
    /// 返回 CFString 运行时类型标识。
    #[link_name = "CFStringGetTypeID"]
    fn cf_string_get_type_id() -> usize;
    /// 由空终止 C 字符串构造 CFString 对象。
    #[link_name = "CFStringCreateWithCString"]
    fn cf_string_create_with_c_string(
        alloc: *const libc::c_void,
        c_str: *const libc::c_char,
        encoding: u32,
    ) -> *const libc::c_void;
    /// 将 CFString 内容解码为 UTF-8 空终止字节缓冲区。
    #[link_name = "CFStringGetCString"]
    fn cf_string_get_c_string(
        the_string: *const libc::c_void,
        buffer: *mut libc::c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    /// 从 CFDictionary 按键查询借用的值指针。
    #[link_name = "CFDictionaryGetValue"]
    fn cf_dictionary_get_value(
        the_dict: *const libc::c_void,
        key: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 从键值数组创建不可变 CFDictionary 对象。
    #[link_name = "CFDictionaryCreate"]
    fn cf_dictionary_create(
        allocator: *const libc::c_void,
        keys: *const *const libc::c_void,
        values: *const *const libc::c_void,
        num_values: isize,
        key_callbacks: *const libc::c_void,
        value_callbacks: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 创建封装数值的 CFNumber 对象。
    #[link_name = "CFNumberCreate"]
    fn cf_number_create(
        allocator: *const libc::c_void,
        the_type: isize,
        value_ptr: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 从 CFNumber 提取指定类型的标量数值。
    #[link_name = "CFNumberGetValue"]
    fn cf_number_get_value(
        number: *const libc::c_void,
        the_type: isize,
        value_ptr: *mut libc::c_void,
    ) -> u8;
    /// 提取 CFBoolean 对应的布尔标志。
    #[link_name = "CFBooleanGetValue"]
    fn cf_boolean_get_value(boolean: *const libc::c_void) -> u8;
    /// 返回 CFArray 元素总数。
    #[link_name = "CFArrayGetCount"]
    fn cf_array_get_count(the_array: *const libc::c_void) -> isize;
    /// 按索引借用 CFArray 中的单个元素引用。
    #[link_name = "CFArrayGetValueAtIndex"]
    fn cf_array_get_value_at_index(
        the_array: *const libc::c_void,
        idx: isize,
    ) -> *const libc::c_void;
}

#[cfg(target_os = "macos")]
#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    /// 构造按 IOKit 服务类名匹配的字典。
    #[link_name = "IOServiceMatching"]
    fn io_service_matching(name: *const libc::c_char) -> *const libc::c_void;
    /// 按匹配字典获取首个已注册的 IOKit 服务对象句柄。
    #[link_name = "IOServiceGetMatchingService"]
    fn io_service_get_matching_service(main_port: u32, matching: *const libc::c_void) -> u32;
    /// 按键精确拷贝指定 IORegistry 节点的单个属性值，避免序列化无关大块属性。
    #[link_name = "IORegistryEntryCreateCFProperty"]
    fn io_registry_entry_create_cf_property(
        entry: u32,
        key: *const libc::c_void,
        allocator: *const libc::c_void,
        options: u32,
    ) -> *const libc::c_void;
    /// 释放已获取的 IOKit 内核对象句柄。
    #[link_name = "IOObjectRelease"]
    fn io_object_release(object: u32) -> i32;
}

/// 在作用域退出时自动调用 CFRelease 的 CoreFoundation 所有权守卫。
#[cfg(target_os = "macos")]
struct CfGuard(*const libc::c_void);

#[cfg(target_os = "macos")]
impl CfGuard {
    /// 由裸指针构造可选守卫，若指针为空则返回 None。
    fn from_ptr(ptr: *const libc::c_void) -> Option<Self> {
        (!ptr.is_null()).then_some(Self(ptr))
    }

    /// 返回受管对象的只读裸指针。
    fn as_ptr(&self) -> *const libc::c_void {
        self.0
    }
}

#[cfg(target_os = "macos")]
impl Drop for CfGuard {
    /// 释放受管 CoreFoundation 对象防止引用计数泄漏。
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { cf_release(self.0) };
        }
    }
}

/// 在作用域退出时自动调用 IOObjectRelease 的 IOKit 服务句柄守卫。
#[cfg(target_os = "macos")]
struct IoObjectGuard(u32);

#[cfg(target_os = "macos")]
impl IoObjectGuard {
    /// 由非零内核对象句柄构造所有权守卫。
    fn from_raw(handle: u32) -> Option<Self> {
        (handle != 0).then_some(Self(handle))
    }

    /// 返回受管 IOKit 对象句柄值。
    fn raw(&self) -> u32 {
        self.0
    }
}

#[cfg(target_os = "macos")]
impl Drop for IoObjectGuard {
    /// 释放持有的 IOKit 对象引用确保零句柄泄漏。
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = io_object_release(self.0);
            }
        }
    }
}

/// 运行时动态解析的 Apple Silicon IOHID 温度传感器函数指针表。
#[cfg(target_os = "macos")]
struct HidThermalApi {
    create_client: unsafe extern "C" fn(*const libc::c_void) -> *const libc::c_void,
    set_matching: unsafe extern "C" fn(*const libc::c_void, *const libc::c_void),
    copy_services: unsafe extern "C" fn(*const libc::c_void) -> *const libc::c_void,
    copy_property:
        unsafe extern "C" fn(*const libc::c_void, *const libc::c_void) -> *const libc::c_void,
    copy_event: unsafe extern "C" fn(*const libc::c_void, i64, i32, i64) -> *const libc::c_void,
    event_get_float_value: unsafe extern "C" fn(*const libc::c_void, u32) -> f64,
}

#[cfg(target_os = "macos")]
static HID_THERMAL_API: OnceLock<Option<HidThermalApi>> = OnceLock::new(); // 进程级缓存的 IOHID 温度采集符号表

/// 读取 AppleSmartBattery 原始属性字典（台式 Mac 或无电池设备自动返回 None）。
#[cfg(target_os = "macos")]
pub(crate) fn read_battery_dictionary() -> Option<RawBatteryDictionary> {
    let matching = unsafe { io_service_matching(c"AppleSmartBattery".as_ptr()) };
    if matching.is_null() {
        return None;
    }
    let service = IoObjectGuard::from_raw(unsafe { io_service_get_matching_service(0, matching) })?;
    let entry = service.raw();
    let nested_guard = io_entry_get_dict(entry, c"BatteryData");
    let nested = nested_guard.as_ref().map(CfGuard::as_ptr);

    Some(RawBatteryDictionary {
        battery_installed: io_entry_get_bool(entry, c"BatteryInstalled"),
        current_capacity: read_entry_i64_with_fallback(entry, nested, c"CurrentCapacity"),
        max_capacity: read_entry_i64_with_fallback(entry, nested, c"MaxCapacity"),
        apple_raw_current_capacity: read_entry_i64_with_fallback(
            entry,
            nested,
            c"AppleRawCurrentCapacity",
        ),
        apple_raw_max_capacity: read_entry_i64_with_fallback(entry, nested, c"AppleRawMaxCapacity")
            .or_else(|| read_entry_i64_with_fallback(entry, nested, c"FullChargeCapacity")),
        nominal_charge_capacity: read_entry_i64_with_fallback(
            entry,
            nested,
            c"NominalChargeCapacity",
        ),
        design_capacity: read_entry_i64_with_fallback(entry, nested, c"DesignCapacity"),
        cycle_count: read_entry_i64_with_fallback(entry, nested, c"CycleCount"),
        is_charging: io_entry_get_bool(entry, c"IsCharging"),
        external_connected: io_entry_get_bool(entry, c"ExternalConnected"),
        voltage_mv: read_entry_i64_with_fallback(entry, nested, c"Voltage"),
        instant_amperage_ma: read_entry_i64_with_fallback(entry, nested, c"InstantAmperage"),
        amperage_ma: read_entry_i64_with_fallback(entry, nested, c"Amperage"),
        temperature_raw: read_entry_i64_with_fallback(entry, nested, c"Temperature"),
        avg_time_to_empty_mins: read_entry_i64_with_fallback(entry, nested, c"AvgTimeToEmpty"),
        avg_time_to_full_mins: read_entry_i64_with_fallback(entry, nested, c"AvgTimeToFull"),
        time_remaining_mins: read_entry_i64_with_fallback(entry, nested, c"TimeRemaining"),
        permanent_failure_status: read_entry_i64_with_fallback(
            entry,
            nested,
            c"PermanentFailureStatus",
        ),
        hid_battery_temp_celsius: None,
    })
}

/// 非 macOS 平台返回空电池字典以支持跨平台编译与优雅降级。
#[cfg(not(target_os = "macos"))]
pub(crate) fn read_battery_dictionary() -> Option<RawBatteryDictionary> {
    None
}

/// 受 SystemMetricsSampler 独占复用的 Apple Silicon IOHID 温度采集客户端（懒初始化且 Drop 时自动释放）。
#[cfg(target_os = "macos")]
pub(crate) struct HidThermalClient {
    client: Option<CfGuard>,
    product_key: Option<CfGuard>,
    initialized: bool,
}

#[cfg(target_os = "macos")]
unsafe impl Send for HidThermalClient {}

#[cfg(target_os = "macos")]
impl std::fmt::Debug for HidThermalClient {
    /// 格式化隐藏底层裸指针的 HID 温度客户端调试状态。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HidThermalClient")
            .field("active", &self.client.is_some())
            .finish()
    }
}

#[cfg(target_os = "macos")]
impl HidThermalClient {
    /// 创建尚未建立 IOHID 连接的懒初始化温度采集客户端。
    pub(crate) fn new() -> Self {
        Self {
            client: None,
            product_key: None,
            initialized: false,
        }
    }

    /// 复用持久化的 IOHIDEventSystemClient 采集当前 CPU、固态硬盘与电池摄氏温度，避免频繁重建 XPC 端口。
    pub(crate) fn read_thermals(&mut self) -> ThermalSensorReadings {
        let Some(api) = resolve_hid_thermal_api() else {
            return ThermalSensorReadings::default();
        };
        if !self.initialized {
            self.initialized = true;
            self.init_client(api);
        }
        let (Some(client), Some(product_key)) = (self.client.as_ref(), self.product_key.as_ref())
        else {
            return ThermalSensorReadings::default();
        };
        let Some(services) = CfGuard::from_ptr(unsafe { (api.copy_services)(client.as_ptr()) })
        else {
            return ThermalSensorReadings::default();
        };
        let count = unsafe { cf_array_get_count(services.as_ptr()) };
        if count <= 0 {
            return ThermalSensorReadings::default();
        }
        let mut pairs = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let svc = unsafe { cf_array_get_value_at_index(services.as_ptr(), idx) };
            if svc.is_null() {
                continue;
            }
            if let Some(pair) = read_single_hid_thermal_sample(api, svc, product_key.as_ptr()) {
                pairs.push(pair);
            }
        }
        classify_thermal_sensors(&pairs)
    }

    /// 懒加载并配置匹配 Apple Silicon 温度传感器页的持久 IOHIDEventSystemClient。
    fn init_client(&mut self, api: &HidThermalApi) {
        let Some(matching) = build_hid_thermal_matching_dict() else {
            return;
        };
        let Some(client) = CfGuard::from_ptr(unsafe { (api.create_client)(std::ptr::null()) })
        else {
            return;
        };
        unsafe { (api.set_matching)(client.as_ptr(), matching.as_ptr()) };
        let Some(product_key) = make_cf_string(c"Product") else {
            return;
        };
        self.client = Some(client);
        self.product_key = Some(product_key);
    }
}

/// 非 macOS 平台上的空温度客户端占位实现。
#[cfg(not(target_os = "macos"))]
#[derive(Debug)]
pub(crate) struct HidThermalClient;

#[cfg(not(target_os = "macos"))]
impl HidThermalClient {
    /// 创建非 macOS 空温度采集客户端。
    pub(crate) fn new() -> Self {
        Self
    }

    /// 非 macOS 平台返回空的温度传感器读数快照。
    pub(crate) fn read_thermals(&mut self) -> ThermalSensorReadings {
        ThermalSensorReadings::default()
    }
}

/// 采集单个 HID 温度服务节点的名称与实时摄氏温度读数。
#[cfg(target_os = "macos")]
fn read_single_hid_thermal_sample(
    api: &HidThermalApi,
    service: *const libc::c_void,
    product_key: *const libc::c_void,
) -> Option<(String, f32)> {
    let event =
        CfGuard::from_ptr(unsafe { (api.copy_event)(service, HID_EVENT_TYPE_TEMPERATURE, 0, 0) })?;
    let celsius = unsafe { (api.event_get_float_value)(event.as_ptr(), HID_TEMPERATURE_FIELD) };
    if !celsius.is_finite() {
        return None;
    }
    let name_prop = CfGuard::from_ptr(unsafe { (api.copy_property)(service, product_key) })?;
    let name = cf_string_to_rust(name_prop.as_ptr())?;
    Some((name, celsius as f32))
}

/// 构造匹配 Apple Silicon 厂商温度传感器页的 CFDictionary 过滤条件。
#[cfg(target_os = "macos")]
fn build_hid_thermal_matching_dict() -> Option<CfGuard> {
    let key_page = make_cf_string(c"PrimaryUsagePage")?;
    let key_usage = make_cf_string(c"PrimaryUsage")?;
    let val_page = CfGuard::from_ptr(unsafe {
        cf_number_create(
            std::ptr::null(),
            CF_NUMBER_INT_TYPE,
            (&HID_USAGE_PAGE_APPLE_VENDOR as *const i32).cast::<libc::c_void>(),
        )
    })?;
    let val_usage = CfGuard::from_ptr(unsafe {
        cf_number_create(
            std::ptr::null(),
            CF_NUMBER_INT_TYPE,
            (&HID_USAGE_TEMPERATURE_SENSOR as *const i32).cast::<libc::c_void>(),
        )
    })?;
    let keys = [key_page.as_ptr(), key_usage.as_ptr()];
    let vals = [val_page.as_ptr(), val_usage.as_ptr()];
    let dict = unsafe {
        cf_dictionary_create(
            std::ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            2,
            &raw const CF_TYPE_DICT_KEY_CALLBACKS,
            &raw const CF_TYPE_DICT_VALUE_CALLBACKS,
        )
    };
    CfGuard::from_ptr(dict)
}

/// 按需懒加载并缓存 IOKit HID 温度事件客户端动态符号表。
#[cfg(target_os = "macos")]
fn resolve_hid_thermal_api() -> Option<&'static HidThermalApi> {
    HID_THERMAL_API
        .get_or_init(|| unsafe {
            let p_create = dlsym_ptr("IOHIDEventSystemClientCreate")?;
            let p_match = dlsym_ptr("IOHIDEventSystemClientSetMatching")?;
            let p_services = dlsym_ptr("IOHIDEventSystemClientCopyServices")?;
            let p_prop = dlsym_ptr("IOHIDServiceClientCopyProperty")?;
            let p_event = dlsym_ptr("IOHIDServiceClientCopyEvent")?;
            let p_float = dlsym_ptr("IOHIDEventGetFloatValue")?;
            Some(HidThermalApi {
                create_client: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*const libc::c_void) -> *const libc::c_void,
                >(p_create),
                set_matching: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*const libc::c_void, *const libc::c_void),
                >(p_match),
                copy_services: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*const libc::c_void) -> *const libc::c_void,
                >(p_services),
                copy_property: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(
                        *const libc::c_void,
                        *const libc::c_void,
                    ) -> *const libc::c_void,
                >(p_prop),
                copy_event: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*const libc::c_void, i64, i32, i64) -> *const libc::c_void,
                >(p_event),
                event_get_float_value: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*const libc::c_void, u32) -> f64,
                >(p_float),
            })
        })
        .as_ref()
}

/// 从已链接系统动态库命名空间解析单个符号地址指针。
#[cfg(target_os = "macos")]
unsafe fn dlsym_ptr(symbol: &str) -> Option<*mut libc::c_void> {
    let c_sym = CString::new(symbol).ok()?;
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c_sym.as_ptr()) };
    (!ptr.is_null()).then_some(ptr)
}

/// 构造受 CfGuard 托管的 UTF-8 CoreFoundation 字符串对象。
#[cfg(target_os = "macos")]
fn make_cf_string(key: &CStr) -> Option<CfGuard> {
    let ptr = unsafe {
        cf_string_create_with_c_string(std::ptr::null(), key.as_ptr(), CF_STRING_ENCODING_UTF8)
    };
    CfGuard::from_ptr(ptr)
}

/// 校验运行时类型为 CFString 后再将其安全解码为 Rust String。
#[cfg(target_os = "macos")]
fn cf_string_to_rust(cf_str: *const libc::c_void) -> Option<String> {
    if cf_str.is_null() {
        return None;
    }
    let is_string = unsafe { cf_get_type_id(cf_str) == cf_string_get_type_id() };
    if !is_string {
        return None;
    }
    let mut buf = [0i8; PRODUCT_NAME_BUF_LEN];
    let ok = unsafe {
        cf_string_get_c_string(
            cf_str,
            buf.as_mut_ptr(),
            buf.len() as isize,
            CF_STRING_ENCODING_UTF8,
        )
    };
    if ok == 0 {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    Some(cstr.to_string_lossy().into_owned())
}

/// 优先按需读取 IORegistry 节点单个整数属性并在缺失时回退至 BatteryData 子字典。
#[cfg(target_os = "macos")]
fn read_entry_i64_with_fallback(
    entry: u32,
    nested: Option<*const libc::c_void>,
    key: &CStr,
) -> Option<i64> {
    io_entry_get_i64(entry, key).or_else(|| nested.and_then(|sub| cf_dict_get_i64(sub, key)))
}

/// 按键拷贝 IORegistry 节点的嵌套子字典属性并交由 CfGuard 托管释放。
#[cfg(target_os = "macos")]
fn io_entry_get_dict(entry: u32, key: &CStr) -> Option<CfGuard> {
    let cf_key = make_cf_string(key)?;
    let val = CfGuard::from_ptr(unsafe {
        io_registry_entry_create_cf_property(entry, cf_key.as_ptr(), std::ptr::null(), 0)
    })?;
    let is_dict = unsafe { cf_get_type_id(val.as_ptr()) == cf_dictionary_get_type_id() };
    is_dict.then_some(val)
}

/// 按键拷贝并解码 IORegistry 节点的 64 位有符号整数属性。
#[cfg(target_os = "macos")]
fn io_entry_get_i64(entry: u32, key: &CStr) -> Option<i64> {
    let cf_key = make_cf_string(key)?;
    let val = CfGuard::from_ptr(unsafe {
        io_registry_entry_create_cf_property(entry, cf_key.as_ptr(), std::ptr::null(), 0)
    })?;
    cf_value_as_i64(val.as_ptr())
}

/// 按键拷贝并解码 IORegistry 节点的布尔属性。
#[cfg(target_os = "macos")]
fn io_entry_get_bool(entry: u32, key: &CStr) -> Option<bool> {
    let cf_key = make_cf_string(key)?;
    let val = CfGuard::from_ptr(unsafe {
        io_registry_entry_create_cf_property(entry, cf_key.as_ptr(), std::ptr::null(), 0)
    })?;
    let is_bool = unsafe { cf_get_type_id(val.as_ptr()) == cf_boolean_get_type_id() };
    is_bool.then(|| unsafe { cf_boolean_get_value(val.as_ptr()) != 0 })
}

/// 从 CFDictionary 安全读取指定键对应的 64 位有符号整数值。
#[cfg(target_os = "macos")]
fn cf_dict_get_i64(dict: *const libc::c_void, key: &CStr) -> Option<i64> {
    let cf_key = make_cf_string(key)?;
    let val = unsafe { cf_dictionary_get_value(dict, cf_key.as_ptr()) };
    if val.is_null() {
        return None;
    }
    cf_value_as_i64(val)
}

/// 校验对象为 CFNumber 后提取 64 位有符号整数值。
#[cfg(target_os = "macos")]
fn cf_value_as_i64(val: *const libc::c_void) -> Option<i64> {
    let is_num = unsafe { cf_get_type_id(val) == cf_number_get_type_id() };
    if !is_num {
        return None;
    }
    let mut out: i64 = 0;
    let ok = unsafe {
        cf_number_get_value(
            val,
            CF_NUMBER_SINT64_TYPE,
            (&mut out as *mut i64).cast::<libc::c_void>(),
        )
    };
    (ok != 0).then_some(out)
}
