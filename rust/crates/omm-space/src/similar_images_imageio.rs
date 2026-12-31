//! 在 macOS 平台通过 CoreFoundation、ImageIO 与 CGBitmapContext 8 位灰度渲染解码缩略图并提取 EXIF 元数据。

use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;

use crate::similar_images_decoder::DecodedImageMeta;
use crate::similar_images_hash::{PHASH_GRID_SIZE, parse_exif_datetime_to_local_epoch};

const THUMBNAIL_MAX_PIXEL_SIZE: i32 = 64; // macOS ImageIO 缩略图解码长边像素上限
const CF_NUMBER_SINT32_TYPE: isize = 3; // CoreFoundation 32 位有符号整数类型常量
const CF_NUMBER_SINT64_TYPE: isize = 4; // CoreFoundation 64 位有符号整数类型常量
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100; // CoreFoundation UTF-8 编码常量
const CG_INTERPOLATION_MEDIUM: i32 = 2; // CoreGraphics 中等质量抗锯齿插值常量
const CG_IMAGE_ALPHA_NONE: u32 = 0; // CoreGraphics 8 位无透明通道灰度位图标志
const EXIF_STRING_BUF_LEN: usize = 64; // EXIF 日期字符串 C 缓冲区最大字节长度

type CgBitmapContextCreateFn = unsafe extern "C" fn(
    *mut libc::c_void,
    usize,
    usize,
    usize,
    usize,
    *const libc::c_void,
    u32,
) -> *const libc::c_void;

static CG_BITMAP_CTX_CREATE: OnceLock<Option<CgBitmapContextCreateFn>> = OnceLock::new(); // 缓存解析后的 CGBitmapContextCreate 函数符号指针

/// 对应 CoreGraphics 64 位二维点坐标布局结构体。
#[repr(C)]
#[derive(Clone, Copy)]
struct CgPoint {
    x: f64,
    y: f64,
}

/// 对应 CoreGraphics 64 位二维尺寸布局结构体。
#[repr(C)]
#[derive(Clone, Copy)]
struct CgSize {
    width: f64,
    height: f64,
}

/// 对应 CoreGraphics 64 位矩形绘制区域布局结构体。
#[repr(C)]
#[derive(Clone, Copy)]
struct CgRect {
    origin: CgPoint,
    size: CgSize,
}

/// 持有并在离开作用域时自动释放 CoreFoundation 对象的 RAII 守卫。
struct CfRef(*const libc::c_void);

impl CfRef {
    /// 接管原始 CoreFoundation 指针并在空指针时返回 None。
    fn from_raw(ptr: *const libc::c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// 返回内部受管指针供 C FFI 调用只读使用。
    fn as_ptr(&self) -> *const libc::c_void {
        self.0
    }
}

impl Drop for CfRef {
    /// 释放受管的 CoreFoundation 引用以防止内存泄漏。
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { cf_release(self.0) };
        }
    }
}

/// 持有并在离开作用域时自动释放 CGImage 对象的 RAII 守卫。
struct CgImageRef(*const libc::c_void);

impl CgImageRef {
    /// 接管原始 CGImage 指针并在空指针时返回 None。
    fn from_raw(ptr: *const libc::c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// 返回内部受管 CGImage 指针。
    fn as_ptr(&self) -> *const libc::c_void {
        self.0
    }
}

impl Drop for CgImageRef {
    /// 释放受管的 CGImage 对象引用。
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { cg_image_release(self.0) };
        }
    }
}

/// 持有并在离开作用域时自动释放 CGColorSpace 对象的 RAII 守卫。
struct CgColorSpaceRef(*const libc::c_void);

impl CgColorSpaceRef {
    /// 接管原始 CGColorSpace 指针并在空指针时返回 None。
    fn from_raw(ptr: *const libc::c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// 返回内部受管 CGColorSpace 指针。
    fn as_ptr(&self) -> *const libc::c_void {
        self.0
    }
}

impl Drop for CgColorSpaceRef {
    /// 释放受管的 CGColorSpace 对象引用。
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { cg_color_space_release(self.0) };
        }
    }
}

/// 持有并在离开作用域时自动释放 CGContext 对象的 RAII 守卫。
struct CgContextRef(*const libc::c_void);

impl CgContextRef {
    /// 接管原始 CGContext 指针并在空指针时返回 None。
    fn from_raw(ptr: *const libc::c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// 返回内部受管 CGContext 指针。
    fn as_ptr(&self) -> *const libc::c_void {
        self.0
    }
}

impl Drop for CgContextRef {
    /// 释放受管的 CGContext 位图上下文引用。
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { cg_context_release(self.0) };
        }
    }
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    #[link_name = "kCFBooleanTrue"]
    static CF_BOOLEAN_TRUE: *const libc::c_void; // CoreFoundation 布尔真值单例指针
    #[link_name = "kCFTypeDictionaryKeyCallBacks"]
    static CF_TYPE_DICT_KEY_CALLBACKS: u8; // CoreFoundation 字典键回调结构体符号地址
    #[link_name = "kCFTypeDictionaryValueCallBacks"]
    static CF_TYPE_DICT_VALUE_CALLBACKS: u8; // CoreFoundation 字典值回调结构体符号地址

    /// 由 POSIX 路径字节构造 CoreFoundation 文件 URL 对象。
    #[link_name = "CFURLCreateFromFileSystemRepresentation"]
    fn cf_url_create_from_fs(
        allocator: *const libc::c_void,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> *const libc::c_void;
    /// 创建 CoreFoundation 数值封装对象。
    #[link_name = "CFNumberCreate"]
    fn cf_number_create(
        allocator: *const libc::c_void,
        the_type: isize,
        value_ptr: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 从 CoreFoundation 数值对象读取指定整型数据。
    #[link_name = "CFNumberGetValue"]
    fn cf_number_get_value(
        number: *const libc::c_void,
        the_type: isize,
        value_ptr: *mut libc::c_void,
    ) -> u8;
    /// 创建不可变 CoreFoundation 键值字典。
    #[link_name = "CFDictionaryCreate"]
    fn cf_dictionary_create(
        allocator: *const libc::c_void,
        keys: *const *const libc::c_void,
        values: *const *const libc::c_void,
        num_values: isize,
        key_callbacks: *const libc::c_void,
        value_callbacks: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 按键查询 CoreFoundation 字典中的关联值指针。
    #[link_name = "CFDictionaryGetValue"]
    fn cf_dictionary_get_value(
        dict: *const libc::c_void,
        key: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 将 CoreFoundation 字符串对象编码复制到 UTF-8 C 缓冲区。
    #[link_name = "CFStringGetCString"]
    fn cf_string_get_c_string(
        the_string: *const libc::c_void,
        buffer: *mut libc::c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    /// 返回 CoreFoundation 对象的运行时类型编号。
    #[link_name = "CFGetTypeID"]
    fn cf_get_type_id(cf: *const libc::c_void) -> usize;
    /// 返回 CFString 类型对应的运行时类型编号。
    #[link_name = "CFStringGetTypeID"]
    fn cf_string_get_type_id() -> usize;
    /// 返回 CFNumber 类型对应的运行时类型编号。
    #[link_name = "CFNumberGetTypeID"]
    fn cf_number_get_type_id() -> usize;
    /// 返回 CFDictionary 类型对应的运行时类型编号。
    #[link_name = "CFDictionaryGetTypeID"]
    fn cf_dictionary_get_type_id() -> usize;
    /// 释放已持有的 CoreFoundation 对象引用。
    #[link_name = "CFRelease"]
    fn cf_release(cf: *const libc::c_void);
}

#[link(name = "ImageIO", kind = "framework")]
unsafe extern "C" {
    #[link_name = "kCGImageSourceCreateThumbnailFromImageAlways"]
    static KEY_CREATE_THUMBNAIL_ALWAYS: *const libc::c_void; // 强制从原图生成缩略图选项键
    #[link_name = "kCGImageSourceCreateThumbnailWithTransform"]
    static KEY_CREATE_THUMBNAIL_TRANSFORM: *const libc::c_void; // 按 EXIF 方向自动旋转缩略图选项键
    #[link_name = "kCGImageSourceThumbnailMaxPixelSize"]
    static KEY_THUMBNAIL_MAX_PIXEL_SIZE: *const libc::c_void; // 缩略图最大像素边长选项键
    #[link_name = "kCGImagePropertyPixelWidth"]
    static KEY_PIXEL_WIDTH: *const libc::c_void; // 原图像素宽度属性键
    #[link_name = "kCGImagePropertyPixelHeight"]
    static KEY_PIXEL_HEIGHT: *const libc::c_void; // 原图像素高度属性键
    #[link_name = "kCGImagePropertyOrientation"]
    static KEY_ORIENTATION: *const libc::c_void; // 原图 EXIF 旋转方向属性键
    #[link_name = "kCGImagePropertyExifDictionary"]
    static KEY_EXIF_DICT: *const libc::c_void; // EXIF 子字典属性键
    #[link_name = "kCGImagePropertyTIFFDictionary"]
    static KEY_TIFF_DICT: *const libc::c_void; // TIFF 相机元数据子字典属性键
    #[link_name = "kCGImagePropertyGPSDictionary"]
    static KEY_GPS_DICT: *const libc::c_void; // GPS 地理位置子字典属性键
    #[link_name = "kCGImagePropertyExifDateTimeOriginal"]
    static KEY_EXIF_DATE_ORIGINAL: *const libc::c_void; // EXIF 原始拍摄时间键
    #[link_name = "kCGImagePropertyExifDateTimeDigitized"]
    static KEY_EXIF_DATE_DIGITIZED: *const libc::c_void; // EXIF 数字化拍摄时间键
    #[link_name = "kCGImagePropertyExifLensModel"]
    static KEY_EXIF_LENS_MODEL: *const libc::c_void; // EXIF 镜头型号键
    #[link_name = "kCGImagePropertyExifFocalLength"]
    static KEY_EXIF_FOCAL_LENGTH: *const libc::c_void; // EXIF 焦距属性键
    #[link_name = "kCGImagePropertyExifFNumber"]
    static KEY_EXIF_FNUMBER: *const libc::c_void; // EXIF 光圈值属性键
    #[link_name = "kCGImagePropertyExifExposureTime"]
    static KEY_EXIF_EXPOSURE_TIME: *const libc::c_void; // EXIF 快门曝光时间键
    #[link_name = "kCGImagePropertyExifISOSpeedRatings"]
    static KEY_EXIF_ISO: *const libc::c_void; // EXIF 感光度键
    #[link_name = "kCGImagePropertyTIFFMake"]
    static KEY_TIFF_MAKE: *const libc::c_void; // TIFF 相机厂商键
    #[link_name = "kCGImagePropertyTIFFModel"]
    static KEY_TIFF_MODEL: *const libc::c_void; // TIFF 相机型号键
    #[link_name = "kCGImagePropertyTIFFDateTime"]
    static KEY_TIFF_DATE_TIME: *const libc::c_void; // TIFF 拍摄日期时间键

    /// 从本地文件 URL 创建 ImageIO 图像源对象。
    #[link_name = "CGImageSourceCreateWithURL"]
    fn cg_image_source_create_with_url(
        url: *const libc::c_void,
        options: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 读取图像源指定索引帧的属性字典。
    #[link_name = "CGImageSourceCopyPropertiesAtIndex"]
    fn cg_image_source_copy_properties(
        isrc: *const libc::c_void,
        index: usize,
        options: *const libc::c_void,
    ) -> *const libc::c_void;
    /// 按指定配置字典从图像源高效解码缩略图 CGImage。
    #[link_name = "CGImageSourceCreateThumbnailAtIndex"]
    fn cg_image_source_create_thumbnail(
        isrc: *const libc::c_void,
        index: usize,
        options: *const libc::c_void,
    ) -> *const libc::c_void;
}

#[link(name = "objc")]
unsafe extern "C" {
    /// 推入新的 Objective-C 自动释放池帧以回收工作线程内框架临时对象。
    #[link_name = "objc_autoreleasePoolPush"]
    fn objc_autorelease_pool_push() -> *mut libc::c_void;
    /// 弹出并回收指定自动释放池帧内所有已注册对象。
    #[link_name = "objc_autoreleasePoolPop"]
    fn objc_autorelease_pool_pop(pool: *mut libc::c_void);
}

/// 持有单次 Objective-C 自动释放池帧并在离开作用域时自动释放的 RAII 守卫。
struct AutoreleasePoolGuard(*mut libc::c_void);

impl AutoreleasePoolGuard {
    /// 创建并激活新的自动释放池帧。
    fn push() -> Self {
        Self(unsafe { objc_autorelease_pool_push() })
    }
}

impl Drop for AutoreleasePoolGuard {
    /// 销毁当前自动释放池帧避免常驻 Rayon 线程累积内存泄漏。
    fn drop(&mut self) {
        unsafe {
            objc_autorelease_pool_pop(self.0);
        }
    }
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    /// 创建 8 位设备灰度颜色空间对象。
    #[link_name = "CGColorSpaceCreateDeviceGray"]
    fn cg_color_space_create_device_gray() -> *const libc::c_void;
    /// 释放已持有的 CGColorSpace 对象引用。
    #[link_name = "CGColorSpaceRelease"]
    fn cg_color_space_release(space: *const libc::c_void);
    /// 设置 CoreGraphics 位图绘制上下文的缩放插值质量。
    #[link_name = "CGContextSetInterpolationQuality"]
    fn cg_context_set_interpolation_quality(context: *const libc::c_void, quality: i32);
    /// 将指定 CGImage 缩放并色彩空间转换后绘制到目标矩形区域。
    #[link_name = "CGContextDrawImage"]
    fn cg_context_draw_image(
        context: *const libc::c_void,
        rect: CgRect,
        image: *const libc::c_void,
    );
    /// 释放已持有的 CGContext 对象引用。
    #[link_name = "CGContextRelease"]
    fn cg_context_release(context: *const libc::c_void);
    /// 读取 CGImage 的像素宽度。
    #[link_name = "CGImageGetWidth"]
    fn cg_image_get_width(image: *const libc::c_void) -> usize;
    /// 读取 CGImage 的像素高度。
    #[link_name = "CGImageGetHeight"]
    fn cg_image_get_height(image: *const libc::c_void) -> usize;
    /// 释放已持有的 CGImage 对象引用。
    #[link_name = "CGImageRelease"]
    fn cg_image_release(image: *const libc::c_void);
}

/// 在 macOS 上通过 ImageIO 解码 64px 缩略图并经由 CGBitmapContext 统一渲染为 32x32 8 位灰度网格。
pub(crate) fn decode_image_macos(path: &Path) -> Option<DecodedImageMeta> {
    let _pool = AutoreleasePoolGuard::push();
    let bytes = path.as_os_str().as_bytes();
    let url = CfRef::from_raw(unsafe {
        cf_url_create_from_fs(std::ptr::null(), bytes.as_ptr(), bytes.len() as isize, 0)
    })?;
    let source = CfRef::from_raw(unsafe {
        cg_image_source_create_with_url(url.as_ptr(), std::ptr::null())
    })?;

    let (prop_w, prop_h, captured_epoch_secs, exif_score) = read_image_properties(&source);
    let thumb_opts = create_thumbnail_options()?;
    let cg_image = CgImageRef::from_raw(unsafe {
        cg_image_source_create_thumbnail(source.as_ptr(), 0, thumb_opts.as_ptr())
    })?;

    let luma_32x32 = render_cg_image_to_32x32_luma(&cg_image)?;
    let fallback_w = unsafe { cg_image_get_width(cg_image.as_ptr()) } as u32;
    let fallback_h = unsafe { cg_image_get_height(cg_image.as_ptr()) } as u32;

    Some(DecodedImageMeta {
        width: if prop_w > 0 { prop_w } else { fallback_w },
        height: if prop_h > 0 { prop_h } else { fallback_h },
        luma_32x32,
        captured_epoch_secs,
        exif_score,
    })
}

/// 通过 CoreGraphics DeviceGray CGBitmapContext 将任意位深/色域/HDR/CMYK/索引色 CGImage 归一为 32x32 8 位灰度图。
fn render_cg_image_to_32x32_luma(image: &CgImageRef) -> Option<[u8; 1024]> {
    let create_ctx = resolve_cg_bitmap_context_create()?;
    let color_space = CgColorSpaceRef::from_raw(unsafe { cg_color_space_create_device_gray() })?;
    let mut luma = [255u8; 1024];
    let ctx = CgContextRef::from_raw(unsafe {
        create_ctx(
            luma.as_mut_ptr().cast::<libc::c_void>(),
            PHASH_GRID_SIZE,
            PHASH_GRID_SIZE,
            8,
            PHASH_GRID_SIZE,
            color_space.as_ptr(),
            CG_IMAGE_ALPHA_NONE,
        )
    })?;
    let rect = CgRect {
        origin: CgPoint { x: 0.0, y: 0.0 },
        size: CgSize {
            width: PHASH_GRID_SIZE as f64,
            height: PHASH_GRID_SIZE as f64,
        },
    };
    unsafe {
        cg_context_set_interpolation_quality(ctx.as_ptr(), CG_INTERPOLATION_MEDIUM);
        cg_context_draw_image(ctx.as_ptr(), rect, image.as_ptr());
    }
    drop(ctx);
    Some(luma)
}

/// 惰性解析已链接 CoreGraphics 框架中的 CGBitmapContextCreate 函数符号指针。
fn resolve_cg_bitmap_context_create() -> Option<CgBitmapContextCreateFn> {
    *CG_BITMAP_CTX_CREATE.get_or_init(|| {
        let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"CGBitmapContextCreate".as_ptr()) };
        if sym.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<*mut libc::c_void, CgBitmapContextCreateFn>(sym) })
        }
    })
}

/// 构造 ImageIO 64px 方向自动校正缩略图解码选项字典。
fn create_thumbnail_options() -> Option<CfRef> {
    let max_size: i32 = THUMBNAIL_MAX_PIXEL_SIZE;
    let max_num = CfRef::from_raw(unsafe {
        cf_number_create(
            std::ptr::null(),
            CF_NUMBER_SINT32_TYPE,
            (&max_size as *const i32).cast::<libc::c_void>(),
        )
    })?;
    let keys = unsafe {
        [
            KEY_CREATE_THUMBNAIL_ALWAYS,
            KEY_CREATE_THUMBNAIL_TRANSFORM,
            KEY_THUMBNAIL_MAX_PIXEL_SIZE,
        ]
    };
    let values = unsafe { [CF_BOOLEAN_TRUE, CF_BOOLEAN_TRUE, max_num.as_ptr()] };
    CfRef::from_raw(unsafe {
        cf_dictionary_create(
            std::ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            keys.len() as isize,
            (&raw const CF_TYPE_DICT_KEY_CALLBACKS).cast::<libc::c_void>(),
            (&raw const CF_TYPE_DICT_VALUE_CALLBACKS).cast::<libc::c_void>(),
        )
    })
}

/// 从 ImageIO 图像源属性字典提取原图宽高（按 EXIF 方向校正）、拍摄时间与 EXIF 完整度得分。
fn read_image_properties(source: &CfRef) -> (u32, u32, Option<i64>, u32) {
    let Some(props) = CfRef::from_raw(unsafe {
        cg_image_source_copy_properties(source.as_ptr(), 0, std::ptr::null())
    }) else {
        return (0, 0, None, 0);
    };

    let raw_w = unsafe { dict_get_i64(props.as_ptr(), KEY_PIXEL_WIDTH) }
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let raw_h = unsafe { dict_get_i64(props.as_ptr(), KEY_PIXEL_HEIGHT) }
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let orientation = unsafe { dict_get_i64(props.as_ptr(), KEY_ORIENTATION) }.unwrap_or(1);
    let (width, height) = if (5..=8).contains(&orientation) {
        (raw_h, raw_w)
    } else {
        (raw_w, raw_h)
    };

    let (captured, exif_score) = extract_exif_metadata(props.as_ptr());
    (width, height, captured, exif_score)
}

/// 解析 EXIF、TIFF 与 GPS 子字典以提取拍摄时间戳并计算 0 至 100 的 EXIF 完整度分值。
fn extract_exif_metadata(props: *const libc::c_void) -> (Option<i64>, u32) {
    let exif_dict = unsafe { dict_get_subdict(props, KEY_EXIF_DICT) };
    let tiff_dict = unsafe { dict_get_subdict(props, KEY_TIFF_DICT) };
    let gps_dict = unsafe { dict_get_subdict(props, KEY_GPS_DICT) };

    let captured = extract_capture_timestamp(exif_dict, tiff_dict);
    let mut score: u32 = 0;
    if captured.is_some() {
        score += 25;
    }
    if !tiff_dict.is_null()
        && unsafe {
            !cf_dictionary_get_value(tiff_dict, KEY_TIFF_MAKE).is_null()
                || !cf_dictionary_get_value(tiff_dict, KEY_TIFF_MODEL).is_null()
        }
    {
        score += 20;
    }
    if !exif_dict.is_null() {
        score += score_exif_optical_fields(exif_dict);
    }
    if !gps_dict.is_null() {
        score += 15;
    }
    (captured, score.min(100))
}

/// 从 EXIF 字典中统计镜头、焦距、光圈、快门与感光度字段完整度得分。
fn score_exif_optical_fields(exif_dict: *const libc::c_void) -> u32 {
    let mut score: u32 = 0;
    unsafe {
        if !cf_dictionary_get_value(exif_dict, KEY_EXIF_LENS_MODEL).is_null()
            || !cf_dictionary_get_value(exif_dict, KEY_EXIF_FOCAL_LENGTH).is_null()
        {
            score += 15;
        }
        if !cf_dictionary_get_value(exif_dict, KEY_EXIF_FNUMBER).is_null()
            || !cf_dictionary_get_value(exif_dict, KEY_EXIF_EXPOSURE_TIME).is_null()
        {
            score += 15;
        }
        if !cf_dictionary_get_value(exif_dict, KEY_EXIF_ISO).is_null() {
            score += 10;
        }
    }
    score
}

/// 按优先级依次读取 EXIF 原始拍摄时间、数字化时间及 TIFF 拍摄时间并转换为 Unix 秒时间戳。
fn extract_capture_timestamp(
    exif_dict: *const libc::c_void,
    tiff_dict: *const libc::c_void,
) -> Option<i64> {
    let candidates = [
        (exif_dict, unsafe { KEY_EXIF_DATE_ORIGINAL }),
        (exif_dict, unsafe { KEY_EXIF_DATE_DIGITIZED }),
        (tiff_dict, unsafe { KEY_TIFF_DATE_TIME }),
    ];
    for (dict, key) in candidates {
        if dict.is_null() {
            continue;
        }
        if let Some(text) = dict_get_string(dict, key)
            && let Some(epoch) = parse_exif_datetime_to_local_epoch(&text)
        {
            return Some(epoch);
        }
    }
    None
}

/// 从 CoreFoundation 字典安全读取指定键对应的子字典指针（类型不匹配时返回空指针）。
fn dict_get_subdict(dict: *const libc::c_void, key: *const libc::c_void) -> *const libc::c_void {
    let val = unsafe { cf_dictionary_get_value(dict, key) };
    if val.is_null() {
        return std::ptr::null();
    }
    let is_dict = unsafe { cf_get_type_id(val) == cf_dictionary_get_type_id() };
    if is_dict { val } else { std::ptr::null() }
}

/// 从 CoreFoundation 字典安全读取指定键对应的 64 位整数数值。
fn dict_get_i64(dict: *const libc::c_void, key: *const libc::c_void) -> Option<i64> {
    let val = unsafe { cf_dictionary_get_value(dict, key) };
    if val.is_null() || unsafe { cf_get_type_id(val) != cf_number_get_type_id() } {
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
    if ok == 0 { None } else { Some(out) }
}

/// 从 CoreFoundation 字典安全读取指定键对应的 UTF-8 字符串值。
fn dict_get_string(dict: *const libc::c_void, key: *const libc::c_void) -> Option<String> {
    let val = unsafe { cf_dictionary_get_value(dict, key) };
    if val.is_null() || unsafe { cf_get_type_id(val) != cf_string_get_type_id() } {
        return None;
    }
    let mut buf = [0u8; EXIF_STRING_BUF_LEN];
    let ok = unsafe {
        cf_string_get_c_string(
            val,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            EXIF_STRING_BUF_LEN as isize,
            CF_STRING_ENCODING_UTF8,
        )
    };
    if ok == 0 {
        return None;
    }
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..nul_pos]).ok().map(String::from)
}
