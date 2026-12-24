//! 计算目标磁盘卷的总容量、可用空间、macOS APFS 可清除空间与分类存储构成。

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use omm_domain::SpaceVolumeBreakdown;

#[cfg(target_os = "macos")]
const CF_NUMBER_SINT64_TYPE: isize = 4; // CoreFoundation 64 位有符号整数类型常量

/// 汇总已扫描目录树提供的用户与应用空间估算提示值。
#[derive(Debug, Clone, Copy, Default)]
pub struct ScannedVolumeHints {
    /// 本次扫描根目录累计实际磁盘占用字节数。
    pub total_scanned_bytes: u64,
    /// 本次扫描发现的应用程序包累计实际占用字节数。
    pub scanned_app_bytes: u64,
    /// 扫描根卷时发现的 `/Users` 目录实际占用字节数。
    pub root_users_bytes: Option<u64>,
    /// 扫描根卷时发现的 `/Applications` 目录实际占用字节数。
    pub root_applications_bytes: Option<u64>,
}

/// 计算指定路径所在磁盘卷的实时容量构成与分类统计。
pub fn compute_volume_breakdown(
    root_path: &Path,
    hints: ScannedVolumeHints,
) -> SpaceVolumeBreakdown {
    let volume_path = detect_volume_mount_path(root_path);
    let (available_bytes, total_bytes) = read_unix_statvfs(root_path).unwrap_or((0, 0));
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let purgeable_bytes = probe_apfs_purgeable_bytes(root_path, available_bytes).min(used_bytes);
    let active_used = used_bytes.saturating_sub(purgeable_bytes);

    let (apps_bytes, user_bytes, system_bytes) = classify_used_space(root_path, active_used, hints);

    SpaceVolumeBreakdown {
        volume_path,
        total_bytes,
        used_bytes,
        available_bytes,
        purgeable_bytes,
        user_bytes,
        apps_bytes,
        system_bytes,
    }
}

/// 根据扫描根路径语义将活跃已用空间诚实拆分为应用、用户与系统及其他三部分。
fn classify_used_space(
    root_path: &Path,
    active_used: u64,
    hints: ScannedVolumeHints,
) -> (u64, u64, u64) {
    if root_path == Path::new("/") {
        let apps = hints
            .root_applications_bytes
            .unwrap_or(hints.scanned_app_bytes)
            .min(active_used);
        let remaining_after_apps = active_used.saturating_sub(apps);
        let users = hints
            .root_users_bytes
            .unwrap_or_else(|| hints.total_scanned_bytes.saturating_sub(apps))
            .min(remaining_after_apps);
        let system = remaining_after_apps.saturating_sub(users);
        return (apps, users, system);
    }

    if is_applications_scope(root_path) {
        let apps = hints.total_scanned_bytes.min(active_used);
        let system_and_other = active_used.saturating_sub(apps);
        return (apps, 0, system_and_other);
    }

    if is_system_scope(root_path) {
        let apps = hints.scanned_app_bytes.min(active_used);
        let system_and_other = active_used.saturating_sub(apps);
        return (apps, 0, system_and_other);
    }

    let apps = hints.scanned_app_bytes.min(active_used);
    let remaining_after_apps = active_used.saturating_sub(apps);
    let scanned_non_app = hints
        .total_scanned_bytes
        .saturating_sub(hints.scanned_app_bytes);
    let users = scanned_non_app.min(remaining_after_apps);
    let system_and_other = remaining_after_apps.saturating_sub(users);
    (apps, users, system_and_other)
}

/// 判断扫描根路径是否位于全机应用程序目录下。
fn is_applications_scope(path: &Path) -> bool {
    path == Path::new("/Applications") || path.starts_with("/Applications/")
}

/// 判断扫描根路径是否位于系统或全局资源库目录下。
fn is_system_scope(path: &Path) -> bool {
    path == Path::new("/System")
        || path.starts_with("/System/")
        || path == Path::new("/Library")
        || path.starts_with("/Library/")
        || path == Path::new("/usr")
        || path.starts_with("/usr/")
}

/// 从目标路径推导其所属磁盘卷的展示挂载路径。
fn detect_volume_mount_path(path: &Path) -> String {
    let mut comps = path.components();
    if matches!(comps.next(), Some(Component::RootDir))
        && matches!(comps.next(), Some(Component::Normal(seg)) if seg == "Volumes")
        && let Some(Component::Normal(vol_name)) = comps.next()
    {
        return format!("/Volumes/{}", vol_name.to_string_lossy());
    }
    "/".to_string()
}

/// 通过 Unix statvfs 系统调用读取目标路径所在卷的可用字节数与总容量字节数。
#[cfg(unix)]
fn read_unix_statvfs(path: &Path) -> Option<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = stat_field_to_u64(stat.f_frsize);
    let bsize = stat_field_to_u64(stat.f_bsize);
    let block_size = if frsize > 0 { frsize } else { bsize };
    let total_bytes = stat_field_to_u64(stat.f_blocks).saturating_mul(block_size);
    let available_bytes = stat_field_to_u64(stat.f_bavail).saturating_mul(block_size);
    if total_bytes == 0 {
        return None;
    }
    Some((available_bytes, total_bytes))
}

/// 在非 Unix 平台上提供卷容量查询的空占位实现。
#[cfg(not(unix))]
fn read_unix_statvfs(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// 将跨平台 statvfs 整数字段无损转换为 64 位无符号整数。
#[cfg(unix)]
fn stat_field_to_u64<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    #[link_name = "kCFURLVolumeAvailableCapacityForImportantUsageKey"]
    static CF_URL_VOLUME_AVAIL_IMPORTANT_KEY: *const libc::c_void; // 重要用途含可清除容量属性键
    /// 由 POSIX 文件系统路径字节构造 CoreFoundation URL 对象。
    #[link_name = "CFURLCreateFromFileSystemRepresentation"]
    fn cf_url_create_from_fs_representation(
        allocator: *const libc::c_void,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> *const libc::c_void;
    /// 读取指定 CoreFoundation URL 的卷容量属性数值对象。
    #[link_name = "CFURLCopyResourcePropertyForKey"]
    fn cf_url_copy_resource_property_for_key(
        url: *const libc::c_void,
        key: *const libc::c_void,
        property_value_type_ref_ptr: *mut *const libc::c_void,
        error: *mut *const libc::c_void,
    ) -> u8;
    /// 从 CFNumber 对象中提取 64 位有符号整数值。
    #[link_name = "CFNumberGetValue"]
    fn cf_number_get_value(
        number: *const libc::c_void,
        the_type: isize,
        value_ptr: *mut libc::c_void,
    ) -> u8;
    /// 释放已持有的 CoreFoundation 对象引用。
    #[link_name = "CFRelease"]
    fn cf_release(cf: *const libc::c_void);
}

/// 在 macOS 上通过 CoreFoundation 重要用途可用容量与严格可用容量之差计算 APFS 可清除空间。
#[cfg(target_os = "macos")]
fn probe_apfs_purgeable_bytes(path: &Path, strict_available_bytes: u64) -> u64 {
    let bytes = path.as_os_str().as_bytes();
    let url = unsafe {
        cf_url_create_from_fs_representation(
            std::ptr::null(),
            bytes.as_ptr(),
            bytes.len() as isize,
            1,
        )
    };
    if url.is_null() {
        return 0;
    }
    let mut prop_ref: *const libc::c_void = std::ptr::null();
    let ok = unsafe {
        cf_url_copy_resource_property_for_key(
            url,
            CF_URL_VOLUME_AVAIL_IMPORTANT_KEY,
            &mut prop_ref,
            std::ptr::null_mut(),
        )
    };
    unsafe { cf_release(url) };
    if ok == 0 || prop_ref.is_null() {
        return 0;
    }
    let mut important_bytes: i64 = 0;
    let got = unsafe {
        cf_number_get_value(
            prop_ref,
            CF_NUMBER_SINT64_TYPE,
            (&mut important_bytes as *mut i64).cast::<libc::c_void>(),
        )
    };
    unsafe { cf_release(prop_ref) };
    if got == 0 || important_bytes < 0 {
        return 0;
    }
    (important_bytes as u64).saturating_sub(strict_available_bytes)
}

/// 在非 macOS 平台上返回零可清除空间。
#[cfg(not(target_os = "macos"))]
fn probe_apfs_purgeable_bytes(_path: &Path, _strict_available_bytes: u64) -> u64 {
    0
}
