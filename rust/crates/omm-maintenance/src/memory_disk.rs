//! 提供跨平台内存与卷磁盘空间采集、vm_stat 与 diskutil 输出解析及容量格式化能力。

#[cfg(unix)]
use std::ffi::CString;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use omm_scanner::run_command_output_sync;

const DEFAULT_PAGE_SIZE: u64 = 16_384; // macOS Apple Silicon 默认内存页大小字节数
const BYTES_PER_GB: f64 = 1_000_000_000.0; // 十进制吉字节换算系数
const BYTES_PER_MB: f64 = 1_000_000.0; // 十进制兆字节换算系数
const BYTES_PER_KB: f64 = 1_000.0; // 十进制千字节换算系数
#[cfg(target_os = "macos")]
const PROBE_TIMEOUT: Duration = Duration::from_secs(3); // 采集系统内存与卷信息的有界超时
#[cfg(target_os = "macos")]
const VM_STAT_BIN: &str = "/usr/bin/vm_stat"; // macOS 虚拟内存统计工具绝对路径
#[cfg(target_os = "macos")]
const DISKUTIL_BIN: &str = "/usr/sbin/diskutil"; // macOS 磁盘工具绝对路径

/// 封装宿主机物理内存总量、可用估算及各类可回收页字节数快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemorySnapshot {
    /// 宿主机物理内存总字节数。
    pub total_bytes: u64,
    /// 当前可快速分配的可用内存估算字节数（空闲 + 非活跃 + 预测页）。
    pub available_bytes: u64,
    /// 完全空闲物理页字节数。
    pub free_bytes: u64,
    /// 非活跃文件缓存与可回收页字节数。
    pub inactive_bytes: u64,
    /// 预测预读页字节数。
    pub speculative_bytes: u64,
    /// 标记为可清除的物理页字节数。
    pub purgeable_bytes: u64,
    /// 宿主机虚拟内存页大小字节数。
    pub page_size: u64,
}

/// 封装目标卷的磁盘总容量、当前可用容量与可选 APFS 可清除空间字节数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskSpaceSnapshot {
    /// 卷总容量字节数。
    pub total_bytes: u64,
    /// 当前普通用户可用容量字节数。
    pub available_bytes: u64,
    /// APFS 报告的可清除容量字节数（若可用）。
    pub purgeable_bytes: Option<u64>,
}

/// 读取当前宿主机的实时物理内存统计快照并在各操作系统下安全降级。
pub fn read_host_memory_snapshot() -> MemorySnapshot {
    #[cfg(target_os = "macos")]
    {
        read_macos_memory_snapshot()
    }
    #[cfg(target_os = "linux")]
    {
        read_linux_memory_snapshot()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        MemorySnapshot::default()
    }
}

/// 读取指定挂载卷的容量与 APFS 可清除空间快照。
pub fn read_volume_space_snapshot(path: &Path) -> Option<DiskSpaceSnapshot> {
    #[cfg(unix)]
    {
        let (available_bytes, total_bytes) = read_unix_statvfs(path)?;
        let purgeable_bytes = probe_apfs_purgeable_bytes(path);
        Some(DiskSpaceSnapshot {
            total_bytes,
            available_bytes,
            purgeable_bytes,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// 解析 macOS vm_stat 标准输出并结合物理内存总量构造内存统计快照。
pub fn parse_vm_stat_output(output: &str, total_bytes: u64) -> Option<MemorySnapshot> {
    let mut page_size = DEFAULT_PAGE_SIZE;
    let mut free_pages: u64 = 0;
    let mut inactive_pages: u64 = 0;
    let mut speculative_pages: u64 = 0;
    let mut purgeable_pages: u64 = 0;
    let mut matched_any = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(parsed_page) = extract_vm_stat_page_size(line) {
            page_size = parsed_page;
            continue;
        }
        let Some((label, value_part)) = line.split_once(':') else {
            continue;
        };
        let Ok(pages) = value_part.trim().trim_end_matches('.').parse::<u64>() else {
            continue;
        };
        match label.trim() {
            "Pages free" => {
                free_pages = pages;
                matched_any = true;
            }
            "Pages inactive" => {
                inactive_pages = pages;
                matched_any = true;
            }
            "Pages speculative" => {
                speculative_pages = pages;
                matched_any = true;
            }
            "Pages purgeable" => {
                purgeable_pages = pages;
                matched_any = true;
            }
            _ => {}
        }
    }

    if !matched_any {
        return None;
    }

    let free_bytes = free_pages.saturating_mul(page_size);
    let inactive_bytes = inactive_pages.saturating_mul(page_size);
    let speculative_bytes = speculative_pages.saturating_mul(page_size);
    let purgeable_bytes = purgeable_pages.saturating_mul(page_size);
    let raw_available = free_bytes
        .saturating_add(inactive_bytes)
        .saturating_add(speculative_bytes);
    let available_bytes = if total_bytes > 0 {
        raw_available.min(total_bytes)
    } else {
        raw_available
    };

    Some(MemorySnapshot {
        total_bytes,
        available_bytes,
        free_bytes,
        inactive_bytes,
        speculative_bytes,
        purgeable_bytes,
        page_size,
    })
}

/// 解析 Linux /proc/meminfo 文本内容构造等价内存统计快照。
pub fn parse_proc_meminfo_output(output: &str) -> Option<MemorySnapshot> {
    let mut total_kb: Option<u64> = None;
    let mut available_kb: Option<u64> = None;
    let mut free_kb: u64 = 0;
    let mut inactive_kb: u64 = 0;

    for line in output.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(first_token) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(kb) = first_token.parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kb = Some(kb),
            "MemAvailable" => available_kb = Some(kb),
            "MemFree" => free_kb = kb,
            "Inactive" => inactive_kb = kb,
            _ => {}
        }
    }

    let total_bytes = total_kb?.saturating_mul(1024);
    let free_bytes = free_kb.saturating_mul(1024);
    let inactive_bytes = inactive_kb.saturating_mul(1024);
    let available_bytes = available_kb
        .map(|kb| kb.saturating_mul(1024))
        .unwrap_or_else(|| free_bytes.saturating_add(inactive_bytes))
        .min(total_bytes);

    Some(MemorySnapshot {
        total_bytes,
        available_bytes,
        free_bytes,
        inactive_bytes,
        speculative_bytes: 0,
        purgeable_bytes: 0,
        page_size: 4_096,
    })
}

/// 从 diskutil info 输出文本中提取 APFS 报告的可清除空间字节数。
pub fn parse_diskutil_info_purgeable(output: &str) -> Option<u64> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        if !lower.starts_with("purgeable space:") {
            continue;
        }
        if let Some(bytes) = extract_parenthesized_bytes(line) {
            return Some(bytes);
        }
    }
    None
}

/// 将字节容量格式化为紧凑易读的十进制单位文本。
pub fn format_bytes_compact(bytes: u64) -> String {
    let value = bytes as f64;
    if value >= BYTES_PER_GB {
        format!("{:.2} GB", value / BYTES_PER_GB)
    } else if value >= BYTES_PER_MB {
        format!("{:.1} MB", value / BYTES_PER_MB)
    } else if value >= BYTES_PER_KB {
        format!("{:.0} KB", value / BYTES_PER_KB)
    } else {
        format!("{bytes} B")
    }
}

/// 格式化内存统计快照为前后对比指标文案。
pub fn format_memory_metric(snapshot: &MemorySnapshot) -> String {
    if snapshot.total_bytes == 0 {
        return "内存指标暂不可用".to_string();
    }
    format!(
        "可用 {} / 总计 {}",
        format_bytes_compact(snapshot.available_bytes),
        format_bytes_compact(snapshot.total_bytes)
    )
}

/// 格式化磁盘空间快照为前后对比指标文案。
pub fn format_disk_metric(snapshot: Option<&DiskSpaceSnapshot>) -> String {
    let Some(snap) = snapshot else {
        return "磁盘容量指标暂不可用".to_string();
    };
    let base = format!(
        "可用 {} / 总计 {}",
        format_bytes_compact(snap.available_bytes),
        format_bytes_compact(snap.total_bytes)
    );
    match snap.purgeable_bytes {
        Some(purgeable) if purgeable > 0 => {
            format!("{base}（可清除约 {}）", format_bytes_compact(purgeable))
        }
        _ => base,
    }
}

/// 在 macOS 上结合 sysctl hw.memsize 与 vm_stat 输出读取实时物理内存统计。
#[cfg(target_os = "macos")]
fn read_macos_memory_snapshot() -> MemorySnapshot {
    let total_bytes = read_macos_total_ram_bytes();
    if let Ok(output) = run_command_output_sync(Path::new(VM_STAT_BIN), &[], PROBE_TIMEOUT)
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(parsed) = parse_vm_stat_output(&stdout, total_bytes) {
            return parsed;
        }
    }
    MemorySnapshot {
        total_bytes,
        available_bytes: 0,
        free_bytes: 0,
        inactive_bytes: 0,
        speculative_bytes: 0,
        purgeable_bytes: 0,
        page_size: read_unix_page_size(),
    }
}

/// 在 macOS 上通过 sysctlbyname 读取物理内存总字节数。
#[cfg(target_os = "macos")]
fn read_macos_total_ram_bytes() -> u64 {
    let Ok(name) = CString::new("hw.memsize") else {
        return 0;
    };
    let mut memsize: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut memsize as *mut u64).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 { memsize } else { 0 }
}

/// 在 Linux 上通过 /proc/meminfo 读取物理内存统计快照。
#[cfg(target_os = "linux")]
fn read_linux_memory_snapshot() -> MemorySnapshot {
    let Ok(content) = std::fs::read_to_string("/proc/meminfo") else {
        return MemorySnapshot::default();
    };
    parse_proc_meminfo_output(&content).unwrap_or_default()
}

/// 在 macOS 上通过 sysconf 获取系统页大小作为回退页尺寸。
#[cfg(target_os = "macos")]
fn read_unix_page_size() -> u64 {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw > 0 {
        raw as u64
    } else {
        DEFAULT_PAGE_SIZE
    }
}

/// 通过 Unix statvfs 系统调用读取目标卷的可用字节数与总容量字节数。
#[cfg(unix)]
fn read_unix_statvfs(path: &Path) -> Option<(u64, u64)> {
    let c_path = CString::new(path.to_string_lossy().as_bytes()).ok()?;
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

/// 将跨平台 statvfs 整数字段安全转换为 64 位无符号整数。
#[cfg(unix)]
fn stat_field_to_u64<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

/// 在 macOS 上只读查询 diskutil info 提取 APFS 可清除空间字节数。
#[cfg(target_os = "macos")]
fn probe_apfs_purgeable_bytes(path: &Path) -> Option<u64> {
    let path_str = path.to_str()?;
    let output =
        run_command_output_sync(Path::new(DISKUTIL_BIN), &["info", path_str], PROBE_TIMEOUT)
            .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_diskutil_info_purgeable(&String::from_utf8_lossy(&output.stdout))
}

/// 在非 macOS 平台上返回空的 APFS 可清除空间估算。
#[cfg(all(unix, not(target_os = "macos")))]
fn probe_apfs_purgeable_bytes(_path: &Path) -> Option<u64> {
    None
}

/// 从 vm_stat 标题行提取系统虚拟内存页大小字节数。
fn extract_vm_stat_page_size(line: &str) -> Option<u64> {
    let (_, after) = line.split_once("page size of ")?;
    let digits = after.split_whitespace().next()?;
    let parsed = digits.parse::<u64>().ok()?;
    (parsed > 0).then_some(parsed)
}

/// 从形如 `(123456789 Bytes)` 的括注片段中提取精确字节数。
fn extract_parenthesized_bytes(line: &str) -> Option<u64> {
    let (_, after_open) = line.split_once('(')?;
    let (inside, _) = after_open.split_once(')')?;
    let digits = inside.split_whitespace().next()?;
    digits.parse::<u64>().ok()
}
