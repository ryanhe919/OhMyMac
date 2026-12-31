//! 提供 macOS 可执行文件、通用二进制切片体积与应用包的处理器架构解析能力。

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use omm_domain::BinaryArchitecture;

const MH_MAGIC: u32 = 0xFEED_FACE; // 32位 Mach-O 文件头魔数
const MH_CIGAM: u32 = 0xCEFA_EDFE; // 32位反字节序 Mach-O 文件头魔数
const MH_MAGIC_64: u32 = 0xFEED_FACF; // 64位 Mach-O 文件头魔数
const MH_CIGAM_64: u32 = 0xCFFA_EDFE; // 64位反字节序 Mach-O 文件头魔数
const FAT_MAGIC: u32 = 0xCAFE_BABE; // 32位通用二进制文件头魔数
const FAT_CIGAM: u32 = 0xBEBA_FECA; // 32位反字节序通用二进制文件头魔数
const FAT_MAGIC_64: u32 = 0xCAFE_BABF; // 64位通用二进制文件头魔数
const FAT_CIGAM_64: u32 = 0xBFBA_FECA; // 64位反字节序通用二进制文件头魔数
const CPU_TYPE_X86: u32 = 7; // x86 处理器架构编号
const CPU_TYPE_X86_64: u32 = 0x0100_0007; // x86_64 处理器架构编号
const CPU_TYPE_ARM64: u32 = 0x0100_000C; // ARM64 处理器架构编号
const CPU_TYPE_ARM64_32: u32 = 0x0200_000C; // ARM64_32 处理器架构编号
const CPU_TYPE_POWERPC: u32 = 18; // PowerPC 32位处理器架构编号
const CPU_TYPE_POWERPC64: u32 = 0x0100_0012; // PowerPC 64位处理器架构编号
const CPU_SUBTYPE_MASK: u32 = 0x00FF_FFFF; // 屏蔽架构能力高位后的子类型掩码
const CPU_SUBTYPE_ARM64E: u32 = 2; // ARM64e 指针认证子架构编号
const MACHO_HEADER_BUFFER_BYTES: usize = 4096; // 识别架构时读取的可执行文件头部字节上限
const MIN_MACHO_HEADER_BYTES: usize = 8; // 有效 Mach-O 头部所需的最小字节数
const MAX_FAT_ARCH_ENTRIES: usize = 32; // 通用二进制头最多检查的架构条目数
const FAT32_ARCH_STRIDE: usize = 20; // 32位通用二进制架构表项步长
const FAT64_ARCH_STRIDE: usize = 32; // 64位通用二进制架构表项步长
const FAT_ARCH_TABLE_OFFSET: usize = 8; // 通用二进制架构表起始字节偏移
const MAX_FAT_SLICE_ALIGN: u32 = 30; // 通用二进制切片允许的最大对齐幂次

/// 描述通用二进制文件中单个处理器架构切片的偏移与字节尺寸。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatArchSlice {
    /// Mach-O 处理器类型编号。
    pub cpu_type: u32,
    /// Mach-O 处理器子类型编号。
    pub cpu_subtype: u32,
    /// 面向 lipo 与展示的规范架构名称。
    pub arch_name: String,
    /// 该架构切片在文件内的起始字节偏移。
    pub offset: u64,
    /// 该架构切片占用的精确字节长度。
    pub size: u64,
}

/// 描述通用二进制文件头解析结果及相对宿主机架构的可裁剪空间估算。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatBinaryInspection {
    /// 文件是否使用 64 位通用二进制头格式。
    pub is_fat64: bool,
    /// 目标二进制文件的完整字节长度。
    pub file_size: u64,
    /// 解析出的全部架构切片明细列表。
    pub slices: Vec<FatArchSlice>,
    /// 与目标宿主机架构完全匹配切片的总字节数。
    pub host_slice_bytes: u64,
    /// 非宿主机架构切片的精确总字节数（Apple Silicon 上不计入 arm64e）。
    pub foreign_slice_bytes: u64,
    /// 可移除的非宿主机架构名称列表。
    pub foreign_arches: Vec<String>,
    /// 是否包含需一并保留的伴生本机变体架构（如 arm64 宿主机上的 arm64e）。
    pub has_preserved_companion_arch: bool,
}

impl FatBinaryInspection {
    /// 判断该通用二进制是否可安全使用 lipo -thin 裁剪为单一宿主机架构。
    pub fn is_thinnable_for_host(&self) -> bool {
        self.host_slice_bytes > 0
            && self.foreign_slice_bytes > 0
            && !self.foreign_arches.is_empty()
            && !self.has_preserved_companion_arch
    }
}

/// 返回当前宿主机运行环境对应的 Mach-O 架构名称。
pub fn current_host_macho_arch() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "arm64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        "unknown"
    }
}

/// 快速读取文件前 4 字节判断其是否具有合法单架构或通用 Mach-O 魔数。
pub fn is_macho_file_header(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic_bytes = [0u8; 4];
    if file.read_exact(&mut magic_bytes).is_err() {
        return false;
    }
    let magic_be = u32::from_be_bytes(magic_bytes);
    let magic_le = u32::from_le_bytes(magic_bytes);
    if matches!(magic_le, MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64)
        || matches!(magic_be, MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64)
    {
        return true;
    }
    if detect_fat_format(magic_be).is_some() {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        let mut header_buf = [0u8; MACHO_HEADER_BUFFER_BYTES];
        let Ok(mut reopen) = File::open(path) else {
            return false;
        };
        let Ok(n) = reopen.read(&mut header_buf) else {
            return false;
        };
        return parse_fat_binary_header(&header_buf[..n], meta.len(), current_host_macho_arch())
            .is_some();
    }
    false
}

/// 识别单个可执行文件或脚本的处理器架构类型。
pub fn detect_macho_architecture(binary_path: &Path) -> BinaryArchitecture {
    inspect_macho_profile(binary_path).0
}

/// 静态读取单个二进制头部并判断其是否为仅含 32 位架构切片的遗留可执行文件。
pub fn is_legacy_32bit_macho(binary_path: &Path) -> bool {
    inspect_macho_profile(binary_path).1
}

/// 识别应用程序包主可执行文件的处理器架构类型。
pub fn detect_app_architecture(
    app_path: &Path,
    executable_name: Option<&str>,
) -> BinaryArchitecture {
    detect_app_macho_profile(app_path, executable_name).0
}

/// 静态检测应用程序包主可执行文件是否为仅含 32 位 Mach-O 切片的遗留应用。
pub fn is_legacy_32bit_app(app_path: &Path, executable_name: Option<&str>) -> bool {
    detect_app_macho_profile(app_path, executable_name).1
}

/// 单次读取应用程序包主可执行文件头并同时返回处理器架构与 32 位遗留标记（兼容 iOS `WrappedBundle`）。
pub fn detect_app_macho_profile(
    app_path: &Path,
    executable_name: Option<&str>,
) -> (BinaryArchitecture, bool) {
    let exec_dir = match crate::plist_parser::resolve_app_content_root(app_path) {
        Some((root, true)) => root,
        Some((root, false)) => root.join("MacOS"),
        None => app_path.join("Contents/MacOS"),
    };
    if let Some(exec) = executable_name {
        let candidate = exec_dir.join(exec);
        if candidate.is_file() {
            return inspect_macho_profile(&candidate);
        }
    }
    let Ok(entries) = fs::read_dir(&exec_dir) else {
        return (BinaryArchitecture::Unknown, false);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let (arch, is_legacy) = inspect_macho_profile(&p);
            if arch != BinaryArchitecture::Unknown || is_legacy {
                return (arch, is_legacy);
            }
        }
    }
    (BinaryArchitecture::Unknown, false)
}

/// 单次读取可执行文件前部字节并解析其架构分类与 32 位遗留标记。
fn inspect_macho_profile(binary_path: &Path) -> (BinaryArchitecture, bool) {
    let Ok(mut file) = File::open(binary_path) else {
        return (BinaryArchitecture::Unknown, false);
    };
    let mut buf = [0u8; MACHO_HEADER_BUFFER_BYTES];
    let Ok(n) = file.read(&mut buf) else {
        return (BinaryArchitecture::Unknown, false);
    };
    parse_macho_profile_bytes(&buf[..n])
}

/// 解析内存头部字节缓冲区中的单架构或通用二进制架构分类及 32 位遗留状态。
fn parse_macho_profile_bytes(buf: &[u8]) -> (BinaryArchitecture, bool) {
    if buf.len() < MIN_MACHO_HEADER_BYTES {
        return (BinaryArchitecture::Unknown, false);
    }
    if &buf[0..2] == b"#!" {
        return (BinaryArchitecture::ArchIndependent, false);
    }

    let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let magic_le = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);

    if magic_le == MH_MAGIC_64 {
        let cpu = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return (classify_single_cpu(cpu), false);
    }
    if magic_be == MH_MAGIC_64 {
        let cpu = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return (classify_single_cpu(cpu), false);
    }
    if magic_le == MH_MAGIC {
        let cpu = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return (classify_single_cpu(cpu), is_legacy_32bit_cpu(cpu));
    }
    if magic_be == MH_MAGIC {
        let cpu = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return (classify_single_cpu(cpu), is_legacy_32bit_cpu(cpu));
    }

    if let Some((is_fat64, big_endian)) = detect_fat_format(magic_be) {
        return parse_fat_profile(buf, is_fat64, big_endian);
    }

    (BinaryArchitecture::Unknown, false)
}

/// 判断给定 Mach-O 处理器类型是否属于 macOS 不可运行的 32 位遗留架构。
fn is_legacy_32bit_cpu(cpu_type: u32) -> bool {
    matches!(cpu_type, CPU_TYPE_X86 | CPU_TYPE_POWERPC)
}

/// 将单个 Mach-O 处理器类型编号映射为高层二进制架构分类。
fn classify_single_cpu(cpu_type: u32) -> BinaryArchitecture {
    classify_cpu_flags(
        cpu_type == CPU_TYPE_ARM64,
        cpu_type == CPU_TYPE_X86_64 || cpu_type == CPU_TYPE_X86,
    )
}

/// 仅通过读取头部字节解析磁盘上的通用二进制切片尺寸，不触发外部子进程。
pub fn inspect_fat_binary(binary_path: &Path, host_arch: &str) -> Option<FatBinaryInspection> {
    let meta = fs::symlink_metadata(binary_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file_size = meta.len();
    if file_size < MIN_MACHO_HEADER_BYTES as u64 {
        return None;
    }
    let mut file = File::open(binary_path).ok()?;
    let mut buf = [0u8; MACHO_HEADER_BUFFER_BYTES];
    let n = file.read(&mut buf).ok()?;
    parse_fat_binary_header(&buf[..n], file_size, host_arch)
}

/// 解析通用二进制文件头字节缓冲区，校验边界、对齐、重叠与重复项并估算可裁剪体积。
pub fn parse_fat_binary_header(
    buf: &[u8],
    file_size: u64,
    host_arch: &str,
) -> Option<FatBinaryInspection> {
    if buf.len() < MIN_MACHO_HEADER_BYTES {
        return None;
    }
    let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let (is_fat64, big_endian) = detect_fat_format(magic_be)?;
    let count = read_u32(&buf[4..8], big_endian) as usize;
    if !(2..=MAX_FAT_ARCH_ENTRIES).contains(&count) {
        return None;
    }

    let stride = if is_fat64 {
        FAT64_ARCH_STRIDE
    } else {
        FAT32_ARCH_STRIDE
    };
    let header_end = FAT_ARCH_TABLE_OFFSET.checked_add(count.checked_mul(stride)?)?;
    if buf.len() < header_end || file_size < header_end as u64 {
        return None;
    }

    let slices = decode_fat_slices(
        buf,
        count,
        is_fat64,
        big_endian,
        header_end as u64,
        file_size,
    )?;
    let mut host_slice_bytes = 0u64;
    let mut foreign_slice_bytes = 0u64;
    let mut foreign_arches = Vec::new();
    let mut has_preserved_companion_arch = false;

    for slice in &slices {
        if slice.arch_name == host_arch {
            host_slice_bytes = host_slice_bytes.saturating_add(slice.size);
        } else if is_preserved_companion_arch(&slice.arch_name, host_arch) {
            has_preserved_companion_arch = true;
        } else {
            foreign_slice_bytes = foreign_slice_bytes.saturating_add(slice.size);
            if !foreign_arches.contains(&slice.arch_name) {
                foreign_arches.push(slice.arch_name.clone());
            }
        }
    }

    Some(FatBinaryInspection {
        is_fat64,
        file_size,
        slices,
        host_slice_bytes,
        foreign_slice_bytes,
        foreign_arches,
        has_preserved_companion_arch,
    })
}

/// 逐项解码并严格校验通用二进制切片边界、对齐、唯一性与无重叠约束。
fn decode_fat_slices(
    buf: &[u8],
    count: usize,
    is_fat64: bool,
    big_endian: bool,
    header_end: u64,
    file_size: u64,
) -> Option<Vec<FatArchSlice>> {
    let stride = if is_fat64 {
        FAT64_ARCH_STRIDE
    } else {
        FAT32_ARCH_STRIDE
    };
    let mut slices = Vec::with_capacity(count);
    let mut seen_cpus = HashSet::with_capacity(count);
    let mut ranges = Vec::with_capacity(count);

    for i in 0..count {
        let base = FAT_ARCH_TABLE_OFFSET + i * stride;
        let cpu_type = read_u32(&buf[base..base + 4], big_endian);
        let cpu_subtype = read_u32(&buf[base + 4..base + 8], big_endian);
        let (offset, size, align) = decode_slice_bounds(&buf[base..], is_fat64, big_endian);
        if !is_valid_slice_geometry(offset, size, align, header_end, file_size) {
            return None;
        }
        if !seen_cpus.insert((cpu_type, cpu_subtype & CPU_SUBTYPE_MASK)) {
            return None;
        }
        let end = offset.checked_add(size)?;
        ranges.push((offset, end));
        slices.push(FatArchSlice {
            cpu_type,
            cpu_subtype,
            arch_name: cpu_type_to_arch_name(cpu_type, cpu_subtype),
            offset,
            size,
        });
    }

    if has_overlapping_ranges(&mut ranges) {
        return None;
    }
    Some(slices)
}

/// 按 32 位或 64 位架构表项格式读取切片偏移、长度与对齐幂次。
fn decode_slice_bounds(entry: &[u8], is_fat64: bool, big_endian: bool) -> (u64, u64, u32) {
    if is_fat64 {
        (
            read_u64(&entry[8..16], big_endian),
            read_u64(&entry[16..24], big_endian),
            read_u32(&entry[24..28], big_endian),
        )
    } else {
        (
            u64::from(read_u32(&entry[8..12], big_endian)),
            u64::from(read_u32(&entry[12..16], big_endian)),
            read_u32(&entry[16..20], big_endian),
        )
    }
}

/// 校验单个架构切片的尺寸、文件上界与 2^align 字节对齐约束。
fn is_valid_slice_geometry(
    offset: u64,
    size: u64,
    align: u32,
    header_end: u64,
    file_size: u64,
) -> bool {
    if size == 0 || offset < header_end || align > MAX_FAT_SLICE_ALIGN {
        return false;
    }
    if align > 0 && !offset.is_multiple_of(1u64 << align) {
        return false;
    }
    offset.checked_add(size).is_some_and(|end| end <= file_size)
}

/// 按起始偏移排序并检测是否存在任何相互重叠的架构切片区间。
fn has_overlapping_ranges(ranges: &mut [(u64, u64)]) -> bool {
    ranges.sort_by_key(|&(start, _)| start);
    ranges.windows(2).any(|pair| pair[0].1 > pair[1].0)
}

/// 判断给定切片架构是否属于 Apple Silicon 宿主机必须保留的 arm64e 伴生变体。
fn is_preserved_companion_arch(slice_arch: &str, host_arch: &str) -> bool {
    host_arch == "arm64" && slice_arch == "arm64e"
}

/// 根据头部魔数识别通用二进制是否为 64 位格式以及字节序方向。
fn detect_fat_format(magic_be: u32) -> Option<(bool, bool)> {
    match magic_be {
        FAT_MAGIC => Some((false, true)),
        FAT_MAGIC_64 => Some((true, true)),
        FAT_CIGAM => Some((false, false)),
        FAT_CIGAM_64 => Some((true, false)),
        _ => None,
    }
}

/// 将 Mach-O 处理器类型与子类型映射为 lipo 规范架构名。
fn cpu_type_to_arch_name(cpu_type: u32, cpu_subtype: u32) -> String {
    match cpu_type {
        CPU_TYPE_ARM64 => {
            if (cpu_subtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E {
                "arm64e".to_string()
            } else {
                "arm64".to_string()
            }
        }
        CPU_TYPE_ARM64_32 => "arm64_32".to_string(),
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        CPU_TYPE_X86 => "i386".to_string(),
        CPU_TYPE_POWERPC => "ppc".to_string(),
        CPU_TYPE_POWERPC64 => "ppc64".to_string(),
        other => format!("cpu_{other:#x}"),
    }
}

/// 按指定字节序从 4 字节切片读取无符号 32 位整数。
fn read_u32(bytes: &[u8], big_endian: bool) -> u32 {
    let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

/// 按指定字节序从 8 字节切片读取无符号 64 位整数。
fn read_u64(bytes: &[u8], big_endian: bool) -> u64 {
    let arr = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ];
    if big_endian {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    }
}

/// 解析通用二进制文件头中的全部处理器架构切片并返回架构类型与 32 位遗留标记。
fn parse_fat_profile(buf: &[u8], is_fat64: bool, big_endian: bool) -> (BinaryArchitecture, bool) {
    let stride = if is_fat64 {
        FAT64_ARCH_STRIDE
    } else {
        FAT32_ARCH_STRIDE
    };
    let count = read_u32(&buf[4..8], big_endian) as usize;
    if !(1..=MAX_FAT_ARCH_ENTRIES).contains(&count) {
        return (BinaryArchitecture::Unknown, false);
    }

    let mut has_arm64 = false;
    let mut has_intel = false;
    let mut has_legacy_32bit = false;
    let mut has_non_32bit = false;

    for i in 0..count {
        let offset = FAT_ARCH_TABLE_OFFSET + i * stride;
        if offset + 4 > buf.len() {
            break;
        }
        let cpu = read_u32(&buf[offset..offset + 4], big_endian);
        if cpu == CPU_TYPE_ARM64 {
            has_arm64 = true;
            has_non_32bit = true;
        } else if cpu == CPU_TYPE_X86_64 {
            has_intel = true;
            has_non_32bit = true;
        } else if is_legacy_32bit_cpu(cpu) {
            if cpu == CPU_TYPE_X86 {
                has_intel = true;
            }
            has_legacy_32bit = true;
        } else {
            has_non_32bit = true;
        }
    }
    (
        classify_cpu_flags(has_arm64, has_intel),
        has_legacy_32bit && !has_non_32bit,
    )
}

/// 根据是否包含 Apple Silicon 与 Intel 架构标记归类架构结果。
fn classify_cpu_flags(has_arm64: bool, has_intel: bool) -> BinaryArchitecture {
    match (has_arm64, has_intel) {
        (true, true) => BinaryArchitecture::Universal,
        (true, false) => BinaryArchitecture::AppleSilicon,
        (false, true) => BinaryArchitecture::Intel,
        (false, false) => BinaryArchitecture::Unknown,
    }
}

#[cfg(test)]
#[path = "macho_tests.rs"]
mod tests;
