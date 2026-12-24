//! 提供 macOS 可执行文件、通用二进制切片体积与应用包的处理器架构解析能力。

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
    /// 与目标宿主机架构匹配切片的总字节数。
    pub host_slice_bytes: u64,
    /// 非宿主机架构切片的精确总字节数。
    pub foreign_slice_bytes: u64,
    /// 非宿主机架构名称列表。
    pub foreign_arches: Vec<String>,
}

impl FatBinaryInspection {
    /// 判断该通用二进制是否同时包含宿主机架构与可裁剪的外来架构切片。
    pub fn is_thinnable_for_host(&self) -> bool {
        self.host_slice_bytes > 0 && self.foreign_slice_bytes > 0 && !self.foreign_arches.is_empty()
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

/// 识别单个可执行文件或脚本的处理器架构类型。
pub fn detect_macho_architecture(binary_path: &Path) -> BinaryArchitecture {
    let Ok(mut file) = File::open(binary_path) else {
        return BinaryArchitecture::Unknown;
    };
    let mut buf = [0u8; MACHO_HEADER_BUFFER_BYTES];
    let Ok(n) = file.read(&mut buf) else {
        return BinaryArchitecture::Unknown;
    };
    if n < MIN_MACHO_HEADER_BYTES {
        return BinaryArchitecture::Unknown;
    }

    if &buf[0..2] == b"#!" {
        return BinaryArchitecture::ArchIndependent;
    }

    let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let magic_le = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);

    if magic_le == MH_MAGIC_64 || magic_le == MH_MAGIC {
        let cpu = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return classify_cpu_flags(
            cpu == CPU_TYPE_ARM64,
            cpu == CPU_TYPE_X86_64 || cpu == CPU_TYPE_X86,
        );
    }
    if magic_be == MH_CIGAM_64 || magic_be == MH_CIGAM {
        let cpu = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return classify_cpu_flags(
            cpu == CPU_TYPE_ARM64,
            cpu == CPU_TYPE_X86_64 || cpu == CPU_TYPE_X86,
        );
    }

    if let Some((is_fat64, big_endian)) = detect_fat_format(magic_be) {
        return parse_fat_architecture(&buf[..n], is_fat64, big_endian);
    }

    BinaryArchitecture::Unknown
}

/// 识别应用程序包主可执行文件的处理器架构类型。
pub fn detect_app_architecture(
    app_path: &Path,
    executable_name: Option<&str>,
) -> BinaryArchitecture {
    let macos_dir = app_path.join("Contents/MacOS");
    if let Some(exec) = executable_name {
        let candidate = macos_dir.join(exec);
        if candidate.is_file() {
            return detect_macho_architecture(&candidate);
        }
    }
    let Ok(entries) = fs::read_dir(&macos_dir) else {
        return BinaryArchitecture::Unknown;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let arch = detect_macho_architecture(&p);
            if arch != BinaryArchitecture::Unknown {
                return arch;
            }
        }
    }
    BinaryArchitecture::Unknown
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

/// 解析通用二进制文件头字节缓冲区并计算宿主机与非宿主机架构切片字节数。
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
    if buf.len() < header_end {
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

    for slice in &slices {
        if slice.arch_name == host_arch {
            host_slice_bytes = host_slice_bytes.saturating_add(slice.size);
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
    })
}

/// 逐项解码并校验通用二进制架构表中的全部切片元数据。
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
    for i in 0..count {
        let base = FAT_ARCH_TABLE_OFFSET + i * stride;
        let cpu_type = read_u32(&buf[base..base + 4], big_endian);
        let cpu_subtype = read_u32(&buf[base + 4..base + 8], big_endian);
        let (offset, size, align) = if is_fat64 {
            (
                read_u64(&buf[base + 8..base + 16], big_endian),
                read_u64(&buf[base + 16..base + 24], big_endian),
                read_u32(&buf[base + 24..base + 28], big_endian),
            )
        } else {
            (
                u64::from(read_u32(&buf[base + 8..base + 12], big_endian)),
                u64::from(read_u32(&buf[base + 12..base + 16], big_endian)),
                read_u32(&buf[base + 16..base + 20], big_endian),
            )
        };
        if size == 0 || offset < header_end || align > MAX_FAT_SLICE_ALIGN {
            return None;
        }
        let end = offset.checked_add(size)?;
        if file_size > 0 && end > file_size {
            return None;
        }
        slices.push(FatArchSlice {
            cpu_type,
            cpu_subtype,
            arch_name: cpu_type_to_arch_name(cpu_type, cpu_subtype),
            offset,
            size,
        });
    }
    Some(slices)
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

/// 解析通用二进制文件头中包含的全部处理器架构切片。
fn parse_fat_architecture(buf: &[u8], is_fat64: bool, big_endian: bool) -> BinaryArchitecture {
    let stride = if is_fat64 {
        FAT64_ARCH_STRIDE
    } else {
        FAT32_ARCH_STRIDE
    };
    let count = read_u32(&buf[4..8], big_endian) as usize;
    let max_count = count.min(MAX_FAT_ARCH_ENTRIES);

    let mut has_arm64 = false;
    let mut has_intel = false;
    for i in 0..max_count {
        let offset = FAT_ARCH_TABLE_OFFSET + i * stride;
        if offset + 4 > buf.len() {
            break;
        }
        let cpu = read_u32(&buf[offset..offset + 4], big_endian);
        if cpu == CPU_TYPE_ARM64 {
            has_arm64 = true;
        } else if cpu == CPU_TYPE_X86_64 || cpu == CPU_TYPE_X86 {
            has_intel = true;
        }
    }
    classify_cpu_flags(has_arm64, has_intel)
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
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 构造用于测试的 32 位通用二进制头部字节流。
    fn build_fat32_header(big_endian: bool, entries: &[(u32, u32, u32, u32, u32)]) -> Vec<u8> {
        let mut buf = Vec::new();
        let magic = if big_endian { FAT_MAGIC } else { FAT_CIGAM };
        buf.extend_from_slice(&magic.to_be_bytes());
        push_u32(&mut buf, entries.len() as u32, big_endian);
        for &(cpu, sub, off, size, align) in entries {
            push_u32(&mut buf, cpu, big_endian);
            push_u32(&mut buf, sub, big_endian);
            push_u32(&mut buf, off, big_endian);
            push_u32(&mut buf, size, big_endian);
            push_u32(&mut buf, align, big_endian);
        }
        buf
    }

    /// 构造用于测试的 64 位通用二进制头部字节流。
    fn build_fat64_header(big_endian: bool, entries: &[(u32, u32, u64, u64, u32)]) -> Vec<u8> {
        let mut buf = Vec::new();
        let magic = if big_endian {
            FAT_MAGIC_64
        } else {
            FAT_CIGAM_64
        };
        buf.extend_from_slice(&magic.to_be_bytes());
        push_u32(&mut buf, entries.len() as u32, big_endian);
        for &(cpu, sub, off, size, align) in entries {
            push_u32(&mut buf, cpu, big_endian);
            push_u32(&mut buf, sub, big_endian);
            push_u64(&mut buf, off, big_endian);
            push_u64(&mut buf, size, big_endian);
            push_u32(&mut buf, align, big_endian);
            push_u32(&mut buf, 0, big_endian);
        }
        buf
    }

    /// 按指定字节序向测试缓冲区追加 32 位整数。
    fn push_u32(buf: &mut Vec<u8>, value: u32, big_endian: bool) {
        if big_endian {
            buf.extend_from_slice(&value.to_be_bytes());
        } else {
            buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    /// 按指定字节序向测试缓冲区追加 64 位整数。
    fn push_u64(buf: &mut Vec<u8>, value: u64, big_endian: bool) {
        if big_endian {
            buf.extend_from_slice(&value.to_be_bytes());
        } else {
            buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    /// 验证当前测试可执行文件的处理器架构能够被正确识别。
    #[test]
    fn macho_detector_handles_current_binary_and_scripts() {
        if let Ok(exe) = std::env::current_exe() {
            let arch = detect_macho_architecture(&exe);
            assert!(
                matches!(
                    arch,
                    BinaryArchitecture::AppleSilicon
                        | BinaryArchitecture::Intel
                        | BinaryArchitecture::Universal
                ),
                "unexpected arch: {arch:?}"
            );
        }
    }

    /// 验证 32 位大端与小端通用二进制头部解析能精确计算非宿主机架构字节数。
    #[test]
    fn fat32_magic_and_cigam_compute_exact_foreign_slice_bytes() -> TestResult {
        let entries = [
            (CPU_TYPE_X86_64, 3, 4096, 120_000, 12),
            (CPU_TYPE_ARM64, 0, 126_976, 95_000, 14),
        ];
        for big_endian in [true, false] {
            let buf = build_fat32_header(big_endian, &entries);
            let total = 221_976u64;
            let arm_info = parse_fat_binary_header(&buf, total, "arm64")
                .ok_or("expected Fat32 inspection for arm64")?;
            assert!(!arm_info.is_fat64);
            assert!(arm_info.is_thinnable_for_host());
            assert_eq!(arm_info.host_slice_bytes, 95_000);
            assert_eq!(arm_info.foreign_slice_bytes, 120_000);
            assert_eq!(arm_info.foreign_arches, vec!["x86_64".to_string()]);

            let x64_info = parse_fat_binary_header(&buf, total, "x86_64")
                .ok_or("expected Fat32 inspection for x86_64")?;
            assert!(x64_info.is_thinnable_for_host());
            assert_eq!(x64_info.host_slice_bytes, 120_000);
            assert_eq!(x64_info.foreign_slice_bytes, 95_000);
            assert_eq!(x64_info.foreign_arches, vec!["arm64".to_string()]);
        }
        Ok(())
    }

    /// 验证 64 位大端与小端通用二进制头部解析支持大偏移与精确非宿主机体积统计。
    #[test]
    fn fat64_magic_and_cigam_compute_exact_foreign_slice_bytes() -> TestResult {
        let entries = [
            (CPU_TYPE_X86_64, 3, 16_384u64, 3_000_000_000u64, 14),
            (CPU_TYPE_ARM64, 0, 3_016_384_000u64, 2_500_000_000u64, 14),
        ];
        for big_endian in [true, false] {
            let buf = build_fat64_header(big_endian, &entries);
            let total = 5_600_000_000u64;
            let info =
                parse_fat_binary_header(&buf, total, "arm64").ok_or("expected Fat64 inspection")?;
            assert!(info.is_fat64);
            assert!(info.is_thinnable_for_host());
            assert_eq!(info.host_slice_bytes, 2_500_000_000);
            assert_eq!(info.foreign_slice_bytes, 3_000_000_000);
            assert_eq!(info.foreign_arches, vec!["x86_64".to_string()]);
        }
        Ok(())
    }

    /// 验证 Java 字节码魔数、缺少宿主机切片与 arm64e-only 通用文件不会被误判为可瘦身。
    #[test]
    fn fat_parser_rejects_java_class_and_missing_host_arch() -> TestResult {
        let mut java_class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D];
        java_class.resize(128, 0);
        assert!(parse_fat_binary_header(&java_class, 128, "arm64").is_none());

        let intel_only = build_fat32_header(
            true,
            &[
                (CPU_TYPE_X86, 3, 4096, 8192, 12),
                (CPU_TYPE_X86_64, 3, 16_384, 16_384, 12),
            ],
        );
        let inspected =
            parse_fat_binary_header(&intel_only, 40_000, "arm64").ok_or("expected parsed fat")?;
        assert!(!inspected.is_thinnable_for_host());
        assert_eq!(inspected.host_slice_bytes, 0);

        let arm64e_only = build_fat32_header(
            true,
            &[
                (CPU_TYPE_X86_64, 3, 4096, 8192, 12),
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, 16_384, 16_384, 14),
            ],
        );
        let arm64e_info = parse_fat_binary_header(&arm64e_only, 40_000, "arm64")
            .ok_or("expected parsed arm64e fat")?;
        assert!(!arm64e_info.is_thinnable_for_host());
        Ok(())
    }

    /// 验证磁盘通用二进制文件读取能准确识别切片并拒绝符号链接文件。
    #[test]
    fn inspect_fat_binary_reads_disk_file_and_skips_symlinks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let bin_path = root.join("universal_tool");
        let mut data = build_fat32_header(
            true,
            &[
                (CPU_TYPE_X86_64, 3, 4096, 8192, 12),
                (CPU_TYPE_ARM64, 0, 12_288, 6144, 12),
            ],
        );
        data.resize(18_432, 0x90);
        fs::write(&bin_path, &data)?;

        let info = inspect_fat_binary(&bin_path, "arm64").ok_or("expected disk fat binary")?;
        assert!(info.is_thinnable_for_host());
        assert_eq!(info.foreign_slice_bytes, 8192);
        assert_eq!(info.host_slice_bytes, 6144);

        let link_path = root.join("symlink_tool");
        std::os::unix::fs::symlink(&bin_path, &link_path)?;
        assert!(inspect_fat_binary(&link_path, "arm64").is_none());
        Ok(())
    }
}
