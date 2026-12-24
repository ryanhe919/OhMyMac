//! 提供 macOS 可执行文件与应用包的处理器架构识别能力。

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
const MACHO_HEADER_BUFFER_BYTES: usize = 4096; // 识别架构时读取的可执行文件头部字节上限
const MIN_MACHO_HEADER_BYTES: usize = 8; // 有效 Mach-O 头部所需的最小字节数
const MAX_FAT_ARCH_ENTRIES: usize = 32; // 通用二进制头最多检查的架构条目数
const FAT32_ARCH_STRIDE: usize = 20; // 32位通用二进制架构表项步长
const FAT64_ARCH_STRIDE: usize = 32; // 64位通用二进制架构表项步长
const FAT_ARCH_TABLE_OFFSET: usize = 8; // 通用二进制架构表起始字节偏移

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

    if magic_be == FAT_MAGIC
        || magic_be == FAT_MAGIC_64
        || magic_le == FAT_CIGAM
        || magic_le == FAT_CIGAM_64
    {
        let is_fat64 = magic_be == FAT_MAGIC_64 || magic_le == FAT_CIGAM_64;
        return parse_fat_architecture(&buf[..n], is_fat64);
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

/// 解析通用二进制文件头中包含的全部处理器架构切片。
fn parse_fat_architecture(buf: &[u8], is_fat64: bool) -> BinaryArchitecture {
    let stride = if is_fat64 {
        FAT64_ARCH_STRIDE
    } else {
        FAT32_ARCH_STRIDE
    };
    let count = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let max_count = count.min(MAX_FAT_ARCH_ENTRIES);

    let mut has_arm64 = false;
    let mut has_intel = false;
    for i in 0..max_count {
        let offset = FAT_ARCH_TABLE_OFFSET + i * stride;
        if offset + 4 > buf.len() {
            break;
        }
        let cpu = u32::from_be_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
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
}
