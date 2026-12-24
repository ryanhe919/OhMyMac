//! 通用二进制头部边界、对齐、重叠、重复切片与 arm64e 保留逻辑的单元测试。

use std::fs;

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
        (CPU_TYPE_ARM64, 0, 131_072, 95_000, 14),
    ];
    for big_endian in [true, false] {
        let buf = build_fat32_header(big_endian, &entries);
        let total = 226_072u64;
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
        (CPU_TYPE_ARM64, 0, 3_000_025_088u64, 2_500_000_000u64, 14),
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

/// 验证通用二进制解析器严格拒绝零长度文件、重叠切片、重复架构与未对齐偏移。
#[test]
fn fat_parser_rejects_malformed_overlap_duplicate_unaligned_and_zero_size() {
    let valid = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86_64, 3, 4096, 8192, 12),
            (CPU_TYPE_ARM64, 0, 12_288, 8192, 12),
        ],
    );
    assert!(parse_fat_binary_header(&valid, 0, "arm64").is_none());
    assert!(parse_fat_binary_header(&valid, 16_000, "arm64").is_none());

    let overlapping = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86_64, 3, 4096, 12_288, 12),
            (CPU_TYPE_ARM64, 0, 12_288, 8192, 12),
        ],
    );
    assert!(parse_fat_binary_header(&overlapping, 32_768, "arm64").is_none());

    let duplicate_cpu = build_fat32_header(
        true,
        &[
            (CPU_TYPE_ARM64, 0, 4096, 8192, 12),
            (CPU_TYPE_ARM64, 0, 12_288, 8192, 12),
        ],
    );
    assert!(parse_fat_binary_header(&duplicate_cpu, 32_768, "arm64").is_none());

    let unaligned = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86_64, 3, 4096, 8192, 12),
            (CPU_TYPE_ARM64, 0, 12_288, 8192, 14),
        ],
    );
    assert!(parse_fat_binary_header(&unaligned, 32_768, "arm64").is_none());
}

/// 验证 arm64 宿主机绝不将 arm64e 误判为可移除外来架构并保留含 arm64e 的应用。
#[test]
fn fat_parser_preserves_arm64e_and_rejects_java_class() -> TestResult {
    let mut java_class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D];
    java_class.resize(128, 0);
    assert!(parse_fat_binary_header(&java_class, 128, "arm64").is_none());

    let arm64_and_arm64e = build_fat32_header(
        true,
        &[
            (CPU_TYPE_ARM64, 0, 16_384, 8192, 14),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, 32_768, 8192, 14),
        ],
    );
    let info = parse_fat_binary_header(&arm64_and_arm64e, 65_536, "arm64")
        .ok_or("expected arm64+arm64e fat")?;
    assert_eq!(info.foreign_slice_bytes, 0);
    assert!(info.foreign_arches.is_empty());
    assert!(info.has_preserved_companion_arch);
    assert!(!info.is_thinnable_for_host());

    let three_way = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86_64, 3, 16_384, 8192, 14),
            (CPU_TYPE_ARM64, 0, 32_768, 8192, 14),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, 49_152, 8192, 14),
        ],
    );
    let three_info =
        parse_fat_binary_header(&three_way, 65_536, "arm64").ok_or("expected 3-slice fat")?;
    assert_eq!(three_info.foreign_arches, vec!["x86_64".to_string()]);
    assert!(!three_info.foreign_arches.iter().any(|a| a == "arm64e"));
    assert!(!three_info.is_thinnable_for_host());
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
    assert!(is_macho_file_header(&bin_path));

    let link_path = root.join("symlink_tool");
    std::os::unix::fs::symlink(&bin_path, &link_path)?;
    assert!(inspect_fat_binary(&link_path, "arm64").is_none());
    Ok(())
}

/// 构造指定魔数与处理器类型的单架构 Mach-O 测试文件头字节流。
fn build_single_macho_header(magic: u32, cpu_type: u32, big_endian: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    push_u32(&mut buf, magic, big_endian);
    push_u32(&mut buf, cpu_type, big_endian);
    buf.resize(32, 0);
    buf
}

/// 验证单架构与通用二进制的 32 位遗留 Mach-O 识别能精准区分不可运行与现代 64 位架构。
#[test]
fn legacy_32bit_macho_detector_classifies_all_arch_combinations() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let x86_32_path = root.join("legacy_i386");
    fs::write(
        &x86_32_path,
        build_single_macho_header(MH_MAGIC, CPU_TYPE_X86, false),
    )?;
    assert!(is_legacy_32bit_macho(&x86_32_path));
    assert_eq!(
        detect_macho_architecture(&x86_32_path),
        BinaryArchitecture::Intel
    );

    let ppc_32_path = root.join("legacy_ppc");
    fs::write(
        &ppc_32_path,
        build_single_macho_header(MH_MAGIC, CPU_TYPE_POWERPC, true),
    )?;
    assert!(is_legacy_32bit_macho(&ppc_32_path));
    assert_eq!(
        detect_macho_architecture(&ppc_32_path),
        BinaryArchitecture::Unknown
    );

    let fat_32_only_path = root.join("fat_32_only");
    let mut fat_32_only = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86, 3, 4096, 8192, 12),
            (CPU_TYPE_POWERPC, 0, 12_288, 8192, 12),
        ],
    );
    fat_32_only.resize(20_480, 0);
    fs::write(&fat_32_only_path, &fat_32_only)?;
    assert!(is_legacy_32bit_macho(&fat_32_only_path));
    assert_eq!(
        detect_macho_architecture(&fat_32_only_path),
        BinaryArchitecture::Intel
    );

    let fat_32_64_path = root.join("fat_32_and_64");
    let mut fat_32_64 = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86, 3, 4096, 8192, 12),
            (CPU_TYPE_X86_64, 3, 12_288, 8192, 12),
        ],
    );
    fat_32_64.resize(20_480, 0);
    fs::write(&fat_32_64_path, &fat_32_64)?;
    assert!(!is_legacy_32bit_macho(&fat_32_64_path));

    let arm64_path = root.join("modern_arm64");
    fs::write(
        &arm64_path,
        build_single_macho_header(MH_MAGIC_64, CPU_TYPE_ARM64, false),
    )?;
    assert!(!is_legacy_32bit_macho(&arm64_path));
    assert_eq!(
        detect_macho_architecture(&arm64_path),
        BinaryArchitecture::AppleSilicon
    );

    let x64_path = root.join("modern_x86_64");
    fs::write(
        &x64_path,
        build_single_macho_header(MH_MAGIC_64, CPU_TYPE_X86_64, false),
    )?;
    assert!(!is_legacy_32bit_macho(&x64_path));
    assert_eq!(
        detect_macho_architecture(&x64_path),
        BinaryArchitecture::Intel
    );

    let script_path = root.join("launcher.sh");
    fs::write(&script_path, "#!/bin/sh\nexit 0\n")?;
    assert!(!is_legacy_32bit_macho(&script_path));
    assert_eq!(
        detect_macho_architecture(&script_path),
        BinaryArchitecture::ArchIndependent
    );

    assert!(!is_legacy_32bit_macho(&root.join("missing_binary")));
    Ok(())
}

/// 验证应用包级 32 位遗留检测支持指定主程序名与目录回退查找。
#[test]
fn legacy_32bit_app_detector_checks_executable_and_fallback_entries() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let legacy_app = root.join("OldPPC.app");
    fs::create_dir_all(legacy_app.join("Contents/MacOS"))?;
    fs::write(
        legacy_app.join("Contents/MacOS/OldPPC"),
        build_single_macho_header(MH_MAGIC, CPU_TYPE_POWERPC, true),
    )?;
    assert!(is_legacy_32bit_app(&legacy_app, Some("OldPPC")));
    assert!(is_legacy_32bit_app(&legacy_app, None));

    let modern_app = root.join("Universal64.app");
    fs::create_dir_all(modern_app.join("Contents/MacOS"))?;
    let mut universal = build_fat32_header(
        true,
        &[
            (CPU_TYPE_X86_64, 3, 4096, 8192, 12),
            (CPU_TYPE_ARM64, 0, 12_288, 8192, 12),
        ],
    );
    universal.resize(20_480, 0);
    fs::write(modern_app.join("Contents/MacOS/Universal64"), &universal)?;
    assert!(!is_legacy_32bit_app(&modern_app, Some("Universal64")));
    assert_eq!(
        detect_app_macho_profile(&modern_app, Some("Universal64")),
        (BinaryArchitecture::Universal, false)
    );
    Ok(())
}
