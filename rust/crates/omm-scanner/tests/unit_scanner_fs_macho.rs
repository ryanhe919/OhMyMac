//! 验证 omm-scanner 的 APFS 磁盘统计、应用包发现、清单权限解析、Mach-O 识别与子进程超时控制。

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::BinaryArchitecture;
use omm_scanner::{
    calculate_disk_usage, calculate_path_size_bytes, current_host_macho_arch, days_since,
    detect_app_architecture, detect_app_macho_profile, detect_macho_architecture,
    discover_app_bundles, file_disk_bytes, file_mtime_epoch, inspect_fat_binary, is_dataless_file,
    is_legacy_32bit_app, is_legacy_32bit_macho, is_macho_file_header, list_child_directories,
    mtime_epoch_secs, now_epoch_secs, parse_app_bundle_metadata, parse_fat_binary_header,
    read_app_bundle_plist_info, run_command_output_async, run_command_output_sync,
};

type TestResult = Result<(), Box<dyn Error>>;

const MACHO_MAGIC_64: u32 = 0xFEED_FACF; // 64 位小端 Mach-O 文件头魔数
const MACHO_MAGIC_32: u32 = 0xFEED_FACE; // 32 位小端 Mach-O 文件头魔数
const FAT_MAGIC_32: u32 = 0xCAFE_BABE; // 32 位胖二进制文件头魔数
const FAT_MAGIC_64: u32 = 0xCAFE_BABF; // 64 位胖二进制文件头魔数
const CPU_TYPE_X86: u32 = 7; // 32 位 x86 处理器类型编号
const CPU_TYPE_X86_64: u32 = 0x0100_0007; // 64 位 x86_64 处理器类型编号
const CPU_TYPE_ARM64: u32 = 0x0100_000C; // 64 位 ARM64 处理器类型编号
const CPU_TYPE_ARM64_32: u32 = 0x0200_000C; // ARM64_32 处理器类型编号
const CPU_TYPE_POWERPC: u32 = 18; // 32 位 PowerPC 处理器类型编号
const CPU_TYPE_POWERPC64: u32 = 0x0100_0012; // 64 位 PowerPC64 处理器类型编号
const LC_CODE_SIGNATURE: u32 = 0x1D; // Mach-O 内嵌代码签名加载命令标识
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0; // 代码签名 SuperBlob 魔数
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171; // 代码签名权限 XML 块魔数
const CSSLOT_ENTITLEMENTS: u32 = 5; // 代码签名权限槽位编号

/// 向目标路径写入非零测试数据并落盘确保物理块分配。
fn write_solid_file(path: &Path, byte_len: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(&vec![0x42u8; byte_len])?;
    file.sync_all()?;
    Ok(())
}

/// 构造带有内嵌 LC_CODE_SIGNATURE 权限声明的最小 Mach-O 64 位二进制字节流。
fn build_macho64_with_entitlements(entitlements_xml: &str) -> Vec<u8> {
    let xml_bytes = entitlements_xml.as_bytes();
    let ent_blob_len = 8u32 + xml_bytes.len() as u32;
    let superblob_header_len = 12u32 + 8u32 * 2;
    let ent_offset = superblob_header_len;
    let superblob_total_len = superblob_header_len + ent_blob_len;

    let mut superblob = Vec::with_capacity(superblob_total_len as usize);
    superblob.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    superblob.extend_from_slice(&superblob_total_len.to_be_bytes());
    superblob.extend_from_slice(&2u32.to_be_bytes());
    superblob.extend_from_slice(&0u32.to_be_bytes());
    superblob.extend_from_slice(&superblob_total_len.to_be_bytes());
    superblob.extend_from_slice(&CSSLOT_ENTITLEMENTS.to_be_bytes());
    superblob.extend_from_slice(&ent_offset.to_be_bytes());
    superblob.extend_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
    superblob.extend_from_slice(&ent_blob_len.to_be_bytes());
    superblob.extend_from_slice(xml_bytes);

    let dataoff = 32u32 + 16u32 + 16u32;
    let mut macho = Vec::with_capacity(dataoff as usize + superblob.len());
    macho.extend_from_slice(&MACHO_MAGIC_64.to_le_bytes());
    macho.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes());
    macho.extend_from_slice(&32u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0x01u32.to_le_bytes());
    macho.extend_from_slice(&16u32.to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());
    macho.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    macho.extend_from_slice(&16u32.to_le_bytes());
    macho.extend_from_slice(&dataoff.to_le_bytes());
    macho.extend_from_slice(&(superblob.len() as u32).to_le_bytes());
    macho.extend_from_slice(&superblob);
    macho
}

/// 将单切片 Mach-O 封装进 32 位或 64 位通用二进制头部用于测试切片偏移定位。
fn wrap_slice_in_fat(slice: &[u8], fat64: bool) -> Vec<u8> {
    let offset = 4096usize;
    let mut out = vec![0u8; offset + slice.len()];
    if fat64 {
        out[0..4].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
        out[4..8].copy_from_slice(&1u32.to_be_bytes());
        out[8..12].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        out[16..24].copy_from_slice(&(offset as u64).to_be_bytes());
        out[24..32].copy_from_slice(&(slice.len() as u64).to_be_bytes());
    } else {
        out[0..4].copy_from_slice(&FAT_MAGIC_32.to_be_bytes());
        out[4..8].copy_from_slice(&1u32.to_be_bytes());
        out[8..12].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        out[16..20].copy_from_slice(&(offset as u32).to_be_bytes());
        out[20..24].copy_from_slice(&(slice.len() as u32).to_be_bytes());
    }
    out[offset..offset + slice.len()].copy_from_slice(slice);
    out
}

/// 验证 APFS 并行与深层串行磁盘占用统计、硬链接去重、受限目录降级及时间辅助函数。
#[test]
fn unit_apfs_disk_usage_parallel_serial_hardlinks_and_time() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert_eq!(calculate_disk_usage(&tmp.path().join("missing")).bytes, 0);
    assert_eq!(calculate_path_size_bytes(&tmp.path().join("missing")), 0);

    let single_file = tmp.path().join("single.bin");
    write_solid_file(&single_file, 16_384)?;
    let single_meta = fs::symlink_metadata(&single_file)?;
    assert!(!is_dataless_file(&single_meta));
    let expected_file_bytes = file_disk_bytes(&single_meta);
    assert_eq!(
        calculate_disk_usage(&single_file).bytes,
        expected_file_bytes
    );
    assert_eq!(calculate_path_size_bytes(&single_file), expected_file_bytes);
    assert!(file_mtime_epoch(&single_file).is_some());
    assert!(mtime_epoch_secs(&single_file).is_some());
    assert!(now_epoch_secs() > 1_700_000_000);
    assert_eq!(days_since(200, 100), 0);
    assert_eq!(days_since(86_400, 86_400 * 4), 3);

    let tree = tmp.path().join("tree");
    let branch_a = tree.join("a/l2/l3/l4");
    let branch_b = tree.join("b/l2/l3/l4");
    let single_chain = tree.join("c/only_child");
    fs::create_dir_all(&branch_a)?;
    fs::create_dir_all(&branch_b)?;
    fs::create_dir_all(&single_chain)?;
    let f1 = branch_a.join("data.bin");
    write_solid_file(&f1, 16_384)?;
    fs::hard_link(&f1, branch_b.join("data_hardlink.bin"))?;
    write_solid_file(&single_chain.join("leaf.bin"), 8_192)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let top_link = tmp.path().join("top_link");
        symlink(&single_file, &top_link)?;
        assert_eq!(calculate_path_size_bytes(&top_link), 0);
        assert_eq!(calculate_disk_usage(&top_link).restricted_dirs, 0);
        symlink(&f1, tree.join("in_tree_link"))?;
        symlink(&f1, branch_a.join("deep_link"))?;

        let locked_shallow = tree.join("locked_shallow");
        let locked_deep = branch_b.join("locked_deep");
        fs::create_dir_all(&locked_shallow)?;
        fs::create_dir_all(&locked_deep)?;
        let denied = fs::Permissions::from_mode(0o000);
        let restored = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&locked_shallow, denied.clone())?;
        fs::set_permissions(&locked_deep, denied)?;

        let du = calculate_disk_usage(&tree);
        let path_bytes = calculate_path_size_bytes(&tree);

        let _ = fs::set_permissions(&locked_shallow, restored.clone());
        let _ = fs::set_permissions(&locked_deep, restored);

        assert!(du.restricted_dirs >= 2);
        assert!(du.bytes >= expected_file_bytes);
        assert!(path_bytes >= 16_384 + 8_192);
        assert!(path_bytes < 16_384 * 2 + 8_192);
    }
    Ok(())
}

/// 验证应用包发现的嵌套目录扫描、符号链接去重优先级与子目录枚举过滤逻辑。
#[test]
fn unit_bundle_discovery_nesting_symlinks_and_child_listing() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root_a = tmp.path().join("AppsA");
    let root_b = tmp.path().join("AppsB");
    let nested_dir = root_a.join("Suite");
    fs::create_dir_all(root_a.join("Alpha.app/Contents"))?;
    fs::create_dir_all(nested_dir.join("Nested.app/Contents"))?;
    fs::create_dir_all(&root_b)?;
    fs::create_dir_all(root_a.join(".HiddenDir"))?;
    write_solid_file(&root_a.join("plain.txt"), 64)?;

    #[cfg(unix)]
    std::os::unix::fs::symlink(root_a.join("Alpha.app"), root_b.join("Alpha.app"))?;

    let found = discover_app_bundles(&[root_b.clone(), root_a.clone()]);
    assert_eq!(found.len(), 2);
    let alpha = found
        .iter()
        .find(|item| item.path.ends_with("Alpha.app"))
        .ok_or("missing Alpha.app")?;
    assert_eq!(alpha.path, root_a.join("Alpha.app"));

    let children = list_child_directories(&root_a);
    let names: Vec<&str> = children.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["Alpha.app", "Suite"]);
    assert!(list_child_directories(&tmp.path().join("missing")).is_empty());
    Ok(())
}

/// 验证信息清单、描述文件、Mach-O 64/Fat32/Fat64 内嵌权限与 Wrapper 回退目录解析。
#[test]
fn unit_plist_parser_macho_entitlements_and_wrapper_fallback() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("Demo.app");
    let contents = app.join("Contents");
    fs::create_dir_all(contents.join("MacOS"))?;
    fs::create_dir_all(contents.join("_MASReceipt"))?;
    fs::write(contents.join("_MASReceipt/receipt"), b"mas")?;
    fs::write(
        contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>DemoName</string>
<key>CFBundleIdentifier</key><string>com.example.demo</string>
<key>CFBundleVersion</key><string>99</string>
<key>CFBundleExecutable</key><string>DemoBin</string>
<key>SUFeedURL</key><string>https://example.com/appcast.xml</string>
<key>SUPublicEDKey</key><string>edkey123</string>
<key>com.apple.security.application-groups</key>
<array><string>group.plist</string><string>  </string></array>
</dict></plist>"#,
    )?;
    fs::write(
        contents.join("embedded.provisionprofile"),
        "<key>com.apple.security.application-groups</key><array><string>group.plist</string><string>group.profile</string></array>",
    )?;

    let ent_xml = "<plist><dict><key>com.apple.security.application-groups</key><array><string>group.macho</string></array></dict></plist>";
    let macho64 = build_macho64_with_entitlements(ent_xml);
    fs::write(contents.join("MacOS/DemoBin"), &macho64)?;

    let meta = parse_app_bundle_metadata(&app);
    assert_eq!(meta.display_name.as_deref(), Some("DemoName"));
    assert_eq!(meta.version.as_deref(), Some("99"));
    assert_eq!(
        meta.sparkle_feed_url.as_deref(),
        Some("https://example.com/appcast.xml")
    );
    assert_eq!(meta.sparkle_public_ed_key.as_deref(), Some("edkey123"));
    assert!(meta.is_app_store);
    assert_eq!(
        meta.app_group_ids,
        vec![
            "group.plist".to_string(),
            "group.profile".to_string(),
            "group.macho".to_string()
        ]
    );

    fs::write(
        contents.join("MacOS/DemoBin"),
        wrap_slice_in_fat(&macho64, false),
    )?;
    assert!(
        parse_app_bundle_metadata(&app)
            .app_group_ids
            .contains(&"group.macho".to_string())
    );

    fs::write(
        contents.join("MacOS/DemoBin"),
        wrap_slice_in_fat(&macho64, true),
    )?;
    assert!(
        parse_app_bundle_metadata(&app)
            .app_group_ids
            .contains(&"group.macho".to_string())
    );

    fs::write(contents.join("MacOS/DemoBin"), b"not-macho-short")?;
    assert!(
        !parse_app_bundle_metadata(&app)
            .app_group_ids
            .contains(&"group.macho".to_string())
    );

    let wrapped = tmp.path().join("WrappedOnly.app");
    let inner = wrapped.join("Wrapper/Inner.app");
    fs::create_dir_all(&inner)?;
    fs::write(
        inner.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.wrapped</string>
<key>CFBundleVersion</key><string>7</string>
<key>CFBundleName</key><string>Wrapped</string>
<key>CFBundleExecutable</key><string>InnerBin</string>
</dict></plist>"#,
    )?;
    fs::write(inner.join("InnerBin"), &macho64)?;
    let wmeta = parse_app_bundle_metadata(&wrapped);
    assert_eq!(wmeta.bundle_id.as_deref(), Some("com.example.wrapped"));
    assert!(wmeta.app_group_ids.contains(&"group.macho".to_string()));
    let winfo = read_app_bundle_plist_info(&wrapped).ok_or("expected wrapped plist info")?;
    assert_eq!(winfo.executable_name.as_deref(), Some("InnerBin"));
    assert!(read_app_bundle_plist_info(&tmp.path().join("NoApp.app")).is_none());
    Ok(())
}

/// 验证 Mach-O 魔数检测、单架构与胖二进制解析、应用包回退枚举及 32 位遗留架构识别。
#[test]
fn unit_macho_headers_app_profiles_and_fat_binary_inspection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert!(matches!(
        current_host_macho_arch(),
        "arm64" | "x86_64" | "unknown"
    ));
    assert!(!is_macho_file_header(&tmp.path().join("missing")));

    let short = tmp.path().join("short.bin");
    fs::write(&short, b"ab")?;
    assert!(!is_macho_file_header(&short));
    assert_eq!(
        detect_macho_architecture(&short),
        BinaryArchitecture::Unknown
    );

    let script = tmp.path().join("run.sh");
    fs::write(&script, b"#!/bin/sh\necho ok\n")?;
    assert!(!is_macho_file_header(&script));
    assert_eq!(
        detect_macho_architecture(&script),
        BinaryArchitecture::ArchIndependent
    );

    let be64 = tmp.path().join("be64.bin");
    let mut b = Vec::new();
    b.extend_from_slice(&MACHO_MAGIC_64.to_be_bytes());
    b.extend_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
    fs::write(&be64, &b)?;
    assert!(is_macho_file_header(&be64));
    assert_eq!(detect_macho_architecture(&be64), BinaryArchitecture::Intel);

    let le32 = tmp.path().join("le32.bin");
    let mut l32 = Vec::new();
    l32.extend_from_slice(&MACHO_MAGIC_32.to_le_bytes());
    l32.extend_from_slice(&CPU_TYPE_X86.to_le_bytes());
    fs::write(&le32, &l32)?;
    assert!(is_legacy_32bit_macho(&le32));

    let be32 = tmp.path().join("be32.bin");
    let mut b32 = Vec::new();
    b32.extend_from_slice(&MACHO_MAGIC_32.to_be_bytes());
    b32.extend_from_slice(&CPU_TYPE_POWERPC.to_be_bytes());
    fs::write(&be32, &b32)?;
    assert!(is_legacy_32bit_macho(&be32));

    let app = tmp.path().join("ScanArch.app");
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::write(app.join("Contents/MacOS/readme.txt"), b"plain text")?;
    fs::copy(&le32, app.join("Contents/MacOS/LegacyTool"))?;
    assert_eq!(
        detect_app_architecture(&app, None),
        BinaryArchitecture::Intel
    );
    assert!(is_legacy_32bit_app(&app, None));
    assert_eq!(
        detect_app_macho_profile(&tmp.path().join("Empty.app"), None),
        (BinaryArchitecture::Unknown, false)
    );

    let mut fat_buf = vec![0u8; 4096 + 8192];
    fat_buf[0..4].copy_from_slice(&FAT_MAGIC_32.to_be_bytes());
    fat_buf[4..8].copy_from_slice(&5u32.to_be_bytes());
    let specs: [(u32, u32, u32); 5] = [
        (CPU_TYPE_ARM64, 4096, 1024),
        (CPU_TYPE_ARM64_32, 5120, 1024),
        (CPU_TYPE_X86, 6144, 1024),
        (CPU_TYPE_POWERPC64, 7168, 1024),
        (0x00FF_0001, 8192, 1024),
    ];
    for (idx, (cpu, off, sz)) in specs.iter().enumerate() {
        let base = 8 + idx * 20;
        fat_buf[base..base + 4].copy_from_slice(&cpu.to_be_bytes());
        fat_buf[base + 8..base + 12].copy_from_slice(&off.to_be_bytes());
        fat_buf[base + 12..base + 16].copy_from_slice(&sz.to_be_bytes());
        fat_buf[base + 16..base + 20].copy_from_slice(&10u32.to_be_bytes());
    }
    let fat_path = tmp.path().join("multi.fat");
    fs::write(&fat_path, &fat_buf)?;
    assert!(is_macho_file_header(&fat_path));
    let inspected = inspect_fat_binary(&fat_path, "arm64").ok_or("expected fat inspection")?;
    assert_eq!(inspected.slices.len(), 5);
    assert!(inspected.foreign_arches.contains(&"arm64_32".to_string()));
    assert!(inspected.foreign_arches.contains(&"i386".to_string()));
    assert!(inspected.foreign_arches.contains(&"ppc64".to_string()));
    assert!(inspect_fat_binary(&short, "arm64").is_none());
    assert!(parse_fat_binary_header(&[0u8; 4], 4, "arm64").is_none());
    Ok(())
}

/// 验证同步与异步外部命令执行器的正常输出、启动失败及超时强杀回收路径。
#[tokio::test]
async fn unit_process_runner_sync_and_async_success_failure_and_timeout() -> TestResult {
    let missing = PathBuf::from("/nonexistent/ohmymac-missing-bin");
    assert!(run_command_output_sync(&missing, &[], Duration::from_secs(1)).is_err());
    assert!(
        run_command_output_async(&missing, &[], Duration::from_secs(1))
            .await
            .is_err()
    );

    let ok_sync =
        run_command_output_sync(Path::new("/bin/echo"), &["sync-ok"], Duration::from_secs(2))
            .map_err(|err| format!("sync echo failed: {err}"))?;
    assert!(ok_sync.status.success());
    assert_eq!(String::from_utf8_lossy(&ok_sync.stdout).trim(), "sync-ok");

    let ok_async = run_command_output_async(
        Path::new("/bin/echo"),
        &["async-ok"],
        Duration::from_secs(2),
    )
    .await
    .map_err(|err| format!("async echo failed: {err}"))?;
    assert!(ok_async.status.success());
    assert_eq!(String::from_utf8_lossy(&ok_async.stdout).trim(), "async-ok");

    let timeout_sync =
        run_command_output_sync(Path::new("/bin/sleep"), &["3"], Duration::from_millis(40));
    assert!(timeout_sync.is_err());

    let timeout_async =
        run_command_output_async(Path::new("/bin/sleep"), &["3"], Duration::from_millis(40)).await;
    assert!(timeout_async.is_err());
    Ok(())
}
