//! 验证 Homebrew 提供者、应用包提供者、条目合并去重及商店清单解析逻辑。

use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    BinaryArchitecture, CodeSignStatus, InstallSource, NotarizationStatus, SoftwareItem,
    SoftwareProvider,
};
use omm_providers::{
    AppBundleProvider, HomebrewProvider, merge_software_items, parse_cask_receipt,
    parse_mas_list_output,
};
use tempfile::TempDir;

const ARM64_MACHO_HEADER: [u8; 8] = [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]; // 64位 ARM64 Mach-O 文件头字节
const X86_64_MACHO_HEADER: [u8; 8] = [0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01]; // 64位 x86_64 Mach-O 文件头字节
const UNIVERSAL_FAT_HEADER: [u8; 48] = [
    // 同时包含 ARM64 与 x86_64 架构切片的通用二进制头字节
    0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x07,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 创建规范路径位于非受保护临时目录下的目录并返回守卫与规范路径。
fn create_canonical_temp_dir() -> (TempDir, PathBuf) {
    let Ok(dir) = tempfile::tempdir() else {
        panic!("failed to create temporary directory");
    };
    let Ok(canonical) = fs::canonicalize(dir.path()) else {
        panic!("failed to canonicalize temporary directory");
    };
    (dir, canonical)
}

/// 自动创建父目录并写入指定字节内容到目标路径。
fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        assert!(fs::create_dir_all(parent).is_ok());
    }
    assert!(fs::write(path, content).is_ok());
}

/// 构造包含 Info.plist 与主可执行文件的合成应用程序包目录。
fn create_synthetic_app(app_dir: &Path, info_plist: &str, exec_name: &str, exec_bytes: &[u8]) {
    write_bytes(&app_dir.join("Contents/Info.plist"), info_plist.as_bytes());
    write_bytes(&app_dir.join("Contents/MacOS").join(exec_name), exec_bytes);
}

/// 构造用于合并去重测试的基础软件条目。
fn make_software_item(
    id: &str,
    name: &str,
    source: InstallSource,
    install_path: &str,
    version: Option<&str>,
) -> SoftwareItem {
    SoftwareItem {
        id: id.to_string(),
        name: name.to_string(),
        bundle_id: None,
        version: version.map(ToOwned::to_owned),
        bundle_version: version.map(ToOwned::to_owned),
        source,
        install_path: install_path.to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(1_024),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 构建合成 Homebrew 前缀目录，包含 Cellar、Caskroom 回执、Ruby 定义与锁定标记。
fn populate_synthetic_brew_prefix(prefix: &Path) {
    assert!(fs::create_dir_all(prefix.join("Cellar/ripgrep/14.0.0")).is_ok());
    write_bytes(
        &prefix.join("Cellar/ripgrep/14.1.1/INSTALL_RECEIPT.json"),
        br#"{
            "installed_on_request": true,
            "arch": "arm64",
            "time": 1730001234,
            "source": { "tap": "homebrew/core" }
        }"#,
    );
    write_bytes(&prefix.join("var/homebrew/pinned/ripgrep"), b"14.1.1");

    assert!(fs::create_dir_all(prefix.join("Caskroom/demo-editor/2.4.0")).is_ok());
    write_bytes(
        &prefix.join("Caskroom/demo-editor/.metadata/INSTALL_RECEIPT.json"),
        br#"{
            "installed_on_request": true,
            "arch": "universal",
            "source": { "tap": "homebrew/cask", "version": "2.4.0" },
            "uninstall_artifacts": [
                { "app": [["RawDemo.app", { "target": "DemoEditor.app" }]] },
                {
                    "zap": [
                        {
                            "trash": [
                                "~/Library/Caches/com.example.demo",
                                "~/Library/Caches/com.example.demo"
                            ],
                            "delete": "~/Library/Preferences/com.example.demo.plist",
                            "rmdir": ["~/Library/Application Support/SharedVendor"]
                        }
                    ]
                }
            ]
        }"#,
    );
    write_bytes(
        &prefix
            .join("Caskroom/demo-editor/.metadata/2.4.0/20250101000000.000/Casks/demo-editor.rb"),
        br#"cask "demo-editor" do
  version "2.4.0"
  app "RawDemo.app", target: "DemoEditor.app"
  zap trash: [
    "~/Library/Caches/com.example.demo",
    "~/Library/Preferences/com.example.demo.plist",
  ]
end
"#,
    );

    assert!(fs::create_dir_all(prefix.join("Caskroom/admin-pkg/1.0.0")).is_ok());
    write_bytes(
        &prefix.join("Caskroom/admin-pkg/.metadata/INSTALL_RECEIPT.json"),
        br#"{
            "installed_on_request": false,
            "arch": "x86_64",
            "source": { "tap": "homebrew/cask", "version": "1.0.0" },
            "uninstall_artifacts": [
                { "pkg": ["Installer.pkg"] },
                { "uninstall": [{ "pkgutil": "com.example.adminpkg" }] }
            ]
        }"#,
    );

    assert!(fs::create_dir_all(prefix.join("Caskroom/minimal-cask/0.9.5")).is_ok());
}

/// 验证 Homebrew 提供者能够准确扫描合成前缀中的 Formula 与 Cask 元数据。
#[tokio::test]
async fn homebrew_provider_scans_synthetic_prefix() {
    let (_temp, prefix) = create_canonical_temp_dir();
    populate_synthetic_brew_prefix(&prefix);

    let provider = HomebrewProvider::with_prefix(prefix);
    assert_eq!(provider.id(), "homebrew");
    assert!(!provider.display_name().is_empty());

    let Ok(items) = provider.scan().await else {
        panic!("homebrew scan should succeed on synthetic prefix");
    };
    assert_eq!(items.len(), 4);

    let Some(formula) = items.iter().find(|i| i.id == "brew:formula:ripgrep") else {
        panic!("expected ripgrep formula");
    };
    assert_eq!(formula.source, InstallSource::HomebrewFormula);
    assert_eq!(formula.version.as_deref(), Some("14.1.1"));
    assert_eq!(formula.brew_tap.as_deref(), Some("homebrew/core"));
    assert_eq!(formula.installed_on_request, Some(true));
    assert_eq!(formula.architecture, BinaryArchitecture::AppleSilicon);
    assert_eq!(formula.last_used_epoch, Some(1_730_001_234));
    assert!(formula.is_pinned);

    let Some(editor) = items.iter().find(|i| i.id == "brew:cask:demo-editor") else {
        panic!("expected demo-editor cask");
    };
    assert_eq!(editor.source, InstallSource::HomebrewCask);
    assert_eq!(editor.version.as_deref(), Some("2.4.0"));
    assert_eq!(editor.resolved_path.as_deref(), Some("DemoEditor.app"));
    assert_eq!(editor.architecture, BinaryArchitecture::Universal);
    assert!(!editor.requires_admin_upgrade);
    assert_eq!(
        editor.cask_zap_paths,
        vec![
            "~/Library/Caches/com.example.demo".to_string(),
            "~/Library/Preferences/com.example.demo.plist".to_string(),
        ]
    );

    let Some(admin_pkg) = items.iter().find(|i| i.id == "brew:cask:admin-pkg") else {
        panic!("expected admin-pkg cask");
    };
    assert_eq!(admin_pkg.architecture, BinaryArchitecture::Intel);
    assert_eq!(admin_pkg.installed_on_request, Some(false));
    assert!(admin_pkg.requires_admin_upgrade);

    let Some(minimal) = items.iter().find(|i| i.id == "brew:cask:minimal-cask") else {
        panic!("expected minimal-cask");
    };
    assert_eq!(minimal.version.as_deref(), Some("0.9.5"));
    assert_eq!(minimal.installed_on_request, Some(true));
}

/// 验证 Cask 回执解析在缺失文件、非法 JSON 及系统卸载规则下的边界行为。
#[test]
fn parse_cask_receipt_handles_missing_corrupt_and_system_uninstall() {
    let (_temp, root) = create_canonical_temp_dir();

    let missing = parse_cask_receipt("missing", &root.join("missing"));
    assert_eq!(missing.token, "missing");
    assert_eq!(missing.arch, BinaryArchitecture::Unknown);
    assert!(missing.zap_paths.is_empty());

    let corrupt_dir = root.join("corrupt");
    write_bytes(
        &corrupt_dir.join(".metadata/INSTALL_RECEIPT.json"),
        b"{invalid",
    );
    let corrupt = parse_cask_receipt("corrupt", &corrupt_dir);
    assert!(corrupt.version.is_none());
    assert!(!corrupt.requires_admin_upgrade);

    let admin_dir = root.join("sys-delete");
    write_bytes(
        &admin_dir.join(".metadata/INSTALL_RECEIPT.json"),
        br#"{
            "arch": "all",
            "uninstall_artifacts": [
                { "uninstall": [{ "delete": ["/Library/Preferences/com.example.plist"] }] }
            ]
        }"#,
    );
    let parsed = parse_cask_receipt("sys-delete", &admin_dir);
    assert_eq!(parsed.arch, BinaryArchitecture::ArchIndependent);
    assert!(parsed.requires_admin_upgrade);
}

/// 在指定目录下创建多架构与多来源的合成应用程序包夹具。
fn populate_synthetic_app_bundles(root: &Path) {
    create_synthetic_app(
        &root.join("Alpha.app"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>CFBundleDisplayName</key><string>Alpha Studio</string>
    <key>CFBundleIdentifier</key><string>com.example.alpha</string>
    <key>CFBundleShortVersionString</key><string>3.2.1</string>
    <key>CFBundleVersion</key><string>321</string>
    <key>CFBundleExecutable</key><string>AlphaBin</string>
    <key>SUFeedURL</key><string>https://example.com/appcast.xml</string>
    <key>SUPublicEDKey</key><string>demo-public-key</string>
    <key>com.apple.security.application-groups</key>
    <array><string>group.com.example.alpha</string></array>
</dict></plist>"#,
        "AlphaBin",
        &ARM64_MACHO_HEADER,
    );

    let store_app = root.join("StoreApp.app");
    create_synthetic_app(
        &store_app,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleName</key><string>Store Helper</string>
    <key>CFBundleIdentifier</key><string>com.example.storehelper</string>
    <key>CFBundleShortVersionString</key><string>1.4.0</string>
    <key>CFBundleExecutable</key><string>launch.sh</string>
</dict></plist>"#,
        "launch.sh",
        b"#!/bin/sh\necho ok\n",
    );
    write_bytes(&store_app.join("Contents/_MASReceipt/receipt"), b"receipt");

    create_synthetic_app(
        &root.join("Utilities/UniversalTool.app"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleName</key><string>UniversalTool</string>
    <key>CFBundleIdentifier</key><string>com.example.universal</string>
    <key>CFBundleExecutable</key><string>UniversalTool</string>
</dict></plist>"#,
        "UniversalTool",
        &UNIVERSAL_FAT_HEADER,
    );

    create_synthetic_app(
        &root.join("LegacyIntel.app"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleName</key><string>LegacyIntel</string>
    <key>CFBundleIdentifier</key><string>com.example.intel</string>
    <key>CFBundleExecutable</key><string>LegacyIntel</string>
</dict></plist>"#,
        "LegacyIntel",
        &X86_64_MACHO_HEADER,
    );
}

/// 验证应用包提供者能够准确扫描合成应用包的元数据、商店来源与多架构信息。
#[tokio::test]
async fn app_bundle_provider_scans_synthetic_bundles() {
    let (_temp, root) = create_canonical_temp_dir();
    populate_synthetic_app_bundles(&root);

    let provider = AppBundleProvider::with_roots(vec![root]);
    assert_eq!(provider.id(), "app_bundle");
    assert!(!provider.display_name().is_empty());

    let Ok(items) = provider.scan().await else {
        panic!("app bundle scan should succeed");
    };
    assert_eq!(items.len(), 4);

    let Some(alpha) = items
        .iter()
        .find(|i| i.bundle_id.as_deref() == Some("com.example.alpha"))
    else {
        panic!("expected Alpha Studio item");
    };
    assert_eq!(alpha.name, "Alpha Studio");
    assert_eq!(alpha.version.as_deref(), Some("3.2.1"));
    assert_eq!(alpha.bundle_version.as_deref(), Some("321"));
    assert_eq!(alpha.source, InstallSource::AppBundle);
    assert_eq!(alpha.architecture, BinaryArchitecture::AppleSilicon);
    assert!(!alpha.is_protected);
    assert_eq!(
        alpha.sparkle_feed_url.as_deref(),
        Some("https://example.com/appcast.xml")
    );
    assert_eq!(
        alpha.sparkle_public_ed_key.as_deref(),
        Some("demo-public-key")
    );
    assert_eq!(
        alpha.app_group_ids,
        vec!["group.com.example.alpha".to_string()]
    );

    let Some(store) = items
        .iter()
        .find(|i| i.bundle_id.as_deref() == Some("com.example.storehelper"))
    else {
        panic!("expected Store Helper item");
    };
    assert_eq!(store.source, InstallSource::AppStore);
    assert_eq!(store.architecture, BinaryArchitecture::ArchIndependent);

    let Some(universal) = items
        .iter()
        .find(|i| i.bundle_id.as_deref() == Some("com.example.universal"))
    else {
        panic!("expected UniversalTool item");
    };
    assert_eq!(universal.architecture, BinaryArchitecture::Universal);

    let Some(intel) = items
        .iter()
        .find(|i| i.bundle_id.as_deref() == Some("com.example.intel"))
    else {
        panic!("expected LegacyIntel item");
    };
    assert_eq!(intel.architecture, BinaryArchitecture::Intel);
}

/// 验证同名应用包与 Cask 合并时按文件名大小写无关去重并保留较新版本。
#[test]
fn merge_software_items_deduplicates_and_keeps_newer_version() {
    let mut app_newer = make_software_item(
        "app:/Applications/iTerm.app",
        "iTerm",
        InstallSource::AppBundle,
        "/Applications/iTerm.app",
        Some("3.7.10"),
    );
    app_newer.bundle_id = Some("com.googlecode.iterm2".to_string());

    let mut cask_older = make_software_item(
        "brew:cask:iterm2",
        "iterm2",
        InstallSource::HomebrewCask,
        "/opt/homebrew/Caskroom/iterm2",
        Some("3.6.11"),
    );
    cask_older.resolved_path = Some("nested/ITERM.APP".to_string());
    cask_older.brew_token = Some("iterm2".to_string());
    cask_older.brew_tap = Some("homebrew/cask".to_string());
    cask_older.is_pinned = true;
    cask_older.cask_zap_paths = vec!["~/Library/Preferences/com.googlecode.iterm2.plist".into()];

    let app_older = make_software_item(
        "app:/Applications/Warp.app",
        "Warp",
        InstallSource::AppBundle,
        "/Applications/Warp.app",
        Some("0.2024.1"),
    );
    let mut cask_newer = make_software_item(
        "brew:cask:warp",
        "warp",
        InstallSource::HomebrewCask,
        "/opt/homebrew/Caskroom/warp",
        Some("0.2025.2"),
    );
    cask_newer.resolved_path = Some("Warp.app".to_string());
    cask_newer.brew_token = Some("warp".to_string());

    let merged = merge_software_items(vec![app_newer, cask_older, app_older, cask_newer]);
    assert_eq!(merged.len(), 2);

    let Some(iterm) = merged
        .iter()
        .find(|i| i.id == "app:/Applications/iTerm.app")
    else {
        panic!("expected merged iTerm item");
    };
    assert_eq!(iterm.source, InstallSource::HomebrewCask);
    assert_eq!(iterm.version.as_deref(), Some("3.7.10"));
    assert_eq!(iterm.brew_token.as_deref(), Some("iterm2"));
    assert!(iterm.is_pinned);
    assert_eq!(iterm.cask_zap_paths.len(), 1);

    let Some(warp) = merged.iter().find(|i| i.id == "app:/Applications/Warp.app") else {
        panic!("expected merged Warp item");
    };
    assert_eq!(warp.version.as_deref(), Some("0.2025.2"));
    assert_eq!(warp.brew_token.as_deref(), Some("warp"));
}

/// 验证受保护系统应用保持原始来源且未匹配应用包的安装包类 Cask 被完整保留。
#[test]
fn merge_software_items_preserves_protected_system_and_unmatched_pkg_casks() {
    let mut protected_sys = make_software_item(
        "app:/System/Applications/Safari.app",
        "Safari",
        InstallSource::System,
        "/System/Applications/Safari.app",
        Some("18.0"),
    );
    protected_sys.is_protected = true;

    let mut cask_sys = make_software_item(
        "brew:cask:safari-shadow",
        "safari-shadow",
        InstallSource::HomebrewCask,
        "/opt/homebrew/Caskroom/safari-shadow",
        Some("18.0"),
    );
    cask_sys.resolved_path = Some("Safari.app".to_string());
    cask_sys.brew_token = Some("safari-shadow".to_string());

    let mut pkg_cask = make_software_item(
        "brew:cask:zerotier-one",
        "zerotier-one",
        InstallSource::HomebrewCask,
        "/opt/homebrew/Caskroom/zerotier-one",
        Some("1.16.2"),
    );
    pkg_cask.brew_token = Some("zerotier-one".to_string());
    pkg_cask.requires_admin_upgrade = true;

    let merged = merge_software_items(vec![protected_sys, cask_sys, pkg_cask]);
    assert_eq!(merged.len(), 2);

    let Some(safari) = merged
        .iter()
        .find(|i| i.id == "app:/System/Applications/Safari.app")
    else {
        panic!("expected protected Safari item");
    };
    assert_eq!(safari.source, InstallSource::System);

    let Some(unmatched_pkg) = merged.iter().find(|i| i.id == "brew:cask:zerotier-one") else {
        panic!("expected unmatched pkg cask");
    };
    assert!(unmatched_pkg.requires_admin_upgrade);
}

/// 验证商店清单文本解析在标准格式、嵌套括号、缺失版本号及畸形行场景下的表现。
#[test]
fn parse_mas_list_output_handles_boundary_inputs() {
    let raw = "\
        497799835  Xcode  (16.2)\n\
        1295203466\tWindows App (11.1.0)\n\
        409183694  Keynote (Pro) (14.3)\n\
        888888888  PlainAppWithoutVersion\n\
        not-a-number Bad Line (1.0)\n\
        777777777\n\
        \n\
           \n";

    let parsed = parse_mas_list_output(raw);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed.get("xcode"), Some(&497799835));
    assert_eq!(parsed.get("windows app"), Some(&1295203466));
    assert_eq!(parsed.get("keynote (pro)"), Some(&409183694));
    assert_eq!(parsed.get("plainappwithoutversion"), Some(&888888888));
    assert!(parse_mas_list_output("").is_empty());
}
