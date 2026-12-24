//! 针对系统内置 Apple 扩展只读保护、命令注入拦截、路径遍历及符号链接逃逸的安全对抗测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use omm_domain::{DomainError, ExtensionCategory, ExtensionItem, ExtensionScope};
use omm_extensions::{
    ExtensionScanRoots, parse_pluginkit_output_with_home, scan_system_plugins_in_roots,
    toggle_pluginkit_extension, validate_pluginkit_identifier,
    validate_removable_extension_with_home,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于安全校验测试的标准用户级插件条目模板。
fn make_user_plugin_item(
    category: ExtensionCategory,
    path: &Path,
    identifier: Option<&str>,
) -> ExtensionItem {
    ExtensionItem {
        id: format!("{}:{}", category.id(), path.display()),
        name: "Sample Plugin".to_string(),
        identifier: identifier.map(ToOwned::to_owned),
        category,
        scope: ExtensionScope::User,
        path: path.to_string_lossy().to_string(),
        host_app_name: None,
        host_bundle_id: None,
        browser_name: None,
        version: Some("1.0.0".to_string()),
        size_bytes: 4096,
        is_enabled: true,
        can_toggle: false,
        can_remove: true,
        is_protected: false,
        protection_reason: None,
        extension_point: None,
    }
}

/// 验证 Apple 内置及 `/System/` 扩展在扫描解析后一律标记为只读受保护且不可启停移除。
#[test]
fn security_apple_and_system_extensions_are_strictly_read_only() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let user_lib = home.join("Library");
    let sys_lib = root.join("Library");

    let apple_in_user = user_lib.join("Spotlight/FakeApple.mdimporter");
    fs::create_dir_all(apple_in_user.join("Contents"))?;
    fs::write(
        apple_in_user.join("Contents/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleIdentifier</key><string>com.apple.Spotlight.Fake</string>\
         <key>CFBundleDisplayName</key><string>Apple Fake</string>\
         </dict></plist>",
    )?;

    let roots = ExtensionScanRoots {
        home_dir: home.clone(),
        user_library: user_lib,
        system_library: sys_lib,
    };
    let scanned = scan_system_plugins_in_roots(&roots);
    assert_eq!(scanned.items.len(), 1);
    assert_eq!(scanned.items[0].scope, ExtensionScope::AppleBuiltIn);
    assert!(scanned.items[0].is_protected);
    assert!(!scanned.items[0].can_toggle);
    assert!(!scanned.items[0].can_remove);

    let pk_raw = "+    com.apple.Finder.Action(1.0)\tUUID\t2026-12-20 00:00:00 +0000\t/Applications/Helper.app/Contents/PlugIns/Action.appex\n\
                  +    com.thirdparty.systempath(1.0)\tUUID2\t2026-12-20 00:00:00 +0000\t/System/Library/ExtensionKit/Extensions/Sys.appex\n";
    let pk_items = parse_pluginkit_output_with_home(pk_raw, Some(&home));
    assert_eq!(pk_items.len(), 2);
    for item in pk_items {
        assert_eq!(item.scope, ExtensionScope::AppleBuiltIn);
        assert!(item.is_protected);
        assert!(!item.can_toggle);
        assert!(!item.can_remove);
    }
    Ok(())
}

/// 验证 PlugInKit 启停接口严格拦截 Apple 内置扩展与所有 Shell 元字符及参数注入载荷。
#[tokio::test]
async fn security_toggle_rejects_apple_builtins_and_shell_injection() -> TestResult {
    let apple_ids = [
        "com.apple.share.Messages.window",
        "COM.APPLE.Finder.Sync",
        "com.apple.Safari.web-extension",
    ];
    for apple_id in apple_ids {
        let res = toggle_pluginkit_extension("ext:apple", apple_id, false).await;
        assert!(
            matches!(res, Err(DomainError::ProtectedPath { .. })),
            "expected ProtectedPath for {apple_id}, got {res:?}"
        );
    }

    let malicious_ids = [
        "",
        "   ",
        "-e",
        "--all-versions",
        "com.vendor.ext; rm -rf /",
        "com.vendor.ext && id",
        "com.vendor.ext | cat /etc/passwd",
        "com.vendor.$(whoami)",
        "com.vendor.`id`",
        "com.vendor.ext\0evil",
        "com.vendor.ext\nid",
        "../com.vendor.ext",
        "com/vendor/ext",
        "com.vendor.ext with space",
    ];
    for payload in malicious_ids {
        assert!(
            matches!(
                validate_pluginkit_identifier(payload),
                Err(DomainError::InvalidArgument(_))
            ),
            "expected InvalidArgument for {payload:?}"
        );
        let toggle_res = toggle_pluginkit_extension("ext:bad", payload, true).await;
        assert!(
            matches!(toggle_res, Err(DomainError::InvalidArgument(_))),
            "expected toggle InvalidArgument for {payload:?}, got {toggle_res:?}"
        );
    }

    assert!(validate_pluginkit_identifier("com.vendor.App_1.Share-Extension").is_ok());
    Ok(())
}

/// 验证插件移除安全护栏阻断系统路径、路径穿越、越界目录、非用户插件及符号链接逃逸。
#[test]
fn security_removable_validator_blocks_protected_traversal_and_symlink_escape() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let ql_dir = home.join("Library/QuickLook");
    let docs_dir = home.join("Documents");
    fs::create_dir_all(&ql_dir)?;
    fs::create_dir_all(&docs_dir)?;

    let valid_plugin = ql_dir.join("Safe.qlgenerator");
    fs::create_dir_all(&valid_plugin)?;
    let valid_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &valid_plugin,
        Some("com.demo.safeql"),
    );
    assert!(validate_removable_extension_with_home(&valid_item, &home).is_ok());

    let apple_forged = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &valid_plugin,
        Some("com.apple.quicklook.forged"),
    );
    assert!(validate_removable_extension_with_home(&apple_forged, &home).is_err());

    let system_path_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        Path::new("/System/Library/QuickLook/Office.qlgenerator"),
        Some("com.demo.sys"),
    );
    assert!(validate_removable_extension_with_home(&system_path_item, &home).is_err());

    let global_library_item = make_user_plugin_item(
        ExtensionCategory::PreferencePane,
        Path::new("/Library/PreferencePanes/Wacom.prefPane"),
        Some("com.wacom.pane"),
    );
    assert!(validate_removable_extension_with_home(&global_library_item, &home).is_err());

    let traversal_path = PathBuf::from(format!("{}/../Documents/secret.txt", ql_dir.display()));
    let traversal_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &traversal_path,
        Some("com.demo.trav"),
    );
    assert!(validate_removable_extension_with_home(&traversal_item, &home).is_err());

    let root_dir_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &ql_dir,
        Some("com.demo.root"),
    );
    assert!(validate_removable_extension_with_home(&root_dir_item, &home).is_err());

    let outside_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &docs_dir.join("important.pdf"),
        Some("com.demo.outside"),
    );
    assert!(validate_removable_extension_with_home(&outside_item, &home).is_err());

    let browser_forged = make_user_plugin_item(
        ExtensionCategory::BrowserExtension,
        &valid_plugin,
        Some("cjpalhdlnbpafiamejdnhcphjbkeiagm"),
    );
    assert!(validate_removable_extension_with_home(&browser_forged, &home).is_err());

    let appex_forged = make_user_plugin_item(
        ExtensionCategory::AppExtensionAndWidget,
        &valid_plugin,
        Some("com.demo.appex"),
    );
    assert!(validate_removable_extension_with_home(&appex_forged, &home).is_err());

    #[cfg(unix)]
    {
        let escaped_target = docs_dir.join("private_data");
        fs::create_dir_all(&escaped_target)?;
        let evil_link = ql_dir.join("EvilLink.qlgenerator");
        std::os::unix::fs::symlink(&escaped_target, &evil_link)?;
        let symlink_item = make_user_plugin_item(
            ExtensionCategory::QuickLookPlugin,
            &evil_link,
            Some("com.demo.symlink"),
        );
        assert!(validate_removable_extension_with_home(&symlink_item, &home).is_err());
    }

    Ok(())
}

/// 验证数据卷上的非 `/System/` Apple 扩展（带 `F` 标志位）同样被识别为只读受保护且不可切换。
#[test]
fn security_pluginkit_f_flag_protects_non_system_apple_extensions() -> TestResult {
    let raw = concat!(
        "   F com.apple.dt.Xcode.SourceEditor(16.2)\tU1\t2026-12-20 00:00:00 +0000\t/Applications/Xcode.app/Contents/PlugIns/SourceEditor.appex\n",
        "+  F com.apple.dt.Instruments.Share(16.2)\tU2\t2026-12-20 00:00:00 +0000\t/Applications/Xcode.app/Contents/Applications/Instruments.app/Contents/PlugIns/Share.appex\n",
    );
    let parsed = parse_pluginkit_output_with_home(raw, None);
    assert_eq!(parsed.len(), 2);

    for item in parsed {
        let id = item.identifier.as_deref().ok_or("missing identifier")?;
        assert!(
            id.starts_with("com.apple.dt."),
            "flag prefix leaked into identifier: {id:?}"
        );
        assert_eq!(item.scope, ExtensionScope::AppleBuiltIn);
        assert!(item.is_protected);
        assert!(!item.can_toggle);
        assert!(!item.can_remove);
    }
    Ok(())
}

/// 验证移除护栏对符号链接根目录、悬空符号链接、嵌套子路径、跨分类及不可写插件均失败封闭拦截。
#[test]
fn security_removable_validator_blocks_symlink_root_dangling_nested_and_cross_category()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let ql_dir = home.join("Library/QuickLook");
    let docs_dir = home.join("Documents");
    fs::create_dir_all(&ql_dir)?;
    fs::create_dir_all(&docs_dir)?;

    let valid_plugin = ql_dir.join("Safe.qlgenerator");
    let nested_plist = valid_plugin.join("Contents/Info.plist");
    fs::create_dir_all(valid_plugin.join("Contents"))?;
    fs::write(&nested_plist, b"<plist/>")?;

    let nested_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &nested_plist,
        Some("com.demo.nested"),
    );
    assert!(validate_removable_extension_with_home(&nested_item, &home).is_err());

    let cross_category = make_user_plugin_item(
        ExtensionCategory::SpotlightImporter,
        &valid_plugin,
        Some("com.demo.cross"),
    );
    assert!(validate_removable_extension_with_home(&cross_category, &home).is_err());

    let wrong_suffix = ql_dir.join("Notes.txt");
    fs::write(&wrong_suffix, b"not a plugin")?;
    let wrong_suffix_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &wrong_suffix,
        Some("com.demo.txt"),
    );
    assert!(validate_removable_extension_with_home(&wrong_suffix_item, &home).is_err());

    let dangling_link = ql_dir.join("Dangling.qlgenerator");
    std::os::unix::fs::symlink(root.join("does-not-exist"), &dangling_link)?;
    let dangling_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &dangling_link,
        Some("com.demo.dangling"),
    );
    assert!(validate_removable_extension_with_home(&dangling_item, &home).is_err());

    let spotlight_root_link = home.join("Library/Spotlight");
    let docs_target = docs_dir.join("Important.mdimporter");
    fs::create_dir_all(&docs_target)?;
    std::os::unix::fs::symlink(&docs_dir, &spotlight_root_link)?;
    let escaped_root_item = make_user_plugin_item(
        ExtensionCategory::SpotlightImporter,
        &spotlight_root_link.join("Important.mdimporter"),
        Some("com.demo.rootescape"),
    );
    assert!(validate_removable_extension_with_home(&escaped_root_item, &home).is_err());

    let ro_plugin = ql_dir.join("ReadOnly.qlgenerator");
    fs::create_dir_all(&ro_plugin)?;
    fs::set_permissions(&ro_plugin, fs::Permissions::from_mode(0o555))?;
    let ro_item = make_user_plugin_item(
        ExtensionCategory::QuickLookPlugin,
        &ro_plugin,
        Some("com.demo.ro"),
    );
    let ro_validation = validate_removable_extension_with_home(&ro_item, &home);
    let roots = ExtensionScanRoots {
        home_dir: home.clone(),
        user_library: home.join("Library"),
        system_library: root.join("Library"),
    };
    let scanned = scan_system_plugins_in_roots(&roots);
    fs::set_permissions(&ro_plugin, fs::Permissions::from_mode(0o755))?;

    assert!(ro_validation.is_err());
    let scanned_ro = scanned
        .items
        .iter()
        .find(|item| item.path == ro_plugin.to_string_lossy())
        .ok_or("missing read-only plugin in scan")?;
    assert!(scanned_ro.is_protected && !scanned_ro.can_remove);
    Ok(())
}
