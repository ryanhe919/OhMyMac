//! 补充验证 omm-extensions 的 PlugInKit 标识符校验、用户级插件安全移除护栏与系统插件扫描边界。

use std::error::Error;
use std::fs;
use std::path::Path;

use omm_domain::{ExtensionCategory, ExtensionItem, ExtensionScope};
use omm_extensions::{
    ExtensionScanRoots, ExtensionsService, scan_system_plugins_in_roots,
    toggle_pluginkit_extension, validate_pluginkit_identifier,
    validate_removable_extension_with_home,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造默认的用户级可移除测试扩展条目以便按字段覆盖安全护栏变体。
fn make_user_plugin_item(category: ExtensionCategory, path: &Path) -> ExtensionItem {
    ExtensionItem {
        id: format!("{}:{}", category.id(), path.display()),
        name: "DemoPlugin".to_string(),
        identifier: Some("com.vendor.demo".to_string()),
        category,
        scope: ExtensionScope::User,
        path: path.to_string_lossy().to_string(),
        host_app_name: None,
        host_bundle_id: None,
        browser_name: None,
        version: Some("1.0".to_string()),
        size_bytes: 64,
        is_enabled: true,
        can_toggle: false,
        can_remove: true,
        is_protected: false,
        protection_reason: None,
        extension_point: None,
    }
}

/// 验证 PlugInKit 标识符校验与受保护或非法标识符在切换前的严格拦截。
#[tokio::test]
async fn unit_control_identifier_and_toggle_guards() -> TestResult {
    assert_eq!(
        validate_pluginkit_identifier("com.vendor.ext-1_2")?,
        "com.vendor.ext-1_2"
    );
    for bad_id in [
        "",
        " padded ",
        &"a".repeat(256),
        "bad\0id",
        "com..vendor",
        "-leading",
        ".leading",
        "com.vendor;rm",
        "com.apple.FinderSync",
    ] {
        assert!(
            validate_pluginkit_identifier(bad_id).is_err(),
            "id {bad_id}"
        );
    }
    assert!(
        toggle_pluginkit_extension("e1", "com.apple.Finder", false)
            .await
            .is_err()
    );
    assert!(
        ExtensionsService
            .toggle_extension("e2", "bad id", true)
            .await
            .is_err()
    );
    Ok(())
}

/// 验证用户级插件移除前置安全护栏对保护标志、分类及 Apple 标识的拦截。
#[test]
fn unit_control_removable_scope_and_category_guards() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let ql_ok = home.join("Library/QuickLook/Good.qlgenerator");
    fs::create_dir_all(&ql_ok)?;

    let valid_item = make_user_plugin_item(ExtensionCategory::QuickLookPlugin, &ql_ok);
    assert!(validate_removable_extension_with_home(&valid_item, home).is_ok());

    let rejected_items = [
        ExtensionItem {
            path: "   ".to_string(),
            ..valid_item.clone()
        },
        ExtensionItem {
            is_protected: true,
            ..valid_item.clone()
        },
        ExtensionItem {
            category: ExtensionCategory::BrowserExtension,
            ..valid_item.clone()
        },
        ExtensionItem {
            identifier: Some("com.apple.ql".to_string()),
            ..valid_item.clone()
        },
        ExtensionItem {
            path: "relative/Good.qlgenerator".to_string(),
            ..valid_item.clone()
        },
        ExtensionItem {
            path: "/Library/QuickLook/Sys.qlgenerator".to_string(),
            ..valid_item.clone()
        },
    ];
    for item in rejected_items {
        assert!(validate_removable_extension_with_home(&item, home).is_err());
    }
    assert!(
        ExtensionsService
            .validate_removable(&ExtensionItem {
                is_protected: true,
                ..valid_item
            })
            .is_err()
    );
    Ok(())
}

/// 验证用户级插件移除前置安全护栏对错误后缀、跨分类目录、缺失目标与缺失资源库的拦截。
#[test]
fn unit_control_removable_containment_and_suffix_guards() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let ql_dir = home.join("Library/QuickLook");
    let ql_ok = ql_dir.join("Good.qlgenerator");
    fs::create_dir_all(&ql_ok)?;
    let valid_item = make_user_plugin_item(ExtensionCategory::QuickLookPlugin, &ql_ok);

    let rejected_paths = [
        ql_dir.join("Wrong.txt"),
        home.join("Library/Spotlight/WrongCat.qlgenerator"),
        ql_dir.join("Missing.qlgenerator"),
        home.join("Library/QuickLook/../QuickLook/Bad.qlgenerator"),
    ];
    for bad_path in rejected_paths {
        let item = ExtensionItem {
            path: bad_path.to_string_lossy().to_string(),
            ..valid_item.clone()
        };
        assert!(validate_removable_extension_with_home(&item, home).is_err());
    }
    assert!(
        validate_removable_extension_with_home(
            &make_user_plugin_item(
                ExtensionCategory::PreferencePane,
                &home.join("Library/PreferencePanes/Ghost.prefPane")
            ),
            home
        )
        .is_err()
    );
    assert!(
        validate_removable_extension_with_home(&valid_item, &home.join("no_library_home")).is_err()
    );
    Ok(())
}

/// 验证符号链接插件、符号链接父目录及只读父目录均被安全护栏严格拦截。
#[cfg(unix)]
#[test]
fn unit_control_rejects_symlinks_and_readonly_parent_dirs() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let user_lib = home.join("Library");
    let ql_dir = user_lib.join("QuickLook");
    let spot_dir = user_lib.join("Spotlight");
    fs::create_dir_all(&ql_dir)?;

    let target_dir = tmp.path().join("Outside.qlgenerator");
    fs::create_dir_all(&target_dir)?;
    let sym_plugin = ql_dir.join("Link.qlgenerator");
    symlink(&target_dir, &sym_plugin)?;
    assert!(
        validate_removable_extension_with_home(
            &make_user_plugin_item(ExtensionCategory::QuickLookPlugin, &sym_plugin),
            home
        )
        .is_err()
    );

    let sym_parent_target = tmp.path().join("FakeSpotlight");
    fs::create_dir_all(sym_parent_target.join("Real.mdimporter"))?;
    symlink(&sym_parent_target, &spot_dir)?;
    assert!(
        validate_removable_extension_with_home(
            &make_user_plugin_item(
                ExtensionCategory::SpotlightImporter,
                &spot_dir.join("Real.mdimporter")
            ),
            home
        )
        .is_err()
    );

    let canon_home = fs::canonicalize(home)?;
    let ro_parent = user_lib.join("Screen Savers");
    let saver_child = ro_parent.join("Cool.saver");
    fs::create_dir_all(&saver_child)?;
    let canon_saver = fs::canonicalize(&saver_child)?;
    assert!(
        validate_removable_extension_with_home(
            &make_user_plugin_item(ExtensionCategory::ScreenSaver, &canon_saver),
            home
        )
        .is_ok()
    );
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555))?;
    let ro_parent_res = validate_removable_extension_with_home(
        &make_user_plugin_item(ExtensionCategory::ScreenSaver, &saver_child),
        &canon_home,
    );
    let _ = fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755));
    assert!(ro_parent_res.is_err());
    Ok(())
}

/// 验证系统传统插件扫描正确识别 Apple 内置、系统只读、损坏清单、不可写插件与受限目录告警。
#[cfg(unix)]
#[test]
fn unit_system_plugins_protection_and_restricted_dir_warnings() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let user_lib = home.join("Library");
    let sys_lib = home.join("SysLibrary");
    let ql_dir = user_lib.join("QuickLook");
    let sys_spot = sys_lib.join("Spotlight");
    fs::create_dir_all(&ql_dir)?;
    fs::create_dir_all(&sys_spot)?;

    let apple_plugin = ql_dir.join("AppleFake.qlgenerator");
    fs::create_dir_all(&apple_plugin)?;
    fs::write(
        apple_plugin.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>ApplePlug</string>
<key>CFBundleIdentifier</key><string>com.apple.custom.ql</string>
<key>CFBundleVersion</key><string>2</string>
</dict></plist>"#,
    )?;
    let bad_plist_plugin = ql_dir.join("Broken.qlgenerator");
    fs::create_dir_all(bad_plist_plugin.join("Contents"))?;
    fs::write(bad_plist_plugin.join("Contents/Info.plist"), b"not-a-plist")?;

    let ro_plugin = ql_dir.join("ReadOnly.qlgenerator");
    fs::create_dir_all(&ro_plugin)?;
    fs::create_dir_all(sys_spot.join("Global.mdimporter"))?;

    let locked_saver = user_lib.join("Screen Savers");
    fs::create_dir_all(&locked_saver)?;
    fs::set_permissions(&ro_plugin, fs::Permissions::from_mode(0o555))?;
    fs::set_permissions(&locked_saver, fs::Permissions::from_mode(0o000))?;

    let ro_check = validate_removable_extension_with_home(
        &make_user_plugin_item(ExtensionCategory::QuickLookPlugin, &ro_plugin),
        home,
    );
    let scan_out = scan_system_plugins_in_roots(&ExtensionScanRoots {
        home_dir: home.to_path_buf(),
        user_library: user_lib,
        system_library: sys_lib,
    });

    let _ = fs::set_permissions(&ro_plugin, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&locked_saver, fs::Permissions::from_mode(0o755));

    assert!(ro_check.is_err());
    assert!(!scan_out.warnings.is_empty());
    assert!(
        scan_out
            .items
            .iter()
            .any(|i| i.scope == ExtensionScope::AppleBuiltIn)
    );
    assert!(
        scan_out
            .items
            .iter()
            .any(|i| i.scope == ExtensionScope::System && i.is_protected)
    );
    assert!(
        scan_out
            .items
            .iter()
            .any(|i| i.name == "ReadOnly" && !i.can_remove)
    );
    Ok(())
}
