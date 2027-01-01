//! 补充验证 omm-extensions 的 PlugInKit 输出解析、浏览器多语言与权限清单及聚合盘点服务。

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{ExtensionCategory, ExtensionItem, ExtensionScope};
use omm_extensions::{
    ExtensionScanRoots, ExtensionsService, build_extension_inventory, parse_pluginkit_output,
    parse_pluginkit_output_with_home, scan_browser_extensions_in_home,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造默认用户级测试扩展条目以供聚合去重与排序验证。
fn make_inventory_item(category: ExtensionCategory, path: &Path) -> ExtensionItem {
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

/// 验证 PlugInKit 输出解析涵盖固定列宽标志位、Safari 与 EXAppExtension 清单及宿主缓存。
#[test]
fn unit_pluginkit_parser_formats_plists_and_host_cache() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let host_app = home.join("Apps/HostApp.app");
    let ext_a = host_app.join("Contents/PlugIns/ExtA.appex");
    let ext_b = host_app.join("Contents/PlugIns/ExtB.appex");
    fs::create_dir_all(host_app.join("Contents"))?;
    fs::create_dir_all(ext_a.join("Contents"))?;
    fs::create_dir_all(&ext_b)?;
    fs::write(
        host_app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.vendor.host</string>
<key>CFBundleDisplayName</key><string>HostApp</string>
</dict></plist>"#,
    )?;
    fs::write(
        ext_a.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>ExtA</string>
<key>EXAppExtensionAttributes</key><dict>
<key>EXExtensionPointIdentifier</key><string>com.apple.share-services</string>
</dict>
</dict></plist>"#,
    )?;
    fs::write(
        ext_b.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleDisplayName</key><string>SafariExt</string>
<key>NSExtension</key><dict>
<key>NSExtensionPointIdentifier</key><string>com.apple.safari.web-extension</string>
</dict>
</dict></plist>"#,
    )?;

    let no_plist_app_ext = home.join("Apps/BareHost.app/Contents/PlugIns/Bare.appex");
    fs::create_dir_all(&no_plist_app_ext)?;

    let sample = format!(
        concat!(
            "\n",
            "(4 plug-ins)\n",
            "single_column_ignored\n",
            "+    com.vendor.rel(1.0)\trelative/ignored\n",
            "     com.vendor.exta(1.0)\t{a}\n",
            "     com.vendor.exta(1.0)\t{a}\n",
            "+MD. com.vendor.safari((null))\t{b}\n",
            "-    com.vendor.bare(null)\t{c}\n",
            "! com.vendor.fallback\t/Applications/Other.app/Contents/PlugIns/Fallback.appex\n",
            "=    com.apple.system(2.0)\t/System/Library/Ext.appex\n"
        ),
        a = ext_a.display(),
        b = ext_b.display(),
        c = no_plist_app_ext.display()
    );
    let parsed = parse_pluginkit_output_with_home(&sample, Some(home));
    assert_eq!(parsed.len(), 5);
    assert!(parsed.iter().any(|i| i.name == "ExtA"
        && !i.is_enabled
        && i.host_app_name.as_deref() == Some("HostApp")));
    assert!(parsed.iter().any(|i| {
        i.category == ExtensionCategory::BrowserExtension && i.is_enabled && i.version.is_none()
    }));
    assert!(
        parsed
            .iter()
            .any(|i| i.host_app_name.as_deref() == Some("BareHost") && !i.is_enabled)
    );
    assert!(
        parsed
            .iter()
            .any(|i| i.scope == ExtensionScope::AppleBuiltIn && i.is_protected)
    );
    assert!(parse_pluginkit_output("").is_empty());
    Ok(())
}

/// 验证 Chromium BOM/多语言回退/语义版本择优与 Firefox 扩展解析及受限目录告警。
#[test]
fn unit_browser_extensions_bom_locales_firefox_and_permissions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let chrome_base = home.join("Library/Application Support/Google/Chrome");
    let ext_root = chrome_base.join("Profile 1/Extensions/abcdef123456");
    fs::create_dir_all(chrome_base.join("System Profile"))?;
    fs::create_dir_all(chrome_base.join("Profile 1/Extensions/Temp"))?;
    fs::create_dir_all(chrome_base.join("Profile 1/Extensions/.hidden"))?;
    fs::create_dir_all(ext_root.join("1.2.0"))?;
    fs::create_dir_all(ext_root.join("2.0.0/_locales/fr"))?;
    fs::write(
        ext_root.join("1.2.0/manifest.json"),
        r#"{"name":"Old","version":"1.2.0"}"#,
    )?;

    let mut bom_manifest = vec![0xEF, 0xBB, 0xBF];
    bom_manifest.extend_from_slice(br#"{"name":"__MSG_appName__","default_locale":"fr"}"#);
    fs::write(ext_root.join("2.0.0/manifest.json"), bom_manifest)?;
    fs::write(
        ext_root.join("2.0.0/_locales/fr/messages.json"),
        r#"{"appName":{"message":"French Extension"}}"#,
    )?;

    let fallback_ext = chrome_base.join("Default/Extensions/missingmsg/1.0");
    fs::create_dir_all(&fallback_ext)?;
    fs::write(
        fallback_ext.join("manifest.json"),
        r#"{"name":"__MSG_missing__","default_locale":"../escape","version":"1.0"}"#,
    )?;

    let ff_prof = home.join("Library/Application Support/Firefox/Profiles/p1.default");
    fs::create_dir_all(ff_prof.join("extensions"))?;
    fs::write(ff_prof.join("extensions/u1@test.xpi"), b"zipdata")?;
    fs::write(
        ff_prof.join("extensions.json"),
        r#"{
            "addons": [
                {"type":"theme","id":"t1"},
                {"type":"extension","id":"builtin","location":"app-builtin"},
                {"type":"extension","id":"hidden","hidden":true},
                {"type":"extension","id":"u1@test","version":"1.0","active":true,"defaultLocale":{"name":"XpiAddon"}},
                {"type":"extension","id":"u2@test","active":false}
            ]
        }"#,
    )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked_edge = home.join("Library/Application Support/Microsoft Edge");
        fs::create_dir_all(&locked_edge)?;
        fs::set_permissions(&locked_edge, fs::Permissions::from_mode(0o000))?;
        let out = scan_browser_extensions_in_home(home);
        let _ = fs::set_permissions(&locked_edge, fs::Permissions::from_mode(0o755));
        assert!(!out.warnings.is_empty());
        assert!(
            out.items
                .iter()
                .any(|i| i.name == "French Extension" && i.version.as_deref() == Some("2.0.0"))
        );
        assert!(out.items.iter().any(|i| i.name == "__MSG_missing__"));
        assert!(
            out.items
                .iter()
                .any(|i| i.name == "XpiAddon" && i.size_bytes > 0)
        );
        assert!(
            out.items
                .iter()
                .any(|i| i.name == "u2@test" && !i.is_enabled)
        );
    }
    Ok(())
}

/// 验证聚合清单去重、全分类排序权重与 ExtensionsService 隔离目录扫描入口。
#[tokio::test]
async fn unit_inventory_sorting_dedup_and_service_scan() -> TestResult {
    let mut raw = Vec::new();
    for (idx, cat) in ExtensionCategory::all().into_iter().enumerate() {
        raw.push(make_inventory_item(
            cat,
            &PathBuf::from(format!("/tmp/p{idx}")),
        ));
    }
    raw.push(ExtensionItem {
        id: raw[0].id.to_uppercase(),
        ..raw[0].clone()
    });
    let inv = build_extension_inventory(raw, vec!["w1".to_string()]);
    assert_eq!(inv.items.len(), 8);
    assert_eq!(inv.removable_count, 8);
    assert_eq!(inv.enabled_count, 8);
    assert_eq!(inv.warnings, vec!["w1".to_string()]);

    let tmp = tempfile::tempdir()?;
    let default_roots = ExtensionScanRoots::default_macos();
    assert!(!default_roots.system_library.as_os_str().is_empty());
    let scan_roots = ExtensionScanRoots {
        home_dir: tmp.path().to_path_buf(),
        user_library: tmp.path().join("Library"),
        system_library: tmp.path().join("SysLibrary"),
    };
    let svc_no_pk = ExtensionsService
        .scan_inventory_with_roots(scan_roots.clone(), false)
        .await;
    assert!(svc_no_pk.items.is_empty());

    let svc_with_pk = ExtensionsService
        .scan_inventory_with_roots(scan_roots, true)
        .await;
    assert!(svc_with_pk.scanned_at_epoch_secs > 0);
    Ok(())
}

/// 验证浏览器扩展权限拒绝、异常清单、显式 XPI 路径与 PlugInKit 畸形输出边界。
#[cfg(unix)]
#[test]
fn unit_browser_and_pluginkit_remaining_error_edges() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let chrome_exts = home.join("Library/Application Support/Google/Chrome/Default/Extensions");
    fs::create_dir_all(&chrome_exts)?;
    let empty_msg_ext =
        home.join("Library/Application Support/Arc/User Data/Default/Extensions/e1/1.0");
    fs::create_dir_all(empty_msg_ext.join("_locales/en"))?;
    fs::write(
        empty_msg_ext.join("manifest.json"),
        r#"{"name":"__MSG___","version":"1.0"}"#,
    )?;
    fs::write(empty_msg_ext.join("_locales/en/messages.json"), "not-json")?;

    let ff_profiles = home.join("Library/Application Support/Firefox/Profiles");
    let ff_p_bad = ff_profiles.join("bad.default");
    let ff_p_ok = ff_profiles.join("ok.default");
    let ff_p_ro = ff_profiles.join("ro.default");
    fs::create_dir_all(&ff_p_bad)?;
    fs::create_dir_all(&ff_p_ok)?;
    fs::create_dir_all(&ff_p_ro)?;
    fs::write(ff_p_bad.join("extensions.json"), b"{bad-json")?;
    let explicit_xpi = ff_p_ok.join("custom.xpi");
    fs::write(&explicit_xpi, b"explicit-xpi-bytes")?;
    fs::write(
        ff_p_ok.join("extensions.json"),
        format!(
            r#"{{"addons":[{{"type":"extension","id":"exp@test","path":"{}"}}]}}"#,
            explicit_xpi.display()
        ),
    )?;
    let ro_ff_json = ff_p_ro.join("extensions.json");
    fs::write(&ro_ff_json, r#"{"addons":[]}"#)?;

    fs::set_permissions(&chrome_exts, fs::Permissions::from_mode(0o000))?;
    fs::set_permissions(&ro_ff_json, fs::Permissions::from_mode(0o000))?;
    let browser_out = scan_browser_extensions_in_home(home);
    let _ = fs::set_permissions(&chrome_exts, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&ro_ff_json, fs::Permissions::from_mode(0o644));
    assert!(browser_out.warnings.len() >= 2);
    assert!(browser_out.items.iter().any(|i| i.name == "__MSG___"));
    assert!(
        browser_out
            .items
            .iter()
            .any(|i| i.identifier.as_deref() == Some("exp@test") && i.size_bytes > 0)
    );

    let ff_locked_home = tmp.path().join("ff_locked_home");
    let ff_locked_profiles = ff_locked_home.join("Library/Application Support/Firefox/Profiles");
    fs::create_dir_all(&ff_locked_profiles)?;
    fs::set_permissions(&ff_locked_profiles, fs::Permissions::from_mode(0o000))?;
    let ff_locked_out = scan_browser_extensions_in_home(&ff_locked_home);
    let _ = fs::set_permissions(&ff_locked_profiles, fs::Permissions::from_mode(0o755));
    assert!(!ff_locked_out.warnings.is_empty());

    let broken_appex = home.join("Broken.appex");
    fs::create_dir_all(&broken_appex)?;
    fs::write(broken_appex.join("Info.plist"), b"invalid-plist")?;
    let sys_link = home.join("SysLink.appex");
    if Path::new("/System").exists() {
        symlink("/System", &sys_link)?;
    }
    let pk_edge = format!(
        "++ com.vendor.multi(1.0)\t/nonexistent_omm_dir_xyz/..\n(1.0)\t{a}\n     com.vendor.broken(1.0)\t{a}\n     com.vendor.syslink(1.0)\t{b}\n",
        a = broken_appex.display(),
        b = sys_link.display()
    );
    let pk_items = parse_pluginkit_output_with_home(&pk_edge, Some(home));
    assert!(pk_items.iter().any(|i| i.name == "multi"));
    assert!(pk_items.iter().any(|i| i.name == "Broken"));
    Ok(())
}
