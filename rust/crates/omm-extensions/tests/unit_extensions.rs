//! 覆盖 PlugInKit 解析、传统与音频插件目录扫描、浏览器扩展多语言解析及汇总服务的单元测试。

use std::error::Error;
use std::fs;
use std::path::Path;

use omm_domain::{ExtensionCategory, ExtensionScope};
use omm_extensions::{
    ExtensionScanRoots, ExtensionsService, parse_pluginkit_output_with_home,
    scan_audio_plugins_in_roots, scan_browser_extensions_in_home, scan_system_plugins_in_roots,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造写入目标路径的最小 XML Info.plist 辅助函数。
fn write_info_plist(bundle_dir: &Path, xml_body: &str) -> TestResult {
    let contents = bundle_dir.join("Contents");
    fs::create_dir_all(&contents)?;
    let full = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n{xml_body}\n</dict>\n</plist>\n"
    );
    fs::write(contents.join("Info.plist"), full)?;
    Ok(())
}

/// 验证 PlugInKit 输出解析能准确处理启停前缀、宿主应用关联、Safari 去重归类与系统保护标记。
#[test]
fn unit_pluginkit_parsing_handles_states_safari_dedup_and_host_app() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let apps = root.join("Applications");

    let host_app = apps.join("DemoNotes.app");
    write_info_plist(
        &host_app,
        "<key>CFBundleDisplayName</key><string>Demo Notes</string>\
         <key>CFBundleIdentifier</key><string>com.demo.notes</string>",
    )?;

    let share_appex = host_app.join("Contents/PlugIns/DemoShare.appex");
    write_info_plist(
        &share_appex,
        "<key>CFBundleDisplayName</key><string>Demo Share</string>\
         <key>NSExtension</key><dict><key>NSExtensionPointIdentifier</key>\
         <string>com.apple.share-services</string></dict>",
    )?;
    fs::write(share_appex.join("Contents/payload.bin"), vec![1u8; 4096])?;

    let safari_appex = host_app.join("Contents/PlugIns/DemoSafariWeb.appex");
    write_info_plist(
        &safari_appex,
        "<key>CFBundleDisplayName</key><string>Demo Safari Clipper</string>\
         <key>NSExtension</key><dict><key>NSExtensionPointIdentifier</key>\
         <string>com.apple.Safari.web-extension</string></dict>",
    )?;

    let user_widget = home.join("Applications/MyWidget.app/Contents/PlugIns/TodayWidget.appex");
    write_info_plist(
        &user_widget,
        "<key>CFBundleName</key><string>Today Widget</string>",
    )?;

    let sample = format!(
        "+    com.demo.notes.share(2.4.1)\tUUID-1\t2026-12-20 00:00:00 +0000\t{}\n\
         -    com.demo.notes.safari(2.4.1)\tUUID-2\t2026-12-20 00:00:00 +0000\t{}\n\
         +    com.demo.notes.share(2.4.1)\tUUID-DUP\t2026-12-20 00:00:00 +0000\t{}\n\
              com.user.today.widget((null))\tUUID-3\t2026-12-20 00:00:00 +0000\t{}\n\
         +    com.apple.share.Messages.window(871)\tUUID-4\t2026-12-20 00:00:00 +0000\t/System/Library/PrivateFrameworks/ShareKit.framework/PlugIns/ShareMessages.appex\n\
          (5 plug-ins)\n",
        share_appex.display(),
        safari_appex.display(),
        share_appex.display(),
        user_widget.display(),
    );

    let parsed = parse_pluginkit_output_with_home(&sample, Some(&home));
    assert_eq!(parsed.len(), 4);

    let share = parsed
        .iter()
        .find(|i| i.identifier.as_deref() == Some("com.demo.notes.share"))
        .ok_or("missing share extension")?;
    assert_eq!(share.category, ExtensionCategory::AppExtensionAndWidget);
    assert_eq!(share.name, "Demo Share");
    assert_eq!(share.host_app_name.as_deref(), Some("Demo Notes"));
    assert_eq!(share.host_bundle_id.as_deref(), Some("com.demo.notes"));
    assert_eq!(share.version.as_deref(), Some("2.4.1"));
    assert!(share.is_enabled);
    assert!(share.can_toggle);
    assert!(!share.can_remove);
    assert!(!share.is_protected);
    assert!(share.size_bytes >= 4096);

    let safari_items: Vec<_> = parsed
        .iter()
        .filter(|i| i.identifier.as_deref() == Some("com.demo.notes.safari"))
        .collect();
    assert_eq!(safari_items.len(), 1);
    assert_eq!(
        safari_items[0].category,
        ExtensionCategory::BrowserExtension
    );
    assert_eq!(safari_items[0].browser_name.as_deref(), Some("Safari"));
    assert!(!safari_items[0].is_enabled);
    assert!(safari_items[0].can_toggle);

    let widget = parsed
        .iter()
        .find(|i| i.identifier.as_deref() == Some("com.user.today.widget"))
        .ok_or("missing user widget")?;
    assert_eq!(widget.scope, ExtensionScope::User);
    assert_eq!(widget.version, None);
    assert!(widget.is_enabled);

    let apple = parsed
        .iter()
        .find(|i| i.identifier.as_deref() == Some("com.apple.share.Messages.window"))
        .ok_or("missing apple extension")?;
    assert_eq!(apple.scope, ExtensionScope::AppleBuiltIn);
    assert!(apple.is_protected);
    assert!(!apple.can_toggle);
    assert!(!apple.can_remove);
    Ok(())
}

/// 写入包含展示名、包标识与可选版本号的标准插件包 Info.plist。
fn write_named_bundle(
    bundle_dir: &Path,
    display_name: &str,
    bundle_id: &str,
    version: Option<&str>,
) -> TestResult {
    let ver_xml = version
        .map(|v| format!("<key>CFBundleShortVersionString</key><string>{v}</string>"))
        .unwrap_or_default();
    write_info_plist(
        bundle_dir,
        &format!(
            "<key>CFBundleDisplayName</key><string>{display_name}</string>\
             <key>CFBundleIdentifier</key><string>{bundle_id}</string>{ver_xml}"
        ),
    )
}

/// 验证五类传统插件在用户级与系统级资源库下的扫描、元数据解析及权限区分。
#[test]
fn unit_system_plugins_scanner_discovers_all_five_categories() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let user_lib = home.join("Library");
    let sys_lib = root.join("Library");

    let spotlight = user_lib.join("Spotlight/Markdown.mdimporter");
    write_named_bundle(
        &spotlight,
        "Markdown Spotlight",
        "org.demo.mdimporter",
        Some("1.5.0"),
    )?;
    fs::write(spotlight.join("Contents/data.bin"), vec![9u8; 8192])?;
    write_named_bundle(
        &user_lib.join("QuickLook/QLColorCode.qlgenerator"),
        "QLColorCode",
        "org.n8gray.QLColorCode",
        None,
    )?;
    write_named_bundle(
        &user_lib.join("PreferencePanes/Hazel.prefPane"),
        "Hazel",
        "com.noodlesoft.Hazel",
        None,
    )?;
    write_named_bundle(
        &sys_lib.join("PreferencePanes/WacomTablet.prefPane"),
        "Wacom Tablet",
        "com.wacom.settingsPrefPane",
        None,
    )?;
    write_named_bundle(
        &user_lib.join("Input Methods/Squirrel.app"),
        "Squirrel",
        "im.rime.inputmethod.Squirrel",
        None,
    )?;
    write_named_bundle(
        &user_lib.join("Screen Savers/Aerial.saver"),
        "Aerial",
        "com.JohnCoates.Aerial",
        None,
    )?;

    let roots = ExtensionScanRoots {
        home_dir: home,
        user_library: user_lib,
        system_library: sys_lib,
    };
    let output = scan_system_plugins_in_roots(&roots);
    assert_eq!(output.items.len(), 6);
    assert!(output.warnings.is_empty());

    let md = output
        .items
        .iter()
        .find(|i| i.category == ExtensionCategory::SpotlightImporter)
        .ok_or("missing spotlight importer")?;
    assert_eq!(md.name, "Markdown Spotlight");
    assert_eq!(md.version.as_deref(), Some("1.5.0"));
    assert_eq!(md.scope, ExtensionScope::User);
    assert!(md.can_remove && !md.is_protected && md.size_bytes >= 8192);

    let wacom = output
        .items
        .iter()
        .find(|i| i.name == "Wacom Tablet")
        .ok_or("missing system prefPane")?;
    assert_eq!(wacom.category, ExtensionCategory::PreferencePane);
    assert_eq!(wacom.scope, ExtensionScope::System);
    assert!(wacom.is_protected && !wacom.can_remove);

    for cat in [
        ExtensionCategory::QuickLookPlugin,
        ExtensionCategory::InputMethod,
        ExtensionCategory::ScreenSaver,
    ] {
        assert!(
            output
                .items
                .iter()
                .any(|i| i.category == cat && i.can_remove)
        );
    }
    Ok(())
}

/// 验证 Audio Units、VST 与 VST3 三类音频插件扫描及格式标签与体积统计。
#[test]
fn unit_audio_plugins_scanner_discovers_au_vst_and_vst3() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let user_lib = home.join("Library");
    let sys_lib = root.join("Library");

    let au = user_lib.join("Audio/Plug-Ins/Components/ValhallaRoom.component");
    write_info_plist(
        &au,
        "<key>CFBundleDisplayName</key><string>ValhallaRoom</string>\
         <key>CFBundleIdentifier</key><string>com.valhalladsp.ValhallaRoom</string>\
         <key>CFBundleShortVersionString</key><string>2.0.5</string>",
    )?;
    fs::write(au.join("Contents/audio.bin"), vec![3u8; 16_384])?;

    let vst = user_lib.join("Audio/Plug-Ins/VST/Serum.vst");
    write_info_plist(
        &vst,
        "<key>CFBundleName</key><string>Serum</string>\
         <key>CFBundleIdentifier</key><string>com.xfer.Serum</string>",
    )?;

    let vst3 = sys_lib.join("Audio/Plug-Ins/VST3/FabFilter Pro-Q 3.vst3");
    write_info_plist(
        &vst3,
        "<key>CFBundleDisplayName</key><string>FabFilter Pro-Q 3</string>\
         <key>CFBundleIdentifier</key><string>com.fabfilter.Pro-Q.3</string>",
    )?;

    let roots = ExtensionScanRoots {
        home_dir: home,
        user_library: user_lib,
        system_library: sys_lib,
    };
    let output = scan_audio_plugins_in_roots(&roots);
    assert_eq!(output.items.len(), 3);

    let au_item = output
        .items
        .iter()
        .find(|i| i.name == "ValhallaRoom")
        .ok_or("missing AU plugin")?;
    assert_eq!(au_item.category, ExtensionCategory::AudioPlugin);
    assert_eq!(au_item.extension_point.as_deref(), Some("Audio Unit"));
    assert!(au_item.can_remove);
    assert!(au_item.size_bytes >= 16_384);

    let vst_item = output
        .items
        .iter()
        .find(|i| i.name == "Serum")
        .ok_or("missing VST plugin")?;
    assert_eq!(vst_item.extension_point.as_deref(), Some("VST"));
    assert!(vst_item.can_remove);

    let vst3_item = output
        .items
        .iter()
        .find(|i| i.name == "FabFilter Pro-Q 3")
        .ok_or("missing system VST3 plugin")?;
    assert_eq!(vst3_item.extension_point.as_deref(), Some("VST3"));
    assert_eq!(vst3_item.scope, ExtensionScope::System);
    assert!(!vst3_item.can_remove);
    Ok(())
}

/// 验证 Chromium 系（Chrome、Edge、Arc）多语言 `_locales` 名称解析与多版本优选。
#[test]
fn unit_browser_extensions_parse_chromium_locales() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;

    let chrome_ext_old =
        home.join("Library/Application Support/Google/Chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.50.0_0");
    let chrome_ext_new =
        home.join("Library/Application Support/Google/Chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.60.0_0");
    fs::create_dir_all(chrome_ext_old.join("_locales/en"))?;
    fs::create_dir_all(chrome_ext_new.join("_locales/zh_CN"))?;
    fs::write(
        chrome_ext_old.join("manifest.json"),
        r#"{"name": "Old uBlock", "version": "1.50.0"}"#,
    )?;
    fs::write(
        chrome_ext_new.join("manifest.json"),
        r#"{"name": "__MSG_extName__", "version": "1.60.0", "default_locale": "en"}"#,
    )?;
    fs::write(
        chrome_ext_new.join("_locales/zh_CN/messages.json"),
        r#"{"extname": {"message": "uBlock Origin 广告拦截"}}"#,
    )?;

    let edge_ext = home
        .join("Library/Application Support/Microsoft Edge/Profile 1/Extensions/abcdef123456/3.2.0");
    fs::create_dir_all(&edge_ext)?;
    fs::write(
        edge_ext.join("manifest.json"),
        r#"{"name": "Edge DevTools Helper", "version": "3.2.0"}"#,
    )?;

    let arc_ext =
        home.join("Library/Application Support/Arc/User Data/Default/Extensions/arcid999/1.0.1");
    fs::create_dir_all(&arc_ext)?;
    fs::write(
        arc_ext.join("manifest.json"),
        r#"{"name": "Arc Enhancer", "version": "1.0.1"}"#,
    )?;

    let output = scan_browser_extensions_in_home(&home);
    assert_eq!(output.items.len(), 3);
    assert!(output.warnings.is_empty());

    let chrome = output
        .items
        .iter()
        .find(|i| i.browser_name.as_deref() == Some("Google Chrome"))
        .ok_or("missing Chrome extension")?;
    assert_eq!(chrome.name, "uBlock Origin 广告拦截");
    assert_eq!(chrome.version.as_deref(), Some("1.60.0"));
    assert!(!chrome.can_remove);

    assert!(
        output
            .items
            .iter()
            .any(|i| i.browser_name.as_deref() == Some("Microsoft Edge")
                && i.name == "Edge DevTools Helper")
    );
    assert!(
        output
            .items
            .iter()
            .any(|i| i.browser_name.as_deref() == Some("Arc") && i.name == "Arc Enhancer")
    );
    Ok(())
}

/// 验证 Firefox `extensions.json` 解析会过滤内置插件并保留启停状态与体积。
#[test]
fn unit_browser_extensions_parse_firefox_addons() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let ff_profile =
        home.join("Library/Application Support/Firefox/Profiles/abc123.default-release");
    fs::create_dir_all(ff_profile.join("extensions"))?;
    let xpi_path = ff_profile.join("extensions/addon@darkreader.org.xpi");
    fs::write(&xpi_path, vec![5u8; 6144])?;
    let ff_json = format!(
        r#"{{
          "addons": [
            {{
              "id": "addon@darkreader.org",
              "type": "extension",
              "location": "app-profile",
              "version": "4.9.92",
              "active": true,
              "path": "{}",
              "defaultLocale": {{"name": "Dark Reader"}}
            }},
            {{
              "id": "disabled@example.org",
              "type": "extension",
              "location": "app-profile",
              "version": "0.9.0",
              "active": false,
              "defaultLocale": {{"name": "Paused Helper"}}
            }},
            {{
              "id": "builtin@mozilla.org",
              "type": "extension",
              "location": "app-builtin",
              "version": "1.0",
              "active": true,
              "defaultLocale": {{"name": "Mozilla Builtin"}}
            }}
          ]
        }}"#,
        xpi_path.display()
    );
    fs::write(ff_profile.join("extensions.json"), ff_json)?;

    let output = scan_browser_extensions_in_home(&home);
    assert_eq!(output.items.len(), 2);
    assert!(output.warnings.is_empty());

    let dark_reader = output
        .items
        .iter()
        .find(|i| i.name == "Dark Reader")
        .ok_or("missing Firefox Dark Reader")?;
    assert_eq!(dark_reader.browser_name.as_deref(), Some("Firefox"));
    assert!(dark_reader.is_enabled);
    assert!(dark_reader.size_bytes >= 6144);

    let paused = output
        .items
        .iter()
        .find(|i| i.name == "Paused Helper")
        .ok_or("missing second Firefox extension")?;
    assert!(!paused.is_enabled);
    assert!(!output.items.iter().any(|i| i.name == "Mozilla Builtin"));
    Ok(())
}

/// 验证聚合扫描服务在隔离根目录下汇总统计总体积、启用数与可移除数。
#[tokio::test]
async fn unit_extensions_service_aggregates_inventory_counts() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let user_lib = home.join("Library");
    let sys_lib = root.join("Library");

    let ql = user_lib.join("QuickLook/Sample.qlgenerator");
    write_info_plist(
        &ql,
        "<key>CFBundleDisplayName</key><string>Sample QL</string>\
         <key>CFBundleIdentifier</key><string>com.demo.sampleql</string>",
    )?;
    fs::write(ql.join("Contents/blob.bin"), vec![1u8; 4096])?;

    let roots = ExtensionScanRoots {
        home_dir: home,
        user_library: user_lib,
        system_library: sys_lib,
    };
    let svc = ExtensionsService;
    let inventory = svc.scan_inventory_with_roots(roots, false).await;
    assert_eq!(inventory.items.len(), 1);
    assert_eq!(inventory.enabled_count, 1);
    assert_eq!(inventory.removable_count, 1);
    assert!(inventory.total_size_bytes >= 4096);
    assert!(inventory.scanned_at_epoch_secs > 0);
    Ok(())
}

/// 验证真实 macOS PlugInKit 四字符标志位前缀（`+  F`/`   F`/`+M F`/`+  .`/`- H `/`+ D `）解析无前缀残留。
#[test]
fn unit_pluginkit_parses_all_four_char_flag_prefixes() -> TestResult {
    let raw = concat!(
        "+  F ru.keepcoder.Telegram.TelegramShare(13.3.0)\tU1\t2026-12-20 00:00:00 +0000\t/Applications/Telegram.app/Contents/PlugIns/TelegramShare.appex\n",
        "   F com.thirdparty.DataVol.Widget(2.0)\tU2\t2026-12-20 00:00:00 +0000\t/Applications/Widget.app/Contents/PlugIns/Widget.appex\n",
        "+M F com.thirdparty.Multi(1.0)\tU3\t2026-12-20 00:00:00 +0000\t/Applications/Multi.app/Contents/PlugIns/Multi.appex\n",
        "+  . com.thirdparty.Dedicated(1.1)\tU4\t2026-12-20 00:00:00 +0000\t/Applications/Ded.app/Contents/PlugIns/Ded.appex\n",
        "- H  com.thirdparty.Hybrid(3.0)\tU5\t2026-12-20 00:00:00 +0000\t/Applications/Hyb.app/Contents/PlugIns/Hyb.appex\n",
        "+ D  com.thirdparty.DataOnly(4.0)\tU6\t2026-12-20 00:00:00 +0000\t/Applications/Data.app/Contents/PlugIns/Data.appex\n",
        "+D   com.thirdparty.CompactData(4.1)\tU7\t2026-12-20 00:00:00 +0000\t/Applications/CData.app/Contents/PlugIns/CData.appex\n",
    );

    let parsed = parse_pluginkit_output_with_home(raw, None);
    assert_eq!(parsed.len(), 7);

    let expected = [
        ("ru.keepcoder.Telegram.TelegramShare", true),
        ("com.thirdparty.DataVol.Widget", true),
        ("com.thirdparty.Multi", true),
        ("com.thirdparty.Dedicated", true),
        ("com.thirdparty.Hybrid", false),
        ("com.thirdparty.DataOnly", true),
        ("com.thirdparty.CompactData", true),
    ];
    for (expected_id, expected_enabled) in expected {
        let item = parsed
            .iter()
            .find(|entry| entry.identifier.as_deref() == Some(expected_id))
            .ok_or_else(|| format!("missing parsed id {expected_id}"))?;
        assert_eq!(item.is_enabled, expected_enabled);
        assert!(item.can_toggle && !item.is_protected);
    }
    Ok(())
}

/// 验证 Chromium UTF-8 BOM、非法 `default_locale` 防穿越及 Firefox 130+ 内置与隐藏附加组件过滤。
#[test]
fn unit_browser_extensions_handles_bom_unsafe_locale_and_firefox_130_builtins() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;

    let bom_ext =
        home.join("Library/Application Support/Google/Chrome/Default/Extensions/bomext123/1.0.0");
    fs::create_dir_all(bom_ext.join("_locales/en"))?;
    let mut manifest_bytes = vec![0xEF, 0xBB, 0xBF];
    manifest_bytes.extend_from_slice(
        br#"{"name": "__MSG_appTitle__", "version": "1.0.0", "default_locale": "../../etc"}"#,
    );
    fs::write(bom_ext.join("manifest.json"), manifest_bytes)?;
    let mut locale_bytes = vec![0xEF, 0xBB, 0xBF];
    locale_bytes.extend_from_slice(br#"{"appTitle": {"message": "BOM Clean Extension"}}"#);
    fs::write(bom_ext.join("_locales/en/messages.json"), locale_bytes)?;

    let ff_profile =
        home.join("Library/Application Support/Firefox/Profiles/fx130.default-release");
    fs::create_dir_all(&ff_profile)?;
    fs::write(
        ff_profile.join("extensions.json"),
        r#"{"addons":[
            {"id":"keep@user.org","type":"extension","location":"app-profile","hidden":false,"active":true,"defaultLocale":{"name":"Visible User Ext"}},
            {"id":"hidden@user.org","type":"extension","location":"app-profile","hidden":true,"active":true,"defaultLocale":{"name":"Hidden Ext"}},
            {"id":"b130@mozilla.org","type":"extension","location":"app-builtin-addons","active":true,"defaultLocale":{"name":"Builtin 130"}},
            {"id":"s130@mozilla.org","type":"extension","location":"app-system-addons","active":true,"defaultLocale":{"name":"System Addon 130"}}
        ]}"#,
    )?;

    let output = scan_browser_extensions_in_home(&home);
    assert_eq!(output.items.len(), 2);
    assert!(
        output.items.iter().any(|i| i.name == "BOM Clean Extension"
            && i.browser_name.as_deref() == Some("Google Chrome"))
    );
    assert!(
        output
            .items
            .iter()
            .any(|i| i.name == "Visible User Ext" && i.browser_name.as_deref() == Some("Firefox"))
    );
    Ok(())
}
