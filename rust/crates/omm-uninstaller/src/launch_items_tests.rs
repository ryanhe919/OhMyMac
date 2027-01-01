//! 验证应用关联启动代理、守护进程、内嵌登录项与 launchctl 状态解析的正负例与边界行为。

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    BinaryArchitecture, CodeSignStatus, InstallSource, LaunchItemScope, NotarizationStatus,
    SoftwareItem,
};

use super::{
    LaunchMatchQuery, LaunchScanDir, LaunchctlState, collect_embedded_login_items,
    collect_launch_scan_dirs, extract_associated_bundles, extract_program_args,
    parse_launchctl_output, parse_matching_launch_plist, scan_launch_plist_dir,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于启动项匹配测试的合成软件条目。
fn make_software(name: &str, bundle_id: Option<&str>, install_path: &Path) -> SoftwareItem {
    SoftwareItem {
        id: format!("app:{name}"),
        name: name.to_string(),
        bundle_id: bundle_id.map(ToOwned::to_owned),
        version: Some("1.0.0".to_string()),
        bundle_version: Some("10".to_string()),
        source: InstallSource::AppBundle,
        install_path: install_path.to_string_lossy().to_string(),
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

/// 将给定 plist 字典写入指定路径。
fn write_plist_dict(path: &Path, dict: plist::Dictionary) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    plist::Value::Dictionary(dict).to_file_xml(path)?;
    Ok(())
}

/// 验证 launchctl 会话输出解析准确提取已加载服务、禁用覆写并容忍空行与畸形行。
#[test]
fn parse_launchctl_output_extracts_services_and_disabled_overrides() {
    let raw = r#"
gui/501 = {
    services = {
        1234  0  com.demo.alpha.agent
        -     0  com.demo.beta.helper
        short_line
    }
    disabled services = {
        "com.demo.alpha.agent" => disabled
        "com.demo.beta.helper" => enabled
        "" => disabled
        malformed_entry
    }
    other = {
        999 0 com.ignored.service
    }
}
"#;
    let state = parse_launchctl_output(raw);
    assert!(state.loaded_labels.contains("com.demo.alpha.agent"));
    assert!(state.loaded_labels.contains("com.demo.beta.helper"));
    assert!(!state.loaded_labels.contains("com.ignored.service"));
    assert_eq!(
        state.disabled_overrides.get("com.demo.alpha.agent"),
        Some(&true)
    );
    assert_eq!(
        state.disabled_overrides.get("com.demo.beta.helper"),
        Some(&false)
    );
    assert!(!state.disabled_overrides.contains_key(""));

    let empty = parse_launchctl_output("");
    assert!(empty.loaded_labels.is_empty());
    assert!(empty.disabled_overrides.is_empty());
}

/// 验证扫描目录构造在有主目录和无主目录时正确设置作用域与管理员权限标记。
#[test]
fn collect_launch_scan_dirs_handles_some_and_none_home() {
    let with_home = collect_launch_scan_dirs(Some(Path::new("/tmp/fake-home")));
    assert_eq!(with_home.len(), 3);
    assert_eq!(with_home[0].scope, LaunchItemScope::UserAgent);
    assert!(!with_home[0].requires_admin);
    assert_eq!(with_home[1].scope, LaunchItemScope::GlobalAgent);
    assert!(with_home[1].requires_admin);
    assert_eq!(with_home[2].scope, LaunchItemScope::GlobalDaemon);
    assert!(with_home[2].requires_admin);

    let without_home = collect_launch_scan_dirs(None);
    assert_eq!(without_home.len(), 2);
    assert_eq!(without_home[0].scope, LaunchItemScope::GlobalAgent);
    assert_eq!(without_home[1].scope, LaunchItemScope::GlobalDaemon);
}

/// 验证字典参数提取器兼容 Program、ProgramArguments 以及字符串与数组形式的关联包标识。
#[test]
fn extract_program_args_and_associated_bundles_cover_all_value_shapes() {
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "Program".to_string(),
        plist::Value::String("/Applications/Demo.app/Contents/MacOS/Daemon".to_string()),
    );
    dict.insert(
        "ProgramArguments".to_string(),
        plist::Value::Array(vec![
            plist::Value::String("--serve".to_string()),
            plist::Value::Integer(8080.into()),
        ]),
    );
    dict.insert(
        "AssociatedBundleIdentifiers".to_string(),
        plist::Value::String("Com.Demo.Main".to_string()),
    );
    let args = extract_program_args(&dict);
    assert_eq!(
        args,
        vec![
            "/Applications/Demo.app/Contents/MacOS/Daemon".to_string(),
            "--serve".to_string()
        ]
    );
    assert_eq!(
        extract_associated_bundles(&dict),
        vec!["com.demo.main".to_string()]
    );

    dict.insert(
        "AssociatedBundleIdentifiers".to_string(),
        plist::Value::Array(vec![
            plist::Value::String("Com.Demo.One".to_string()),
            plist::Value::Boolean(true),
            plist::Value::String("Com.Demo.Two".to_string()),
        ]),
    );
    assert_eq!(
        extract_associated_bundles(&dict),
        vec!["com.demo.one".to_string(), "com.demo.two".to_string()]
    );

    dict.insert(
        "AssociatedBundleIdentifiers".to_string(),
        plist::Value::Boolean(false),
    );
    assert!(extract_associated_bundles(&dict).is_empty());
}

/// 构造包含标签、文件名、关联包与安装路径等变体的启动项测试目录。
fn populate_launch_agents_fixture(root: &Path) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let agents_dir = root.join("LaunchAgents");
    fs::create_dir_all(&agents_dir)?;
    let app_path = root.join("Applications/SparkSuite.app");

    let mut by_label = plist::Dictionary::new();
    by_label.insert(
        "Label".to_string(),
        plist::Value::String("com.spark.suite".to_string()),
    );
    by_label.insert(
        "Program".to_string(),
        plist::Value::String("/usr/local/bin/spark".to_string()),
    );
    by_label.insert("RunAtLoad".to_string(), plist::Value::Boolean(true));
    by_label.insert(
        "KeepAlive".to_string(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    by_label.insert("Disabled".to_string(), plist::Value::Boolean(false));
    write_plist_dict(&agents_dir.join("agent1.plist"), by_label)?;

    let mut by_filename_fallback = plist::Dictionary::new();
    by_filename_fallback.insert(
        "ProgramArguments".to_string(),
        plist::Value::Array(vec![plist::Value::String(
            "/usr/local/bin/spark-helper".to_string(),
        )]),
    );
    by_filename_fallback.insert("KeepAlive".to_string(), plist::Value::Boolean(true));
    by_filename_fallback.insert("Disabled".to_string(), plist::Value::Boolean(true));
    write_plist_dict(
        &agents_dir.join("com.spark.suite.sync.plist"),
        by_filename_fallback,
    )?;

    let mut by_assoc = plist::Dictionary::new();
    by_assoc.insert(
        "Label".to_string(),
        plist::Value::String("org.vendor.bridge".to_string()),
    );
    by_assoc.insert(
        "AssociatedBundleIdentifiers".to_string(),
        plist::Value::Array(vec![plist::Value::String(
            "com.spark.suite.ext".to_string(),
        )]),
    );
    write_plist_dict(&agents_dir.join("assoc.plist"), by_assoc)?;

    let mut by_app_path = plist::Dictionary::new();
    by_app_path.insert(
        "Label".to_string(),
        plist::Value::String("org.custom.launcher".to_string()),
    );
    by_app_path.insert(
        "Program".to_string(),
        plist::Value::String(format!(
            "{}/Contents/MacOS/SparkHelper",
            app_path.to_string_lossy()
        )),
    );
    write_plist_dict(&agents_dir.join("pathmatch.plist"), by_app_path)?;

    let mut unrelated = plist::Dictionary::new();
    unrelated.insert(
        "Label".to_string(),
        plist::Value::String("com.other.unrelated".to_string()),
    );
    write_plist_dict(&agents_dir.join("unrelated.plist"), unrelated)?;

    fs::write(agents_dir.join("notes.txt"), b"not a plist")?;
    fs::write(agents_dir.join("broken.plist"), b"<invalid xml")?;
    plist::Value::Array(vec![]).to_file_xml(agents_dir.join("array_root.plist"))?;
    Ok((agents_dir, app_path))
}

/// 验证启动项目录扫描按标签、文件名、关联包与安装路径匹配，并跳过无效与不相关文件。
#[test]
fn scan_launch_plist_dir_matches_variants_and_rejects_non_matching_or_corrupt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let (agents_dir, app_path) = populate_launch_agents_fixture(&root)?;

    let mut loaded_labels = HashSet::new();
    loaded_labels.insert("com.spark.suite".to_string());
    let mut disabled_overrides = HashMap::new();
    disabled_overrides.insert("com.spark.suite".to_string(), true);
    let state = LaunchctlState {
        loaded_labels,
        disabled_overrides,
    };

    let install_str = app_path.to_string_lossy().to_string();
    let install_lower = install_str.to_ascii_lowercase();
    let query = LaunchMatchQuery {
        bundle_lower: Some("com.spark.suite"),
        install_path: &install_str,
        install_lower: &install_lower,
    };
    let scan_dir = LaunchScanDir {
        dir: agents_dir.clone(),
        scope: LaunchItemScope::UserAgent,
        requires_admin: false,
    };

    let mut seen = HashSet::new();
    let mut records = Vec::new();
    scan_launch_plist_dir(&scan_dir, &query, &state, &mut seen, &mut records);
    scan_launch_plist_dir(&scan_dir, &query, &state, &mut seen, &mut records);

    assert_eq!(records.len(), 4);
    let primary = records
        .iter()
        .find(|r| r.label == "com.spark.suite")
        .ok_or("missing primary agent")?;
    assert!(primary.run_at_load);
    assert!(primary.keep_alive);
    assert!(primary.is_loaded);
    assert!(primary.is_disabled);

    let fallback = records
        .iter()
        .find(|r| r.label == "com.spark.suite.sync")
        .ok_or("missing fallback stem agent")?;
    assert!(fallback.keep_alive);
    assert!(fallback.is_disabled);
    assert!(!fallback.is_loaded);

    let missing_dir = LaunchScanDir {
        dir: root.join("DoesNotExist"),
        scope: LaunchItemScope::GlobalDaemon,
        requires_admin: true,
    };
    scan_launch_plist_dir(&missing_dir, &query, &state, &mut seen, &mut records);
    assert_eq!(records.len(), 4);

    assert!(
        parse_matching_launch_plist(&agents_dir.join("notes.txt"), &scan_dir, &query, &state)
            .is_none()
    );
    Ok(())
}

/// 验证内嵌登录项扫描可解析 Info.plist 元数据、回退文件名并忽略非 `.app` 条目与非应用包目标。
#[test]
fn collect_embedded_login_items_parses_helpers_and_handles_boundaries() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app_path = root.join("Applications/EmbedDemo.app");
    let login_dir = app_path.join("Contents/Library/LoginItems");
    fs::create_dir_all(&login_dir)?;

    let helper_with_plist = login_dir.join("AutoStartHelper.app");
    let mut info = plist::Dictionary::new();
    info.insert(
        "CFBundleIdentifier".to_string(),
        plist::Value::String("com.embed.demo.loginhelper".to_string()),
    );
    info.insert(
        "CFBundleExecutable".to_string(),
        plist::Value::String("AutoStartHelperBin".to_string()),
    );
    write_plist_dict(&helper_with_plist.join("Contents/Info.plist"), info)?;

    let helper_no_plist = login_dir.join("StemFallback.app");
    fs::create_dir_all(&helper_no_plist)?;
    fs::write(login_dir.join("README.txt"), b"ignore")?;

    let mut loaded_labels = HashSet::new();
    loaded_labels.insert("com.embed.demo.loginhelper".to_string());
    let mut disabled_overrides = HashMap::new();
    disabled_overrides.insert("StemFallback".to_string(), true);
    let state = LaunchctlState {
        loaded_labels,
        disabled_overrides,
    };

    let app_item = make_software("EmbedDemo", Some("com.embed.demo"), &app_path);
    let mut records = Vec::new();
    collect_embedded_login_items(&app_item, &state, &mut records);
    assert_eq!(records.len(), 2);

    let full = records
        .iter()
        .find(|r| r.label == "com.embed.demo.loginhelper")
        .ok_or("missing plist login item")?;
    assert_eq!(full.scope, LaunchItemScope::LoginItem);
    assert_eq!(full.program.as_deref(), Some("AutoStartHelperBin"));
    assert!(full.is_loaded);
    assert!(!full.is_disabled);
    assert!(full.run_at_load);

    let fallback = records
        .iter()
        .find(|r| r.label == "StemFallback")
        .ok_or("missing stem fallback login item")?;
    assert!(fallback.is_disabled);
    assert!(!fallback.is_loaded);

    let cli_item = make_software("DemoCli", None, &PathBuf::from("/usr/local/bin/democli"));
    let mut cli_records = Vec::new();
    collect_embedded_login_items(&cli_item, &state, &mut cli_records);
    assert!(cli_records.is_empty());

    let no_login_dir_app = make_software("Plain", Some("com.plain.app"), &root.join("Plain.app"));
    collect_embedded_login_items(&no_login_dir_app, &state, &mut cli_records);
    assert!(cli_records.is_empty());
    Ok(())
}
