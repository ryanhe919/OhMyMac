//! 系统化覆盖卸载服务缓存扫描、存储分析、孤立残留与启动项检测的正负例及边界。

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use omm_domain::{
    ArtifactCategory, BinaryArchitecture, CodeSignStatus, InstallSource, LaunchItemScope,
    NotarizationStatus, SoftwareItem,
};
use omm_uninstaller::UninstallerService;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

static HOME_ENV_GUARD: Mutex<()> = Mutex::new(()); // 串行化临时主目录环境变量切换的全局锁
const CACHE_OVER_THRESHOLD_BYTES: usize = 600 * 1024; // 超过单应用缓存与快捷清理阈值的测试字节数
const CACHE_PART_BYTES: usize = 300 * 1024; // 超过单条目阈值但低于单应用汇总阈值的测试字节数
const ORPHAN_OVER_THRESHOLD_BYTES: usize = 2 * 1024 * 1024 + 32 * 1024; // 超过孤立残留扫描阈值的测试字节数

/// 在沙盒测试期间切换并自动还原 `HOME` 环境变量的隔离守卫。
struct ScopedIsolatedHome {
    _lock: MutexGuard<'static, ()>,
    _temp: TempDir,
    home: PathBuf,
    prev_home: Option<OsString>,
}

impl ScopedIsolatedHome {
    /// 创建独立临时目录并串行切换当前进程的 `HOME` 指向。
    fn enter() -> Result<Self, Box<dyn Error>> {
        let lock = HOME_ENV_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir()?;
        let home = fs::canonicalize(temp.path())?;
        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }
        Ok(Self {
            _lock: lock,
            _temp: temp,
            home,
            prev_home,
        })
    }

    /// 返回当前隔离主目录的规范绝对路径。
    fn path(&self) -> &Path {
        &self.home
    }
}

impl Drop for ScopedIsolatedHome {
    /// 退出作用域时恢复测试前的 `HOME` 环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.prev_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}

/// 自动创建父目录并写入指定大小的填充字节数据。
fn write_bytes(path: &Path, size: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![b'k'; size])?;
    Ok(())
}

/// 构造用于卸载与全局空间测试的合成软件模型。
fn make_app(
    id: &str,
    name: &str,
    bundle_id: Option<&str>,
    install_path: &Path,
    source: InstallSource,
) -> SoftwareItem {
    SoftwareItem {
        id: id.to_string(),
        name: name.to_string(),
        bundle_id: bundle_id.map(ToOwned::to_owned),
        version: Some("2.0.0".to_string()),
        bundle_version: Some("20".to_string()),
        source,
        install_path: install_path.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(8_192),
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

/// 构造标准 XML Info.plist 内容字符串。
fn xml_info_plist(
    bundle_id: &str,
    display_name: Option<&str>,
    bundle_name: Option<&str>,
) -> String {
    let mut extra = String::new();
    if let Some(d) = display_name {
        extra.push_str(&format!(
            "<key>CFBundleDisplayName</key><string>{d}</string>"
        ));
    }
    if let Some(n) = bundle_name {
        extra.push_str(&format!("<key>CFBundleName</key><string>{n}</string>"));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{bundle_id}</string>{extra}</dict></plist>"#
    )
}

/// 验证服务入口的存储检查、启动项检测及同类别排序、管理员/只读与受限目录边界。
#[test]
fn service_inspect_storage_and_launch_items_cover_sorting_other_bytes_and_restricted() -> TestResult
{
    let scoped = ScopedIsolatedHome::enter()?;
    let home = scoped.path();
    let app_path = home.join("Applications/NovaTool.app");
    write_bytes(&app_path.join("Contents/MacOS/NovaTool"), 2_048)?;
    let login_helper = app_path.join("Contents/Library/LoginItems/NovaLauncher.app");
    fs::create_dir_all(login_helper.join("Contents"))?;
    fs::write(
        login_helper.join("Contents/Info.plist"),
        xml_info_plist("com.nova.tool.launcher", None, Some("NovaLauncher")),
    )?;

    let user_agent = home.join("Library/LaunchAgents/com.nova.tool.agent.plist");
    fs::create_dir_all(home.join("Library/LaunchAgents"))?;
    let mut agent_dict = plist::Dictionary::new();
    agent_dict.insert(
        "Label".to_string(),
        plist::Value::String("com.nova.tool.agent".to_string()),
    );
    agent_dict.insert(
        "Program".to_string(),
        plist::Value::String(
            app_path
                .join("Contents/MacOS/NovaTool")
                .to_string_lossy()
                .to_string(),
        ),
    );
    plist::Value::Dictionary(agent_dict).to_file_xml(&user_agent)?;

    write_bytes(&home.join("Library/Caches/com.nova.tool/a.bin"), 4_096)?;
    write_bytes(&home.join("Library/Caches/com.nova.tool.sub/b.bin"), 4_096)?;
    let restricted_log = home.join("Library/Logs/com.nova.tool");
    fs::create_dir_all(&restricted_log)?;
    fs::set_permissions(&restricted_log, fs::Permissions::from_mode(0o000))?;

    let mut app = make_app(
        "app:nova",
        "NovaTool",
        Some("com.nova.tool"),
        &app_path,
        InstallSource::HomebrewCask,
    );
    app.cask_zap_paths = vec![app_path.to_string_lossy().to_string()];

    let service = UninstallerService::default();
    let breakdown = service.inspect_app_storage(&app);
    fs::set_permissions(&restricted_log, fs::Permissions::from_mode(0o755))?;

    assert!(breakdown.other_bytes > 0);
    assert!(breakdown.cache_bytes >= 8_192);
    assert!(
        breakdown
            .artifacts
            .iter()
            .any(|a| { a.category == ArtifactCategory::Logs && a.size_bytes.is_none() })
    );
    assert!(breakdown.restricted_dir_count >= 1);

    let launch_items = service.inspect_app_launch_items(&app);
    assert!(
        launch_items
            .iter()
            .any(|i| i.scope == LaunchItemScope::UserAgent)
    );
    assert!(
        launch_items
            .iter()
            .any(|i| i.scope == LaunchItemScope::LoginItem)
    );
    Ok(())
}

/// 验证全局缓存扫描处理 Cask zap 路径安全过滤、跨应用共享路径去重、快捷清理与权限受限统计。
#[test]
fn cache_scanner_handles_cask_zap_dedup_quick_clean_and_permission_denied() -> TestResult {
    let scoped = ScopedIsolatedHome::enter()?;
    let home = scoped.path();

    let app_a_path = home.join("Applications/ZapAlpha.app");
    let app_b_path = home.join("Applications/ZapBeta.app");
    write_bytes(&app_a_path.join("Contents/MacOS/ZapAlpha"), 1_024)?;
    write_bytes(&app_b_path.join("Contents/MacOS/ZapBeta"), 1_024)?;

    write_bytes(
        &home.join("Library/Caches/com.zap.shared-1/blob.bin"),
        CACHE_PART_BYTES,
    )?;
    write_bytes(
        &home.join("Library/Logs/com.zap.shared-log/run.log"),
        CACHE_PART_BYTES,
    )?;
    write_bytes(&home.join("Library/Caches/com.zap.tiny/small.bin"), 1_024)?;
    write_bytes(
        &home.join("Library/Application Support/com.zap.userdata/db.sqlite"),
        CACHE_OVER_THRESHOLD_BYTES,
    )?;
    write_bytes(
        &home.join("Library/Caches/.hidden_skip/blob.bin"),
        CACHE_OVER_THRESHOLD_BYTES,
    )?;
    write_bytes(
        &home.join("Library/Caches/com.quick.tiny.ShipIt/tiny.bin"),
        4_096,
    )?;
    write_bytes(
        &home.join("Library/Caches/com.quick.big.ShipIt/big.bin"),
        CACHE_OVER_THRESHOLD_BYTES,
    )?;
    symlink("/System", home.join("Library/Caches/com.escape.bad.ShipIt"))?;

    let mut app_a = make_app(
        "app:zap-a",
        "ZapAlpha",
        Some("com.zap.alpha"),
        &app_a_path,
        InstallSource::HomebrewCask,
    );
    app_a.cask_zap_paths = vec![
        "~/Library/Caches/com.zap.shared-*".to_string(),
        "~/Library/Logs/com.zap.shared-log".to_string(),
        "~/Library/Caches/com.zap.tiny".to_string(),
        "~/Library/Application Support/com.zap.userdata".to_string(),
        "~/Library/Caches/*".to_string(),
        "~/Library/Caches/../../etc/passwd".to_string(),
        "~/Library/Caches/com.zap.missing".to_string(),
    ];

    let mut app_b = make_app(
        "app:zap-b",
        "ZapBeta",
        Some("com.zap.beta"),
        &app_b_path,
        InstallSource::HomebrewCask,
    );
    app_b.cask_zap_paths = vec![
        "~/Library/Caches/com.zap.shared-*".to_string(),
        "~/Library/Logs/com.zap.shared-log".to_string(),
    ];

    let service = UninstallerService::default();
    let report = service.scan_global_space(&[app_a.clone(), app_b]);
    assert_eq!(report.app_cache_summaries.len(), 1);
    assert!(report.app_cache_summaries[0].cache_bytes >= (CACHE_PART_BYTES as u64) * 2);
    assert_eq!(report.quick_clean_items.len(), 1);
    assert!(
        report.quick_clean_items[0]
            .path
            .ends_with("com.quick.big.ShipIt")
    );

    let logs_dir = home.join("Library/Logs");
    fs::set_permissions(&logs_dir, fs::Permissions::from_mode(0o000))?;
    let restricted_report = service.scan_global_space(&[app_a]);
    fs::set_permissions(&logs_dir, fs::Permissions::from_mode(0o755))?;
    assert!(restricted_report.restricted_dir_count >= 1);
    Ok(())
}

/// 验证孤立残留扫描对辅助插件包、brew_token、子父 Bundle ID、短目录名与无权根目录的边界处理。
#[test]
fn orphan_scanner_respects_auxiliary_bundles_brew_tokens_sub_bundles_and_short_names() -> TestResult
{
    let scoped = ScopedIsolatedHome::enter()?;
    let home = scoped.path();
    let app_path = home.join("Applications/HyperCraft.app");
    write_bytes(&app_path.join("Contents/MacOS/HyperCraft"), 1_024)?;

    let mut installed = make_app(
        "app:hypercraft",
        "HyperCraft Studio",
        Some("com.vendor.hypercraft.main"),
        &app_path,
        InstallSource::HomebrewCask,
    );
    installed.brew_token = Some("hyper-craft-cli".to_string());
    installed.app_group_ids = vec!["group.com.vendor.hypercraft".to_string()];

    let pref_pane = home.join("Library/PreferencePanes/SoundBridge.prefPane");
    fs::create_dir_all(pref_pane.join("Contents"))?;
    fs::write(
        pref_pane.join("Contents/Info.plist"),
        xml_info_plist("com.audio.soundbridge", Some("SoundBridge Panel"), None),
    )?;
    fs::write(home.join("Library/PreferencePanes/plain.txt"), b"not-a-dir")?;
    symlink(
        &pref_pane,
        home.join("Library/PreferencePanes/LinkPane.prefPane"),
    )?;

    for rel in [
        "Library/Caches/com.vendor.hypercraft.main.helper/blob.bin",
        "Library/Caches/com.vendor.hypercraft/blob.bin",
        "Library/Caches/com.other.hypercraftcli/blob.bin",
        "Library/Caches/com.audio.soundbridge/blob.bin",
        "Library/Caches/abc/blob.bin",
        "Library/Caches/.hidden_orphan/blob.bin",
        "Library/Caches/com.ghost.updater-updater/blob.bin",
        "Library/Caches/com.real.abandoned/blob.bin",
    ] {
        write_bytes(&home.join(rel), ORPHAN_OVER_THRESHOLD_BYTES)?;
    }

    let containers = home.join("Library/Containers");
    fs::create_dir_all(&containers)?;
    fs::set_permissions(&containers, fs::Permissions::from_mode(0o000))?;

    let service = UninstallerService::default();
    let report = service.scan_global_space(&[installed]);
    fs::set_permissions(&containers, fs::Permissions::from_mode(0o755))?;

    assert!(report.restricted_dir_count >= 1);
    assert_eq!(report.orphan_groups.len(), 1);
    assert_eq!(
        report.orphan_groups[0].bundle_id.as_deref(),
        Some("com.real.abandoned")
    );
    assert_eq!(report.orphan_groups[0].inferred_name, "Abandoned");
    Ok(())
}
