//! 系统化覆盖旧安装包、孤立残留、休眠项目与大旧文件扫描器的正负例与边界条件。

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use omm_cleanup::active_guard::ActiveUsageSnapshot;
use omm_cleanup::installers::scan_old_installers;
use omm_cleanup::large_old_files::{
    scan_large_old_files, scan_large_old_files_with_thresholds_and_cancel,
};
use omm_cleanup::orphaned_leftovers::{
    InstalledSignatures, scan_orphaned_leftovers, scan_orphaned_leftovers_in,
};
use omm_cleanup::stale_projects::{
    scan_stale_projects, scan_stale_projects_with_cancel, scan_stale_projects_with_threshold,
};
use omm_domain::{CleanupActionKind, CleanupConfig, CleanupRiskLevel};
use omm_scanner::now_epoch_secs;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

static SCAN_HOME_LOCK: Mutex<()> = Mutex::new(()); // 串行化扫描器集成测试中 HOME 切换的互斥锁

/// 隔离切换 `HOME` 环境变量并在退出时自动恢复的测试守卫。
struct ScopedHome {
    _lock: MutexGuard<'static, ()>,
    _tmp: TempDir,
    home: PathBuf,
    prev_home: Option<OsString>,
}

impl ScopedHome {
    /// 创建独立沙盒主目录并串行切换当前进程的 `HOME`。
    fn enter() -> Result<Self, Box<dyn Error>> {
        let lock = SCAN_HOME_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }
        Ok(Self {
            _lock: lock,
            _tmp: tmp,
            home,
            prev_home,
        })
    }

    /// 返回当前隔离主目录路径。
    fn path(&self) -> &Path {
        &self.home
    }
}

impl Drop for ScopedHome {
    /// 退出作用域时恢复原始 `HOME` 环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.prev_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}

/// 创建父目录并写入指定字节长度的填充数据文件。
fn write_bytes(path: &Path, size: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![0x41u8; size])?;
    Ok(())
}

/// 将指定文件的修改时间回拨给定天数。
fn backdate_file_days(path: &Path, days: u64) -> TestResult {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    fs::File::open(path)?.set_modified(target)?;
    Ok(())
}

/// 验证安装包扫描识别已安装应用残留单安装包、多版本分组、压缩包过滤与命名边界。
#[test]
fn installers_scan_covers_installed_single_multi_group_archives_and_edges() -> TestResult {
    let scoped = ScopedHome::enter()?;
    let home = scoped.path();

    let installed_app = home.join("Applications/SparkEditor.app");
    fs::create_dir_all(installed_app.join("Contents"))?;
    fs::write(
        installed_app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.spark.editor</string>
<key>CFBundleDisplayName</key><string>SparkEditor</string>
<key>CFBundleShortVersionString</key><string>v3.2.0</string>
</dict></plist>"#,
    )?;

    let versionless_app = home.join("Applications/PlainViewer.app");
    fs::create_dir_all(versionless_app.join("Contents"))?;
    fs::write(
        versionless_app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.plain.viewer</string>
<key>CFBundleName</key><string>PlainViewer</string>
</dict></plist>"#,
    )?;

    let dl = home.join("Downloads");
    let docs = home.join("Documents");
    write_bytes(&dl.join("SparkEditor-3.0.0-arm64.dmg"), 8_192)?;
    write_bytes(&dl.join("PlainViewer.pkg"), 8_192)?;
    write_bytes(&dl.join("PlainViewer (1).pkg"), 8_192)?;
    write_bytes(&dl.join("FutureApp-9.0.0.dmg"), 8_192)?;
    write_bytes(&dl.join("SoloTool-1.0.0.zip"), 8_192)?;
    write_bytes(&dl.join("CliKit-2.0.0.tar.xz"), 8_192)?;
    write_bytes(&dl.join("CliKit-1.0.0.tar.xz"), 8_192)?;
    write_bytes(&dl.join("NoVerArchive.tar.gz"), 8_192)?;
    write_bytes(&docs.join("DocsZip-1.0.0.zip"), 8_192)?;
    write_bytes(&dl.join("1.2.3-PrefixVer.dmg"), 8_192)?;
    write_bytes(&dl.join("a-1.0.dmg"), 8_192)?;
    write_bytes(&dl.join("ignored/Hidden-1.0.dmg"), 8_192)?;
    write_bytes(&dl.join("d1/d2/d3/d4/d5/TooDeep-1.0.dmg"), 8_192)?;
    symlink(dl.join("SparkEditor-3.0.0-arm64.dmg"), dl.join("Link.dmg"))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths
        .push(dl.join("ignored").to_string_lossy().to_string());

    let items = scan_old_installers(&[dl.clone(), dl.clone(), docs, home.join("Missing")], &cfg);

    let single_installed = items
        .iter()
        .find(|i| i.title == "SparkEditor-3.0.0-arm64.dmg")
        .ok_or("expected single installed app leftover dmg")?;
    assert_eq!(single_installed.risk, CleanupRiskLevel::ReviewRequired);
    assert!(single_installed.id.starts_with("installer:installed:"));

    let pv_group: Vec<_> = items
        .iter()
        .filter(|i| i.title.starts_with("PlainViewer"))
        .collect();
    assert_eq!(pv_group.len(), 2);
    assert!(pv_group.iter().any(|i| i.is_group_primary));
    assert!(
        pv_group[0]
            .metadata_notes
            .iter()
            .any(|n| n.contains("本机已安装"))
    );

    let tar_xz_group: Vec<_> = items
        .iter()
        .filter(|i| i.title.starts_with("CliKit"))
        .collect();
    assert_eq!(tar_xz_group.len(), 2);
    assert!(
        tar_xz_group
            .iter()
            .any(|i| !i.is_group_primary && i.risk == CleanupRiskLevel::ReviewRequired)
    );
    assert!(items.iter().all(|i| !i.title.contains("DocsZip")));
    assert!(items.iter().all(|i| !i.title.contains("TooDeep")));
    assert!(items.iter().all(|i| !i.title.contains("SoloTool")));
    Ok(())
}

/// 验证孤立残留扫描覆盖已安装应用采集、签名多维匹配、活跃占用跳过与排序边界。
#[test]
fn orphaned_leftovers_scan_covers_signature_matching_active_guard_and_discovery() -> TestResult {
    let scoped = ScopedHome::enter()?;
    let home = scoped.path();

    let installed = home.join("Applications/ActiveBox.app");
    fs::create_dir_all(installed.join("Contents"))?;
    fs::write(
        installed.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.vendor.activebox</string>
<key>CFBundleDisplayName</key><string>ActiveBox Pro</string>
</dict></plist>"#,
    )?;

    write_bytes(
        &home.join("Library/Application Support/com.vendor.activebox/data.bin"),
        16_384,
    )?;
    write_bytes(
        &home.join("Library/Caches/com.vendor.activebox.helper/cache.bin"),
        16_384,
    )?;
    write_bytes(
        &home.join("Library/Saved Application State/com.vendor.savedState/win"),
        16_384,
    )?;
    write_bytes(&home.join("Library/Caches/ActiveBoxPro/c.bin"), 16_384)?;
    write_bytes(
        &home.join("Library/Caches/com.other.activebox/c.bin"),
        16_384,
    )?;
    write_bytes(
        &home.join("Library/Caches/com.busy.orphan/live.bin"),
        16_384,
    )?;
    write_bytes(&home.join("Library/Caches/com.tiny.orphan/s.bin"), 64)?;
    write_bytes(
        &home.join("Library/Caches/com.ignored.orphan/a.bin"),
        16_384,
    )?;
    write_bytes(&home.join("Library/Caches/.hidden_dir/a.bin"), 16_384)?;
    write_bytes(&home.join("Library/Caches/plain_file.txt"), 16_384)?;
    write_bytes(
        &home.join("Library/Application Support/com.removed.alpha/a.bin"),
        32_768,
    )?;
    write_bytes(
        &home.join("Library/HTTPStorages/com.removed.beta/b.bin"),
        16_384,
    )?;

    let mut sigs = InstalledSignatures::default();
    sigs.bundle_ids_lower
        .insert("com.vendor.activebox".to_string());
    sigs.normalized_names.insert("activeboxpro".to_string());
    sigs.normalized_names.insert("activebox".to_string());

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths.push(
        home.join("Library/Caches/com.ignored.orphan")
            .to_string_lossy()
            .to_string(),
    );
    let active_guard = ActiveUsageSnapshot::from_references(vec![(
        home.join("Library/Caches/com.busy.orphan/live.bin"),
        "运行中进程 busy (PID 1)".to_string(),
    )]);

    let items = scan_orphaned_leftovers_in(home, &sigs, &cfg, &active_guard, 12_000);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].title, "com.removed.alpha");
    assert_eq!(items[1].title, "com.removed.beta");
    assert!(
        items
            .iter()
            .all(|i| i.risk == CleanupRiskLevel::ReviewRequired)
    );

    let _ = scan_orphaned_leftovers(&cfg, &active_guard);
    Ok(())
}

/// 验证休眠项目扫描覆盖前缀/后缀规则、worktree gitdir 指针、非默认安全产物、伪虚拟环境与取消信号。
#[test]
fn stale_projects_covers_gitdir_worktree_prefix_ext_rules_and_cancel() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let now = now_epoch_secs();

    let git_store = root.join("real_git_dir");
    write_bytes(&git_store.join("HEAD"), 32)?;
    backdate_file_days(&git_store.join("HEAD"), 90)?;

    let cmake_proj = root.join("old-cmake");
    fs::create_dir_all(cmake_proj.join("cmake-build-debug"))?;
    write_bytes(&cmake_proj.join("CMakeLists.txt"), 64)?;
    write_bytes(&cmake_proj.join("cmake-build-debug/app.o"), 16_384)?;
    fs::write(
        cmake_proj.join(".git"),
        format!("gitdir: {}\n", git_store.display()),
    )?;
    backdate_file_days(&cmake_proj.join(".git"), 90)?;
    backdate_file_days(&cmake_proj.join("CMakeLists.txt"), 90)?;

    let dotnet_proj = root.join("old-dotnet");
    write_bytes(&dotnet_proj.join("Demo.csproj"), 64)?;
    write_bytes(&dotnet_proj.join("obj/demo.dll"), 16_384)?;
    backdate_file_days(&dotnet_proj.join("Demo.csproj"), 90)?;

    let web_proj = root.join("old-web");
    write_bytes(&web_proj.join("package.json"), 64)?;
    write_bytes(&web_proj.join("dist/bundle.js"), 16_384)?;
    backdate_file_days(&web_proj.join("package.json"), 90)?;

    let fake_py = root.join("fake-py");
    write_bytes(&fake_py.join("pyproject.toml"), 64)?;
    write_bytes(&fake_py.join(".venv/not_a_venv.txt"), 16_384)?;
    backdate_file_days(&fake_py.join("pyproject.toml"), 90)?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.stale_project_days = 30;
    let guard = ActiveUsageSnapshot::default();

    let cancelled = AtomicBool::new(true);
    assert!(
        scan_stale_projects_with_cancel(
            std::slice::from_ref(&root),
            &cfg,
            &guard,
            Some(&cancelled)
        )
        .is_empty()
    );

    let items = scan_stale_projects_with_threshold(
        &[root.clone(), root.join("DoesNotExist")],
        &cfg,
        &guard,
        8_192,
        now,
    );
    assert!(
        items
            .iter()
            .any(|i| i.title == "old-cmake / cmake-build-debug" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(
        items
            .iter()
            .any(|i| i.title == "old-dotnet / obj" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(items.iter().any(|i| {
        i.title == "old-web / dist"
            && i.risk == CleanupRiskLevel::ReviewRequired
            && i.action == CleanupActionKind::MoveToTrash
            && !i.recommended_selected
    }));
    assert!(items.iter().all(|i| !i.title.contains("fake-py")));
    assert!(scan_stale_projects(&[root.join("DoesNotExist")], &cfg, &guard).is_empty());
    Ok(())
}

/// 验证大旧文件扫描覆盖默认入口、取消信号、构建目录跳过、忽略项与无扩展名文件边界。
#[test]
fn large_old_files_covers_cancel_ignores_no_extension_and_skipped_dirs() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let no_ext = root.join("raw_dump");
    write_bytes(&no_ext, 16_384)?;
    backdate_file_days(&no_ext, 200)?;

    let ignored_file = root.join("ignored.mov");
    write_bytes(&ignored_file, 16_384)?;
    backdate_file_days(&ignored_file, 200)?;

    let build_file = root.join("node_modules/heavy.bin");
    write_bytes(&build_file, 16_384)?;
    backdate_file_days(&build_file, 200)?;

    symlink(&no_ext, root.join("link_dump"))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths
        .push(ignored_file.to_string_lossy().to_string());

    let cancelled = AtomicBool::new(true);
    assert!(
        scan_large_old_files_with_thresholds_and_cancel(
            std::slice::from_ref(&root),
            &cfg,
            4_096,
            30,
            Some(&cancelled),
        )
        .is_empty()
    );

    let items = scan_large_old_files_with_thresholds_and_cancel(
        &[root.clone(), root.clone(), root.join("Missing")],
        &cfg,
        4_096,
        30,
        None,
    );
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "raw_dump");
    assert!(items[0].subcategory.contains("无扩展名"));

    assert!(scan_large_old_files(&[root], &cfg).is_empty());
    Ok(())
}
