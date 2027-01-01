//! 通过隔离环境与模拟命令行脚本端到端验证 Docker、Ollama、Xcode 与开发工具链缓存扫描及清理动作。

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use omm_cleanup::{ai_caches, dev_caches, docker, xcode_apple};
use omm_domain::{CleanupActionKind, CleanupActionRequest, CleanupConfig, CleanupRiskLevel};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

static CLI_ENV_LOCK: Mutex<()> = Mutex::new(()); // 串行化模拟 CLI 测试中 PATH 与 HOME 环境变量切换的全局锁

/// 隔离切换 `HOME` 与 `PATH` 环境变量并在退出时自动恢复的测试守卫。
struct IsolatedCliEnv {
    _lock: MutexGuard<'static, ()>,
    _tmp: TempDir,
    root: PathBuf,
    home: PathBuf,
    bin_dir: PathBuf,
    prev_home: Option<OsString>,
    prev_path: Option<OsString>,
}

impl IsolatedCliEnv {
    /// 创建独立沙盒目录并串行切换 `HOME` 与 `PATH` 至隔离目录。
    fn enter() -> Result<Self, Box<dyn Error>> {
        let lock = CLI_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let home = root.join("home");
        let bin_dir = root.join("bin");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&bin_dir)?;
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755))?;
        let prev_home = std::env::var_os("HOME");
        let prev_path = std::env::var_os("PATH");
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("PATH", &bin_dir);
        }
        Ok(Self {
            _lock: lock,
            _tmp: tmp,
            root,
            home,
            bin_dir,
            prev_home,
            prev_path,
        })
    }

    /// 在隔离 `PATH` 目录中写入可执行模拟命令脚本。
    fn install_stub(&self, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.bin_dir.join(name);
        fs::write(&path, body)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(path)
    }

    /// 将当前进程 `PATH` 切换为指定的目录序列。
    fn set_path(&self, dirs: &[&Path]) -> TestResult {
        let joined = std::env::join_paths(dirs)?;
        unsafe {
            std::env::set_var("PATH", joined);
        }
        Ok(())
    }
}

impl Drop for IsolatedCliEnv {
    /// 退出作用域时自动还原 `HOME` 与 `PATH` 环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.prev_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
            match &self.prev_path {
                Some(prev) => std::env::set_var("PATH", prev),
                None => std::env::remove_var("PATH"),
            }
        }
    }
}

/// 创建父目录并写入指定大小的填充字节数据。
fn write_sized(path: &Path, size: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![0x33u8; size])?;
    Ok(())
}

/// 将指定文件或目录的修改时间回拨给定天数。
fn backdate_days(path: &Path, days: u64) -> TestResult {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    let file = fs::File::open(path)?;
    file.set_modified(target)?;
    Ok(())
}

/// 验证 Docker 扫描覆盖全局可写目录防御、全量探测、仅挂载模式、inspect 失败回退与守护进程离线。
#[tokio::test]
async fn docker_scan_covers_safe_path_lookup_full_probe_fail_closed_and_offline() -> TestResult {
    let env = IsolatedCliEnv::enter()?;
    let unsafe_dir = env.root.join("world_writable_bin");
    fs::create_dir_all(&unsafe_dir)?;
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777))?;
    fs::write(unsafe_dir.join("docker"), "#!/bin/sh\necho bad\n")?;
    fs::set_permissions(unsafe_dir.join("docker"), fs::Permissions::from_mode(0o755))?;

    let ok_script = r#"#!/bin/sh
case "$1" in
  info) printf 'OrbStack|orbstack\n' ;;
  ps) printf '{"ID":"aaaa1111bbbb2222","Image":"redis:7","Names":"old-redis","State":"exited","Status":"Exited 40 days ago","CreatedAt":"2020-01-01 00:00:00 +0000","Size":"20MB (virtual 90MB)"}\n' ;;
  inspect) printf '[{"Name":"/old-redis","Image":"sha256:11112222333344445555666677778888","Mounts":[{"Type":"bind","Name":"","Source":"/tmp/work"}]}]\n' ;;
  images) printf '{"ID":"sha256:99998888777766665555444433332222","Repository":"<none>","Tag":"<none>","Size":"300MB","CreatedAt":"2020-01-01 00:00:00 +0000"}\n' ;;
  volume) printf '{"Name":"unused_v1","Driver":"local"}\n' ;;
  system)
    if [ "$3" = "-v" ]; then
      printf 'Local Volumes space usage:\nVOLUME NAME LINKS SIZE\nunused_v1 0 60MB\nBuild cache:\n'
    else
      printf '{"Type":"Build Cache","Size":"200MB","Reclaimable":"80MB"}\n'
    fi
    ;;
esac
"#;
    let docker_path = env.install_stub("docker", ok_script)?;
    env.set_path(&[&unsafe_dir, &env.bin_dir])?;
    assert_eq!(docker::find_docker_binary(), Some(docker_path));

    let cfg = CleanupConfig::default_macos();
    let full = docker::scan_docker(&cfg, true).await;
    assert!(full.available);
    assert_eq!(full.runtime_name.as_deref(), Some("OrbStack"));
    assert_eq!(full.bind_mounts.len(), 1);
    assert_eq!(full.items.len(), 4);

    let mount_only = docker::scan_docker(&cfg, false).await;
    assert!(mount_only.available);
    assert!(mount_only.items.is_empty());

    let inspect_fail_script = r#"#!/bin/sh
if [ "$1" = "info" ]; then printf 'Docker Desktop|desktop\n'; exit 0; fi
if [ "$1" = "ps" ]; then printf '{"ID":"cccc3333dddd4444","Image":"nginx","Names":"web","State":"running","Status":"Up","CreatedAt":"2025-01-01 00:00:00 +0000","Size":"0B"}\n'; exit 0; fi
exit 1
"#;
    env.install_stub("docker", inspect_fail_script)?;
    let fail_closed = docker::scan_docker(&cfg, true).await;
    assert!(fail_closed.available);
    assert!(fail_closed.items.is_empty());
    assert!(fail_closed.status_note.is_some());

    env.install_stub("docker", "#!/bin/sh\nexit 1\n")?;
    let daemon_down = docker::scan_docker(&cfg, true).await;
    assert!(!daemon_down.available);
    assert!(daemon_down.status_note.is_some());

    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// 验证 Docker 执行器覆盖成功输出、静默成功、已移除同步、失败报错、非法标识与不支持动作。
#[tokio::test]
async fn docker_execute_action_covers_success_already_gone_failure_and_validation() -> TestResult {
    let env = IsolatedCliEnv::enter()?;
    let script = r#"#!/bin/sh
case "$1" in
  image)
    if [ "$3" = "silent-img" ]; then exit 0; fi
    printf 'Untagged: %s\nDeleted: %s\n' "$3" "$3"
    ;;
  volume)
    echo "Error: No such volume: $3" >&2
    exit 1
    ;;
  rm)
    echo "Error: container is busy" >&2
    exit 1
    ;;
  builder) printf 'Total reclaimed space: 80MB\n' ;;
esac
"#;
    env.install_stub("docker", script)?;

    let rm_img = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:image:1".to_string(),
        action: CleanupActionKind::DockerImageRemove,
        resource_id: "sha256:9999888877776666".to_string(),
        target_path: "docker://image/999988887777".to_string(),
    })
    .await;
    assert!(rm_img.succeeded);
    assert!(rm_img.message.contains("Deleted:"));

    let rm_silent = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:image:silent".to_string(),
        action: CleanupActionKind::DockerImageRemove,
        resource_id: "silent-img".to_string(),
        target_path: "docker://image/silent".to_string(),
    })
    .await;
    assert!(rm_silent.succeeded);
    assert_eq!(rm_silent.message, "Docker 资源已清理");

    let gone_vol = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:volume:gone".to_string(),
        action: CleanupActionKind::DockerVolumeRemove,
        resource_id: "gone_vol".to_string(),
        target_path: "docker://volume/gone_vol".to_string(),
    })
    .await;
    assert!(gone_vol.succeeded);
    assert!(gone_vol.message.contains("已自动同步"));

    let rm_ctr_err = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:container:1".to_string(),
        action: CleanupActionKind::DockerContainerRemove,
        resource_id: "aaaa1111bbbb".to_string(),
        target_path: "docker://container/old-redis".to_string(),
    })
    .await;
    assert!(!rm_ctr_err.succeeded);
    assert!(rm_ctr_err.message.contains("busy"));

    let prune_bc = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:build_cache".to_string(),
        action: CleanupActionKind::DockerBuildCachePrune,
        resource_id: "docker:build_cache".to_string(),
        target_path: "docker://build-cache".to_string(),
    })
    .await;
    assert!(prune_bc.succeeded);

    let invalid_id = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:bad".to_string(),
        action: CleanupActionKind::DockerImageRemove,
        resource_id: "-rf /".to_string(),
        target_path: "docker://image/bad".to_string(),
    })
    .await;
    assert!(!invalid_id.succeeded);

    let bad_kind = docker::execute_docker_action(&CleanupActionRequest {
        item_id: "docker:unsupported".to_string(),
        action: CleanupActionKind::MoveToTrash,
        resource_id: "valid_id".to_string(),
        target_path: "/tmp/x".to_string(),
    })
    .await;
    assert!(!bad_kind.succeeded);
    Ok(())
}

/// 验证 Ollama 本地模型扫描与移除动作（成功、已不存在自动同步、报错与非法名拦截）。
#[tokio::test]
async fn ollama_scan_and_remove_cover_success_already_gone_failure_and_validation() -> TestResult {
    let env = IsolatedCliEnv::enter()?;
    let ollama_script = r#"#!/bin/sh
if [ "$1" = "list" ]; then
  printf 'NAME               ID              SIZE      MODIFIED\n'
  printf 'llama3.2:latest    a80c4f17acd5    2.0 GB    3 weeks ago\n'
  printf 'qwen2.5:14b        7cdf5a0187d5    9.0 GB    5 days ago\n'
  exit 0
fi
if [ "$1" = "rm" ]; then
  case "$2" in
    llama3.2:latest) printf 'deleted llama3.2:latest\n'; exit 0 ;;
    missing:latest) echo "Error: model 'missing:latest' not found" >&2; exit 1 ;;
    *) echo "Error: server busy" >&2; exit 1 ;;
  esac
fi
exit 1
"#;
    env.install_stub("ollama", ollama_script)?;

    let cfg = CleanupConfig::default_macos();
    let items = ai_caches::scan_ai_models_and_caches(&cfg);
    assert!(items.iter().any(|i| i.id == "ai:ollama:llama3.2:latest"));
    assert!(items.iter().any(|i| i.id == "ai:ollama:qwen2.5:14b"));

    let ok_rm = ai_caches::execute_ollama_remove(&CleanupActionRequest {
        item_id: "ai:ollama:llama3.2:latest".to_string(),
        action: CleanupActionKind::OllamaModelRemove,
        resource_id: "llama3.2:latest".to_string(),
        target_path: "ollama://llama3.2:latest".to_string(),
    })
    .await;
    assert!(ok_rm.succeeded);

    let gone_rm = ai_caches::execute_ollama_remove(&CleanupActionRequest {
        item_id: "ai:ollama:missing:latest".to_string(),
        action: CleanupActionKind::OllamaModelRemove,
        resource_id: "missing:latest".to_string(),
        target_path: "ollama://missing:latest".to_string(),
    })
    .await;
    assert!(gone_rm.succeeded);
    assert!(gone_rm.message.contains("已自动同步"));

    let fail_rm = ai_caches::execute_ollama_remove(&CleanupActionRequest {
        item_id: "ai:ollama:busy:latest".to_string(),
        action: CleanupActionKind::OllamaModelRemove,
        resource_id: "busy:latest".to_string(),
        target_path: "ollama://busy:latest".to_string(),
    })
    .await;
    assert!(!fail_rm.succeeded);
    assert!(fail_rm.message.contains("server busy"));

    let invalid_rm = ai_caches::execute_ollama_remove(&CleanupActionRequest {
        item_id: "ai:ollama:bad".to_string(),
        action: CleanupActionKind::OllamaModelRemove,
        resource_id: "--force".to_string(),
        target_path: "ollama://--force".to_string(),
    })
    .await;
    assert!(!invalid_rm.succeeded);

    env.install_stub("ollama", "#!/bin/sh\nexit 1\n")?;
    assert!(ai_caches::scan_ai_models_and_caches(&cfg).is_empty());
    Ok(())
}

/// 验证 Xcode 派生数据、设备调试符号、固定缓存与发布归档扫描的正负例与忽略过滤。
#[test]
fn xcode_scan_covers_stale_active_ignored_and_all_subcategories() -> TestResult {
    let env = IsolatedCliEnv::enter()?;
    let home = &env.home;

    let stale_dd = home
        .join("Library/Developer/Xcode/DerivedData/MyApp-abcdefghijklmnopqrstuvwxyzab/info.plist");
    write_sized(&stale_dd, 4_096)?;
    let stale_dd_dir =
        home.join("Library/Developer/Xcode/DerivedData/MyApp-abcdefghijklmnopqrstuvwxyzab");
    backdate_days(&stale_dd, 45)?;
    backdate_days(&stale_dd_dir, 45)?;

    let recent_dd = home
        .join("Library/Developer/Xcode/DerivedData/FreshProj/Logs/Build/LogStoreManifest.plist");
    write_sized(&recent_dd, 4_096)?;
    let ignored_dd = home.join("Library/Developer/Xcode/DerivedData/IgnoredApp/a.bin");
    write_sized(&ignored_dd, 4_096)?;

    write_sized(
        &home.join("Library/Developer/Xcode/iOS DeviceSupport/17.5/Symbols.bin"),
        4_096,
    )?;
    write_sized(
        &home.join("Library/Developer/Xcode/watchOS DeviceSupport/10.5/Symbols.bin"),
        4_096,
    )?;
    write_sized(
        &home.join("Library/Developer/CoreSimulator/Caches/dyld.bin"),
        4_096,
    )?;
    write_sized(&home.join("Library/Caches/CocoaPods/pod.tar"), 4_096)?;
    write_sized(
        &home.join("Library/Developer/Xcode/Archives/2025-01-01/App.xcarchive/dSYM"),
        4_096,
    )?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.xcode_derived_data_days = 14;
    cfg.ignored_paths.push(
        home.join("Library/Developer/Xcode/DerivedData/IgnoredApp")
            .to_string_lossy()
            .to_string(),
    );

    let xcode_items = xcode_apple::scan_xcode_apple_dev_in(home, &cfg, 1_024);
    let stale_item = xcode_items
        .iter()
        .find(|i| i.title == "DerivedData · MyApp")
        .ok_or("expected stale DerivedData with stripped hash")?;
    assert_eq!(stale_item.risk, CleanupRiskLevel::Safe);
    assert!(stale_item.recommended_selected);

    let fresh_item = xcode_items
        .iter()
        .find(|i| i.title == "DerivedData · FreshProj")
        .ok_or("expected recent DerivedData")?;
    assert_eq!(fresh_item.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!fresh_item.recommended_selected);

    assert!(xcode_items.iter().all(|i| !i.title.contains("IgnoredApp")));
    assert!(
        xcode_items
            .iter()
            .any(|i| i.subcategory == "iOS DeviceSupport")
    );
    assert!(
        xcode_items
            .iter()
            .any(|i| i.subcategory == "watchOS DeviceSupport")
    );
    assert!(
        xcode_items
            .iter()
            .any(|i| i.id == "xcode:coresimulator_caches")
    );
    assert!(xcode_items.iter().any(|i| i.id == "xcode:cocoapods_cache"));
    assert!(xcode_items.iter().any(|i| {
        i.subcategory == "Xcode Archives" && i.risk == CleanupRiskLevel::ReviewRequired
    }));
    let _ = xcode_apple::scan_xcode_apple_dev(&cfg);
    Ok(())
}

/// 验证开发者包管理器全局缓存扫描的风险分类、最小体积过滤与忽略规则。
#[test]
fn dev_caches_scan_covers_safe_review_ignored_and_below_threshold() -> TestResult {
    let env = IsolatedCliEnv::enter()?;
    let home = &env.home;
    let mut cfg = CleanupConfig::default_macos();

    write_sized(&home.join("Library/Caches/Homebrew/pkg.bottle"), 32_768)?;
    write_sized(&home.join(".m2/repository/dep.jar"), 32_768)?;
    write_sized(&home.join(".cargo/registry/cache/small.crate"), 64)?;
    write_sized(&home.join(".npm/_cacache/ignored.bin"), 32_768)?;
    cfg.ignored_paths
        .push(home.join(".npm/_cacache").to_string_lossy().to_string());

    let dev_items = dev_caches::scan_dev_tool_caches_in(home, &cfg, 16_384);
    assert_eq!(dev_items.len(), 2);
    assert!(
        dev_items
            .iter()
            .any(|i| i.id == "devcache:homebrew_cache" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(
        dev_items
            .iter()
            .any(|i| i.id == "devcache:maven_repo" && i.risk == CleanupRiskLevel::ReviewRequired)
    );
    assert!(dev_caches::scan_dev_tool_caches(&cfg).is_empty());
    Ok(())
}
