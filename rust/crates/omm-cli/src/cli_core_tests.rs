//! 覆盖命令行软件资产、清理、历史、忽略、输出格式化与扩展来源校验的隔离单元测试。

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use omm_domain::{
    ActivityModule, ActivityStatus, BinaryArchitecture, CodeSignStatus, DomainError, InstallSource,
    NewActivityEvent, NotarizationStatus, SoftwareItem, SoftwareProvider,
};
use omm_engine::OhMyMacEngine;
use serde::Serialize;
use tempfile::tempdir_in;

use crate::args::Cli;
use crate::commands_software::find_matching_software;
use crate::output::{EXIT_CODE_REJECTED, format_bytes, print_json_result, truncate};
use crate::{dispatch_command, is_valid_chrome_extension_origin};

/// 提供确定性合成软件条目的隔离软件提供方桩实现。
struct StubSoftwareProvider {
    items: Vec<SoftwareItem>,
    should_fail: bool,
}

impl SoftwareProvider for StubSoftwareProvider {
    /// 返回提供方唯一标识。
    fn id(&self) -> &'static str {
        "stub_provider"
    }

    /// 返回提供方展示名称。
    fn display_name(&self) -> &'static str {
        "Stub Provider"
    }

    /// 返回预设合成软件列表或模拟扫描失败。
    fn scan<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SoftwareItem>, DomainError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let should_fail = self.should_fail;
        let items = self.items.clone();
        Box::pin(async move {
            if should_fail {
                return Err(DomainError::ProviderFailure {
                    provider: "stub_provider".to_string(),
                    message: "simulated provider error".to_string(),
                });
            }
            Ok(items)
        })
    }
}

/// 构造用于测试软件列表与详情命令的合成软件条目。
fn make_software_item(
    id: &str,
    name: &str,
    bundle_id: Option<&str>,
    source: InstallSource,
    install_path: String,
    installed_on_request: Option<bool>,
) -> SoftwareItem {
    SoftwareItem {
        id: id.to_string(),
        name: name.to_string(),
        bundle_id: bundle_id.map(str::to_string),
        version: Some("2.1.0".to_string()),
        bundle_version: Some("210".to_string()),
        source,
        install_path,
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(25_000_000),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::SignedValid,
        signing_team_id: Some("TEAM123456".to_string()),
        notarization_status: NotarizationStatus::Notarized,
        is_legacy_32bit: false,
    }
}

/// 始终在序列化阶段报错以验证 JSON 失败输出分支的测试类型。
struct FailingSerialize;

impl Serialize for FailingSerialize {
    /// 始终返回自定义序列化错误。
    fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        Err(serde::ser::Error::custom("forced serialization error"))
    }
}

/// 验证输出工具函数的字节换算、字符截断、JSON 序列化错误处理与扩展来源识别。
#[test]
fn output_helpers_and_chrome_extension_origin_checks() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(2_500), "2 KB");
    assert_eq!(format_bytes(3_400_000), "3.4 MB");
    assert_eq!(format_bytes(5_250_000_000), "5.25 GB");

    assert_eq!(truncate("short", 10), "short");
    assert_eq!(truncate("abcdef", 4), "abcd…");

    assert_eq!(print_json_result(Ok("{}".to_string())), ExitCode::SUCCESS);
    assert_eq!(
        print_json_result(serde_json::to_string(&FailingSerialize)),
        ExitCode::FAILURE
    );

    assert!(is_valid_chrome_extension_origin(
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
    ));
    assert!(!is_valid_chrome_extension_origin(
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    ));
    assert!(!is_valid_chrome_extension_origin(
        "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
    ));
    assert!(!is_valid_chrome_extension_origin(
        "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/"
    ));
}

/// 验证软件扫描、模糊查找、存储检查与安全校验的正例输出分支。
#[tokio::test]
async fn software_commands_cover_table_json_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let fake_app = tmp.path().join("DemoTool.app");
    fs::create_dir_all(&fake_app)?;
    let app_path = fake_app.to_string_lossy().to_string();

    let items = vec![
        make_software_item(
            "app:demo",
            "DemoTool",
            Some("com.example.demotool"),
            InstallSource::AppBundle,
            app_path.clone(),
            None,
        ),
        make_software_item(
            "mas:sample",
            "StoreSample",
            Some("com.example.store"),
            InstallSource::AppStore,
            tmp.path().join("Store.app").to_string_lossy().to_string(),
            None,
        ),
        make_software_item(
            "formula:rg",
            "ripgrep",
            None,
            InstallSource::HomebrewFormula,
            "/opt/homebrew/Cellar/ripgrep/14.0".to_string(),
            Some(true),
        ),
    ];
    assert!(find_matching_software(items.clone(), "com.example.demotool").is_some());
    assert!(find_matching_software(items.clone(), "app:demo").is_some());
    assert!(find_matching_software(items.clone(), "missing-app").is_none());

    let engine = OhMyMacEngine::with_providers(vec![Arc::new(StubSoftwareProvider {
        items,
        should_fail: false,
    })]);
    for argv in [
        vec!["omm", "ping"],
        vec!["omm", "--json", "ping"],
        vec!["omm", "scan", "--limit", "1"],
        vec!["omm", "--json", "scan", "--limit", "5"],
        vec!["omm", "inspect", "DemoTool"],
        vec!["omm", "--json", "inspect", "com.example.demotool"],
        vec!["omm", "space"],
        vec!["omm", "--json", "space"],
        vec!["omm", "check-safety", &app_path],
        vec!["omm", "--json", "check-safety", &app_path],
    ] {
        let cli = Cli::try_parse_from(argv)?;
        assert_eq!(dispatch_command(&engine, cli).await, ExitCode::SUCCESS);
    }
    Ok(())
}

/// 验证软件扫描失败、未命中、受保护路径拦截与非法 Cask 接管负例分支。
#[tokio::test]
async fn software_commands_cover_error_and_rejected_paths() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::with_providers(vec![Arc::new(StubSoftwareProvider {
        items: Vec::new(),
        should_fail: false,
    })]);
    let miss = Cli::try_parse_from(["omm", "inspect", "nonexistent-software-xyz"])?;
    assert_eq!(
        dispatch_command(&engine, miss).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );
    let blocked_text = Cli::try_parse_from(["omm", "check-safety", "/System/Library"])?;
    assert_eq!(
        dispatch_command(&engine, blocked_text).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );
    let blocked_json = Cli::try_parse_from(["omm", "--json", "check-safety", "/System/Library"])?;
    assert_eq!(
        dispatch_command(&engine, blocked_json).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );
    let bad_adopt = Cli::try_parse_from([
        "omm",
        "adopt-cask",
        "bad;token",
        "--appdir",
        "relative/path",
        "--force",
        "--yes",
    ])?;
    assert_eq!(
        dispatch_command(&engine, bad_adopt).await,
        ExitCode::FAILURE
    );

    let failing_engine = OhMyMacEngine::with_providers(vec![Arc::new(StubSoftwareProvider {
        items: Vec::new(),
        should_fail: true,
    })]);
    for argv in [
        vec!["omm", "scan"],
        vec!["omm", "inspect", "demo"],
        vec!["omm", "space"],
    ] {
        assert_eq!(
            dispatch_command(&failing_engine, Cli::try_parse_from(argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 验证深度清理配置、忽略项、子集沙盒扫描与非法分类拒绝路径。
#[tokio::test]
async fn cleanup_commands_cover_table_json_and_invalid_category()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let payload = vec![b'D'; 4096];
    fs::write(tmp.path().join("copy1.bin"), &payload)?;
    fs::write(tmp.path().join("copy2.bin"), &payload)?;
    let dir_str = tmp.path().to_string_lossy().to_string();

    for argv in [
        vec!["omm", "cleanup", "config"],
        vec!["omm", "cleanup", "ignore", "/Users/demo/keep-dir"],
        vec!["omm", "--json", "cleanup", "ignore", "docker:image:keep"],
        vec![
            "omm",
            "cleanup",
            "scan",
            "--stale-days",
            "30",
            "--dir",
            &dir_str,
            "--project-root",
            &dir_str,
            "--category",
            "duplicate_files",
            "--limit",
            "1",
        ],
        vec![
            "omm",
            "--json",
            "cleanup",
            "scan",
            "--dir",
            &dir_str,
            "--category",
            "duplicate_files",
        ],
    ] {
        let cli = Cli::try_parse_from(argv)?;
        assert_eq!(dispatch_command(&engine, cli).await, ExitCode::SUCCESS);
    }

    let invalid_cat = Cli::try_parse_from(["omm", "cleanup", "scan", "--category", "no_such_cat"])?;
    assert_eq!(
        dispatch_command(&engine, invalid_cat).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );
    Ok(())
}

/// 验证操作历史查询、模块筛选、汇总统计与全局忽略规则全生命周期及负例退出码。
#[tokio::test]
async fn history_and_ignore_commands_cover_full_lifecycle() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;

    for argv in [
        vec!["omm", "history"],
        vec!["omm", "--json", "history"],
        vec!["omm", "history", "--summary"],
        vec!["omm", "--json", "history", "--summary"],
        vec!["omm", "ignore", "list"],
        vec!["omm", "--json", "ignore", "list"],
    ] {
        let cli = Cli::try_parse_from(argv)?;
        assert_eq!(dispatch_command(&engine, cli).await, ExitCode::SUCCESS);
    }

    engine.record_activity(NewActivityEvent {
        module: ActivityModule::Cleanup,
        action: "deep_cleanup".to_string(),
        title: "CLI 单元测试释放".to_string(),
        detail: Some("detail".to_string()),
        reclaimed_bytes: 2_000_000,
        item_count: 3,
        status: ActivityStatus::Succeeded,
    })?;

    for argv in [
        vec!["omm", "history", "--module", "cleanup", "--limit", "10"],
        vec!["omm", "--json", "history", "--module", "cleanup"],
        vec!["omm", "history", "--summary"],
    ] {
        let cli = Cli::try_parse_from(argv)?;
        assert_eq!(dispatch_command(&engine, cli).await, ExitCode::SUCCESS);
    }

    let bad_mod = Cli::try_parse_from(["omm", "history", "--module", "not_a_module"])?;
    assert_eq!(
        dispatch_command(&engine, bad_mod).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );

    let add_text = Cli::try_parse_from([
        "omm",
        "ignore",
        "add",
        "/Users/demo/SafeDir",
        "--scope",
        "cleanup",
        "--match-kind",
        "path_prefix",
        "--note",
        "keep",
    ])?;
    assert_eq!(dispatch_command(&engine, add_text).await, ExitCode::SUCCESS);
    let add_json = Cli::try_parse_from(["omm", "--json", "ignore", "add", "exact:id:1"])?;
    assert_eq!(dispatch_command(&engine, add_json).await, ExitCode::SUCCESS);

    assert_eq!(
        dispatch_command(
            &engine,
            Cli::try_parse_from(["omm", "ignore", "list", "--scope", "cleanup"])?
        )
        .await,
        ExitCode::SUCCESS
    );

    let rules = engine.list_ignore_rules(None)?;
    assert_eq!(rules.len(), 2);
    let rm_text = Cli::try_parse_from(["omm", "ignore", "remove", &rules[0].id])?;
    assert_eq!(dispatch_command(&engine, rm_text).await, ExitCode::SUCCESS);
    let rm_json = Cli::try_parse_from(["omm", "--json", "ignore", "remove", &rules[1].id])?;
    assert_eq!(dispatch_command(&engine, rm_json).await, ExitCode::SUCCESS);
    let rm_missing = Cli::try_parse_from(["omm", "ignore", "remove", "ign:missing"])?;
    assert_eq!(
        dispatch_command(&engine, rm_missing).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );

    for bad_argv in [
        vec!["omm", "ignore", "list", "--scope", "bad_scope"],
        vec!["omm", "ignore", "add", "/tmp/a", "--scope", "bad_scope"],
        vec!["omm", "ignore", "add", "/tmp/a", "--match-kind", "bad_kind"],
        vec!["omm", "ignore", "add", "   "],
    ] {
        let cli = Cli::try_parse_from(bad_argv)?;
        assert_eq!(
            dispatch_command(&engine, cli).await,
            ExitCode::from(EXIT_CODE_REJECTED)
        );
    }

    let _unused: PathBuf = PathBuf::from("/tmp");
    Ok(())
}
