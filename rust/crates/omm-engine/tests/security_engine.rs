//! 核心引擎安全集成测试，覆盖包管理参数注入、启动项校验、隐私权限边界与安装包路径防护。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use omm_domain::{CodeSignStatus, DomainError, LaunchItemScope, NotarizationStatus};
use omm_engine::{
    BrewAdoptCaskRequest, BrewInstallRequest, LaunchItemToggleRequest, OhMyMacEngine,
};
use omm_providers::AppBundleProvider;

type TestResult = Result<(), Box<dyn Error>>;

const MALICIOUS_BREW_TOKENS: &[&str] = &[
    // 各类恶意 Homebrew 软件包标识符与命令注入样本
    "",
    "--eval=system('id')",
    "-f",
    "pkg;id",
    "$(whoami)",
    "../evil.rb",
    "/tmp/evil.rb",
    "evil.rb",
    "pkg name",
    "pkg|cat /etc/passwd",
    "pkg\n--force",
    "tap/only_two",
    "a/b/c/d",
];

const MALICIOUS_LAUNCH_LABELS: &[&str] = &[
    // 非法后台启动项服务标签样本
    "",
    "-com.evil.agent",
    "com.evil;id",
    "$(whoami)",
    "com.evil agent",
    "com.evil\nagent",
    "com.evil/../../etc",
];

const INVALID_TCC_SERVICES: &[&str] = &[
    // 不在白名单内或包含注入字符的系统隐私权限服务名样本
    "",
    "All",
    "SystemPolicyAllFiles",
    "--all",
    "Camera;id",
    "$(id)",
    "camera",
    "RootShellAccess",
    "All\nCamera",
];

const INVALID_BUNDLE_IDS: &[&str] = &[
    // 非法应用包标识符与命令注入样本
    "",
    "-com.evil.app",
    ".com.evil.app",
    "com.evil.app.",
    "com..evil.app",
    "com.-evil.app",
    "nodotidentifier",
    "com.evil;id",
    "$(whoami).app",
    "com.evil app",
    "com.evil\n.app",
    "com.evil/../app",
];

const BLOCKED_SAFETY_PATHS: &[&str] = &[
    // 必须被路径安全守卫拦截的系统目录、穿越路径与仓库元数据样本
    "",
    "relative/app.app",
    "/",
    "/System/Applications/Safari.app",
    "/system/applications/Safari.app",
    "//System/Applications/Safari.app",
    "/Applications",
    "/Applications/.",
    "/Applications/../System/Applications/Safari.app",
    "/etc/hosts",
    "/private/etc/hosts",
    "/usr/bin/env",
    "/var/log/system.log",
    "/opt/homebrew/bin/brew",
    "/Users/demo/repo/.git",
    "/Users/demo/repo/.git/config",
];

/// 校验包管理操作在输入非法参数时返回预期错误类型。
fn assert_brew_rejected(engine: &OhMyMacEngine, result: Result<bool, DomainError>, context: &str) {
    if engine.is_homebrew_installed() {
        assert!(
            matches!(result, Err(DomainError::InvalidArgument(_))),
            "{context} must fail with InvalidArgument when brew exists, got: {result:?}"
        );
    } else {
        assert!(
            result.is_err(),
            "{context} must fail when brew is absent, got: {result:?}"
        );
    }
}

/// 生成包含静态样本与超长变体的恶意 Brew 标识符集合。
fn build_malicious_brew_tokens() -> Vec<String> {
    let mut tokens: Vec<String> = MALICIOUS_BREW_TOKENS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    tokens.push(format!("{};id", "a".repeat(512)));
    tokens.push(format!("{}/{}", "a".repeat(256), "b".repeat(256)));
    tokens.push(format!("--{}", "x".repeat(512)));
    tokens
}

/// 验证全部 Homebrew 升级、纳管、安装、版本固定与定向清理接口严格拦截恶意标识符。
#[tokio::test]
async fn brew_operations_reject_malicious_tokens() {
    let engine = OhMyMacEngine::with_providers(vec![]);
    let tokens = build_malicious_brew_tokens();

    let empty_upgrade = engine
        .run_brew_upgrade("op-empty".to_string(), vec![], false, |_| {})
        .await;
    assert_brew_rejected(&engine, empty_upgrade, "empty upgrade");

    for (idx, token) in tokens.iter().enumerate() {
        assert_single_malicious_brew_token(&engine, idx, token).await;
    }
}

/// 校验单个恶意 Homebrew 标识符在全部五个包管理入口均被安全拦截。
async fn assert_single_malicious_brew_token(engine: &OhMyMacEngine, idx: usize, token: &str) {
    let upgrade_res = engine
        .run_brew_upgrade(
            format!("op-upg-{idx}"),
            vec![token.to_string()],
            idx.is_multiple_of(2),
            |_| {},
        )
        .await;
    assert_brew_rejected(engine, upgrade_res, &format!("upgrade({token:?})"));

    let adopt_res = engine
        .run_brew_adopt_cask_with_askpass(
            BrewAdoptCaskRequest {
                operation_id: format!("op-adopt-{idx}"),
                token: token.to_string(),
                appdir: None,
                force_overwrite: false,
            },
            |_| {},
            None,
        )
        .await;
    assert_brew_rejected(engine, adopt_res, &format!("adopt({token:?})"));

    let install_res = engine
        .run_brew_install_with_askpass(
            BrewInstallRequest {
                operation_id: format!("op-inst-{idx}"),
                token: token.to_string(),
                is_cask: idx % 2 == 1,
                appdir: None,
            },
            |_| {},
            None,
        )
        .await;
    assert_brew_rejected(engine, install_res, &format!("install({token:?})"));

    let pin_res = engine
        .run_brew_pin(token, idx.is_multiple_of(2), true)
        .await;
    assert!(
        matches!(pin_res, Err(DomainError::InvalidArgument(_))),
        "pin must strictly reject {token:?}, got: {pin_res:?}"
    );

    let cleanup_res = engine
        .run_brew_cleanup_tokens(format!("op-clean-{idx}"), vec![token.to_string()], |_| {})
        .await;
    assert!(
        matches!(cleanup_res, Err(DomainError::InvalidArgument(_))),
        "cleanup_tokens must strictly reject {token:?}, got: {cleanup_res:?}"
    );
}

/// 验证 Homebrew Cask 纳管与安装接口拒绝位于受信任应用目录之外的目标路径。
#[tokio::test]
async fn brew_adopt_and_install_reject_untrusted_appdirs() {
    let engine = OhMyMacEngine::with_providers(vec![]);
    let bad_appdirs = [
        PathBuf::from("/tmp/untrusted-apps"),
        PathBuf::from("/System/Applications"),
        PathBuf::from("/Applications/../tmp"),
        PathBuf::from("relative/Applications"),
    ];
    for (idx, dir) in bad_appdirs.into_iter().enumerate() {
        let adopt_bad = engine
            .run_brew_adopt_cask_with_askpass(
                BrewAdoptCaskRequest {
                    operation_id: format!("op-bad-dir-a-{idx}"),
                    token: "valid-app".to_string(),
                    appdir: Some(dir.clone()),
                    force_overwrite: false,
                },
                |_| {},
                None,
            )
            .await;
        assert!(
            adopt_bad.is_err(),
            "adopt must reject appdir {}",
            dir.display()
        );

        let install_bad = engine
            .run_brew_install_with_askpass(
                BrewInstallRequest {
                    operation_id: format!("op-bad-dir-i-{idx}"),
                    token: "valid-app".to_string(),
                    is_cask: true,
                    appdir: Some(dir.clone()),
                },
                |_| {},
                None,
            )
            .await;
        assert!(
            install_bad.is_err(),
            "install must reject appdir {}",
            dir.display()
        );
    }
}

/// 验证后台启动项开关接口严格拦截非法标签、LoginItem 作用域与非法配置文件路径。
#[tokio::test]
async fn launch_item_toggle_rejects_malicious_parameters() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let valid_plist = tmp.path().join("com.example.valid.plist");
    let non_plist = tmp.path().join("com.example.evil.sh");
    let dir_plist = tmp.path().join("folder.plist");
    fs::write(&valid_plist, "<plist/>")?;
    fs::write(&non_plist, "#!/bin/sh\nid\n")?;
    fs::create_dir_all(&dir_plist)?;

    let engine = OhMyMacEngine::with_providers(vec![]);
    let overlong_label = "a".repeat(256);
    let mut bad_labels: Vec<&str> = MALICIOUS_LAUNCH_LABELS.to_vec();
    bad_labels.push(&overlong_label);

    for (idx, label) in bad_labels.into_iter().enumerate() {
        let req = LaunchItemToggleRequest {
            operation_id: format!("op-label-{idx}"),
            label: label.to_string(),
            plist_path: valid_plist.clone(),
            scope: LaunchItemScope::UserAgent,
            enabled: false,
        };
        let res = engine
            .set_launch_item_enabled_with_askpass(req, |_| {}, None)
            .await;
        assert!(
            matches!(res, Err(DomainError::InvalidArgument(_))),
            "label {label:?} must be rejected, got: {res:?}"
        );
    }

    let login_item_req = LaunchItemToggleRequest {
        operation_id: "op-login-item".to_string(),
        label: "com.example.login".to_string(),
        plist_path: valid_plist.clone(),
        scope: LaunchItemScope::LoginItem,
        enabled: false,
    };
    let login_res = engine
        .set_launch_item_enabled_with_askpass(login_item_req, |_| {}, None)
        .await;
    assert!(matches!(login_res, Err(DomainError::InvalidArgument(_))));

    let bad_paths = [
        non_plist,
        dir_plist,
        tmp.path().join("does_not_exist.plist"),
    ];
    for (idx, bad_path) in bad_paths.into_iter().enumerate() {
        let req = LaunchItemToggleRequest {
            operation_id: format!("op-plist-{idx}"),
            label: "com.example.valid".to_string(),
            plist_path: bad_path.clone(),
            scope: LaunchItemScope::UserAgent,
            enabled: false,
        };
        let res = engine
            .set_launch_item_enabled_with_askpass(req, |_| {}, None)
            .await;
        assert!(
            matches!(res, Err(DomainError::InvalidArgument(_))),
            "plist path {} must be rejected, got: {res:?}",
            bad_path.display()
        );
    }

    let daemon_out_of_scope = LaunchItemToggleRequest {
        operation_id: "op-daemon-out-of-scope".to_string(),
        label: "com.example.daemon".to_string(),
        plist_path: valid_plist,
        scope: LaunchItemScope::GlobalDaemon,
        enabled: false,
    };
    let daemon_res = engine
        .set_launch_item_enabled_with_askpass(daemon_out_of_scope, |_| {}, None)
        .await;
    assert!(matches!(daemon_res, Err(DomainError::ProtectedPath { .. })));
    Ok(())
}

/// 验证系统隐私权限重置与偏好缓存清理严格拦截非法服务名与恶意应用包标识符。
#[tokio::test]
async fn tcc_and_defaults_reject_malicious_services_and_bundle_ids() {
    let engine = OhMyMacEngine::with_providers(vec![]);

    for service in INVALID_TCC_SERVICES {
        let res = engine
            .reset_app_tcc_permission(service, "com.example.safe")
            .await;
        assert!(
            matches!(res, Err(DomainError::InvalidArgument(_))),
            "TCC service {service:?} must be rejected, got: {res:?}"
        );
    }

    let overlong_bundle = format!("com.{}", "a".repeat(255));
    let mut bad_bundles: Vec<&str> = INVALID_BUNDLE_IDS.to_vec();
    bad_bundles.push(&overlong_bundle);

    for bundle_id in bad_bundles {
        let tcc_res = engine.reset_app_tcc_permission("Camera", bundle_id).await;
        assert!(
            matches!(tcc_res, Err(DomainError::InvalidArgument(_))),
            "TCC bundle_id {bundle_id:?} must be rejected, got: {tcc_res:?}"
        );

        let defaults_res = engine.clear_app_defaults_cache(bundle_id).await;
        assert!(
            matches!(defaults_res, Err(DomainError::InvalidArgument(_))),
            "defaults bundle_id {bundle_id:?} must be rejected, got: {defaults_res:?}"
        );
    }

    for apple_bundle in ["com.apple.Safari", "com.apple.finder", "COM.APPLE.TERMINAL"] {
        let protected_res = engine
            .reset_app_tcc_permission("Camera", apple_bundle)
            .await;
        assert!(
            matches!(protected_res, Err(DomainError::ProtectedPath { .. })),
            "Apple bundle_id {apple_bundle:?} must be protected, got: {protected_res:?}"
        );
    }
}

/// 验证引擎路径删除安全校验严格阻断系统目录、敏感凭据与符号链接绕过并放行合法目标。
#[test]
fn validate_removable_path_enforces_security_boundaries() -> TestResult {
    let engine = OhMyMacEngine::with_providers(vec![]);

    for blocked in BLOCKED_SAFETY_PATHS {
        assert!(
            engine.validate_removable_path(Path::new(blocked)).is_err(),
            "path {blocked:?} must be blocked"
        );
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        for sensitive in [
            home_dir.clone(),
            home_dir.join(".ssh"),
            home_dir.join(".ssh/id_ed25519"),
            home_dir.join(".gnupg/secring.gpg"),
            home_dir.join("Library/Keychains/login.keychain-db"),
            home_dir.join("Documents"),
            home_dir.join("Downloads"),
        ] {
            assert!(
                engine.validate_removable_path(&sensitive).is_err(),
                "sensitive user path {} must be blocked",
                sensitive.display()
            );
        }
        assert!(
            engine
                .validate_removable_path(&home_dir.join("Downloads/old-installer.dmg"))
                .is_ok()
        );
    }

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let safe_file = root.join("removable_cache.bin");
    fs::write(&safe_file, b"ok")?;
    let link_hosts = root.join("escape_hosts");
    symlink(Path::new("/etc/hosts"), &link_hosts)?;

    assert!(engine.validate_removable_path(&safe_file).is_ok());
    assert!(
        engine
            .validate_removable_path(Path::new("/Applications/Example.app"))
            .is_ok()
    );
    assert!(engine.validate_removable_path(&link_hosts).is_err());
    Ok(())
}

/// 验证系统安装包执行器严格拦截非安装包文件、目录与含路径穿越的非法路径。
#[tokio::test]
async fn pkg_installer_rejects_malicious_and_invalid_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let non_pkg_sh = tmp.path().join("evil.sh");
    let non_pkg_dmg = tmp.path().join("installer.dmg");
    let fake_pkg_dir = tmp.path().join("folder.pkg");
    fs::write(&non_pkg_sh, "#!/bin/sh\nid\n")?;
    fs::write(&non_pkg_dmg, b"dmg")?;
    fs::create_dir_all(&fake_pkg_dir)?;

    let engine = OhMyMacEngine::with_providers(vec![]);
    let invalid_pkg_paths = [
        non_pkg_sh,
        non_pkg_dmg,
        fake_pkg_dir,
        tmp.path().join("missing.pkg"),
        tmp.path().join("nested/../../escape.pkg"),
        PathBuf::from("/tmp/../etc/hosts"),
        PathBuf::from(""),
    ];

    for (idx, path) in invalid_pkg_paths.into_iter().enumerate() {
        let res = engine
            .run_pkg_installer_with_askpass(format!("op-pkg-{idx}"), path.clone(), |_| {}, None)
            .await;
        assert!(
            matches!(res, Err(DomainError::InvalidArgument(_))),
            "pkg path {} must be rejected, got: {res:?}",
            path.display()
        );
    }

    assert!(matches!(
        engine.validate_removable_path(Path::new("/Applications/../tmp/escape.pkg")),
        Err(DomainError::ProtectedPath { .. })
    ));
    Ok(())
}

/// 验证引擎代码签名安全采集抵御含 Shell 元字符的恶意应用名并准确识别被篡改的签名破坏包。
#[tokio::test]
async fn software_security_enrichment_blocks_shell_injection_and_detects_tampering() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let canary = root.join("engine_sig_canary.txt");

    let crafted_name = format!(
        "Evil$(touch {});`touch {}`.app",
        canary.display(),
        canary.display()
    );
    let crafted_app = root.join(&crafted_name);
    fs::create_dir_all(crafted_app.join("Contents/MacOS"))?;
    fs::write(
        crafted_app.join("Contents/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>Evil</string>\
         <key>CFBundleIdentifier</key><string>com.example.evil</string>\
         <key>CFBundlePackageType</key><string>APPL</string>\
         </dict></plist>",
    )?;
    let evil_bin = crafted_app.join("Contents/MacOS/Evil");
    fs::write(&evil_bin, "#!/bin/sh\nexit 0\n")?;
    let mut evil_perms = fs::metadata(&evil_bin)?.permissions();
    evil_perms.set_mode(0o755);
    fs::set_permissions(&evil_bin, evil_perms)?;

    let tampered_app = root.join("TamperedGuard.app");
    fs::create_dir_all(tampered_app.join("Contents/MacOS"))?;
    fs::create_dir_all(tampered_app.join("Contents/Resources"))?;
    fs::write(
        tampered_app.join("Contents/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>TamperedGuard</string>\
         <key>CFBundleIdentifier</key><string>com.example.tampered</string>\
         <key>CFBundlePackageType</key><string>APPL</string>\
         </dict></plist>",
    )?;
    let bin = tampered_app.join("Contents/MacOS/TamperedGuard");
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    let mut perms = fs::metadata(&bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms)?;
    fs::write(
        tampered_app.join("Contents/Resources/payload.txt"),
        b"clean",
    )?;

    #[cfg(target_os = "macos")]
    {
        let signed = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--"])
            .arg(&tampered_app)
            .output()?;
        assert!(signed.status.success());
        fs::write(
            tampered_app.join("Contents/Resources/payload.txt"),
            b"tampered-after-sign",
        )?;
    }

    let engine =
        OhMyMacEngine::with_providers(vec![Arc::new(AppBundleProvider::with_roots(vec![root]))]);
    let _ = engine.scan_all(|_| {}).await?;
    let enriched = engine
        .enrich_software_security_metadata(None, Some("op-sec-tamper".to_string()))
        .await?;

    assert!(!canary.exists(), "shell metacharacters must never execute");

    #[cfg(target_os = "macos")]
    {
        let tampered = enriched
            .iter()
            .find(|item| item.bundle_id.as_deref() == Some("com.example.tampered"))
            .ok_or("expected tampered app in enriched results")?;
        assert_eq!(tampered.code_sign_status, CodeSignStatus::BrokenSignature);
        assert_eq!(
            tampered.notarization_status,
            NotarizationStatus::NotNotarized
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            enriched,
            CodeSignStatus::Unknown,
            NotarizationStatus::Unknown,
        );
    }
    Ok(())
}
