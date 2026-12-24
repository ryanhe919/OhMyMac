//! 引擎后台启动项控制安全对抗测试：验证符号链接、目录穿越与域外路径加载防护。

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use omm_domain::{DomainError, LaunchItemScope};
use omm_engine::{LaunchItemToggleRequest, OhMyMacEngine};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证后台启动项切换严格拦截符号链接 plist、.. 目录穿越与域外任意 plist 路径。
#[tokio::test]
async fn launch_item_toggle_rejects_symlinks_traversal_and_out_of_scope_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let valid_plist = root.join("com.example.valid.plist");
    fs::write(
        &valid_plist,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>Label</key><string>com.example.valid</string>\
</dict></plist>",
    )?;

    let engine = OhMyMacEngine::with_providers(vec![]);
    let traversal_req = LaunchItemToggleRequest {
        operation_id: "op-traversal".to_string(),
        label: "com.example.valid".to_string(),
        plist_path: PathBuf::from("/Library/LaunchDaemons/../tmp/evil.plist"),
        scope: LaunchItemScope::GlobalDaemon,
        enabled: true,
    };
    assert!(matches!(
        engine
            .set_launch_item_enabled_with_askpass(traversal_req, |_| {}, None)
            .await,
        Err(DomainError::ProtectedPath { .. })
    ));

    let out_of_scope_daemon = LaunchItemToggleRequest {
        operation_id: "op-out-of-scope-daemon".to_string(),
        label: "com.example.valid".to_string(),
        plist_path: valid_plist.clone(),
        scope: LaunchItemScope::GlobalDaemon,
        enabled: true,
    };
    assert!(matches!(
        engine
            .set_launch_item_enabled_with_askpass(out_of_scope_daemon, |_| {}, None)
            .await,
        Err(DomainError::ProtectedPath { .. })
    ));

    let out_of_scope_user = LaunchItemToggleRequest {
        operation_id: "op-out-of-scope-user".to_string(),
        label: "com.example.valid".to_string(),
        plist_path: valid_plist.clone(),
        scope: LaunchItemScope::UserAgent,
        enabled: false,
    };
    assert!(matches!(
        engine
            .set_launch_item_enabled_with_askpass(out_of_scope_user, |_| {}, None)
            .await,
        Err(DomainError::ProtectedPath { .. })
    ));

    #[cfg(unix)]
    {
        let symlink_plist = root.join("com.example.link.plist");
        std::os::unix::fs::symlink(&valid_plist, &symlink_plist)?;
        let symlink_req = LaunchItemToggleRequest {
            operation_id: "op-symlink".to_string(),
            label: "com.example.link".to_string(),
            plist_path: symlink_plist,
            scope: LaunchItemScope::UserAgent,
            enabled: false,
        };
        assert!(matches!(
            engine
                .set_launch_item_enabled_with_askpass(symlink_req, |_| {}, None)
                .await,
            Err(DomainError::ProtectedPath { .. })
        ));
    }
    Ok(())
}
