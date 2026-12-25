//! 验证 FFI 核心引擎句柄的浏览器管家总览查询、Native Messaging 宿主清单注册卸载与安全校验契约。

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use omm_ffi::{
    FfiBrowserCareActionKind, FfiBrowserCareActionRequest, FfiBrowserCareRegisterRequest,
    FfiChromiumBrowserKind, OhMyMacCoreHandle,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

const VALID_EXTENSION_ID: &str = "abcdefghijklmnopabcdefghijklmnop"; // 合法 32 位小写 a..=p 扩展 ID 样本

/// 验证 FFI 句柄能在隔离临时目录中完成宿主清单注册、总览查询、离线动作回执与卸载全链路。
#[tokio::test]
async fn handle_browser_care_register_overview_action_and_unregister_round_trip() -> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = tmp.path().join("bridge");
    let app_support_dir = tmp.path().join("app-support");
    let dummy_bin = tmp.path().join("omm-host");
    fs::write(&dummy_bin, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&dummy_bin, fs::Permissions::from_mode(0o755))?;

    let handle = OhMyMacCoreHandle::new_in_memory_with_browser_care_dirs(
        bridge_dir.to_string_lossy().into_owned(),
        app_support_dir.to_string_lossy().into_owned(),
    )?;

    let initial = handle.browser_care_overview();
    assert_eq!(initial.connected_browser_count, 0);
    assert_eq!(initial.host_installations.len(), 4);
    assert!(
        initial
            .host_installations
            .iter()
            .all(|item| !item.installed)
    );

    let bad_register = handle.register_browser_care_host(FfiBrowserCareRegisterRequest {
        extension_id: "*".to_string(),
        browsers: vec![FfiChromiumBrowserKind::Chrome],
        host_executable_path: Some(dummy_bin.to_string_lossy().into_owned()),
    });
    assert!(bad_register.is_err());

    let installed = handle.register_browser_care_host(FfiBrowserCareRegisterRequest {
        extension_id: VALID_EXTENSION_ID.to_string(),
        browsers: vec![FfiChromiumBrowserKind::Chrome, FfiChromiumBrowserKind::Arc],
        host_executable_path: Some(dummy_bin.to_string_lossy().into_owned()),
    })?;
    assert_eq!(installed.len(), 4);
    assert!(
        installed
            .iter()
            .find(|e| e.browser == FfiChromiumBrowserKind::Chrome)
            .is_some_and(|e| e.installed && e.allowed_extension_ids == vec![VALID_EXTENSION_ID])
    );
    assert!(
        installed
            .iter()
            .find(|e| e.browser == FfiChromiumBrowserKind::Arc)
            .is_some_and(|e| e.installed)
    );
    assert!(
        installed
            .iter()
            .find(|e| e.browser == FfiChromiumBrowserKind::Edge)
            .is_some_and(|e| !e.installed)
    );

    let action_res = handle
        .execute_browser_care_action(FfiBrowserCareActionRequest {
            action: FfiBrowserCareActionKind::CloseDuplicates,
            browser: Some(FfiChromiumBrowserKind::Chrome),
            min_idle_minutes: 30,
            domain: None,
        })
        .await?;
    assert!(!action_res.succeeded);
    assert!(action_res.error.is_some());

    let after_unregister = handle.unregister_browser_care_host(vec![
        FfiChromiumBrowserKind::Chrome,
        FfiChromiumBrowserKind::Arc,
    ])?;
    assert!(after_unregister.iter().all(|e| !e.installed));
    Ok(())
}
