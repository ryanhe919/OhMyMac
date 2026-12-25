//! 验证 FFI 句柄的 Cookie 站点白名单持久化增删查、只读隐私扫描、空参数拒绝与预取消契约。

use std::error::Error;

use omm_ffi::{FfiError, OhMyMacCoreHandle};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证内存隔离 FFI 句柄的 Cookie 白名单规范化增删查与非法域名拦截。
#[test]
fn handle_cookie_whitelist_crud_and_validation() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    assert!(handle.list_cookie_whitelist()?.is_empty());

    let after_add = handle.add_cookie_whitelist_domain("  .GitHub.COM ".to_string())?;
    assert_eq!(after_add, vec!["github.com".to_string()]);

    let after_second = handle.add_cookie_whitelist_domain("google.com".to_string())?;
    assert_eq!(
        after_second,
        vec!["github.com".to_string(), "google.com".to_string()]
    );

    assert!(matches!(
        handle.add_cookie_whitelist_domain("*.evil.com".to_string()),
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle.add_cookie_whitelist_domain("bad;sql".to_string()),
        Err(FfiError::InvalidArgument { .. })
    ));

    let after_remove = handle.remove_cookie_whitelist_domain(".GITHUB.com".to_string())?;
    assert_eq!(after_remove, vec!["google.com".to_string()]);
    assert_eq!(
        handle.list_cookie_whitelist()?,
        vec!["google.com".to_string()]
    );
    Ok(())
}

/// 验证 FFI 句柄隐私扫描、空目标列表校验、无写入预演与预取消编号立即中断契约。
#[tokio::test]
async fn handle_privacy_scan_dry_run_and_precancel_roundtrip() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let _ = handle.add_cookie_whitelist_domain("apple.com".to_string())?;

    let empty_err = handle
        .clean_privacy_traces(Vec::new(), true, Some("ffi-privacy-empty".to_string()))
        .await;
    assert!(matches!(empty_err, Err(FfiError::InvalidArgument { .. })));

    let cancelled_op = "ffi-privacy-precancel".to_string();
    let _ = handle.cancel_operation(cancelled_op.clone());
    let scan_cancelled = handle.scan_privacy_traces(Some(cancelled_op)).await;
    assert!(scan_cancelled.is_err());

    let report = handle
        .scan_privacy_traces(Some("ffi-privacy-scan".to_string()))
        .await?;
    assert_eq!(report.cookie_whitelist, vec!["apple.com".to_string()]);

    let dry_run = handle
        .clean_privacy_traces(
            vec!["privacy:nonexistent:id".to_string()],
            true,
            Some("ffi-privacy-dry".to_string()),
        )
        .await?;
    assert!(dry_run.dry_run);
    assert_eq!(dry_run.failed_count, 1);
    Ok(())
}
