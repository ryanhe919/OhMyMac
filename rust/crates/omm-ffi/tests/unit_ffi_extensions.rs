//! 验证 FFI 核心引擎句柄的扩展清单扫描、Apple 内置扩展保护拦截、注入防护及移除护栏契约。

use omm_ffi::{
    FfiError, FfiExtensionCategory, FfiExtensionItem, FfiExtensionScope, OhMyMacCoreHandle,
};

/// 构造用于 FFI 校验测试的扩展记录样本。
fn sample_ffi_extension(
    category: FfiExtensionCategory,
    scope: FfiExtensionScope,
    path: &str,
    identifier: Option<&str>,
    can_remove: bool,
    is_protected: bool,
) -> FfiExtensionItem {
    FfiExtensionItem {
        id: format!("test:{path}"),
        name: "FFI Test Extension".to_string(),
        identifier: identifier.map(ToOwned::to_owned),
        category,
        scope,
        path: path.to_string(),
        host_app_name: None,
        host_bundle_id: None,
        browser_name: None,
        version: Some("1.0.0".to_string()),
        size_bytes: 1024,
        is_enabled: true,
        can_toggle: false,
        can_remove,
        is_protected,
        protection_reason: None,
        extension_point: None,
    }
}

/// 验证 FFI 句柄能正常扫描本机扩展清单并阻断 Apple 内置启停、命令注入与非法移除请求。
#[tokio::test]
async fn handle_extensions_scan_toggle_and_safety_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let inventory = handle.scan_extensions().await?;
    assert!(inventory.scanned_at_epoch_secs > 0);
    assert!(inventory.enabled_count as usize <= inventory.items.len());
    assert!(inventory.removable_count as usize <= inventory.items.len());

    assert!(matches!(
        handle
            .toggle_extension(
                "pluginkit:apple".to_string(),
                "com.apple.share.Messages.window".to_string(),
                false,
            )
            .await,
        Err(FfiError::ProtectedPath { .. })
    ));

    assert!(matches!(
        handle
            .toggle_extension(
                "pluginkit:inject".to_string(),
                "com.demo.ext; whoami".to_string(),
                true,
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));

    let protected_apple = sample_ffi_extension(
        FfiExtensionCategory::SpotlightImporter,
        FfiExtensionScope::AppleBuiltIn,
        "/System/Library/Spotlight/Font.mdimporter",
        Some("com.apple.MDImporter.Font"),
        false,
        true,
    );
    assert!(matches!(
        handle.validate_removable_extension(protected_apple),
        Err(FfiError::ProtectedPath { .. })
    ));

    let forged_traversal = sample_ffi_extension(
        FfiExtensionCategory::QuickLookPlugin,
        FfiExtensionScope::User,
        "/Users/demo/Library/QuickLook/../../Documents/secret",
        Some("com.demo.evil"),
        true,
        false,
    );
    assert!(matches!(
        handle.validate_removable_extension(forged_traversal),
        Err(FfiError::ProtectedPath { .. })
    ));
    Ok(())
}
