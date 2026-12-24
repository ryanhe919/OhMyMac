//! 验证 SQLite 持久化层的 SQL 注入免疫、恶意输入拦截与本地文件权限收敛安全边界。

use std::error::Error;

use omm_domain::{
    ActivityModule, ActivityStatus, IgnoreMatchKind, IgnoreScope, NewActivityEvent, NewIgnoreRule,
};
use omm_storage::SqliteStorage;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 SQL 注入载荷作为纯文本参数存储且不破坏数据库表结构。
#[test]
fn sql_injection_payloads_are_stored_literally_without_side_effects() -> TestResult {
    let store = SqliteStorage::open_in_memory()?;
    let payload = "'; DROP TABLE ignore_rules; DELETE FROM activity_events; --";

    let rule = store.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::ExactId,
        target: payload.to_string(),
        note: Some(payload.to_string()),
    })?;
    assert_eq!(rule.target, payload);
    assert_eq!(rule.note.as_deref(), Some(payload));

    let event = store.record_activity(NewActivityEvent {
        module: ActivityModule::Cleanup,
        action: payload.to_string(),
        title: payload.to_string(),
        detail: Some(payload.to_string()),
        reclaimed_bytes: 1024,
        item_count: 1,
        status: ActivityStatus::Succeeded,
    })?;
    assert_eq!(event.title, payload);

    assert_eq!(store.list_ignore_rules(None)?.len(), 1);
    assert_eq!(store.list_activities(10, None)?.len(), 1);
    assert!(store.is_ignored(IgnoreScope::Cleanup, payload)?);
    Ok(())
}

/// 验证非法根目录前缀、空目标、超长字符串及空字节输入被严格拒绝。
#[test]
fn rejects_root_prefix_empty_oversized_and_nul_byte_inputs() -> TestResult {
    let store = SqliteStorage::open_in_memory()?;
    let oversized = "a".repeat(5_000);

    let invalid_rules = [
        NewIgnoreRule {
            scope: IgnoreScope::Global,
            match_kind: IgnoreMatchKind::PathPrefix,
            target: "/".to_string(),
            note: None,
        },
        NewIgnoreRule {
            scope: IgnoreScope::Global,
            match_kind: IgnoreMatchKind::PathPrefix,
            target: "///".to_string(),
            note: None,
        },
        NewIgnoreRule {
            scope: IgnoreScope::Cleanup,
            match_kind: IgnoreMatchKind::ExactId,
            target: "   ".to_string(),
            note: None,
        },
        NewIgnoreRule {
            scope: IgnoreScope::Cleanup,
            match_kind: IgnoreMatchKind::ExactId,
            target: "bad\0token".to_string(),
            note: None,
        },
        NewIgnoreRule {
            scope: IgnoreScope::Cleanup,
            match_kind: IgnoreMatchKind::ExactId,
            target: oversized,
            note: None,
        },
        NewIgnoreRule {
            scope: IgnoreScope::Cleanup,
            match_kind: IgnoreMatchKind::ExactId,
            target: "valid-id".to_string(),
            note: Some("bad\0note".to_string()),
        },
    ];

    for rule in invalid_rules {
        assert!(store.add_ignore_rule(rule).is_err());
    }

    assert!(
        store
            .record_activity(NewActivityEvent {
                module: ActivityModule::System,
                action: String::new(),
                title: "valid".to_string(),
                detail: None,
                reclaimed_bytes: 0,
                item_count: 0,
                status: ActivityStatus::Succeeded,
            })
            .is_err()
    );
    assert!(
        store
            .record_activity(NewActivityEvent {
                module: ActivityModule::System,
                action: "act".to_string(),
                title: "bad\0title".to_string(),
                detail: None,
                reclaimed_bytes: 0,
                item_count: 0,
                status: ActivityStatus::Succeeded,
            })
            .is_err()
    );
    assert!(store.save_scan_snapshot("", "{}").is_err());
    assert!(store.save_scan_snapshot("bad\0key", "{}").is_err());
    Ok(())
}

/// 验证类 Unix 环境下数据库目录与主文件严格收敛为仅当前用户可访问的最小权限。
#[cfg(unix)]
#[test]
fn file_backed_database_enforces_restrictive_unix_permissions() -> TestResult {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let db_dir = tmp.path().join("restricted_dir");
    let db_path = db_dir.join("ohmymac.db");

    let store = SqliteStorage::open(&db_path)?;
    store.record_activity(NewActivityEvent {
        module: ActivityModule::Cleanup,
        action: "perm_probe".to_string(),
        title: "权限检查".to_string(),
        detail: None,
        reclaimed_bytes: 64,
        item_count: 1,
        status: ActivityStatus::Succeeded,
    })?;

    let dir_mode = fs::metadata(&db_dir)?.permissions().mode() & 0o777;
    let file_mode = fs::metadata(&db_path)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);
    Ok(())
}
