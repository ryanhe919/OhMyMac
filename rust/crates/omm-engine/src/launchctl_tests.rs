//! 验证后台启动项作用域目录绑定、缺失标签阻断、符号链接与系统保护规则单元测试。

use std::fs;
use std::path::Path;

use omm_domain::{DomainError, LaunchItemScope};

use super::{LaunchItemToggleRequest, validate_launch_toggle_request_in_dir};

/// 写入测试用启动项属性列表文件（允许省略 Label 键以测试故障关闭）。
fn write_plist(path: &Path, label: Option<&str>, program: Option<&str>) -> std::io::Result<()> {
    let label_xml = label
        .map(|l| format!("<key>Label</key><string>{l}</string>"))
        .unwrap_or_default();
    let prog_xml = program
        .map(|p| format!("<key>Program</key><string>{p}</string>"))
        .unwrap_or_default();
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
{label_xml}{prog_xml}</dict></plist>"
    );
    fs::write(path, xml)
}

/// 验证作用域目录绑定严格拒绝符号链接、.. 穿越、域外路径、缺失/不匹配标签及系统二进制程序。
#[test]
fn launch_toggle_validator_blocks_symlinks_traversal_scope_escape_and_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let scope_dir = root.join("LaunchAgents");
    let outside_dir = root.join("Outside");
    fs::create_dir_all(&scope_dir)?;
    fs::create_dir_all(&outside_dir)?;

    let valid_plist = scope_dir.join("com.example.valid.plist");
    let missing_label_plist = scope_dir.join("com.example.nolabel.plist");
    let outside_plist = outside_dir.join("com.example.evil.plist");
    let sys_plist = scope_dir.join("com.example.sysprog.plist");
    write_plist(
        &valid_plist,
        Some("com.example.valid"),
        Some("/Applications/Example.app/Contents/MacOS/Example"),
    )?;
    write_plist(
        &missing_label_plist,
        None,
        Some("/Applications/Example.app/Contents/MacOS/Example"),
    )?;
    write_plist(&outside_plist, Some("com.example.evil"), None)?;
    write_plist(
        &sys_plist,
        Some("com.example.sysprog"),
        Some("/sbin/launchd"),
    )?;

    let ok_req = LaunchItemToggleRequest {
        operation_id: "op-ok".to_string(),
        label: "com.example.valid".to_string(),
        plist_path: valid_plist.clone(),
        scope: LaunchItemScope::UserAgent,
        enabled: false,
    };
    assert_eq!(
        validate_launch_toggle_request_in_dir(&ok_req, &scope_dir)?,
        valid_plist
    );

    let mismatch = LaunchItemToggleRequest {
        label: "com.example.other".to_string(),
        ..ok_req.clone()
    };
    assert!(matches!(
        validate_launch_toggle_request_in_dir(&mismatch, &scope_dir),
        Err(DomainError::InvalidArgument(_))
    ));

    let missing_label = LaunchItemToggleRequest {
        label: "com.example.nolabel".to_string(),
        plist_path: missing_label_plist,
        ..ok_req.clone()
    };
    assert!(matches!(
        validate_launch_toggle_request_in_dir(&missing_label, &scope_dir),
        Err(DomainError::InvalidArgument(_))
    ));

    let mut blocked = vec![
        LaunchItemToggleRequest {
            label: "com.example.evil".to_string(),
            plist_path: outside_plist.clone(),
            scope: LaunchItemScope::GlobalDaemon,
            ..ok_req.clone()
        },
        LaunchItemToggleRequest {
            label: "com.example.sysprog".to_string(),
            plist_path: sys_plist,
            ..ok_req.clone()
        },
        LaunchItemToggleRequest {
            plist_path: scope_dir.join("../Outside/com.example.evil.plist"),
            ..ok_req.clone()
        },
    ];
    #[cfg(unix)]
    {
        let link_in_scope = scope_dir.join("com.example.symlink.plist");
        std::os::unix::fs::symlink(&outside_plist, &link_in_scope)?;
        blocked.push(LaunchItemToggleRequest {
            label: "com.example.evil".to_string(),
            plist_path: link_in_scope,
            ..ok_req
        });
    }
    for req in blocked {
        assert!(matches!(
            validate_launch_toggle_request_in_dir(&req, &scope_dir),
            Err(DomainError::ProtectedPath { .. })
        ));
    }
    Ok(())
}
