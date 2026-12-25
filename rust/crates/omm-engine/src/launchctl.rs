//! 后台启动项控制、应用隐私权限重置与偏好设置缓存清理。

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::Duration;

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, LaunchItemScope, NewActivityEvent,
    OperationLogEvent,
};
use tokio::process::Command;

use crate::OhMyMacEngine;
use crate::askpass::{AskpassBridge, SudoAskpassCallback};
use crate::cancellation::CancellationSignal;
use crate::process_exec::{LogCallback, emit_finished_log, emit_status_log};

const LAUNCHCTL_TIMEOUT_SECS: u64 = 30; // 后台服务控制命令超时秒数
const TCCUTIL_TIMEOUT_SECS: u64 = 15; // 隐私权限重置命令超时秒数
const DEFAULTS_TIMEOUT_SECS: u64 = 10; // 偏好设置缓存清理命令超时秒数
const MAX_IDENTIFIER_LEN: usize = 255; // 服务标签与包标识符允许的最大长度
const ALLOWED_TCC_SERVICES: &[&str] = &[
    "Accessibility",
    "AddressBook",
    "AppleEvents",
    "Calendar",
    "Camera",
    "ListenEvent",
    "Location",
    "MediaLibrary",
    "Microphone",
    "Photos",
    "PostEvent",
    "Reminders",
    "ScreenCapture",
    "SystemPolicyDesktopFolder",
    "SystemPolicyDocumentsFolder",
    "SystemPolicyDownloadsFolder",
    "SystemPolicyNetworkVolumes",
    "SystemPolicyRemovableVolumes",
]; // 允许重置的隐私权限服务白名单

/// 后台启动项启用状态切换请求参数。
#[derive(Debug, Clone)]
pub struct LaunchItemToggleRequest {
    pub operation_id: String,
    pub label: String,
    pub plist_path: PathBuf,
    pub scope: LaunchItemScope,
    pub enabled: bool,
}

impl OhMyMacEngine {
    /// 启用或禁用指定的系统或用户级后台启动项。
    pub async fn set_launch_item_enabled_with_askpass<F>(
        &self,
        request: LaunchItemToggleRequest,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let canonical_plist = validate_launch_toggle_request(&request)?;

        let needs_sudo = matches!(
            request.scope,
            LaunchItemScope::GlobalAgent | LaunchItemScope::GlobalDaemon
        );
        let domain = resolve_launch_domain(request.scope);
        let plist_str = canonical_plist.to_string_lossy().to_string();
        let steps = build_launchctl_steps(&domain, &request.label, &plist_str, request.enabled);

        let on_log: LogCallback = Arc::new(on_log);
        let askpass_bridge =
            start_launchctl_askpass(needs_sudo, &request.operation_id, &on_log, askpass)?;

        let mut primary_ok = true;
        for (idx, step_args) in steps.iter().enumerate() {
            let display_cmd = format_launchctl_display_cmd(needs_sudo, step_args);
            emit_status_log(
                &on_log,
                &request.operation_id,
                display_cmd,
                Some(if idx == 0 { 0.4 } else { 0.8 }),
            );

            let out =
                execute_launchctl_step(step_args, needs_sudo, askpass_bridge.as_ref()).await?;
            emit_launchctl_stderr(&on_log, &request.operation_id, &out);

            if idx == 0 && !out.status.success() {
                primary_ok = false;
                break;
            }
        }

        drop(askpass_bridge);
        let final_line =
            format_launchctl_final_message(&request.label, request.enabled, primary_ok);
        self.record_launch_toggle_activity(&request, primary_ok, &final_line);
        emit_finished_log(&on_log, request.operation_id, final_line, primary_ok);
        Ok(primary_ok)
    }

    /// 将后台启动项启停操作结果持久化记录至性能治理活动历史。
    fn record_launch_toggle_activity(
        &self,
        request: &LaunchItemToggleRequest,
        succeeded: bool,
        detail: &str,
    ) {
        let verb = if request.enabled { "启用" } else { "禁用" };
        let event = NewActivityEvent {
            module: ActivityModule::Performance,
            action: "toggle_launch_item".to_string(),
            title: format!("{verb}后台启动项 {}", request.label),
            detail: Some(detail.to_string()),
            reclaimed_bytes: 0,
            item_count: 1,
            status: if succeeded {
                ActivityStatus::Succeeded
            } else {
                ActivityStatus::Failed
            },
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist launch item toggle activity");
        }
    }

    /// 重置指定应用的某项系统隐私授权状态。
    pub async fn reset_app_tcc_permission(
        &self,
        service: &str,
        bundle_id: &str,
    ) -> Result<(), DomainError> {
        if !ALLOWED_TCC_SERVICES.contains(&service) {
            return Err(DomainError::InvalidArgument(format!(
                "不支持重置该 TCC 权限项: {service}"
            )));
        }
        if !is_valid_bundle_id(bundle_id) {
            return Err(DomainError::InvalidArgument(format!(
                "无效的 Bundle ID: {bundle_id}"
            )));
        }
        if bundle_id
            .trim()
            .to_ascii_lowercase()
            .starts_with("com.apple.")
        {
            return Err(DomainError::ProtectedPath {
                path: PathBuf::from(bundle_id),
                reason: "Apple 系统内置进程禁止经由 tccutil 撤销".to_string(),
            });
        }

        let mut cmd = Command::new("/usr/bin/tccutil");
        cmd.args(["reset", service, bundle_id]).kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(TCCUTIL_TIMEOUT_SECS), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "tccutil".to_string(),
                message: "tccutil 执行超时".to_string(),
            })?
            .map_err(|e| DomainError::ProviderFailure {
                provider: "tccutil".to_string(),
                message: format!("无法运行 tccutil: {e}"),
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(DomainError::ProviderFailure {
                provider: "tccutil".to_string(),
                message: format!("tccutil reset 失败: {}", stderr.trim()),
            });
        }
        Ok(())
    }

    /// 清除指定应用缓存在系统中的偏好设置数据。
    pub async fn clear_app_defaults_cache(&self, bundle_id: &str) -> Result<(), DomainError> {
        if !is_valid_bundle_id(bundle_id) {
            return Err(DomainError::InvalidArgument(format!(
                "无效的 Bundle ID: {bundle_id}"
            )));
        }
        if bundle_id
            .trim()
            .to_ascii_lowercase()
            .starts_with("com.apple.")
        {
            return Err(DomainError::ProtectedPath {
                path: PathBuf::from(bundle_id),
                reason: "Apple 系统内置进程禁止经由 tccutil 撤销".to_string(),
            });
        }
        let mut cmd = Command::new("/usr/bin/defaults");
        cmd.args(["delete", bundle_id]).kill_on_drop(true);
        let _ =
            tokio::time::timeout(Duration::from_secs(DEFAULTS_TIMEOUT_SECS), cmd.output()).await;
        Ok(())
    }
}

/// 校验后台启动项切换请求的标签、作用域规范目录边界、符号链接、内容标签与系统保护护栏。
fn validate_launch_toggle_request(
    request: &LaunchItemToggleRequest,
) -> Result<PathBuf, DomainError> {
    let expected_dir = resolve_expected_scope_dir(request.scope)?;
    validate_launch_toggle_request_in_dir(request, &expected_dir)
}

/// 根据启动项作用域解析唯一允许加载属性列表文件的系统或用户规范目录。
fn resolve_expected_scope_dir(scope: LaunchItemScope) -> Result<PathBuf, DomainError> {
    match scope {
        LaunchItemScope::LoginItem => Err(DomainError::InvalidArgument(
            "应用内嵌 LoginItem 请在「系统设置 › 通用 › 登录项与扩展」中管理".to_string(),
        )),
        LaunchItemScope::UserAgent => {
            let home = std::env::var_os("HOME").ok_or_else(|| {
                DomainError::InvalidArgument("无法解析当前用户主目录 HOME".to_string())
            })?;
            Ok(PathBuf::from(home).join("Library/LaunchAgents"))
        }
        LaunchItemScope::GlobalAgent => Ok(PathBuf::from("/Library/LaunchAgents")),
        LaunchItemScope::GlobalDaemon => Ok(PathBuf::from("/Library/LaunchDaemons")),
    }
}

/// 在指定允许作用域目录下执行严密的启动项路径、符号链接、plist 标签与系统护栏校验。
pub(crate) fn validate_launch_toggle_request_in_dir(
    request: &LaunchItemToggleRequest,
    expected_dir: &Path,
) -> Result<PathBuf, DomainError> {
    if !is_valid_launch_label(&request.label) {
        return Err(DomainError::InvalidArgument(format!(
            "无效的 LaunchAgent Label: {}",
            request.label
        )));
    }
    if request.scope == LaunchItemScope::LoginItem {
        return Err(DomainError::InvalidArgument(
            "应用内嵌 LoginItem 请在「系统设置 › 通用 › 登录项与扩展」中管理".to_string(),
        ));
    }
    validate_plist_path_syntax(&request.plist_path)?;

    let sym_meta = fs::symlink_metadata(&request.plist_path).map_err(|_| {
        DomainError::InvalidArgument(format!(
            "无效的 plist 文件路径: {}",
            request.plist_path.display()
        ))
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: request.plist_path.clone(),
            reason: "禁止通过符号链接加载或修改后台启动项 plist".to_string(),
        });
    }
    if !sym_meta.file_type().is_file() {
        return Err(DomainError::InvalidArgument(format!(
            "无效的 plist 文件路径: {}",
            request.plist_path.display()
        )));
    }

    let canon_dir = fs::canonicalize(expected_dir).map_err(|_| DomainError::ProtectedPath {
        path: request.plist_path.clone(),
        reason: format!(
            "作用域对应的标准启动项目录不存在或不可访问: {}",
            expected_dir.display()
        ),
    })?;
    let canon_plist = fs::canonicalize(&request.plist_path).map_err(|_| {
        DomainError::InvalidArgument(format!(
            "无法规范化 plist 路径: {}",
            request.plist_path.display()
        ))
    })?;
    if canon_plist.parent() != Some(canon_dir.as_path()) {
        return Err(DomainError::ProtectedPath {
            path: request.plist_path.clone(),
            reason: format!(
                "plist 文件必须直接位于对应作用域目录 {} 内",
                canon_dir.display()
            ),
        });
    }

    let meta = omm_maintenance::inspect_launch_plist_metadata(&canon_plist)?;
    if let Some(ref plist_label) = meta.label
        && plist_label != &request.label
    {
        return Err(DomainError::InvalidArgument(format!(
            "plist 内部 Label ({plist_label}) 与请求 Label ({}) 不一致",
            request.label
        )));
    }

    let canon_str = canon_plist.to_string_lossy();
    if omm_maintenance::is_apple_or_self_startup_item(
        &request.label,
        Some(&canon_str),
        meta.program_path.as_deref(),
        None,
    ) {
        return Err(DomainError::ProtectedPath {
            path: canon_plist,
            reason: format!(
                "Apple 系统、系统二进制或 OhMyMac 受保护启动项不可修改: {}",
                request.label
            ),
        });
    }
    Ok(canon_plist)
}

/// 校验候选 plist 路径为绝对路径、不含 . 或 .. 穿越段且扩展名为 .plist。
fn validate_plist_path_syntax(path: &Path) -> Result<(), DomainError> {
    let raw = path.to_string_lossy();
    if !path.is_absolute()
        || raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "plist 路径必须为绝对路径且禁止包含 . 或 .. 目录穿越".to_string(),
        });
    }
    if path.extension().and_then(|s| s.to_str()) != Some("plist") {
        return Err(DomainError::InvalidArgument(format!(
            "无效的 plist 文件路径: {}",
            path.display()
        )));
    }
    Ok(())
}

/// 根据后台服务作用域解析对应的系统服务域名称。
fn resolve_launch_domain(scope: LaunchItemScope) -> String {
    if scope == LaunchItemScope::GlobalDaemon {
        "system".to_string()
    } else {
        let uid = unsafe { libc::getuid() };
        format!("gui/{uid}")
    }
}

/// 生成启用或禁用后台服务所需的命令参数步骤列表。
fn build_launchctl_steps(
    domain: &str,
    label: &str,
    plist_str: &str,
    enabled: bool,
) -> Vec<Vec<String>> {
    let service_target = format!("{domain}/{label}");
    if enabled {
        vec![
            vec!["enable".into(), service_target],
            vec!["bootstrap".into(), domain.into(), plist_str.into()],
        ]
    } else {
        vec![
            vec!["disable".into(), service_target],
            vec!["bootout".into(), domain.into(), plist_str.into()],
        ]
    }
}

/// 按需为系统级后台服务操作启动管理员授权桥接器。
fn start_launchctl_askpass(
    needs_sudo: bool,
    operation_id: &str,
    on_log: &LogCallback,
    askpass: Option<SudoAskpassCallback>,
) -> Result<Option<AskpassBridge>, DomainError> {
    if !needs_sudo {
        return Ok(None);
    }
    let Some(handler) = askpass else {
        return Err(DomainError::ProviderFailure {
            provider: "launchctl".to_string(),
            message: "修改系统级后台服务需要管理员授权".to_string(),
        });
    };
    let cancel_signal = Arc::new(CancellationSignal::new());
    AskpassBridge::start(
        operation_id.to_string(),
        handler,
        Arc::clone(on_log),
        cancel_signal,
    )
    .map(Some)
}

/// 格式化用于日志展示的后台服务控制命令行。
fn format_launchctl_display_cmd(needs_sudo: bool, step_args: &[String]) -> String {
    if needs_sudo {
        format!("$ sudo -A /bin/launchctl {}", step_args.join(" "))
    } else {
        format!("$ /bin/launchctl {}", step_args.join(" "))
    }
}

/// 执行单步后台服务控制命令并返回进程输出。
async fn execute_launchctl_step(
    step_args: &[String],
    needs_sudo: bool,
    askpass_bridge: Option<&AskpassBridge>,
) -> Result<Output, DomainError> {
    let mut cmd = if needs_sudo {
        let mut c = Command::new("/usr/bin/sudo");
        c.arg("-A").arg("/bin/launchctl").args(step_args);
        if let Some(bridge) = askpass_bridge {
            c.env("SUDO_ASKPASS", bridge.script_path());
        }
        c
    } else {
        let mut c = Command::new("/bin/launchctl");
        c.args(step_args);
        c
    };
    cmd.kill_on_drop(true);

    tokio::time::timeout(Duration::from_secs(LAUNCHCTL_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| DomainError::ProviderFailure {
            provider: "launchctl".to_string(),
            message: "launchctl 执行超时".to_string(),
        })?
        .map_err(|e| DomainError::ProviderFailure {
            provider: "launchctl".to_string(),
            message: format!("无法启动 launchctl: {e}"),
        })
}

/// 将非空的后台服务控制错误输出转发到操作日志流。
fn emit_launchctl_stderr(on_log: &LogCallback, operation_id: &str, output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        return;
    }
    on_log(OperationLogEvent {
        operation_id: operation_id.to_string(),
        stream: "stderr".to_string(),
        line: stderr,
        progress: None,
        is_finished: false,
        succeeded: None,
    });
}

/// 根据执行结果生成后台服务切换的最终提示文案。
fn format_launchctl_final_message(label: &str, enabled: bool, primary_ok: bool) -> String {
    if !primary_ok {
        return format!("修改后台服务 {label} 状态失败");
    }
    if enabled {
        format!("已启用后台服务 {label}")
    } else {
        format!("已禁用并停止后台服务 {label}")
    }
}

/// 校验后台启动项服务标签格式是否安全有效。
fn is_valid_launch_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && label.len() <= MAX_IDENTIFIER_LEN
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

/// 校验应用包标识符格式是否安全有效。
fn is_valid_bundle_id(bundle_id: &str) -> bool {
    !bundle_id.is_empty()
        && bundle_id.len() <= MAX_IDENTIFIER_LEN
        && bundle_id.contains('.')
        && !bundle_id.starts_with(['.', '-'])
        && !bundle_id.ends_with('.')
        && !bundle_id.contains("..")
        && bundle_id.split('.').all(|seg| {
            let mut chars = seg.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 写入测试用启动项属性列表文件。
    fn write_plist(path: &Path, label: &str, program: Option<&str>) -> std::io::Result<()> {
        let prog_xml = program
            .map(|p| format!("<key>Program</key><string>{p}</string>"))
            .unwrap_or_default();
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>Label</key><string>{label}</string>{prog_xml}</dict></plist>"
        );
        fs::write(path, xml)
    }

    /// 验证作用域目录绑定严格拒绝符号链接、.. 穿越、域外路径、标签不匹配及系统二进制程序。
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
        let outside_plist = outside_dir.join("com.example.evil.plist");
        let sys_plist = scope_dir.join("com.example.sysprog.plist");
        write_plist(
            &valid_plist,
            "com.example.valid",
            Some("/Applications/Example.app/Contents/MacOS/Example"),
        )?;
        write_plist(&outside_plist, "com.example.evil", None)?;
        write_plist(&sys_plist, "com.example.sysprog", Some("/sbin/launchd"))?;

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

        let outside = LaunchItemToggleRequest {
            label: "com.example.evil".to_string(),
            plist_path: outside_plist.clone(),
            scope: LaunchItemScope::GlobalDaemon,
            ..ok_req.clone()
        };
        assert!(matches!(
            validate_launch_toggle_request_in_dir(&outside, &scope_dir),
            Err(DomainError::ProtectedPath { .. })
        ));

        let sysprog = LaunchItemToggleRequest {
            label: "com.example.sysprog".to_string(),
            plist_path: sys_plist,
            ..ok_req.clone()
        };
        assert!(matches!(
            validate_launch_toggle_request_in_dir(&sysprog, &scope_dir),
            Err(DomainError::ProtectedPath { .. })
        ));

        let traversal = LaunchItemToggleRequest {
            plist_path: scope_dir.join("../Outside/com.example.evil.plist"),
            ..ok_req.clone()
        };
        assert!(matches!(
            validate_launch_toggle_request_in_dir(&traversal, &scope_dir),
            Err(DomainError::ProtectedPath { .. })
        ));

        #[cfg(unix)]
        {
            let link_in_scope = scope_dir.join("com.example.symlink.plist");
            std::os::unix::fs::symlink(&outside_plist, &link_in_scope)?;
            let symlink_req = LaunchItemToggleRequest {
                label: "com.example.evil".to_string(),
                plist_path: link_in_scope,
                ..ok_req
            };
            assert!(matches!(
                validate_launch_toggle_request_in_dir(&symlink_req, &scope_dir),
                Err(DomainError::ProtectedPath { .. })
            ));
        }
        Ok(())
    }
}
