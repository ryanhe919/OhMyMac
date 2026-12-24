//! 提供面向软件盘点的客观静态代码签名校验、开发者团队标识提取与 Apple 公证状态探测能力。

use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Output;
#[cfg(target_os = "macos")]
use std::time::Duration;

use omm_domain::{CodeSignStatus, NotarizationStatus};

use crate::codesign::{ParsedCodesignInfo, parse_codesign_dvv_output};
#[cfg(target_os = "macos")]
use crate::process_runner::run_command_output_async;

#[cfg(target_os = "macos")]
const CODESIGN_BIN: &str = "/usr/bin/codesign"; // macOS 代码签名验证工具绝对路径
#[cfg(target_os = "macos")]
const SPCTL_BIN: &str = "/usr/sbin/spctl"; // macOS Gatekeeper 与公证评估工具绝对路径
#[cfg(target_os = "macos")]
const SIGNATURE_PROBE_TIMEOUT: Duration = Duration::from_secs(8); // 单次签名与公证外部校验子进程超时上限
const SYSTEM_APP_PREFIX: &str = "/System/"; // macOS 系统内置应用路径前缀

const BROKEN_SIGNATURE_MARKERS: &[&str] = &[
    // 指示已签名对象密封损坏、资源缺失或被篡改的诊断特征
    "sealed resource is missing or invalid",
    "a sealed resource",
    "code or signature modified",
    "code signature invalid",
    "invalid signature",
    "resource envelope is obsolete",
    "signature was modified",
    "file modified",
    "file added",
    "file missing",
    "truncated",
    "corrupt",
    "failed to satisfy its designated requirement",
];

const NOTARIZED_SPCTL_MARKERS: &[&str] = &[
    // 指示 Gatekeeper 评估确认已通过 Apple 公证或官方信任渠道的特征
    "source=notarized developer id",
    "source=mac app store",
    "source=apple system",
];

const UNNOTARIZED_SPCTL_MARKERS: &[&str] = &[
    // 指示 Gatekeeper 评估确认未公证或已被拒绝的特征
    "source=unnotarized developer id",
    "unnotarized developer id",
    "rejected",
    "no usable signature",
    "code has no resources",
    "not signed at all",
];

/// 描述应用包静态代码签名校验状态、开发者团队标识与公证状态的结构化元数据。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SoftwareSignatureMetadata {
    /// 静态代码签名校验状态。
    pub code_sign_status: CodeSignStatus,
    /// 代码签名证书关联的开发者团队标识。
    pub signing_team_id: Option<String>,
    /// Apple 公证或系统内置状态。
    pub notarization_status: NotarizationStatus,
}

/// 异步检测指定应用包的客观代码签名状态、开发者团队标识与公证状态。
pub async fn inspect_software_signature_metadata_async(
    app_path: &Path,
) -> SoftwareSignatureMetadata {
    #[cfg(target_os = "macos")]
    {
        inspect_software_signature_macos_async(app_path).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app_path;
        SoftwareSignatureMetadata::default()
    }
}

/// 判断应用路径或其规范解析路径是否归属于 macOS 系统内置只读目录。
pub fn is_system_builtin_app_path(app_path: &Path) -> bool {
    if app_path.to_string_lossy().starts_with(SYSTEM_APP_PREFIX) {
        return true;
    }
    std::fs::canonicalize(app_path)
        .ok()
        .is_some_and(|resolved| resolved.to_string_lossy().starts_with(SYSTEM_APP_PREFIX))
}

/// 解析 codesign -dvv 与 codesign --verify --strict 的诊断结果并归类代码签名状态。
pub fn classify_codesign_status(
    dvv_output: &str,
    dvv_success: bool,
    verify_result: Option<(&str, bool)>,
) -> (CodeSignStatus, Option<String>, Option<ParsedCodesignInfo>) {
    let lower_dvv = dvv_output.to_ascii_lowercase();
    if lower_dvv.contains("code object is not signed at all") {
        return (CodeSignStatus::Unsigned, None, None);
    }

    let parsed = match parse_codesign_dvv_output(dvv_output, dvv_success) {
        Ok(info) => info,
        Err(_) => {
            if text_indicates_broken_signature(&lower_dvv) {
                return (CodeSignStatus::BrokenSignature, None, None);
            }
            return (CodeSignStatus::Unknown, None, None);
        }
    };

    if parsed.is_unsigned {
        return (CodeSignStatus::Unsigned, None, Some(parsed));
    }

    let team_id = parsed.team_identifier.clone();
    if let Some((verify_out, verify_ok)) = verify_result {
        if !verify_ok {
            let lower_verify = verify_out.to_ascii_lowercase();
            if lower_verify.contains("code object is not signed at all") {
                return (CodeSignStatus::Unsigned, None, Some(parsed));
            }
            return (CodeSignStatus::BrokenSignature, team_id, Some(parsed));
        }
    } else {
        return (CodeSignStatus::Unknown, team_id, Some(parsed));
    }

    if parsed.is_adhoc && parsed.authorities.is_empty() {
        return (CodeSignStatus::AdHoc, team_id, Some(parsed));
    }
    (CodeSignStatus::SignedValid, team_id, Some(parsed))
}

/// 根据路径归属、codesign 元信息及 spctl 评估输出解析客观公证状态。
pub fn classify_notarization_status(
    is_system_path: bool,
    code_sign_status: CodeSignStatus,
    parsed_dvv: Option<&ParsedCodesignInfo>,
    spctl_result: Option<(&str, bool)>,
) -> NotarizationStatus {
    if is_system_path || parsed_dvv.is_some_and(|info| info.has_platform_id) {
        return NotarizationStatus::SystemBuiltIn;
    }

    if matches!(
        code_sign_status,
        CodeSignStatus::Unsigned | CodeSignStatus::AdHoc | CodeSignStatus::BrokenSignature
    ) {
        return NotarizationStatus::NotNotarized;
    }

    if let Some((spctl_output, spctl_ok)) = spctl_result {
        let lower = spctl_output.to_ascii_lowercase();
        if UNNOTARIZED_SPCTL_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
        {
            return NotarizationStatus::NotNotarized;
        }
        if NOTARIZED_SPCTL_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
        {
            return NotarizationStatus::Notarized;
        }
        if spctl_ok && lower.contains("accepted") {
            return NotarizationStatus::Notarized;
        }
        if !spctl_ok {
            return NotarizationStatus::NotNotarized;
        }
    }

    if parsed_dvv.is_some_and(|info| info.is_notarized) {
        return NotarizationStatus::Notarized;
    }
    NotarizationStatus::Unknown
}

/// 检查诊断输出文本是否包含签名密封损坏或文件被篡改的特征。
fn text_indicates_broken_signature(lower_text: &str) -> bool {
    BROKEN_SIGNATURE_MARKERS
        .iter()
        .any(|marker| lower_text.contains(marker))
}

/// 在 macOS 平台通过无 Shell 插值的外部系统工具异步采集应用签名与公证信息。
#[cfg(target_os = "macos")]
async fn inspect_software_signature_macos_async(app_path: &Path) -> SoftwareSignatureMetadata {
    if !app_path.exists() {
        return SoftwareSignatureMetadata::default();
    }
    let Some(path_arg) = app_path.to_str() else {
        return SoftwareSignatureMetadata::default();
    };
    let is_system = is_system_builtin_app_path(app_path);

    let Ok(dvv_out) = run_command_output_async(
        Path::new(CODESIGN_BIN),
        &["-dvv", "--", path_arg],
        SIGNATURE_PROBE_TIMEOUT,
    )
    .await
    else {
        return SoftwareSignatureMetadata {
            notarization_status: if is_system {
                NotarizationStatus::SystemBuiltIn
            } else {
                NotarizationStatus::Unknown
            },
            ..Default::default()
        };
    };

    let dvv_text = merge_output_streams(&dvv_out);
    let dvv_lower = dvv_text.to_ascii_lowercase();
    if dvv_lower.contains("code object is not signed at all") {
        return SoftwareSignatureMetadata {
            code_sign_status: CodeSignStatus::Unsigned,
            signing_team_id: None,
            notarization_status: if is_system {
                NotarizationStatus::SystemBuiltIn
            } else {
                NotarizationStatus::NotNotarized
            },
        };
    }

    let verify_output = run_command_output_async(
        Path::new(CODESIGN_BIN),
        &["--verify", "--strict", "--", path_arg],
        SIGNATURE_PROBE_TIMEOUT,
    )
    .await
    .ok();
    let verify_pair = verify_output
        .as_ref()
        .map(|out| (merge_output_streams(out), out.status.success()));

    let (code_sign_status, signing_team_id, parsed_dvv) = classify_codesign_status(
        &dvv_text,
        dvv_out.status.success(),
        verify_pair.as_ref().map(|(text, ok)| (text.as_str(), *ok)),
    );

    let needs_spctl = !is_system
        && !parsed_dvv.as_ref().is_some_and(|info| info.has_platform_id)
        && code_sign_status == CodeSignStatus::SignedValid;

    let spctl_output = if needs_spctl {
        run_command_output_async(
            Path::new(SPCTL_BIN),
            &["--assess", "-vv", "--type", "execute", "--", path_arg],
            SIGNATURE_PROBE_TIMEOUT,
        )
        .await
        .ok()
    } else {
        None
    };
    let spctl_pair = spctl_output
        .as_ref()
        .map(|out| (merge_output_streams(out), out.status.success()));

    let notarization_status = classify_notarization_status(
        is_system,
        code_sign_status,
        parsed_dvv.as_ref(),
        spctl_pair.as_ref().map(|(text, ok)| (text.as_str(), *ok)),
    );

    SoftwareSignatureMetadata {
        code_sign_status,
        signing_team_id,
        notarization_status,
    }
}

/// 合并子进程标准输出与标准错误流用于统一文本诊断解析。
#[cfg(target_os = "macos")]
fn merge_output_streams(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.is_empty() {
        stdout.into_owned()
    } else if stdout.is_empty() {
        stderr.into_owned()
    } else {
        format!("{stdout}\n{stderr}")
    }
}

#[cfg(test)]
#[path = "software_signature_tests.rs"]
mod tests;
