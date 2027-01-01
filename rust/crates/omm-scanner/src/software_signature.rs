//! 提供面向软件盘点的客观静态代码签名校验、开发者团队标识提取与 Apple 公证状态探测能力。

use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Output;
#[cfg(any(target_os = "macos", test))]
use std::time::Duration;

use omm_domain::{CodeSignStatus, NotarizationStatus};

use crate::codesign::{ParsedCodesignInfo, parse_codesign_dvv_output};
#[cfg(target_os = "macos")]
use crate::process_runner::run_command_output_async;

#[cfg(target_os = "macos")]
const CODESIGN_BIN: &str = "/usr/bin/codesign"; // macOS 代码签名验证工具绝对路径
#[cfg(target_os = "macos")]
const SPCTL_BIN: &str = "/usr/sbin/spctl"; // macOS Gatekeeper 与公证评估工具绝对路径
#[cfg(any(target_os = "macos", test))]
const SIGNATURE_PROBE_TIMEOUT: Duration = Duration::from_secs(12); // 默认签名与公证外部校验子进程超时上限
#[cfg(any(target_os = "macos", test))]
const LARGE_BUNDLE_SEALED_FILE_THRESHOLD: u64 = 5_000; // 触发大包自适应超时扩展的密封资源文件数阈值
#[cfg(any(target_os = "macos", test))]
const SEALED_FILES_PER_EXTRA_SEC: u64 = 2_500; // 超出阈值后每增加该数量密封资源追加一秒超时预算
#[cfg(any(target_os = "macos", test))]
const MAX_SIGNATURE_PROBE_TIMEOUT: Duration = Duration::from_secs(90); // 超大应用包单次验签与公证探测的超时上限
const SYSTEM_APP_PREFIX: &str = "/System/"; // macOS 系统内置应用路径前缀
#[cfg(target_os = "macos")]
const MAS_RECEIPT_REL_PATH: &str = "Contents/_MASReceipt/receipt"; // Mac App Store 收据文件在应用包内的相对路径
const APPLE_ROOT_CA_AUTHORITY: &str = "Apple Root CA"; // Apple 根证书颁发机构名称
const MAS_LEAF_AUTHORITY: &str = "Apple Mac OS Application Signing"; // Mac App Store 官方应用签名叶证书名称
const APPLE_WWDR_AUTHORITY: &str = "Apple Worldwide Developer Relations Certification Authority"; // Apple 开发者关系中间证书名称
const APPLE_SOFTWARE_INTERMEDIATE_AUTHORITY: &str = "Apple Code Signing Certification Authority"; // Apple 官方软件签名中间证书名称

const NON_SIGNATURE_ERROR_MARKERS: &[&str] = &[
    // 指示校验命令因权限受限、文件缺失或系统子系统异常失败而非签名损坏的特征
    "permission denied",
    "operation not permitted",
    "no such file or directory",
    "not a directory",
    "internal error in code signing subsystem",
    "cannot allocate memory",
    "resource temporarily unavailable",
];

const BROKEN_SIGNATURE_MARKERS: &[&str] = &[
    // 指示已签名对象密封损坏、资源被篡改、证书吊销或严格验签失败的诊断特征
    "sealed resource is missing or invalid",
    "a sealed resource",
    "code or signature modified",
    "code signature invalid",
    "invalid signature",
    "invalid or unsupported format for signature",
    "resource envelope is obsolete",
    "signature was modified",
    "file modified",
    "file added",
    "file missing",
    "truncated",
    "corrupt",
    "failed to satisfy its designated requirement",
    "code failed to satisfy",
    "main executable failed strict validation",
    "unsealed contents present",
    "in subcomponent:",
    "certificate has expired",
    "certificate was revoked",
    "cssmerr_tp_cert",
];

const NOTARIZED_SPCTL_MARKERS: &[&str] = &[
    // 指示 Gatekeeper 评估明确确认已通过 Apple 公证或官方信任渠道的特征
    "source=notarized developer id",
    "source=mac app store",
    "source=apple system",
];

const UNNOTARIZED_SPCTL_MARKERS: &[&str] = &[
    // 指示 Gatekeeper 评估明确确认未公证、仅靠本地覆盖放行或被拒绝的特征
    "source=unnotarized developer id",
    "unnotarized developer id",
    "source=override",
    "accepted (override)",
    "rejected",
    "no usable signature",
    "code has no resources",
    "not signed at all",
];

const GATEKEEPER_DISABLED_MARKER: &str = "assessments disabled"; // 本机 Gatekeeper 全局关闭时的 spctl 提示文本
const LEGACY_DEVELOPER_ID_MARKER: &str = "source=developer id"; // 未附带公证的旧版 Developer ID 来源标记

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

/// 按应用包密封资源文件数自适应计算单次 codesign 验签与 spctl 评估超时预算。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn compute_signature_probe_timeout(sealed_resources_count: Option<u64>) -> Duration {
    let Some(count) = sealed_resources_count else {
        return SIGNATURE_PROBE_TIMEOUT;
    };
    if count <= LARGE_BUNDLE_SEALED_FILE_THRESHOLD {
        return SIGNATURE_PROBE_TIMEOUT;
    }
    let extra_secs =
        (count - LARGE_BUNDLE_SEALED_FILE_THRESHOLD).div_ceil(SEALED_FILES_PER_EXTRA_SEC);
    let total_secs = SIGNATURE_PROBE_TIMEOUT
        .as_secs()
        .saturating_add(extra_secs)
        .min(MAX_SIGNATURE_PROBE_TIMEOUT.as_secs());
    Duration::from_secs(total_secs)
}

/// 判断应用包内是否存在 Mac App Store 收据文件。
#[cfg(target_os = "macos")]
pub(crate) fn has_mas_receipt(app_path: &Path) -> bool {
    app_path.join(MAS_RECEIPT_REL_PATH).is_file()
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
            if !text_indicates_non_signature_error(&lower_dvv)
                && text_indicates_broken_signature(&lower_dvv)
            {
                return (CodeSignStatus::BrokenSignature, None, None);
            }
            return (CodeSignStatus::Unknown, None, None);
        }
    };

    if parsed.is_unsigned {
        return (CodeSignStatus::Unsigned, None, Some(parsed));
    }

    let team_id = parsed.team_identifier.clone();
    let Some((verify_out, verify_ok)) = verify_result else {
        return (CodeSignStatus::Unknown, team_id, Some(parsed));
    };

    if !verify_ok {
        let status = classify_verify_failure(verify_out);
        let effective_team = if status == CodeSignStatus::Unsigned {
            None
        } else {
            team_id
        };
        return (status, effective_team, Some(parsed));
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
    classify_notarization_status_with_receipt(
        is_system_path,
        code_sign_status,
        parsed_dvv,
        spctl_result,
        true,
    )
}

/// 结合路径归属、签名校验结果、spctl 评估输出与商店收据状态解析客观公证状态。
pub(crate) fn classify_notarization_status_with_receipt(
    is_system_path: bool,
    code_sign_status: CodeSignStatus,
    parsed_dvv: Option<&ParsedCodesignInfo>,
    spctl_result: Option<(&str, bool)>,
    has_receipt: bool,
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

    if code_sign_status != CodeSignStatus::SignedValid {
        return NotarizationStatus::Unknown;
    }

    if let Some((spctl_output, spctl_ok)) = spctl_result
        && let Some(resolved) = classify_spctl_output(spctl_output, spctl_ok)
    {
        return resolved;
    }

    if parsed_dvv.is_some_and(|info| {
        info.is_notarized
            || is_apple_software_authority_chain(info)
            || (has_receipt && is_mac_app_store_authority_chain(info))
    }) {
        return NotarizationStatus::Notarized;
    }
    NotarizationStatus::Unknown
}

/// 判断签名证书链是否完整匹配 Mac App Store 官方应用签名信任链。
fn is_mac_app_store_authority_chain(info: &ParsedCodesignInfo) -> bool {
    if info.authorities.len() < 3 {
        return false;
    }
    let matches_leaf = info.authorities[0].eq_ignore_ascii_case(MAS_LEAF_AUTHORITY);
    let matches_intermediate = info.authorities[1].eq_ignore_ascii_case(APPLE_WWDR_AUTHORITY);
    let matches_root = info
        .authorities
        .last()
        .is_some_and(|root| root.eq_ignore_ascii_case(APPLE_ROOT_CA_AUTHORITY));
    matches_leaf && matches_intermediate && matches_root
}

/// 判断签名证书链是否完整匹配 Apple 官方软件签名信任链。
fn is_apple_software_authority_chain(info: &ParsedCodesignInfo) -> bool {
    if info.authorities.len() < 3 {
        return false;
    }
    let leaf = info.authorities[0].as_str();
    let matches_leaf = leaf.eq_ignore_ascii_case("Software Signing")
        || leaf.eq_ignore_ascii_case("macOS Software Signing");
    let matches_intermediate =
        info.authorities[1].eq_ignore_ascii_case(APPLE_SOFTWARE_INTERMEDIATE_AUTHORITY);
    let matches_root = info
        .authorities
        .last()
        .is_some_and(|root| root.eq_ignore_ascii_case(APPLE_ROOT_CA_AUTHORITY));
    matches_leaf && matches_intermediate && matches_root
}

/// 区分 codesign --verify 失败是权限或环境错误还是真实的签名密封损坏。
fn classify_verify_failure(verify_output: &str) -> CodeSignStatus {
    let lower = verify_output.to_ascii_lowercase();
    if lower.contains("code object is not signed at all") {
        return CodeSignStatus::Unsigned;
    }
    if text_indicates_non_signature_error(&lower) {
        return CodeSignStatus::Unknown;
    }
    if text_indicates_broken_signature(&lower) {
        return CodeSignStatus::BrokenSignature;
    }
    CodeSignStatus::Unknown
}

/// 解析 spctl --assess 输出中的明确公证、未公证与本地覆盖放行标记。
fn classify_spctl_output(spctl_output: &str, spctl_ok: bool) -> Option<NotarizationStatus> {
    let lower = spctl_output.to_ascii_lowercase();
    if lower.contains(GATEKEEPER_DISABLED_MARKER) || text_indicates_non_signature_error(&lower) {
        return None;
    }
    if UNNOTARIZED_SPCTL_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return Some(NotarizationStatus::NotNotarized);
    }
    if spctl_ok
        && NOTARIZED_SPCTL_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    {
        return Some(NotarizationStatus::Notarized);
    }
    if spctl_ok && lower.contains(LEGACY_DEVELOPER_ID_MARKER) {
        return Some(NotarizationStatus::NotNotarized);
    }
    None
}

/// 检查诊断输出文本是否属于权限不足、文件缺失或系统子系统故障而非签名损坏。
fn text_indicates_non_signature_error(lower_text: &str) -> bool {
    NON_SIGNATURE_ERROR_MARKERS
        .iter()
        .any(|marker| lower_text.contains(marker))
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

    let pre_parsed = parse_codesign_dvv_output(&dvv_text, dvv_out.status.success()).ok();
    let probe_timeout = compute_signature_probe_timeout(
        pre_parsed
            .as_ref()
            .and_then(|info| info.sealed_resources_count),
    );

    let verify_output = run_command_output_async(
        Path::new(CODESIGN_BIN),
        &["--verify", "--strict", "--", path_arg],
        probe_timeout,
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
            probe_timeout,
        )
        .await
        .ok()
    } else {
        None
    };
    let spctl_pair = spctl_output
        .as_ref()
        .map(|out| (merge_output_streams(out), out.status.success()));

    let notarization_status = classify_notarization_status_with_receipt(
        is_system,
        code_sign_status,
        parsed_dvv.as_ref(),
        spctl_pair.as_ref().map(|(text, ok)| (text.as_str(), *ok)),
        has_mas_receipt(app_path),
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
