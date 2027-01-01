//! 提供 macOS 应用包与内嵌组件的代码签名、Entitlements 校验及可重签安全分级能力。

use std::path::Path;
use std::process::Output;
use std::time::Duration;

pub use crate::codesign_bundle::check_bundle_filesystem_protection;
use crate::codesign_bundle::{check_component_writable, collect_nested_code_components};
use crate::process_runner::{run_command_output_async, run_command_output_sync};

const CODESIGN_BIN: &str = "/usr/bin/codesign"; // macOS 代码签名工具绝对路径
const CODESIGN_INSPECT_TIMEOUT: Duration = Duration::from_secs(10); // 代码签名检测子进程超时时间
const CS_FLAG_ADHOC: u32 = 0x0000_0002; // Ad-hoc 临时签名标志位
const CS_FLAG_RESTRICT: u32 = 0x0000_0800; // 代码签名受限进程标志位
const CS_FLAG_LIBRARY_VALIDATION: u32 = 0x0000_2000; // 代码签名库验证标志位
const CS_FLAG_HARDENED_RUNTIME: u32 = 0x0001_0000; // 代码签名 Hardened Runtime 标志位

const APPLE_AUTHORITY_MARKERS: &[&str] = &[
    // 标识 Apple 官方代码签名机构的关键特征列表
    "apple root ca",
    "apple code signing",
    "apple worldwide developer relations",
    "macos software signing",
    "software signing",
    "mac app store",
];

const ENTITLEMENTS_STDERR_FAIL_MARKERS: &[&str] = &[
    // 指示 codesign 无法正常解析权限配置且必须失败封闭的错误特征列表
    "invalid entitlements",
    "warning:",
    "error",
    "corrupt",
    "failed",
];

/// 描述允许安全 ad-hoc 重签的第三方应用原始签名类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResignableKind {
    /// 应用包完全未签名。
    Unsigned,
    /// 应用包仅使用普通 ad-hoc 签名且无受限权限或强化运行时。
    AdHoc,
}

/// 表示应用包面向语言包裁剪与二进制瘦身的安全分级判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeSignPosture {
    /// 可安全裁剪并执行 ad-hoc 重签名与完整性校验的第三方应用。
    Resignable {
        /// 原始签名形态。
        kind: ResignableKind,
        /// 面向界面展示的签名摘要说明。
        summary: String,
    },
    /// 受代码签名、系统保护或权限约束锁定，仅允许只读估算的受保护应用。
    Protected {
        /// 清晰的中文受保护原因说明。
        reason: String,
    },
}

impl CodeSignPosture {
    /// 返回应用是否允许执行实际裁剪与重签名操作。
    pub fn is_resignable(&self) -> bool {
        matches!(self, Self::Resignable { .. })
    }

    /// 返回受保护应用的中文锁定原因说明。
    pub fn protection_reason(&self) -> Option<&str> {
        match self {
            Self::Protected { reason } => Some(reason.as_str()),
            Self::Resignable { .. } => None,
        }
    }
}

/// 保存从 codesign -dvv 输出解析出的结构化签名元信息。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedCodesignInfo {
    /// 目标对象是否完全未签名。
    pub is_unsigned: bool,
    /// 目标对象是否使用 ad-hoc 签名。
    pub is_adhoc: bool,
    /// 从 CodeDirectory 解析出的 flags 掩码值。
    pub flags: u32,
    /// 签名证书链上的全部 Authority 名称。
    pub authorities: Vec<String>,
    /// 签名记录中的 TeamIdentifier（排除 not set）。
    pub team_identifier: Option<String>,
    /// 签名记录中的主标识符。
    pub identifier: Option<String>,
    /// 是否带有 Apple 平台二进制标记。
    pub has_platform_id: bool,
    /// 是否附带公证票据或公证标记。
    pub is_notarized: bool,
    /// 是否启用 Hardened Runtime（0x10000）。
    pub has_hardened_runtime: bool,
    /// 是否启用库验证（0x2000）。
    pub has_library_validation: bool,
    /// 是否启用受限标志（0x800）。
    pub has_restrict_flag: bool,
    /// 从 Sealed Resources 诊断行解析出的密封资源文件总数。
    pub sealed_resources_count: Option<u64>,
}

/// 表示单个签名对象完成初检后的后续动作决策。
enum SingleTargetStep {
    Done(CodeSignPosture),
    CheckEntitlements(ParsedCodesignInfo),
}

/// 同步检测应用包及全部内嵌代码组件的文件系统边界、所有权与代码签名分级。
pub fn inspect_app_codesign_posture(app_path: &Path) -> CodeSignPosture {
    if let Some(reason) = check_bundle_filesystem_protection(app_path) {
        return CodeSignPosture::Protected { reason };
    }
    let top_posture = inspect_single_target_sync(app_path);
    if !top_posture.is_resignable() {
        return top_posture;
    }
    let components = match collect_nested_code_components(app_path) {
        Ok(list) => list,
        Err(reason) => return CodeSignPosture::Protected { reason },
    };
    for comp in components {
        if let Some(reason) = check_component_writable(&comp) {
            return nested_protected(app_path, &comp, &reason);
        }
        let comp_posture = inspect_single_target_sync(&comp);
        if let Some(reason) = comp_posture.protection_reason() {
            return nested_protected(app_path, &comp, reason);
        }
    }
    top_posture
}

/// 异步检测应用包及全部内嵌代码组件的文件系统边界、所有权与代码签名分级。
pub async fn inspect_app_codesign_posture_async(app_path: &Path) -> CodeSignPosture {
    if let Some(reason) = check_bundle_filesystem_protection(app_path) {
        return CodeSignPosture::Protected { reason };
    }
    let top_posture = inspect_single_target_async(app_path).await;
    if !top_posture.is_resignable() {
        return top_posture;
    }
    let app_owned = app_path.to_path_buf();
    let components =
        match tokio::task::spawn_blocking(move || collect_nested_code_components(&app_owned)).await
        {
            Ok(Ok(list)) => list,
            Ok(Err(reason)) => return CodeSignPosture::Protected { reason },
            Err(err) => {
                return CodeSignPosture::Protected {
                    reason: format!("扫描应用内嵌组件失败，按安全策略拒绝修改（{err}）"),
                };
            }
        };
    for comp in components {
        if let Some(reason) = check_component_writable(&comp) {
            return nested_protected(app_path, &comp, &reason);
        }
        let comp_posture = inspect_single_target_async(&comp).await;
        if let Some(reason) = comp_posture.protection_reason() {
            return nested_protected(app_path, &comp, reason);
        }
    }
    top_posture
}

/// 将 codesign -dvv 文本输出解析为结构化代码签名信息。
pub fn parse_codesign_dvv_output(
    output_text: &str,
    exit_success: bool,
) -> Result<ParsedCodesignInfo, String> {
    let lower = output_text.to_ascii_lowercase();
    if lower.contains("code object is not signed at all") {
        return Ok(ParsedCodesignInfo {
            is_unsigned: true,
            ..Default::default()
        });
    }
    if !exit_success {
        return Err("代码签名校验工具返回非零状态，无法确认签名可重签性".to_string());
    }

    let mut info = ParsedCodesignInfo::default();
    let mut seen_code_directory = false;
    for raw_line in output_text.lines() {
        let line = raw_line.trim();
        if line.starts_with("CodeDirectory ") {
            seen_code_directory = true;
            parse_code_directory_flags(line, &mut info);
        } else {
            apply_codesign_key_value(line, &mut info);
        }
    }

    if !seen_code_directory && info.authorities.is_empty() && !info.is_adhoc {
        return Err("未能从 codesign 输出识别有效的代码签名结构，按安全策略拒绝修改".to_string());
    }
    Ok(info)
}

/// 解析 codesign -d --entitlements - 的文本与 XML 输出，异常或含任意权限键时一律失败封闭。
pub fn has_any_entitlements(stdout: &str, stderr: &str) -> bool {
    if stderr_indicates_entitlement_error(stderr) {
        return true;
    }
    let filtered_stdout: String = stdout
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("Executable=")
        })
        .collect::<Vec<_>>()
        .join("\n");

    let trimmed = filtered_stdout.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(start) = trimmed.find("<?xml").or_else(|| trimmed.find("<plist")) {
        return parse_xml_entitlements_non_empty(&trimmed[start..]);
    }
    if trimmed.contains("[Dict]") || trimmed.contains("[Key]") {
        return trimmed.lines().any(|line| line.trim().starts_with("[Key]"));
    }
    true
}

/// 兼容旧测试入口，根据单段文本判断是否声明了任意 Entitlements 权限。
pub fn has_restricted_entitlements(text: &str) -> bool {
    has_any_entitlements(text, "")
}

/// 根据解析后的代码签名信息与可选权限校验结果给出严格安全分级结论。
pub fn evaluate_codesign_posture(
    parsed: &ParsedCodesignInfo,
    has_entitlements: bool,
) -> CodeSignPosture {
    if parsed.is_unsigned {
        return CodeSignPosture::Resignable {
            kind: ResignableKind::Unsigned,
            summary: "未签名第三方应用（支持安全 ad-hoc 重签）".to_string(),
        };
    }
    if let Some(reason) = protected_signature_reason(parsed) {
        return CodeSignPosture::Protected {
            reason: reason.to_string(),
        };
    }
    if has_entitlements {
        return CodeSignPosture::Protected {
            reason:
                "应用声明了签名 Entitlements 权限或权限校验异常，重签名会导致权限丢失，禁止修改"
                    .to_string(),
        };
    }
    CodeSignPosture::Resignable {
        kind: ResignableKind::AdHoc,
        summary: "普通 Ad-hoc 签名第三方应用（无 Hardened Runtime 与权限声明，支持安全重签）"
            .to_string(),
    }
}

/// 同步校验单个应用包或内嵌代码组件的签名及 Entitlements 状态。
fn inspect_single_target_sync(target_path: &Path) -> CodeSignPosture {
    let Some(path_arg) = target_path.to_str() else {
        return CodeSignPosture::Protected {
            reason: "应用路径包含非 UTF-8 字符，按安全策略拒绝修改".to_string(),
        };
    };
    let dvv_res = run_command_output_sync(
        Path::new(CODESIGN_BIN),
        &["-dvv", path_arg],
        CODESIGN_INSPECT_TIMEOUT,
    );
    let parsed = match decide_after_dvv(dvv_res) {
        SingleTargetStep::Done(posture) => return posture,
        SingleTargetStep::CheckEntitlements(info) => info,
    };
    let ent_res = run_command_output_sync(
        Path::new(CODESIGN_BIN),
        &["-d", "--entitlements", "-", path_arg],
        CODESIGN_INSPECT_TIMEOUT,
    );
    finalize_after_entitlements(&parsed, ent_res)
}

/// 异步校验单个应用包或内嵌代码组件的签名及 Entitlements 状态。
async fn inspect_single_target_async(target_path: &Path) -> CodeSignPosture {
    let Some(path_arg) = target_path.to_str() else {
        return CodeSignPosture::Protected {
            reason: "应用路径包含非 UTF-8 字符，按安全策略拒绝修改".to_string(),
        };
    };
    let dvv_res = run_command_output_async(
        Path::new(CODESIGN_BIN),
        &["-dvv", path_arg],
        CODESIGN_INSPECT_TIMEOUT,
    )
    .await;
    let parsed = match decide_after_dvv(dvv_res) {
        SingleTargetStep::Done(posture) => return posture,
        SingleTargetStep::CheckEntitlements(info) => info,
    };
    let ent_res = run_command_output_async(
        Path::new(CODESIGN_BIN),
        &["-d", "--entitlements", "-", path_arg],
        CODESIGN_INSPECT_TIMEOUT,
    )
    .await;
    finalize_after_entitlements(&parsed, ent_res)
}

/// 根据 codesign -dvv 执行结果决定立即结束还是继续读取 Entitlements。
fn decide_after_dvv(dvv_res: Result<Output, String>) -> SingleTargetStep {
    let output = match dvv_res {
        Ok(out) => out,
        Err(err) => {
            return SingleTargetStep::Done(CodeSignPosture::Protected {
                reason: format!("无法验证应用代码签名状态，按安全策略拒绝修改（{err}）"),
            });
        }
    };
    let combined = combine_output_text(&output);
    let parsed = match parse_codesign_dvv_output(&combined, output.status.success()) {
        Ok(info) => info,
        Err(reason) => return SingleTargetStep::Done(CodeSignPosture::Protected { reason }),
    };
    if parsed.is_unsigned || protected_signature_reason(&parsed).is_some() {
        return SingleTargetStep::Done(evaluate_codesign_posture(&parsed, false));
    }
    SingleTargetStep::CheckEntitlements(parsed)
}

/// 根据 codesign -d --entitlements - 输出最终判定单个代码对象的安全分级。
fn finalize_after_entitlements(
    parsed: &ParsedCodesignInfo,
    ent_res: Result<Output, String>,
) -> CodeSignPosture {
    let output = match ent_res {
        Ok(out) if out.status.success() => out,
        _ => {
            return CodeSignPosture::Protected {
                reason: "无法校验应用 Entitlements 权限声明，按安全策略拒绝修改".to_string(),
            };
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    evaluate_codesign_posture(parsed, has_any_entitlements(&stdout, &stderr))
}

/// 解析单行 codesign -dvv 键值字段并写入结构体。
fn apply_codesign_key_value(line: &str, info: &mut ParsedCodesignInfo) {
    if let Some(auth) = line.strip_prefix("Authority=") {
        let trimmed = auth.trim();
        if !trimmed.is_empty() {
            info.authorities.push(trimmed.to_string());
        }
    } else if let Some(sig) = line.strip_prefix("Signature=") {
        if sig.trim().eq_ignore_ascii_case("adhoc") {
            info.is_adhoc = true;
        }
    } else if let Some(team) = line.strip_prefix("TeamIdentifier=") {
        let trimmed = team.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("not set") {
            info.team_identifier = Some(trimmed.to_string());
        }
    } else if let Some(ident) = line.strip_prefix("Identifier=") {
        let trimmed = ident.trim();
        if !trimmed.is_empty() {
            info.identifier = Some(trimmed.to_string());
        }
    } else if line.starts_with("Platform identifier=") {
        info.has_platform_id = true;
    } else if line.starts_with("Notarization Ticket=") {
        info.is_notarized = true;
    } else if let Some(sealed) = line.strip_prefix("Sealed Resources ") {
        info.sealed_resources_count = parse_sealed_resources_count(sealed);
    }
}

/// 从 codesign -dvv 的 Sealed Resources 诊断行中提取密封资源文件计数。
fn parse_sealed_resources_count(sealed_part: &str) -> Option<u64> {
    sealed_part
        .split_whitespace()
        .find_map(|token| token.strip_prefix("files="))
        .and_then(|raw| raw.parse::<u64>().ok())
}

/// 解析 CodeDirectory 行中的十六进制标志位与括号文本标记。
fn parse_code_directory_flags(line: &str, info: &mut ParsedCodesignInfo) {
    let Some(flags_part) = line.split("flags=").nth(1) else {
        return;
    };
    let token = flags_part.split_whitespace().next().unwrap_or("");
    let hex_raw = token
        .split('(')
        .next()
        .unwrap_or("")
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    if let Ok(flags) = u32::from_str_radix(hex_raw, 16) {
        info.flags = flags;
        info.is_adhoc |= (flags & CS_FLAG_ADHOC) != 0;
        info.has_hardened_runtime |= (flags & CS_FLAG_HARDENED_RUNTIME) != 0;
        info.has_library_validation |= (flags & CS_FLAG_LIBRARY_VALIDATION) != 0;
        info.has_restrict_flag |= (flags & CS_FLAG_RESTRICT) != 0;
    }
    let token_lower = token.to_ascii_lowercase();
    info.is_adhoc |= token_lower.contains("adhoc");
    info.has_hardened_runtime |= token_lower.contains("runtime");
    info.has_library_validation |= token_lower.contains("library-validation");
    info.has_restrict_flag |= token_lower.contains("restrict");
}

/// 检查 codesign --entitlements 的标准错误流是否包含权限解析失败警告。
fn stderr_indicates_entitlement_error(stderr: &str) -> bool {
    stderr.lines().any(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("Executable=") {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();
        ENTITLEMENTS_STDERR_FAIL_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    })
}

/// 解析 XML 格式 Entitlements 属性列表并在解析失败或非空字典时返回真。
fn parse_xml_entitlements_non_empty(xml_slice: &str) -> bool {
    let Ok(val) = plist::Value::from_reader_xml(xml_slice.as_bytes()) else {
        return true;
    };
    let Some(dict) = val.as_dictionary() else {
        return true;
    };
    !dict.is_empty()
}

/// 检查已签名元数据是否命中任何禁止自动重签的强签名或安全标志条件。
fn protected_signature_reason(parsed: &ParsedCodesignInfo) -> Option<&'static str> {
    if is_apple_signed(parsed) {
        return Some("Apple 官方签名应用，修改包内容会破坏系统签名校验");
    }
    if parsed.is_notarized {
        return Some("已通过 Apple 公证（Notarized）的应用，裁剪会破坏公证票据与 Gatekeeper 验证");
    }
    if parsed.has_hardened_runtime {
        return Some("已启用 Hardened Runtime（0x10000），修改包内容会导致启动校验失败");
    }
    if parsed.has_library_validation {
        return Some("已启用 Library Validation（0x2000），修改二进制或资源会破坏动态库验签");
    }
    if parsed.has_restrict_flag {
        return Some("已启用受限签名标志（0x800），禁止修改应用包内容");
    }
    if !parsed.authorities.is_empty() || parsed.team_identifier.is_some() {
        return Some("使用开发者证书签名（Developer ID / CA），裁剪并重签会破坏原有证书信任链");
    }
    if !parsed.is_adhoc {
        return Some("非未签名或普通 ad-hoc 签名应用，按安全策略禁止修改");
    }
    None
}

/// 判断签名元数据是否归属于 Apple 官方或系统平台签名。
fn is_apple_signed(parsed: &ParsedCodesignInfo) -> bool {
    if parsed.has_platform_id {
        return true;
    }
    if parsed
        .identifier
        .as_deref()
        .is_some_and(|id| id.to_ascii_lowercase().starts_with("com.apple."))
    {
        return true;
    }
    parsed.authorities.iter().any(|auth| {
        let lower = auth.to_ascii_lowercase();
        APPLE_AUTHORITY_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    })
}

/// 构造因内嵌代码组件受保护而锁定整个应用包的受保护结论。
fn nested_protected(app_path: &Path, comp: &Path, reason: &str) -> CodeSignPosture {
    let rel = comp
        .strip_prefix(app_path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| comp.display().to_string());
    CodeSignPosture::Protected {
        reason: format!("应用内嵌组件（{rel}）受签名或权限保护，禁止整体重签：{reason}"),
    }
}

/// 合并子进程标准输出与标准错误流为 UTF-8 诊断文本。
fn combine_output_text(output: &Output) -> String {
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
#[path = "codesign_tests.rs"]
mod tests;
