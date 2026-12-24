//! 提供 macOS 应用包代码签名、受保护边界与可重签安全分级检测能力。

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Output;
use std::time::Duration;

use omm_domain::{MacOsSafetyGuard, SafetyGuard};

use crate::process_runner::{run_command_output_async, run_command_output_sync};

const CODESIGN_BIN: &str = "/usr/bin/codesign"; // macOS 代码签名工具绝对路径
const CODESIGN_INSPECT_TIMEOUT: Duration = Duration::from_secs(10); // 代码签名检测子进程超时时间
const CS_FLAG_ADHOC: u32 = 0x0000_0002; // Ad-hoc 临时签名标志位
const CS_FLAG_RESTRICT: u32 = 0x0000_0800; // 代码签名受限进程标志位
const CS_FLAG_LIBRARY_VALIDATION: u32 = 0x0000_2000; // 代码签名库验证标志位
const CS_FLAG_HARDENED_RUNTIME: u32 = 0x0001_0000; // 代码签名 Hardened Runtime 标志位

const PROTECTED_SYSTEM_PREFIXES: &[&str] = &[
    // 禁止任何修改的系统应用目录前缀列表
    "/system/",
    "/library/apple/",
    "/usr/",
];

const APPLE_AUTHORITY_MARKERS: &[&str] = &[
    // 标识 Apple 官方代码签名机构的关键特征列表
    "apple root ca",
    "apple code signing",
    "apple worldwide developer relations",
    "macos software signing",
    "software signing",
    "mac app store",
];

const RESTRICTED_ENTITLEMENT_PREFIXES: &[&str] = &[
    // 禁止经由 ad-hoc 重签破坏的高敏权限键名前缀列表
    "com.apple.security.app-sandbox",
    "com.apple.security.application-groups",
    "com.apple.security.cs.",
    "com.apple.security.smartcard",
    "com.apple.security.personal-information.",
    "com.apple.developer.",
    "com.apple.private.",
    "keychain-access-groups",
    "com.apple.application-identifier",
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
    /// 目标应用包是否完全未签名。
    pub is_unsigned: bool,
    /// 目标应用包是否使用 ad-hoc 签名。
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
}

/// 同步检测指定应用程序包的文件系统边界、所有权可写性与代码签名分级。
pub fn inspect_app_codesign_posture(app_path: &Path) -> CodeSignPosture {
    if let Some(reason) = check_bundle_filesystem_protection(app_path) {
        return CodeSignPosture::Protected { reason };
    }
    let Some(path_arg) = app_path.to_str() else {
        return CodeSignPosture::Protected {
            reason: "应用路径包含非 UTF-8 字符，按安全策略拒绝修改".to_string(),
        };
    };
    let dvv_output = match run_command_output_sync(
        Path::new(CODESIGN_BIN),
        &["-dvv", path_arg],
        CODESIGN_INSPECT_TIMEOUT,
    ) {
        Ok(out) => out,
        Err(err) => {
            return CodeSignPosture::Protected {
                reason: format!("无法验证应用代码签名状态，按安全策略拒绝修改（{err}）"),
            };
        }
    };
    let combined = combine_output_text(&dvv_output);
    let parsed = match parse_codesign_dvv_output(&combined, dvv_output.status.success()) {
        Ok(info) => info,
        Err(reason) => return CodeSignPosture::Protected { reason },
    };

    let entitlements_xml = if !parsed.is_unsigned && is_candidate_resignable(&parsed) {
        match run_command_output_sync(
            Path::new(CODESIGN_BIN),
            &["-d", "--entitlements", "-", "--xml", path_arg],
            CODESIGN_INSPECT_TIMEOUT,
        ) {
            Ok(out) if out.status.success() => Some(combine_output_text(&out)),
            _ => {
                return CodeSignPosture::Protected {
                    reason: "无法校验应用 Entitlements 权限声明，按安全策略拒绝修改".to_string(),
                };
            }
        }
    } else {
        None
    };

    evaluate_codesign_posture(&parsed, entitlements_xml.as_deref())
}

/// 异步检测指定应用程序包的文件系统边界、所有权可写性与代码签名分级。
pub async fn inspect_app_codesign_posture_async(app_path: &Path) -> CodeSignPosture {
    if let Some(reason) = check_bundle_filesystem_protection(app_path) {
        return CodeSignPosture::Protected { reason };
    }
    let Some(path_arg) = app_path.to_str() else {
        return CodeSignPosture::Protected {
            reason: "应用路径包含非 UTF-8 字符，按安全策略拒绝修改".to_string(),
        };
    };
    let dvv_output = match run_command_output_async(
        Path::new(CODESIGN_BIN),
        &["-dvv", path_arg],
        CODESIGN_INSPECT_TIMEOUT,
    )
    .await
    {
        Ok(out) => out,
        Err(err) => {
            return CodeSignPosture::Protected {
                reason: format!("无法验证应用代码签名状态，按安全策略拒绝修改（{err}）"),
            };
        }
    };
    let combined = combine_output_text(&dvv_output);
    let parsed = match parse_codesign_dvv_output(&combined, dvv_output.status.success()) {
        Ok(info) => info,
        Err(reason) => return CodeSignPosture::Protected { reason },
    };

    let entitlements_xml = if !parsed.is_unsigned && is_candidate_resignable(&parsed) {
        match run_command_output_async(
            Path::new(CODESIGN_BIN),
            &["-d", "--entitlements", "-", "--xml", path_arg],
            CODESIGN_INSPECT_TIMEOUT,
        )
        .await
        {
            Ok(out) if out.status.success() => Some(combine_output_text(&out)),
            _ => {
                return CodeSignPosture::Protected {
                    reason: "无法校验应用 Entitlements 权限声明，按安全策略拒绝修改".to_string(),
                };
            }
        }
    } else {
        None
    };

    evaluate_codesign_posture(&parsed, entitlements_xml.as_deref())
}

/// 检查应用包路径的系统边界、App Store 收据与当前用户可写所有权前置条件。
pub fn check_bundle_filesystem_protection(app_path: &Path) -> Option<String> {
    let raw_lower = app_path.to_string_lossy().to_ascii_lowercase();
    if PROTECTED_SYSTEM_PREFIXES
        .iter()
        .any(|prefix| raw_lower.starts_with(prefix))
    {
        return Some("系统内置应用（/System/），受 SIP 与系统卷保护禁止修改".to_string());
    }

    if let Err(err) = MacOsSafetyGuard.validate_removable(app_path) {
        return Some(format!("命中系统与自身安全护栏，禁止修改（{err}）"));
    }

    if let Ok(canon) = fs::canonicalize(app_path) {
        let canon_lower = canon.to_string_lossy().to_ascii_lowercase();
        if PROTECTED_SYSTEM_PREFIXES
            .iter()
            .any(|prefix| canon_lower.starts_with(prefix))
        {
            return Some("应用指向系统卷内置目录，受 SIP 保护禁止修改".to_string());
        }
        if let Err(err) = MacOsSafetyGuard.validate_removable(&canon) {
            return Some(format!("规范路径命中安全护栏，禁止修改（{err}）"));
        }
    }

    if app_path.join("Contents/_MASReceipt/receipt").exists() {
        return Some(
            "Mac App Store 应用（含 _MASReceipt 收据），修改会破坏商店签名校验".to_string(),
        );
    }

    check_bundle_writable_ownership(app_path)
}

/// 校验应用包及其 Contents 目录非 root 拥有且当前用户具备写权限。
fn check_bundle_writable_ownership(app_path: &Path) -> Option<String> {
    let meta = match fs::metadata(app_path) {
        Ok(m) => m,
        Err(_) => {
            return Some("无法读取应用包元数据或路径不存在，禁止修改".to_string());
        }
    };
    let current_uid = unsafe { libc::geteuid() };
    if meta.uid() == 0 && current_uid != 0 {
        return Some("应用由 root 管理员拥有，当前用户无权直接修改包内容".to_string());
    }
    if !is_path_writable(app_path) {
        return Some("应用包对当前用户不可写，禁止执行瘦身裁剪".to_string());
    }
    let contents = app_path.join("Contents");
    if contents.exists() {
        if let Ok(cmeta) = fs::metadata(&contents)
            && cmeta.uid() == 0
            && current_uid != 0
        {
            return Some("应用 Contents 目录由 root 拥有，禁止直接修改".to_string());
        }
        if !is_path_writable(&contents) {
            return Some("应用 Contents 目录对当前用户不可写，禁止执行瘦身裁剪".to_string());
        }
    }
    None
}

/// 调用 POSIX access 检查路径对当前进程有效用户是否可写。
fn is_path_writable(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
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
        } else if line.starts_with("CodeDirectory ") {
            seen_code_directory = true;
            parse_code_directory_flags(line, &mut info);
        }
    }

    if !seen_code_directory && info.authorities.is_empty() && !info.is_adhoc {
        return Err("未能从 codesign 输出识别有效的代码签名结构，按安全策略拒绝修改".to_string());
    }
    Ok(info)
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
    if token_lower.contains("adhoc") {
        info.is_adhoc = true;
    }
    if token_lower.contains("runtime") {
        info.has_hardened_runtime = true;
    }
    if token_lower.contains("library-validation") {
        info.has_library_validation = true;
    }
    if token_lower.contains("restrict") {
        info.has_restrict_flag = true;
    }
}

/// 判断 codesign 导出的 Entitlements XML 是否包含非空或受限权限声明。
pub fn has_restricted_entitlements(xml_text: &str) -> bool {
    let Some(start) = xml_text.find("<?xml").or_else(|| xml_text.find("<plist")) else {
        return false;
    };
    let xml_slice = &xml_text[start..];
    let Ok(val) = plist::Value::from_reader_xml(xml_slice.as_bytes()) else {
        return true;
    };
    let Some(dict) = val.as_dictionary() else {
        return true;
    };
    let has_known_restricted = dict.keys().any(|key| {
        let lower = key.to_ascii_lowercase();
        RESTRICTED_ENTITLEMENT_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    });
    has_known_restricted || !dict.is_empty()
}

/// 根据解析后的代码签名信息与可选权限描述给出严格安全分级结论。
pub fn evaluate_codesign_posture(
    parsed: &ParsedCodesignInfo,
    entitlements_xml: Option<&str>,
) -> CodeSignPosture {
    if parsed.is_unsigned {
        return CodeSignPosture::Resignable {
            kind: ResignableKind::Unsigned,
            summary: "未签名第三方应用（支持安全 ad-hoc 重签）".to_string(),
        };
    }

    if is_apple_signed(parsed) {
        return CodeSignPosture::Protected {
            reason: "Apple 官方签名应用，修改包内容会破坏系统签名校验".to_string(),
        };
    }
    if parsed.is_notarized {
        return CodeSignPosture::Protected {
            reason: "已通过 Apple 公证（Notarized）的应用，裁剪会破坏公证票据与 Gatekeeper 验证"
                .to_string(),
        };
    }
    if parsed.has_hardened_runtime {
        return CodeSignPosture::Protected {
            reason: "已启用 Hardened Runtime（0x10000），修改包内容会导致启动校验失败".to_string(),
        };
    }
    if parsed.has_library_validation {
        return CodeSignPosture::Protected {
            reason: "已启用 Library Validation（0x2000），修改二进制或资源会破坏动态库验签"
                .to_string(),
        };
    }
    if parsed.has_restrict_flag {
        return CodeSignPosture::Protected {
            reason: "已启用受限签名标志（0x800），禁止修改应用包内容".to_string(),
        };
    }
    if !parsed.authorities.is_empty() || parsed.team_identifier.is_some() {
        return CodeSignPosture::Protected {
            reason: "使用开发者证书签名（Developer ID / CA），裁剪并重签会破坏原有证书信任链"
                .to_string(),
        };
    }
    if !parsed.is_adhoc {
        return CodeSignPosture::Protected {
            reason: "非未签名或普通 ad-hoc 签名应用，按安全策略禁止修改".to_string(),
        };
    }
    if entitlements_xml.is_some_and(has_restricted_entitlements) {
        return CodeSignPosture::Protected {
            reason: "应用声明了签名 Entitlements 权限，重签名会导致权限配置丢失，禁止修改"
                .to_string(),
        };
    }

    CodeSignPosture::Resignable {
        kind: ResignableKind::AdHoc,
        summary: "普通 Ad-hoc 签名第三方应用（无 Hardened Runtime 与受限权限，支持安全重签）"
            .to_string(),
    }
}

/// 在发起权限二次检查前快速判断签名元信息是否具备可重签候选资格。
fn is_candidate_resignable(parsed: &ParsedCodesignInfo) -> bool {
    parsed.is_adhoc
        && !is_apple_signed(parsed)
        && !parsed.is_notarized
        && !parsed.has_hardened_runtime
        && !parsed.has_library_validation
        && !parsed.has_restrict_flag
        && parsed.authorities.is_empty()
        && parsed.team_identifier.is_none()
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
