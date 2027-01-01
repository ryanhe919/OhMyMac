//! 实现 macOS 首选无线网络（Wi-Fi）历史记录的安全枚举、严格参数校验与受控移除。

use omm_domain::{DomainError, PrivacyCategory, PrivacyCleanOutcome, PrivacyFinding};

const MAX_WIFI_INTERFACE_LEN: usize = 8; // Wi-Fi 网络接口名称的最大允许长度
const MAX_WIFI_SSID_BYTES: usize = 32; // IEEE 802.11 规范定义的 Wi-Fi SSID 最大 UTF-8 字节长度
#[cfg(target_os = "macos")]
const NETWORKSETUP_TIMEOUT_SECS: u64 = 8; // 调用 networksetup 命令行工具的超时秒数

/// 严格校验 Wi-Fi 硬件接口名仅允许 `en[0-9]+` 格式，防止任意参数注入。
pub fn validate_wifi_interface(interface: &str) -> Result<(), DomainError> {
    if interface.is_empty() || interface.len() > MAX_WIFI_INTERFACE_LEN {
        return Err(DomainError::InvalidArgument(
            "invalid Wi-Fi hardware interface name".to_string(),
        ));
    }
    let Some(digits) = interface.strip_prefix("en") else {
        return Err(DomainError::InvalidArgument(format!(
            "Wi-Fi interface must match en[0-9]+: {interface}"
        )));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::InvalidArgument(format!(
            "Wi-Fi interface must match en[0-9]+: {interface}"
        )));
    }
    Ok(())
}

/// 严格校验 Wi-Fi SSID 合法性：支持 argv 安全的 `&`/`$` 字符，拒绝超长、前导 `-` 及控制/注入字符。
pub fn validate_wifi_ssid(ssid: &str) -> Result<(), DomainError> {
    if ssid.is_empty() || ssid.len() > MAX_WIFI_SSID_BYTES {
        return Err(DomainError::InvalidArgument(
            "Wi-Fi SSID cannot be empty or exceed 32 UTF-8 bytes".to_string(),
        ));
    }
    if ssid.starts_with('-') {
        return Err(DomainError::InvalidArgument(
            "Wi-Fi SSID cannot start with '-' (flag injection blocked)".to_string(),
        ));
    }
    if ssid
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\0' | '\r' | '\n'))
    {
        return Err(DomainError::InvalidArgument(
            "Wi-Fi SSID cannot contain control, newline, or NUL characters".to_string(),
        ));
    }
    if ssid.chars().any(|ch| matches!(ch, ';' | '|' | '`')) {
        return Err(DomainError::InvalidArgument(
            "Wi-Fi SSID contains disallowed command separator characters".to_string(),
        ));
    }
    Ok(())
}

/// 从 `networksetup -listallhardwareports` 输出文本中解析 Wi-Fi 对应的 `enX` 设备名。
pub fn parse_wifi_hardware_port(output: &str) -> Option<String> {
    let mut in_wifi_block = false;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(port) = line.strip_prefix("Hardware Port:") {
            let port_name = port.trim();
            in_wifi_block = port_name.eq_ignore_ascii_case("Wi-Fi")
                || port_name.eq_ignore_ascii_case("AirPort");
            continue;
        }
        if in_wifi_block && let Some(dev) = line.strip_prefix("Device:") {
            let candidate = dev.trim();
            if validate_wifi_interface(candidate).is_ok() {
                return Some(candidate.to_string());
            }
            in_wifi_block = false;
        }
    }
    None
}

/// 从 `networksetup -listpreferredwirelessnetworks <dev>` 输出解析历史 SSID，仅剥离制表缩进并保留有效空格。
pub fn parse_preferred_wireless_networks(output: &str) -> Vec<String> {
    let mut ssids = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let header_check = line.trim();
        if header_check.is_empty()
            || header_check.starts_with("Preferred networks on ")
            || header_check.starts_with("There are no preferred networks")
        {
            continue;
        }
        let ssid = line.strip_prefix('\t').unwrap_or(line);
        if ssid.is_empty() {
            continue;
        }
        if !ssids.iter().any(|existing| existing == ssid) {
            ssids.push(ssid.to_string());
        }
    }
    ssids
}

/// 枚举当前 macOS 主机的历史首选 Wi-Fi 网络条目，无无线网卡时返回告警且不中断。
pub fn scan_wifi_history(warnings: &mut Vec<String>) -> Vec<PrivacyFinding> {
    #[cfg(target_os = "macos")]
    {
        scan_wifi_history_with_bin(std::path::Path::new("/usr/sbin/networksetup"), warnings)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = warnings;
        Vec::new()
    }
}

/// 使用指定 networksetup 可执行文件路径枚举首选 Wi-Fi 历史记录并收集非致命告警。
#[cfg(target_os = "macos")]
pub(crate) fn scan_wifi_history_with_bin(
    networksetup_bin: &std::path::Path,
    warnings: &mut Vec<String>,
) -> Vec<PrivacyFinding> {
    use std::time::Duration;

    let ports_out = match omm_scanner::run_command_output_sync(
        networksetup_bin,
        &["-listallhardwareports"],
        Duration::from_secs(NETWORKSETUP_TIMEOUT_SECS),
    ) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            warnings.push(format!(
                "Failed to list Wi-Fi hardware ports: {}",
                err.trim()
            ));
            return Vec::new();
        }
        Err(err) => {
            warnings.push(format!("Unable to query Wi-Fi hardware ports: {err}"));
            return Vec::new();
        }
    };
    let ports_stdout = String::from_utf8_lossy(&ports_out.stdout);
    let Some(interface) = parse_wifi_hardware_port(&ports_stdout) else {
        warnings.push("No Wi-Fi hardware interface detected on this Mac".to_string());
        return Vec::new();
    };
    let list_out = match omm_scanner::run_command_output_sync(
        networksetup_bin,
        &["-listpreferredwirelessnetworks", &interface],
        Duration::from_secs(NETWORKSETUP_TIMEOUT_SECS),
    ) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            warnings.push(format!(
                "Failed to list preferred Wi-Fi networks on {interface}: {}",
                err.trim()
            ));
            return Vec::new();
        }
        Err(err) => {
            warnings.push(format!(
                "Unable to query preferred Wi-Fi networks on {interface}: {err}"
            ));
            return Vec::new();
        }
    };
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    build_wifi_findings(&interface, &parse_preferred_wireless_networks(&list_stdout))
}

/// 安全移除指定的首选 Wi-Fi 历史记录，强制校验接口与 SSID 合法性且支持无写入预演。
pub fn clean_wifi_finding(finding: &PrivacyFinding, dry_run: bool) -> PrivacyCleanOutcome {
    let Some(interface) = finding.wifi_interface.as_deref() else {
        return wifi_failed(&finding.id, "Wi-Fi finding is missing interface name");
    };
    let Some(ssid) = finding.ssid.as_deref() else {
        return wifi_failed(&finding.id, "Wi-Fi finding is missing SSID");
    };
    if let Err(err) = validate_wifi_interface(interface) {
        return wifi_failed(&finding.id, &err.to_string());
    }
    if let Err(err) = validate_wifi_ssid(ssid) {
        return wifi_failed(&finding.id, &err.to_string());
    }
    if dry_run {
        return PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: true,
            items_removed: 1,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: 0,
            skipped_reason: None,
            error: None,
        };
    }
    remove_preferred_wifi_network(&finding.id, interface, ssid)
}

/// 将解析得到的接口名与 SSID 集合组装为标准隐私发现记录列表。
pub fn build_wifi_findings(interface: &str, ssids: &[String]) -> Vec<PrivacyFinding> {
    let mut findings = Vec::with_capacity(ssids.len());
    for ssid in ssids {
        let selectable =
            validate_wifi_interface(interface).is_ok() && validate_wifi_ssid(ssid).is_ok();
        findings.push(PrivacyFinding {
            id: format!("privacy:wifi:{interface}:{}", encode_ssid_id(ssid)),
            category: PrivacyCategory::WifiHistory,
            browser: None,
            profile_name: None,
            title: ssid.clone(),
            subtitle: format!("Preferred Wi-Fi Network ({interface})"),
            target_path: None,
            ssid: Some(ssid.clone()),
            wifi_interface: Some(interface.to_string()),
            size_bytes: 0,
            item_count: 1,
            browser_running: false,
            requires_fda: false,
            whitelisted_cookie_count: 0,
            is_selectable: selectable,
        });
    }
    findings
}

/// 调用受控 argv 参数形式的 `networksetup` 移除单个首选无线网络。
fn remove_preferred_wifi_network(
    finding_id: &str,
    interface: &str,
    ssid: &str,
) -> PrivacyCleanOutcome {
    #[cfg(target_os = "macos")]
    {
        remove_preferred_wifi_network_with_bin(
            std::path::Path::new("/usr/sbin/networksetup"),
            finding_id,
            interface,
            ssid,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (interface, ssid);
        PrivacyCleanOutcome {
            finding_id: finding_id.to_string(),
            succeeded: false,
            items_removed: 0,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: 0,
            skipped_reason: Some("Wi-Fi history removal is only supported on macOS".to_string()),
            error: None,
        }
    }
}

/// 使用指定 networksetup 可执行路径移除单个首选无线网络并区分权限跳过与普通错误。
#[cfg(target_os = "macos")]
pub(crate) fn remove_preferred_wifi_network_with_bin(
    networksetup_bin: &std::path::Path,
    finding_id: &str,
    interface: &str,
    ssid: &str,
) -> PrivacyCleanOutcome {
    use std::time::Duration;

    match omm_scanner::run_command_output_sync(
        networksetup_bin,
        &["-removepreferredwirelessnetwork", interface, ssid],
        Duration::from_secs(NETWORKSETUP_TIMEOUT_SECS),
    ) {
        Ok(out) if out.status.success() => PrivacyCleanOutcome {
            finding_id: finding_id.to_string(),
            succeeded: true,
            items_removed: 1,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: 0,
            skipped_reason: None,
            error: None,
        },
        Ok(out) => {
            let combined = format!(
                "{} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let lower = combined.to_ascii_lowercase();
            if lower.contains("not authorized")
                || lower.contains("authorization")
                || lower.contains("admin")
                || lower.contains("-3900")
                || lower.contains("privileges")
            {
                PrivacyCleanOutcome {
                    finding_id: finding_id.to_string(),
                    succeeded: false,
                    items_removed: 0,
                    bytes_reclaimed: 0,
                    preserved_whitelisted_cookies: 0,
                    skipped_reason: Some(
                        "Administrator privileges are required to remove this preferred Wi-Fi network"
                            .to_string(),
                    ),
                    error: None,
                }
            } else {
                wifi_failed(finding_id, combined.trim())
            }
        }
        Err(err) => wifi_failed(finding_id, &err),
    }
}

/// 将任意 SSID 编码为不含特殊分隔符的稳定十六进制摘要后缀以构造唯一编号。
fn encode_ssid_id(ssid: &str) -> String {
    let mut hex = String::with_capacity(ssid.len() * 2);
    for byte in ssid.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// 构造无线网络清理失败回执。
fn wifi_failed(finding_id: &str, message: &str) -> PrivacyCleanOutcome {
    PrivacyCleanOutcome {
        finding_id: finding_id.to_string(),
        succeeded: false,
        items_removed: 0,
        bytes_reclaimed: 0,
        preserved_whitelisted_cookies: 0,
        skipped_reason: None,
        error: Some(message.to_string()),
    }
}
