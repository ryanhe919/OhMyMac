//! 提供运行中浏览器进程精确识别、辅助进程覆盖与失败闭环保护能力。

use std::collections::HashSet;
use std::path::Path;

use omm_domain::{BrowserKind, DomainError};

#[cfg(target_os = "macos")]
const PS_TIMEOUT_SECS: u64 = 3; // 枚举系统进程表的子进程超时秒数

/// 以严格失败闭环语义检测当前运行中的浏览器集合；进程查询失败时返回错误而非假定无运行。
pub fn detect_running_browsers_strict() -> Result<HashSet<BrowserKind>, DomainError> {
    #[cfg(target_os = "macos")]
    {
        use std::time::Duration;

        let raw = omm_scanner::run_command_output_sync(
            Path::new("/bin/ps"),
            &["-axo", "comm="],
            Duration::from_secs(PS_TIMEOUT_SECS),
        )
        .map(|output| {
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
            )
        });
        resolve_running_browsers_from_ps_result(raw)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(HashSet::new())
    }
}

/// 面向只读扫描阶段检测运行中浏览器；若进程查询失败则记录告警并保守标记全部浏览器为运行受保护。
pub fn detect_running_browsers_for_scan(warnings: &mut Vec<String>) -> HashSet<BrowserKind> {
    match detect_running_browsers_strict() {
        Ok(running) => running,
        Err(err) => {
            tracing::warn!(error = %err, "browser process guard failed during scan; failing closed");
            warnings.push(format!(
                "Unable to verify running browsers ({err}); all browsers locked for safety"
            ));
            BrowserKind::all().into_iter().collect()
        }
    }
}

/// 解析进程查询结果并在子进程出错或非零退出时返回失败闭环错误（跨平台可测试）。
pub fn resolve_running_browsers_from_ps_result(
    ps_result: Result<(bool, String), String>,
) -> Result<HashSet<BrowserKind>, DomainError> {
    let (succeeded, stdout) = ps_result.map_err(|err| DomainError::ProviderFailure {
        provider: "protection".to_string(),
        message: format!("failed to query running browser processes: {err}"),
    })?;
    if !succeeded {
        return Err(DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "process table query exited with non-zero status".to_string(),
        });
    }
    Ok(parse_running_browsers_from_ps_output(&stdout))
}

/// 从 `ps -axo comm=` 输出文本中精确解析处于运行状态的浏览器集合。
pub fn parse_running_browsers_from_ps_output(stdout: &str) -> HashSet<BrowserKind> {
    let mut running = HashSet::new();
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(browser) = classify_process_command(trimmed) {
            running.insert(browser);
        }
    }
    running
}

/// 按精确应用包路径与可执行文件名匹配受支持浏览器进程及其辅助服务，避免子串误判。
fn classify_process_command(command: &str) -> Option<BrowserKind> {
    let basename = Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(command);

    if matches_safari(command, basename) {
        return Some(BrowserKind::Safari);
    }
    if matches_chrome(command, basename) {
        return Some(BrowserKind::Chrome);
    }
    if matches_arc(command, basename) {
        return Some(BrowserKind::Arc);
    }
    if matches_edge(command, basename) {
        return Some(BrowserKind::Edge);
    }
    if matches_brave(command, basename) {
        return Some(BrowserKind::Brave);
    }
    if matches_firefox(command, basename) {
        return Some(BrowserKind::Firefox);
    }
    None
}

/// 判断进程命令是否归属于 Safari 浏览器、预览版或其 XPCServices 辅助服务。
fn matches_safari(command: &str, basename: &str) -> bool {
    basename == "Safari"
        || basename == "SafariTechnologyPreview"
        || command.contains("/Safari.app/Contents/")
        || command.contains("/Safari Technology Preview.app/Contents/")
}

/// 判断进程命令是否归属于 Google Chrome 浏览器主进程或渲染子进程。
fn matches_chrome(command: &str, basename: &str) -> bool {
    basename == "Google Chrome"
        || basename == "Google Chrome Helper"
        || command.contains("/Google Chrome.app/Contents/")
}

/// 判断进程命令是否归属于 Arc 浏览器主进程或子进程。
fn matches_arc(command: &str, basename: &str) -> bool {
    basename == "Arc" || basename == "Arc Helper" || command.contains("/Arc.app/Contents/")
}

/// 判断进程命令是否归属于 Microsoft Edge 浏览器主进程或子进程。
fn matches_edge(command: &str, basename: &str) -> bool {
    basename == "Microsoft Edge"
        || basename == "Microsoft Edge Helper"
        || command.contains("/Microsoft Edge.app/Contents/")
}

/// 判断进程命令是否归属于 Brave 浏览器主进程或子进程。
fn matches_brave(command: &str, basename: &str) -> bool {
    basename == "Brave Browser"
        || basename == "Brave Browser Helper"
        || command.contains("/Brave Browser.app/Contents/")
}

/// 判断进程命令是否归属于 Firefox 正式版、Developer Edition、Nightly 或内容辅助进程。
fn matches_firefox(command: &str, basename: &str) -> bool {
    basename.eq_ignore_ascii_case("firefox")
        || basename.eq_ignore_ascii_case("firefox-bin")
        || basename.eq_ignore_ascii_case("plugin-container")
        || command.contains("/Firefox.app/Contents/")
        || command.contains("/Firefox Developer Edition.app/Contents/")
        || command.contains("/Firefox Nightly.app/Contents/")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证进程命令解析可识别全部受支持浏览器及辅助进程，且不误判相似名称应用。
    #[test]
    fn parse_ps_output_matches_browsers_and_helpers_without_false_positives() {
        let sample = "\
/System/Library/CoreServices/Applications/Archive Utility.app/Contents/MacOS/Archive Utility
/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.History.xpc/Contents/MacOS/com.apple.Safari.History
/Applications/Google Chrome.app/Contents/MacOS/Google Chrome
/Applications/Arc.app/Contents/MacOS/Arc
/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox
/usr/sbin/syslogd
ChromeDriver
";
        let running = parse_running_browsers_from_ps_output(sample);
        assert!(running.contains(&BrowserKind::Safari));
        assert!(running.contains(&BrowserKind::Chrome));
        assert!(running.contains(&BrowserKind::Arc));
        assert!(running.contains(&BrowserKind::Firefox));
        assert!(!running.contains(&BrowserKind::Edge));
        assert!(!running.contains(&BrowserKind::Brave));

        let nightly = parse_running_browsers_from_ps_output(
            "/Applications/Firefox Nightly.app/Contents/MacOS/plugin-container\n",
        );
        assert!(nightly.contains(&BrowserKind::Firefox));

        let archive_only = parse_running_browsers_from_ps_output(
            "/System/Library/CoreServices/Applications/Archive Utility.app/Contents/MacOS/Archive Utility\n",
        );
        assert!(archive_only.is_empty());
    }

    /// 验证进程查询超时、启动失败或非零退出时严格失败闭环返回错误。
    #[test]
    fn resolve_running_browsers_fails_closed_on_ps_error_or_nonzero_exit() {
        assert!(resolve_running_browsers_from_ps_result(Err("timeout".to_string())).is_err());
        assert!(resolve_running_browsers_from_ps_result(Ok((false, String::new()))).is_err());
        let ok = resolve_running_browsers_from_ps_result(Ok((
            true,
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser\n".to_string(),
        )));
        assert!(ok.is_ok_and(|set| set.contains(&BrowserKind::Brave)));
    }
}
