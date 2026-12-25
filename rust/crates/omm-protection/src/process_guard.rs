//! 提供运行中浏览器进程精确识别与防误匹配保护能力。

use std::collections::HashSet;
use std::path::Path;

use omm_domain::BrowserKind;

#[cfg(target_os = "macos")]
const PS_TIMEOUT_SECS: u64 = 3; // 枚举系统进程表的子进程超时秒数

/// 检测当前宿主机上正在运行且受隐私清理保护的浏览器集合。
pub fn detect_running_browsers() -> HashSet<BrowserKind> {
    #[cfg(target_os = "macos")]
    {
        use std::time::Duration;

        let Ok(output) = omm_scanner::run_command_output_sync(
            Path::new("/bin/ps"),
            &["-axo", "comm="],
            Duration::from_secs(PS_TIMEOUT_SECS),
        ) else {
            tracing::warn!("failed to query running processes for browser guard");
            return HashSet::new();
        };
        if !output.status.success() {
            return HashSet::new();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_running_browsers_from_ps_output(&stdout)
    }
    #[cfg(not(target_os = "macos"))]
    {
        HashSet::new()
    }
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

/// 按精确应用包路径与可执行文件名匹配受支持浏览器进程，避免子串误判。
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

/// 判断进程命令是否归属于 Safari 浏览器或其预览版。
fn matches_safari(command: &str, basename: &str) -> bool {
    basename == "Safari"
        || basename == "SafariTechnologyPreview"
        || command.contains("/Safari.app/Contents/MacOS/")
        || command.contains("/Safari Technology Preview.app/Contents/MacOS/")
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

/// 判断进程命令是否归属于 Firefox 浏览器主进程或内容进程。
fn matches_firefox(command: &str, basename: &str) -> bool {
    basename.eq_ignore_ascii_case("firefox")
        || basename.eq_ignore_ascii_case("firefox-bin")
        || command.contains("/Firefox.app/Contents/")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证进程命令解析可识别全部受支持浏览器且不误判相似名称应用。
    #[test]
    fn parse_ps_output_matches_browsers_without_false_positives() {
        let sample = "\
/System/Library/CoreServices/Applications/Archive Utility.app/Contents/MacOS/Archive Utility
/Applications/Google Chrome.app/Contents/MacOS/Google Chrome
/Applications/Arc.app/Contents/MacOS/Arc
/Applications/Firefox.app/Contents/MacOS/firefox
/usr/sbin/syslogd
ChromeDriver
";
        let running = parse_running_browsers_from_ps_output(sample);
        assert!(running.contains(&BrowserKind::Chrome));
        assert!(running.contains(&BrowserKind::Arc));
        assert!(running.contains(&BrowserKind::Firefox));
        assert!(!running.contains(&BrowserKind::Safari));
        assert!(!running.contains(&BrowserKind::Edge));
        assert!(!running.contains(&BrowserKind::Brave));

        let archive_only = parse_running_browsers_from_ps_output(
            "/System/Library/CoreServices/Applications/Archive Utility.app/Contents/MacOS/Archive Utility\n",
        );
        assert!(archive_only.is_empty());
    }
}
