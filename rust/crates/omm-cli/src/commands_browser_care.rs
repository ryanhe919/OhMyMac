//! 实现 `omm browser-care` 宿主循环、状态查询、清单安装卸载与标签治理动作子命令处理。

use std::path::PathBuf;
use std::process::ExitCode;

use omm_domain::{
    BrowserCareActionKind, BrowserCareActionRequest, BrowserCareHostInstallEntry,
    BrowserCareOverview, BrowserCareRegisterRequest, ChromiumBrowserKind,
};
use omm_engine::{
    OhMyMacEngine, default_app_support_root, resolve_bridge_dir, run_native_messaging_host,
};

use crate::args::{
    BrowserCareActionArgs, BrowserCareCommand, BrowserCareHostArgs, BrowserCareInstallArgs,
    BrowserCareStatusArgs, BrowserCareUninstallArgs,
};
use crate::output::{EXIT_CODE_REJECTED, print_json_result};

/// 根据解析后的 `browser-care` 子命令分发到对应处理器。
pub async fn run_browser_care(
    engine: &OhMyMacEngine,
    action: BrowserCareCommand,
    json: bool,
) -> ExitCode {
    match action {
        BrowserCareCommand::Host(args) => run_host(args).await,
        BrowserCareCommand::Status(args) => run_status(engine, args, json),
        BrowserCareCommand::InstallHost(args) => run_install_host(engine, args, json),
        BrowserCareCommand::UninstallHost(args) => run_uninstall_host(engine, args, json),
        BrowserCareCommand::Action(args) => run_action(engine, args, json).await,
    }
}

/// 启动长生命周期 Chromium Native Messaging 4 字节小端长度前缀标准输入输出宿主循环。
pub async fn run_host(args: BrowserCareHostArgs) -> ExitCode {
    let browser = match args.browser.as_deref() {
        Some(raw) => match ChromiumBrowserKind::from_id(raw) {
            Some(kind) => Some(kind),
            None => {
                eprintln!("Error: unsupported Chromium browser '{raw}'");
                return ExitCode::from(EXIT_CODE_REJECTED);
            }
        },
        None => None,
    };
    match run_native_messaging_host(args.bridge_dir, browser).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: native messaging host exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 查询并输出各 Chromium 浏览器实时标签负载与 Native Messaging 宿主注册状态。
fn run_status(engine: &OhMyMacEngine, args: BrowserCareStatusArgs, json: bool) -> ExitCode {
    let overview = resolve_overview(engine, args.bridge_dir, args.app_support_dir);
    if json {
        return print_json_result(serde_json::to_string_pretty(&overview));
    }
    print_overview_table(&overview);
    ExitCode::SUCCESS
}

/// 校验参数并安装 Chromium Native Messaging Host 清单文件。
fn run_install_host(engine: &OhMyMacEngine, args: BrowserCareInstallArgs, json: bool) -> ExitCode {
    let browsers = match parse_browser_list(&args.browser) {
        Ok(list) => list,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::from(EXIT_CODE_REJECTED);
        }
    };
    let request = BrowserCareRegisterRequest {
        extension_id: args.extension_id,
        browsers,
        host_executable_path: args
            .host_path
            .map(|path| path.to_string_lossy().into_owned()),
    };
    let result = match args.app_support_dir {
        Some(ref dir) => engine.register_browser_care_host_in(dir, request),
        None => engine.register_browser_care_host(request),
    };
    match result {
        Ok(entries) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&entries));
            }
            print_install_entries(&entries);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(EXIT_CODE_REJECTED)
        }
    }
}

/// 安全移除目标 Chromium 浏览器的 Native Messaging Host 清单文件。
fn run_uninstall_host(
    engine: &OhMyMacEngine,
    args: BrowserCareUninstallArgs,
    json: bool,
) -> ExitCode {
    let browsers = match parse_browser_list(&args.browser) {
        Ok(list) => list,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::from(EXIT_CODE_REJECTED);
        }
    };
    let result = match args.app_support_dir {
        Some(ref dir) => engine.unregister_browser_care_host_in(dir, browsers),
        None => engine.unregister_browser_care_host(browsers),
    };
    match result {
        Ok(entries) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&entries));
            }
            print_install_entries(&entries);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(EXIT_CODE_REJECTED)
        }
    }
}

/// 通过私有本地套接字向在线浏览器扩展派发单次标签治理动作并汇报结果。
async fn run_action(engine: &OhMyMacEngine, args: BrowserCareActionArgs, json: bool) -> ExitCode {
    let Some(action_kind) = BrowserCareActionKind::from_opcode(&args.kind) else {
        eprintln!(
            "Error: unsupported action '{}'; expected close-duplicates, discard-inactive, or close-domain",
            args.kind
        );
        return ExitCode::from(EXIT_CODE_REJECTED);
    };
    let browser = match args.browser.as_deref() {
        Some(raw) => match ChromiumBrowserKind::from_id(raw) {
            Some(kind) => Some(kind),
            None => {
                eprintln!("Error: unsupported Chromium browser '{raw}'");
                return ExitCode::from(EXIT_CODE_REJECTED);
            }
        },
        None => None,
    };
    let request = BrowserCareActionRequest {
        action: action_kind,
        browser,
        min_idle_minutes: args.min_idle_minutes,
        domain: args.domain,
    };
    let outcome = match args.bridge_dir {
        Some(ref dir) => engine.execute_browser_care_action_in(dir, request).await,
        None => engine.execute_browser_care_action(request).await,
    };
    match outcome {
        Ok(result) => {
            if json {
                let code = print_json_result(serde_json::to_string_pretty(&result));
                return if code == ExitCode::SUCCESS && result.succeeded {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
            println!("{}", result.summary);
            if result.succeeded {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(EXIT_CODE_REJECTED)
        }
    }
}

/// 按是否显式指定目录覆写来查询浏览器管家实时总览。
pub(crate) fn resolve_overview(
    engine: &OhMyMacEngine,
    bridge_dir: Option<PathBuf>,
    app_support_dir: Option<PathBuf>,
) -> BrowserCareOverview {
    if bridge_dir.is_none() && app_support_dir.is_none() {
        return engine.browser_care_overview();
    }
    let resolved_bridge = match resolve_bridge_dir(bridge_dir.as_deref()) {
        Ok(path) => path,
        Err(err) => {
            return BrowserCareOverview {
                warnings: vec![err.to_string()],
                ..BrowserCareOverview::default()
            };
        }
    };
    let resolved_support = match app_support_dir {
        Some(dir) => dir,
        None => match default_app_support_root() {
            Ok(dir) => dir,
            Err(err) => {
                return BrowserCareOverview {
                    warnings: vec![err.to_string()],
                    ..BrowserCareOverview::default()
                };
            }
        },
    };
    engine.browser_care_overview_with_dirs(&resolved_bridge, &resolved_support)
}

/// 解析目标浏览器参数列表（支持 `all` 展开为四款受支持 Chromium 浏览器）。
pub(crate) fn parse_browser_list(values: &[String]) -> Result<Vec<ChromiumBrowserKind>, String> {
    let mut parsed = Vec::new();
    for raw in values {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed == "all" {
            return Ok(ChromiumBrowserKind::all());
        }
        let Some(kind) = ChromiumBrowserKind::from_id(&trimmed) else {
            return Err(format!(
                "unsupported browser '{raw}'; expected chrome, arc, edge, brave, or all"
            ));
        };
        if !parsed.contains(&kind) {
            parsed.push(kind);
        }
    }
    if parsed.is_empty() {
        return Ok(ChromiumBrowserKind::all());
    }
    Ok(parsed)
}

/// 以表格形式打印浏览器管家总览与宿主注册明细。
pub(crate) fn print_overview_table(overview: &BrowserCareOverview) {
    println!(
        "Browser Care: {} connected | {} tabs | {} duplicates | {} inactive | {} discarded",
        overview.connected_browser_count,
        overview.total_tabs,
        overview.total_duplicate_tabs,
        overview.total_inactive_tabs,
        overview.total_discarded_tabs
    );
    for snap in &overview.browsers {
        let state = if snap.connected { "online" } else { "offline" };
        println!(
            "  - {:16} [{}] tabs={} dup={} idle={} discarded={}",
            snap.display_name,
            state,
            snap.total_tabs,
            snap.duplicate_tabs,
            snap.inactive_tabs,
            snap.discarded_tabs
        );
    }
    print_install_entries(&overview.host_installations);
}

/// 以简洁行格式打印各浏览器的 Native Messaging Host 注册状态。
fn print_install_entries(entries: &[BrowserCareHostInstallEntry]) {
    println!("Native Messaging Host Manifests:");
    for entry in entries {
        let status = if entry.installed {
            "installed"
        } else {
            "not installed"
        };
        println!(
            "  - {:16} [{}] {}",
            entry.display_name, status, entry.manifest_path
        );
    }
}
