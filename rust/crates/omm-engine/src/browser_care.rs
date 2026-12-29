//! 实现核心引擎的浏览器管家（Browser Care）实时总览聚合、多浏览器并发动作派发与宿主清单管理门面。

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityModule, ActivityStatus, BROWSER_CARE_DEFAULT_IDLE_MINUTES,
    BROWSER_CARE_DEFAULT_STALE_SECS, BrowserCareActionKind, BrowserCareActionRequest,
    BrowserCareActionResult, BrowserCareHostInstallEntry, BrowserCareOverview,
    BrowserCareRegisterRequest, ChromiumBrowserKind, DomainError, NewActivityEvent,
};
use tokio::task::JoinSet;

use crate::OhMyMacEngine;
use crate::browser_care_host::{BrowserCareIpcRequest, IpcDispatchError, dispatch_ipc_action};
use crate::browser_care_manifest::{
    default_app_support_root, inspect_host_installations_with_warnings_in,
    register_browser_care_host_in, unregister_browser_care_host_in,
};
use crate::browser_care_protocol::{validate_domain_label, validate_idle_minutes};
use crate::browser_care_store::{
    discover_browser_sockets, ensure_secure_bridge_dir, read_browser_snapshots, resolve_bridge_dir,
};

static IPC_REQUEST_SEQ: AtomicU64 = AtomicU64::new(1); // 本地动作派发的进程级递增请求序号

impl OhMyMacEngine {
    /// 获取当前本机全部 Chromium 浏览器的实时标签负载总览与 Native Messaging 宿主注册状态。
    pub fn browser_care_overview(&self) -> BrowserCareOverview {
        if let Some((ref bridge_dir, ref app_support)) = self.browser_care_dirs {
            return self.browser_care_overview_with_dirs(bridge_dir, app_support);
        }
        let bridge_dir = match resolve_bridge_dir(None) {
            Ok(dir) => dir,
            Err(err) => {
                return BrowserCareOverview {
                    warnings: vec![err.to_string()],
                    ..BrowserCareOverview::default()
                };
            }
        };
        let app_support = match default_app_support_root() {
            Ok(dir) => dir,
            Err(err) => {
                return BrowserCareOverview {
                    warnings: vec![err.to_string()],
                    ..BrowserCareOverview::default()
                };
            }
        };
        self.browser_care_overview_with_dirs(&bridge_dir, &app_support)
    }

    /// 使用指定桥接目录与应用支持目录读取浏览器管家实时总览（便于测试与 CLI 指定目录）。
    pub fn browser_care_overview_with_dirs(
        &self,
        bridge_dir: &Path,
        app_support_root: &Path,
    ) -> BrowserCareOverview {
        let now_secs = current_epoch_secs();
        let stale_secs = BROWSER_CARE_DEFAULT_STALE_SECS;
        let (browsers, mut warnings) = read_browser_snapshots(bridge_dir, now_secs, stale_secs);
        let (host_installations, host_warnings) =
            inspect_host_installations_with_warnings_in(app_support_root);
        warnings.extend(host_warnings);

        let mut overview = BrowserCareOverview {
            browsers,
            host_installations,
            stale_threshold_secs: stale_secs,
            warnings,
            ..BrowserCareOverview::default()
        };
        for snap in &overview.browsers {
            if snap.connected {
                overview.connected_browser_count =
                    overview.connected_browser_count.saturating_add(1);
                overview.total_tabs = overview.total_tabs.saturating_add(snap.total_tabs);
                overview.total_duplicate_tabs = overview
                    .total_duplicate_tabs
                    .saturating_add(snap.duplicate_tabs);
                overview.total_inactive_tabs = overview
                    .total_inactive_tabs
                    .saturating_add(snap.inactive_tabs);
                overview.total_discarded_tabs = overview
                    .total_discarded_tabs
                    .saturating_add(snap.discarded_tabs);
            }
        }
        overview
    }

    /// 向已连接的本地 Browser Care 扩展宿主派发单次标签治理动作并在成功时记录活动历史。
    pub async fn execute_browser_care_action(
        &self,
        request: BrowserCareActionRequest,
    ) -> Result<BrowserCareActionResult, DomainError> {
        if let Some((ref bridge_dir, _)) = self.browser_care_dirs {
            return self
                .execute_browser_care_action_in(bridge_dir, request)
                .await;
        }
        let bridge_dir = resolve_bridge_dir(None)?;
        self.execute_browser_care_action_in(&bridge_dir, request)
            .await
    }

    /// 在指定私有桥接目录中通过同 UID 域套接字并发向各在线扩展宿主派发单次标签治理动作。
    pub async fn execute_browser_care_action_in(
        &self,
        bridge_dir: &Path,
        request: BrowserCareActionRequest,
    ) -> Result<BrowserCareActionResult, DomainError> {
        let normalized_domain = validate_action_domain(&request)?;
        let effective_idle = if request.min_idle_minutes == 0 {
            BROWSER_CARE_DEFAULT_IDLE_MINUTES
        } else {
            validate_idle_minutes(request.min_idle_minutes)?
        };
        if fs::symlink_metadata(bridge_dir).is_err() {
            return Ok(disconnected_action_result(request.action, request.browser));
        }
        ensure_secure_bridge_dir(bridge_dir)?;

        let candidates = request
            .browser
            .map_or_else(ChromiumBrowserKind::all, |specific| vec![specific]);
        let mut join_set = JoinSet::new();
        for browser in candidates {
            for sock_path in discover_browser_sockets(bridge_dir, browser) {
                let ipc_req = BrowserCareIpcRequest {
                    request_id: next_ipc_request_id(browser),
                    action: request.action.opcode().to_string(),
                    min_idle_minutes: effective_idle,
                    domain: normalized_domain.clone(),
                };
                join_set.spawn(async move {
                    let outcome = dispatch_ipc_action(&sock_path, &ipc_req).await;
                    (browser, outcome)
                });
            }
        }

        let agg = collect_action_outcomes(&mut join_set).await;
        if agg.contacted == 0 && agg.errors.is_empty() {
            return Ok(disconnected_action_result(request.action, request.browser));
        }
        let succeeded = agg.contacted > 0 && agg.errors.is_empty();
        let summary = build_action_summary(request.action, agg.affected, agg.skipped);
        if agg.affected > 0 {
            let status = if succeeded {
                ActivityStatus::Succeeded
            } else {
                ActivityStatus::Partial
            };
            self.record_browser_care_activity(request.action, agg.affected, &summary, status);
        }
        Ok(BrowserCareActionResult {
            succeeded,
            action: request.action,
            affected_tabs: agg.affected,
            skipped_protected_tabs: agg.skipped,
            summary,
            error: (!agg.errors.is_empty()).then(|| agg.errors.join("; ")),
        })
    }

    /// 向默认浏览器应用支持目录写入严格白名单绑定的 Native Messaging Host 清单。
    pub fn register_browser_care_host(
        &self,
        request: BrowserCareRegisterRequest,
    ) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
        if let Some((_, ref app_support)) = self.browser_care_dirs {
            return self.register_browser_care_host_in(app_support, request);
        }
        let app_support = default_app_support_root()?;
        self.register_browser_care_host_in(&app_support, request)
    }

    /// 向指定浏览器应用支持目录写入 Native Messaging Host 清单（便于隔离测试）。
    pub fn register_browser_care_host_in(
        &self,
        app_support_root: &Path,
        request: BrowserCareRegisterRequest,
    ) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
        register_browser_care_host_in(app_support_root, &request)
    }

    /// 从默认浏览器应用支持目录安全移除已注册的 Native Messaging Host 清单。
    pub fn unregister_browser_care_host(
        &self,
        browsers: Vec<ChromiumBrowserKind>,
    ) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
        if let Some((_, ref app_support)) = self.browser_care_dirs {
            return self.unregister_browser_care_host_in(app_support, browsers);
        }
        let app_support = default_app_support_root()?;
        self.unregister_browser_care_host_in(&app_support, browsers)
    }

    /// 从指定浏览器应用支持目录安全移除 Native Messaging Host 清单（便于隔离测试）。
    pub fn unregister_browser_care_host_in(
        &self,
        app_support_root: &Path,
        browsers: Vec<ChromiumBrowserKind>,
    ) -> Result<Vec<BrowserCareHostInstallEntry>, DomainError> {
        unregister_browser_care_host_in(app_support_root, &browsers)
    }

    /// 将真实生效的浏览器标签治理动作写入持久化活动历史。
    fn record_browser_care_activity(
        &self,
        action: BrowserCareActionKind,
        affected_tabs: u32,
        summary: &str,
        status: ActivityStatus,
    ) {
        let title = match action {
            BrowserCareActionKind::CloseDuplicates => "Browser Care: Closed Duplicate Tabs",
            BrowserCareActionKind::DiscardInactive => "Browser Care: Discarded Inactive Tabs",
            BrowserCareActionKind::CloseDomainTabs => "Browser Care: Closed Domain Tabs",
        };
        let _ = self.persistent_store.record_activity(NewActivityEvent {
            module: ActivityModule::Performance,
            action: "browser_care_cleanup".to_string(),
            title: title.to_string(),
            detail: Some(summary.to_string()),
            reclaimed_bytes: 0,
            item_count: affected_tabs,
            status,
        });
    }
}

/// 聚合多浏览器并发动作派发结果的中间结构。
struct ActionAggregation {
    contacted: u32,
    affected: u32,
    skipped: u32,
    errors: Vec<String>,
}

/// 汇聚全部并发浏览器套接字动作回执，将过期拒绝连接视作离线并在部分失败时保留完整错误列表。
async fn collect_action_outcomes(
    join_set: &mut JoinSet<(
        ChromiumBrowserKind,
        Result<crate::NativeActionResultPayload, IpcDispatchError>,
    )>,
) -> ActionAggregation {
    let mut agg = ActionAggregation {
        contacted: 0,
        affected: 0,
        skipped: 0,
        errors: Vec::new(),
    };
    while let Some(joined) = join_set.join_next().await {
        let Ok((browser, outcome)) = joined else {
            continue;
        };
        match outcome {
            Ok(reply) => {
                agg.contacted = agg.contacted.saturating_add(1);
                if reply.succeeded {
                    agg.affected = agg.affected.saturating_add(reply.affected_tabs);
                    agg.skipped = agg.skipped.saturating_add(reply.skipped_protected_tabs);
                } else {
                    let msg = reply.error.filter(|s| !s.is_empty()).unwrap_or_else(|| {
                        "Browser Care extension rejected the action".to_string()
                    });
                    agg.errors
                        .push(format!("{}: {msg}", browser.display_name()));
                }
            }
            Err(IpcDispatchError::Disconnected) => {}
            Err(IpcDispatchError::Failed(err)) => {
                agg.errors
                    .push(format!("{}: {err}", browser.display_name()));
            }
        }
    }
    agg
}

/// 校验按域名批量关闭动作必须携带合法标准化主机域名。
fn validate_action_domain(
    request: &BrowserCareActionRequest,
) -> Result<Option<String>, DomainError> {
    if request.action != BrowserCareActionKind::CloseDomainTabs {
        return Ok(None);
    }
    let raw = request.domain.as_deref().ok_or_else(|| {
        DomainError::InvalidArgument("close_domain_tabs requires a target domain".to_string())
    })?;
    Ok(Some(validate_domain_label(raw)?))
}

/// 构造无在线浏览器宿主可连接时的非致命结构化动作失败回执。
fn disconnected_action_result(
    action: BrowserCareActionKind,
    browser: Option<ChromiumBrowserKind>,
) -> BrowserCareActionResult {
    let target_label = browser
        .map(|b| b.display_name().to_string())
        .unwrap_or_else(|| "any Chromium browser".to_string());
    let msg = format!(
        "No active Browser Care extension host connected for {target_label}. Open your browser with the OhMyMac Browser Care extension enabled."
    );
    BrowserCareActionResult {
        succeeded: false,
        action,
        affected_tabs: 0,
        skipped_protected_tabs: 0,
        summary: msg.clone(),
        error: Some(msg),
    }
}

/// 生成人类可读的浏览器标签清理动作汇总文案。
fn build_action_summary(
    action: BrowserCareActionKind,
    affected_tabs: u32,
    skipped_protected_tabs: u32,
) -> String {
    let verb = match action {
        BrowserCareActionKind::DiscardInactive => "Discarded",
        BrowserCareActionKind::CloseDuplicates | BrowserCareActionKind::CloseDomainTabs => "Closed",
    };
    if skipped_protected_tabs > 0 {
        format!(
            "{verb} {affected_tabs} tab(s); protected {skipped_protected_tabs} active/pinned/audible tab(s)."
        )
    } else {
        format!("{verb} {affected_tabs} tab(s).")
    }
}

/// 生成单次本地套接字动作派发的唯一关联追踪编号。
fn next_ipc_request_id(browser: ChromiumBrowserKind) -> String {
    let seq = IPC_REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("bc-{}-{}-{seq}", browser.id(), std::process::id())
}

/// 获取当前系统的 Unix 秒级时间戳。
fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
