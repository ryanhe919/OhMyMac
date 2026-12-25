//! 实现浏览器管家（Browser Care）0700 私有桥接目录、0600 原子快照持久化与引擎门面编排。

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityModule, ActivityStatus, BROWSER_CARE_DEFAULT_IDLE_MINUTES,
    BROWSER_CARE_DEFAULT_STALE_SECS, BrowserCareActionKind, BrowserCareActionRequest,
    BrowserCareActionResult, BrowserCareBrowserSnapshot, BrowserCareHostInstallEntry,
    BrowserCareOverview, BrowserCareRegisterRequest, ChromiumBrowserKind, DomainError,
    NewActivityEvent,
};

use crate::OhMyMacEngine;
use crate::browser_care_host::{
    BrowserCareIpcRequest, dispatch_ipc_action, socket_path_for_browser,
};
use crate::browser_care_manifest::{
    default_app_support_root, ensure_no_symlink_components, inspect_host_installations_in,
    register_browser_care_host_in, unregister_browser_care_host_in,
};
use crate::browser_care_protocol::{
    MAX_NATIVE_MESSAGE_BYTES, NativeTelemetryPayload, validate_domain_label, validate_idle_minutes,
};

pub const BROWSER_CARE_DIR_ENV: &str = "OHMYMAC_BROWSER_CARE_DIR"; // 覆盖浏览器管家私有桥接目录的环境变量名
const MAX_SNAPSHOT_FILE_BYTES: u64 = MAX_NATIVE_MESSAGE_BYTES as u64; // 单个浏览器快照 JSON 文件的最大合法字节数

static IPC_REQUEST_SEQ: AtomicU64 = AtomicU64::new(1); // 本地动作派发与临时文件名的进程级递增序号

/// 解析浏览器管家本地私有桥接目录路径（优先级：显式参数 > 环境变量 > 系统应用支持目录）。
pub fn resolve_bridge_dir(override_dir: Option<&Path>) -> Result<PathBuf, DomainError> {
    if let Some(explicit) = override_dir {
        return Ok(explicit.to_path_buf());
    }
    if let Ok(env_val) = std::env::var(BROWSER_CARE_DIR_ENV) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Ok(default_app_support_root()?
        .join("OhMyMac")
        .join("browser-care"))
}

/// 确保本地桥接目录非符号链接、归属当前有效 UID 且严格满足 0700 私有权限。
pub fn ensure_secure_bridge_dir(dir: &Path) -> Result<PathBuf, DomainError> {
    if !dir.is_absolute() {
        return Err(DomainError::InvalidArgument(format!(
            "browser care bridge dir must be absolute: {}",
            dir.display()
        )));
    }
    ensure_no_symlink_components(dir)?;
    let expected_uid = current_effective_uid();

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DomainError::ProtectedPath {
                    path: dir.to_path_buf(),
                    reason: "bridge dir must be a real non-symlink directory".to_string(),
                });
            }
            if meta.uid() != expected_uid {
                return Err(DomainError::ProtectedPath {
                    path: dir.to_path_buf(),
                    reason: "bridge dir owner UID mismatch".to_string(),
                });
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(DomainError::ProtectedPath {
                    path: dir.to_path_buf(),
                    reason: "bridge dir permissions must be 0700 (no group/other access)"
                        .to_string(),
                });
            }
            Ok(dir.to_path_buf())
        }
        Err(_) => {
            if let Some(parent) = dir.parent() {
                ensure_no_symlink_components(parent)?;
                fs::create_dir_all(parent).map_err(|source| DomainError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|source| DomainError::Io {
                    path: dir.to_path_buf(),
                    source,
                })?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                DomainError::Io {
                    path: dir.to_path_buf(),
                    source,
                }
            })?;
            Ok(dir.to_path_buf())
        }
    }
}

/// 返回指定浏览器在桥接目录中的快照 JSON 文件路径。
pub fn snapshot_path_for_browser(bridge_dir: &Path, browser: ChromiumBrowserKind) -> PathBuf {
    bridge_dir.join(format!("snapshot_{}.json", browser.id()))
}

/// 使用 0600 私有权限、O_NOFOLLOW 临时文件与原子重命名安全持久化单浏览器遥测快照。
pub fn write_snapshot_atomic(
    bridge_dir: &Path,
    payload: &NativeTelemetryPayload,
) -> Result<PathBuf, DomainError> {
    let secure_dir = ensure_secure_bridge_dir(bridge_dir)?;
    let target = snapshot_path_for_browser(&secure_dir, payload.browser);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DomainError::ProtectedPath {
            path: target,
            reason: "snapshot target must not be a symlink".to_string(),
        });
    }

    let bytes = serde_json::to_vec(payload).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to serialize telemetry snapshot: {err}"))
    })?;
    if bytes.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(DomainError::InvalidArgument(
            "serialized telemetry snapshot exceeds 256 KiB bound".to_string(),
        ));
    }

    let seq = IPC_REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = secure_dir.join(format!(
        ".snapshot_{}.tmp.{}.{seq}",
        payload.browser.id(),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|source| DomainError::Io {
            path: tmp_path.clone(),
            source,
        })?;

    if let Err(source) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::Io {
            path: target,
            source,
        });
    }
    Ok(target)
}

/// 读取桥接目录中全部有效非符号链接浏览器快照并按超时阈值标记连接状态。
pub fn read_browser_snapshots(
    bridge_dir: &Path,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
) -> (Vec<BrowserCareBrowserSnapshot>, Vec<String>) {
    let mut snapshots = Vec::new();
    let mut warnings = Vec::new();
    let expected_uid = current_effective_uid();

    if fs::symlink_metadata(bridge_dir).is_err() {
        return (snapshots, warnings);
    }
    if let Err(err) = ensure_secure_bridge_dir(bridge_dir) {
        warnings.push(format!("Browser Care bridge security check failed: {err}"));
        return (snapshots, warnings);
    }

    for browser in ChromiumBrowserKind::all() {
        let path = snapshot_path_for_browser(bridge_dir, browser);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            warnings.push(format!("Skipped unsafe snapshot path: {}", path.display()));
            continue;
        }
        if meta.uid() != expected_uid || meta.len() > MAX_SNAPSHOT_FILE_BYTES {
            warnings.push(format!(
                "Skipped invalid snapshot metadata: {}",
                path.display()
            ));
            continue;
        }
        if let Some(payload) = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<NativeTelemetryPayload>(&raw).ok())
        {
            snapshots.push(build_browser_snapshot(
                payload,
                now_epoch_secs,
                stale_threshold_secs,
            ));
        } else {
            warnings.push(format!(
                "Ignored malformed snapshot JSON for {}",
                browser.display_name()
            ));
        }
    }
    (snapshots, warnings)
}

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
        let (browsers, warnings) = read_browser_snapshots(bridge_dir, now_secs, stale_secs);
        let host_installations = inspect_host_installations_in(app_support_root);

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

    /// 在指定私有桥接目录中通过同 UID 域套接字向扩展宿主派发单次标签治理动作。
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
        let mut contacted = 0u32;
        let mut total_affected = 0u32;
        let mut total_skipped = 0u32;
        let mut errors: Vec<String> = Vec::new();

        for browser in candidates {
            let sock_path = socket_path_for_browser(bridge_dir, browser);
            if !is_regular_socket(&sock_path) {
                continue;
            }
            let ipc_req = BrowserCareIpcRequest {
                request_id: next_ipc_request_id(browser),
                action: request.action.opcode().to_string(),
                min_idle_minutes: effective_idle,
                domain: normalized_domain.clone(),
            };
            match dispatch_ipc_action(&sock_path, &ipc_req).await {
                Ok(reply) => {
                    contacted = contacted.saturating_add(1);
                    if reply.succeeded {
                        total_affected = total_affected.saturating_add(reply.affected_tabs);
                        total_skipped = total_skipped.saturating_add(reply.skipped_protected_tabs);
                    } else if let Some(msg) = reply.error {
                        errors.push(format!("{}: {msg}", browser.display_name()));
                    }
                }
                Err(err) => errors.push(format!("{}: {err}", browser.display_name())),
            }
        }

        if contacted == 0 {
            return Ok(disconnected_action_result(request.action, request.browser));
        }
        let succeeded = errors.is_empty();
        let summary = build_action_summary(request.action, total_affected, total_skipped);
        if succeeded && total_affected > 0 {
            self.record_browser_care_activity(request.action, total_affected, &summary);
        }
        Ok(BrowserCareActionResult {
            succeeded,
            action: request.action,
            affected_tabs: total_affected,
            skipped_protected_tabs: total_skipped,
            summary,
            error: (!errors.is_empty()).then(|| errors.join("; ")),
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
            status: ActivityStatus::Succeeded,
        });
    }
}

/// 将单条协议遥测快照结合超时阈值转换为领域快照模型。
fn build_browser_snapshot(
    payload: NativeTelemetryPayload,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
) -> BrowserCareBrowserSnapshot {
    let age = now_epoch_secs.saturating_sub(payload.updated_epoch_secs);
    let connected =
        payload.updated_epoch_secs > 0 && age >= 0 && (age as u64) <= stale_threshold_secs;
    BrowserCareBrowserSnapshot {
        browser: payload.browser,
        display_name: payload.browser.display_name().to_string(),
        connected,
        updated_epoch_secs: payload.updated_epoch_secs,
        total_tabs: payload.total_tabs,
        duplicate_tabs: payload.duplicate_tabs,
        inactive_tabs: payload.inactive_tabs,
        discarded_tabs: payload.discarded_tabs,
        pinned_tabs: payload.pinned_tabs,
        audible_tabs: payload.audible_tabs,
        domains: payload.domains.into_iter().map(Into::into).collect(),
    }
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

/// 判断给定路径是否为存在且非符号链接的 Unix 域套接字文件。
fn is_regular_socket(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.file_type().is_socket())
        .unwrap_or(false)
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

/// 获取当前进程的有效 Unix 用户标识（geteuid）。
pub(crate) fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 获取当前系统的 Unix 秒级时间戳。
fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
