//! 实现浏览器管家（Browser Care）0700 私有桥接目录、无 TOCTOU 0600 原子快照持久化与多配置文件聚合读取。

#[path = "browser_care_socket.rs"]
mod socket;

use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{
    BrowserCareBrowserSnapshot, BrowserCareDomainSummary, ChromiumBrowserKind, DomainError,
};

use crate::browser_care_manifest::{default_app_support_root, ensure_no_symlink_components};
use crate::browser_care_protocol::{
    MAX_NATIVE_DOMAINS_PER_SNAPSHOT, MAX_NATIVE_MESSAGE_BYTES, NativeTelemetryDomain,
    NativeTelemetryPayload, validate_telemetry_payload,
};

pub(crate) use socket::{
    ClaimedBrowserSocket, SocketLiveness, claim_browser_socket_listener, current_effective_uid,
    discover_browser_sockets, parse_instance_filename, probe_unix_socket_liveness,
    reap_dead_socket_and_snapshot, reap_regular_snapshot_file, reap_regular_socket_file,
    snapshot_path_for_instance, socket_path_for_instance,
};

pub const BROWSER_CARE_DIR_ENV: &str = "OHMYMAC_BROWSER_CARE_DIR"; // 覆盖浏览器管家私有桥接目录的环境变量名
const MAX_SNAPSHOT_FILE_BYTES: u64 = MAX_NATIVE_MESSAGE_BYTES as u64; // 单个浏览器快照 JSON 文件的最大合法字节数

static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(1); // 原子快照临时文件名的递增序号

/// 封装单次快照扫描读取所需的目录、时间戳阈值与属主身份上下文。
struct SnapshotReadContext<'a> {
    bridge_dir: &'a Path,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
    expected_uid: u32,
}

/// 描述单次扫描中某一浏览器配置文件实例的离线快照元数据。
struct OfflineInstanceSnapshot {
    instance_id: Option<String>,
    snapshot_path: PathBuf,
    socket_live: bool,
    socket_dead: bool,
    is_fresh: bool,
    payload: NativeTelemetryPayload,
}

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

/// 确保本地桥接目录非符号链接、归属当前有效 UID 且严格满足 0700 私有权限（妥善处理并发创建 EEXIST）。
pub fn ensure_secure_bridge_dir(dir: &Path) -> Result<PathBuf, DomainError> {
    if !dir.is_absolute() {
        return Err(DomainError::InvalidArgument(format!(
            "browser care bridge dir must be absolute: {}",
            dir.display()
        )));
    }
    ensure_no_symlink_components(dir)?;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        return validate_existing_bridge_dir(dir, &meta);
    }

    if let Some(parent) = dir.parent() {
        ensure_no_symlink_components(parent)?;
        fs::create_dir_all(parent).map_err(|source| DomainError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                DomainError::Io {
                    path: dir.to_path_buf(),
                    source,
                }
            })?;
            Ok(dir.to_path_buf())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir).map_err(|source| DomainError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            validate_existing_bridge_dir(dir, &meta)
        }
        Err(source) => Err(DomainError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// 使用 0600 私有权限、O_NOFOLLOW 临时文件与原子重命名安全持久化单浏览器主快照。
pub fn write_snapshot_atomic(
    bridge_dir: &Path,
    payload: &NativeTelemetryPayload,
) -> Result<PathBuf, DomainError> {
    write_snapshot_atomic_for_instance(bridge_dir, payload, None)
}

/// 使用 0600 私有权限、O_NOFOLLOW 临时文件与原子重命名安全持久化指定配置文件实例的遥测快照。
pub(crate) fn write_snapshot_atomic_for_instance(
    bridge_dir: &Path,
    payload: &NativeTelemetryPayload,
    instance_id: Option<&str>,
) -> Result<PathBuf, DomainError> {
    let secure_dir = ensure_secure_bridge_dir(bridge_dir)?;
    let target = snapshot_path_for_instance(&secure_dir, payload.browser, instance_id);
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

    let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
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

/// 读取全部有效 0600 浏览器快照，按真实套接字存活探测回收死实例并合并同浏览器多配置文件遥测。
pub fn read_browser_snapshots(
    bridge_dir: &Path,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
) -> (Vec<BrowserCareBrowserSnapshot>, Vec<String>) {
    let mut snapshots = Vec::new();
    let mut warnings = Vec::new();

    if fs::symlink_metadata(bridge_dir).is_err() {
        return (snapshots, warnings);
    }
    if let Err(err) = ensure_secure_bridge_dir(bridge_dir) {
        warnings.push(format!("Browser Care bridge security check failed: {err}"));
        return (snapshots, warnings);
    }

    let ctx = SnapshotReadContext {
        bridge_dir,
        now_epoch_secs,
        stale_threshold_secs,
        expected_uid: current_effective_uid(),
    };
    let by_browser = collect_snapshots_and_reap_orphan_sockets(bridge_dir);
    for browser in ChromiumBrowserKind::all() {
        let Some(entries) = by_browser.get(&browser) else {
            continue;
        };
        if let Some(merged) = evaluate_browser_instances(&ctx, browser, entries, &mut warnings) {
            snapshots.push(merged);
        }
    }
    (snapshots, warnings)
}

/// 扫描桥接目录内的全部快照文件，并顺带清理无对应快照的残留死套接字。
fn collect_snapshots_and_reap_orphan_sockets(
    bridge_dir: &Path,
) -> HashMap<ChromiumBrowserKind, Vec<(Option<String>, PathBuf)>> {
    let mut by_browser: HashMap<ChromiumBrowserKind, Vec<(Option<String>, PathBuf)>> =
        HashMap::new();
    let mut snapshot_keys: HashSet<(ChromiumBrowserKind, Option<String>)> = HashSet::new();
    let mut discovered_sockets: Vec<(ChromiumBrowserKind, Option<String>, PathBuf)> = Vec::new();
    let Ok(entries) = fs::read_dir(bridge_dir) else {
        return by_browser;
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if let Some((browser, instance_id)) =
            parse_instance_filename(name_str, "snapshot_", ".json")
        {
            snapshot_keys.insert((browser, instance_id.clone()));
            by_browser
                .entry(browser)
                .or_default()
                .push((instance_id, entry.path()));
        } else if let Some((browser, instance_id)) =
            parse_instance_filename(name_str, "bc_", ".sock")
        {
            discovered_sockets.push((browser, instance_id, entry.path()));
        }
    }

    for (browser, instance_id, sock_path) in discovered_sockets {
        if !snapshot_keys.contains(&(browser, instance_id))
            && probe_unix_socket_liveness(&sock_path) == SocketLiveness::Dead
        {
            reap_regular_socket_file(&sock_path);
        }
    }
    for list in by_browser.values_mut() {
        list.sort_by(|a, b| a.0.cmp(&b.0));
    }
    by_browser
}

/// 评估单个浏览器的全部配置文件实例快照，回收死实例并聚合在线实例或返回最新离线快照。
fn evaluate_browser_instances(
    ctx: &SnapshotReadContext<'_>,
    browser: ChromiumBrowserKind,
    entries: &[(Option<String>, PathBuf)],
    warnings: &mut Vec<String>,
) -> Option<BrowserCareBrowserSnapshot> {
    let mut live_payloads = Vec::new();
    let mut offline_instances = Vec::new();

    for (instance_id, snap_path) in entries {
        let sock_path = socket_path_for_instance(ctx.bridge_dir, browser, instance_id.as_deref());
        let liveness = probe_unix_socket_liveness(&sock_path);
        if liveness == SocketLiveness::Dead {
            reap_regular_socket_file(&sock_path);
            if instance_id.is_some() {
                reap_regular_snapshot_file(snap_path);
                continue;
            }
        }
        let payload = match read_verified_snapshot_file(snap_path, browser, ctx.expected_uid) {
            Ok(Some(payload)) => payload,
            Ok(None) => continue,
            Err(reason) => {
                warnings.push(reason);
                continue;
            }
        };
        let is_fresh = is_payload_fresh(&payload, ctx.now_epoch_secs, ctx.stale_threshold_secs);
        if liveness == SocketLiveness::Live && is_fresh {
            live_payloads.push(payload);
        } else {
            offline_instances.push(OfflineInstanceSnapshot {
                instance_id: instance_id.clone(),
                snapshot_path: snap_path.clone(),
                socket_live: liveness == SocketLiveness::Live,
                socket_dead: liveness == SocketLiveness::Dead,
                is_fresh,
                payload,
            });
        }
    }

    if !live_payloads.is_empty() {
        reap_stale_offline_instances(&offline_instances, true);
        return Some(merge_live_browser_snapshots(browser, live_payloads));
    }
    reap_stale_offline_instances(&offline_instances, false);
    select_latest_offline_snapshot(offline_instances)
}

/// 根据是否存在同浏览器活跃实例，安全清理过期或已死亡的离线快照文件。
fn reap_stale_offline_instances(instances: &[OfflineInstanceSnapshot], has_live_sibling: bool) {
    for item in instances {
        let should_reap_pid =
            item.instance_id.is_some() && !item.socket_live && (has_live_sibling || !item.is_fresh);
        let should_reap_dead_primary =
            item.instance_id.is_none() && has_live_sibling && item.socket_dead;
        if should_reap_pid || should_reap_dead_primary {
            reap_regular_snapshot_file(&item.snapshot_path);
        }
    }
}

/// 从未回收的离线实例中挑选最近更新的一条快照转换为离线领域模型。
fn select_latest_offline_snapshot(
    instances: Vec<OfflineInstanceSnapshot>,
) -> Option<BrowserCareBrowserSnapshot> {
    let best = instances
        .into_iter()
        .filter(|item| item.instance_id.is_none() || item.socket_live || item.is_fresh)
        .max_by_key(|item| item.payload.updated_epoch_secs)?;
    Some(build_browser_snapshot(best.payload, false))
}

/// 将同浏览器多个在线配置文件实例的遥测计数与域名聚合列表合并为单条总览快照。
fn merge_live_browser_snapshots(
    browser: ChromiumBrowserKind,
    payloads: Vec<NativeTelemetryPayload>,
) -> BrowserCareBrowserSnapshot {
    let mut merged = BrowserCareBrowserSnapshot {
        browser,
        display_name: browser.display_name().to_string(),
        connected: true,
        updated_epoch_secs: 0,
        total_tabs: 0,
        duplicate_tabs: 0,
        inactive_tabs: 0,
        discarded_tabs: 0,
        pinned_tabs: 0,
        audible_tabs: 0,
        domains: Vec::new(),
    };
    let mut domains_by_name: HashMap<String, BrowserCareDomainSummary> = HashMap::new();
    for payload in payloads {
        merged.updated_epoch_secs = merged.updated_epoch_secs.max(payload.updated_epoch_secs);
        merged.total_tabs = merged.total_tabs.saturating_add(payload.total_tabs);
        merged.duplicate_tabs = merged.duplicate_tabs.saturating_add(payload.duplicate_tabs);
        merged.inactive_tabs = merged.inactive_tabs.saturating_add(payload.inactive_tabs);
        merged.discarded_tabs = merged.discarded_tabs.saturating_add(payload.discarded_tabs);
        merged.pinned_tabs = merged.pinned_tabs.saturating_add(payload.pinned_tabs);
        merged.audible_tabs = merged.audible_tabs.saturating_add(payload.audible_tabs);
        accumulate_domain_entries(&mut domains_by_name, payload.domains);
    }
    let mut domains: Vec<BrowserCareDomainSummary> = domains_by_name.into_values().collect();
    domains.sort_by(|a, b| {
        b.tab_count
            .cmp(&a.tab_count)
            .then_with(|| a.domain.cmp(&b.domain))
    });
    domains.truncate(MAX_NATIVE_DOMAINS_PER_SNAPSHOT);
    merged.domains = domains;
    merged
}

/// 按域名合并多配置文件的标签计数、重复计数、闲置计数与可关闭计数。
fn accumulate_domain_entries(
    target: &mut HashMap<String, BrowserCareDomainSummary>,
    entries: Vec<NativeTelemetryDomain>,
) {
    for item in entries {
        let slot = target
            .entry(item.domain.clone())
            .or_insert_with(|| BrowserCareDomainSummary {
                domain: item.domain,
                tab_count: 0,
                duplicate_count: 0,
                inactive_count: 0,
                closable_count: 0,
            });
        slot.tab_count = slot.tab_count.saturating_add(item.tab_count);
        slot.duplicate_count = slot.duplicate_count.saturating_add(item.duplicate_count);
        slot.inactive_count = slot.inactive_count.saturating_add(item.inactive_count);
        slot.closable_count = slot.closable_count.saturating_add(item.closable_count);
    }
}

/// 校验已存在的桥接目录为非符号链接目录、属主匹配且严格具备 0700 权限。
fn validate_existing_bridge_dir(dir: &Path, meta: &fs::Metadata) -> Result<PathBuf, DomainError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "bridge dir must be a real non-symlink directory".to_string(),
        });
    }
    if meta.uid() != current_effective_uid() {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "bridge dir owner UID mismatch".to_string(),
        });
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "bridge dir permissions must be 0700 (no group/other access)".to_string(),
        });
    }
    Ok(dir.to_path_buf())
}

/// 使用 O_NOFOLLOW 句柄无 TOCTOU 打开并校验单个 0600 浏览器快照文件。
fn read_verified_snapshot_file(
    path: &Path,
    expected_browser: ChromiumBrowserKind,
    expected_uid: u32,
) -> Result<Option<NativeTelemetryPayload>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "Skipped unsafe snapshot path {}: {err}",
                path.display()
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| format!("Failed reading snapshot metadata {}: {err}", path.display()))?;
    if !meta.file_type().is_file()
        || meta.uid() != expected_uid
        || (meta.permissions().mode() & 0o077) != 0
        || meta.len() > MAX_SNAPSHOT_FILE_BYTES
    {
        return Err(format!(
            "Skipped invalid snapshot permissions/owner/size: {}",
            path.display()
        ));
    }
    let mut raw = String::new();
    let read_bytes = file
        .take(MAX_SNAPSHOT_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|err| format!("Failed reading snapshot {}: {err}", path.display()))?;
    if read_bytes as u64 > MAX_SNAPSHOT_FILE_BYTES {
        return Err(format!(
            "Skipped oversized snapshot file: {}",
            path.display()
        ));
    }
    let mut payload: NativeTelemetryPayload = serde_json::from_str(&raw).map_err(|_| {
        format!(
            "Ignored malformed snapshot JSON for {}",
            expected_browser.display_name()
        )
    })?;
    if payload.browser != expected_browser {
        return Err(format!(
            "Rejected forged browser identity in {}",
            path.display()
        ));
    }
    validate_telemetry_payload(&mut payload)
        .map_err(|err| format!("Rejected invalid snapshot {}: {err}", path.display()))?;
    Ok(Some(payload))
}

/// 判断遥测快照时间戳是否位于当前时刻允许的新鲜度窗口之内。
fn is_payload_fresh(
    payload: &NativeTelemetryPayload,
    now_epoch_secs: i64,
    stale_threshold_secs: u64,
) -> bool {
    let age = now_epoch_secs.saturating_sub(payload.updated_epoch_secs);
    payload.updated_epoch_secs > 0 && age >= 0 && (age as u64) <= stale_threshold_secs
}

/// 将单条协议遥测快照结合在线标记转换为领域快照模型。
fn build_browser_snapshot(
    payload: NativeTelemetryPayload,
    connected: bool,
) -> BrowserCareBrowserSnapshot {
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
