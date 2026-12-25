//! 网络接口字节计数器探测（getifaddrs / /proc/net/dev）与可取消 macOS networkQuality 测速模块。

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::CStr;
#[cfg(unix)]
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use omm_domain::{DomainError, NetworkSpeedTestResult};
#[cfg(target_os = "macos")]
use omm_scanner::now_epoch_secs;
#[cfg(target_os = "macos")]
use tokio::io::AsyncReadExt;
#[cfg(target_os = "macos")]
use tokio::process::Command;
use tokio::sync::Notify;

#[cfg(target_os = "macos")]
use crate::metrics_parsers::parse_network_quality_json;
#[cfg(not(target_os = "macos"))]
use crate::metrics_parsers::parse_proc_net_dev;

#[cfg(target_os = "macos")]
const NETWORK_QUALITY_BIN: &str = "/usr/bin/networkQuality"; // macOS 内置网络质量测速工具绝对路径
#[cfg(target_os = "macos")]
const NETWORK_QUALITY_TIMEOUT: Duration = Duration::from_secs(30); // 按需网络测速最长超时秒数
#[cfg(target_os = "macos")]
const NETWORK_QUALITY_MAX_RUNTIME: &str = "20"; // 传递给 networkQuality -M 的有界运行时长参数
#[cfg(target_os = "macos")]
const DRAIN_ABORT_WAIT_MS: u64 = 200; // 测速子进程结束后排空输出管道的最大等待毫秒数

/// 单次网络接口计数器底层探测结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NetworkRawCounters {
    /// 选定的活跃主网络接口名称。
    pub interface_name: Option<String>,
    /// 该接口累计下行接收字节数。
    pub rx_bytes: u64,
    /// 该接口累计上行发送字节数。
    pub tx_bytes: u64,
    /// 当前接口分配的 IPv4 局域网地址。
    pub local_ip: Option<String>,
    /// 当前主接口链路是否处于启动且连通状态。
    pub link_up: bool,
}

/// 对应 macOS <net/if_var.h> struct if_data 的精确 ABI 布局用于解析 AF_LINK 流量统计。
#[cfg(target_os = "macos")]
#[repr(C)]
struct MacOsIfData {
    ifi_type: u8,
    ifi_typelen: u8,
    ifi_physical: u8,
    ifi_addrlen: u8,
    ifi_hdrlen: u8,
    ifi_recvquota: u8,
    ifi_xmitquota: u8,
    ifi_unused1: u8,
    ifi_mtu: u32,
    ifi_metric: u32,
    ifi_baudrate: u32,
    ifi_ipackets: u32,
    ifi_ierrors: u32,
    ifi_opackets: u32,
    ifi_oerrors: u32,
    ifi_collisions: u32,
    ifi_ibytes: u32,
    ifi_obytes: u32,
}

/// 在作用域退出时自动调用 freeifaddrs 释放网卡链表内存的 RAII 守卫。
#[cfg(unix)]
struct IfAddrsGuard(*mut libc::ifaddrs);

#[cfg(unix)]
impl Drop for IfAddrsGuard {
    /// 释放由 getifaddrs 分配的接口地址链表。
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

/// 通过 macOS getifaddrs 单次遍历读取活跃主网络接口的 IPv4 地址与 AF_LINK 字节计数器。
#[cfg(target_os = "macos")]
pub(crate) fn read_network_counters() -> NetworkRawCounters {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return NetworkRawCounters::default();
    }
    let _guard = IfAddrsGuard(head);

    let mut ipv4_by_iface: HashMap<String, String> = HashMap::new();
    let mut link_by_iface: HashMap<String, (u64, u64, bool)> = HashMap::new();
    let mut cursor = head;
    while !cursor.is_null() {
        let ifa = unsafe { &*cursor };
        cursor = ifa.ifa_next;
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_LOOPBACK) != 0 {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let is_up = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;

        if family == libc::AF_INET && is_up {
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !ip.is_loopback() && !ip.is_link_local() {
                ipv4_by_iface.entry(name.clone()).or_insert(ip.to_string());
            }
        } else if family == libc::AF_LINK && !ifa.ifa_data.is_null() {
            let data = unsafe { &*(ifa.ifa_data.cast::<MacOsIfData>()) };
            link_by_iface.insert(
                name,
                (
                    u64::from(data.ifi_ibytes),
                    u64::from(data.ifi_obytes),
                    is_up,
                ),
            );
        }
    }

    select_primary_interface(&ipv4_by_iface, &link_by_iface)
}

/// 在非 macOS 平台上结合 /proc/net/dev 与 getifaddrs 读取主网络接口字节计数器与局域网 IP。
#[cfg(not(target_os = "macos"))]
pub(crate) fn read_network_counters() -> NetworkRawCounters {
    let mut link_by_iface: HashMap<String, (u64, u64, bool)> = HashMap::new();
    if let Ok(content) = std::fs::read_to_string("/proc/net/dev") {
        for (name, rx, tx) in parse_proc_net_dev(&content) {
            if name != "lo" {
                link_by_iface.insert(name, (rx, tx, true));
            }
        }
    }
    let ipv4_by_iface = read_unix_ipv4_map();
    select_primary_interface(&ipv4_by_iface, &link_by_iface)
}

/// 异步调用 macOS /usr/bin/networkQuality -c 执行按需网络测速并支持即时取消与显式回收。
#[cfg(target_os = "macos")]
pub(crate) async fn run_network_speed_test_async(
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) -> Result<NetworkSpeedTestResult, DomainError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(speed_test_cancelled_error());
    }
    let started = Instant::now();
    let mut cmd = Command::new(NETWORK_QUALITY_BIN);
    cmd.args(["-c", "-M", NETWORK_QUALITY_MAX_RUNTIME])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| DomainError::ProviderFailure {
        provider: "metrics".to_string(),
        message: format!("无法启动 networkQuality 测速进程：{err}"),
    })?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: "无法获取 networkQuality 标准输出管道".to_string(),
        })?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: "无法获取 networkQuality 错误输出管道".to_string(),
        })?;

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        buf
    });

    let wait_outcome = await_speed_test_child(&mut child, &cancel_flag, &cancel_notify).await;
    let status = match wait_outcome {
        Ok(status) => status,
        Err(err) => {
            stdout_task.abort();
            stderr_task.abort();
            return Err(err);
        }
    };

    let stdout_bytes =
        match tokio::time::timeout(Duration::from_millis(DRAIN_ABORT_WAIT_MS), stdout_task).await {
            Ok(Ok(buf)) => buf,
            _ => Vec::new(),
        };
    let stderr_bytes =
        match tokio::time::timeout(Duration::from_millis(DRAIN_ABORT_WAIT_MS), stderr_task).await {
            Ok(Ok(buf)) => buf,
            _ => Vec::new(),
        };

    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        return Err(DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: format!(
                "networkQuality 测速失败（退出码 {:?}）：{}",
                status.code(),
                stderr_text.trim()
            ),
        });
    }

    let stdout_text = String::from_utf8_lossy(&stdout_bytes);
    parse_network_quality_json(
        &stdout_text,
        started.elapsed().as_millis() as u64,
        now_epoch_secs(),
    )
}

/// 在非 macOS 平台上处理取消检查并返回不支持 networkQuality 测速错误。
#[cfg(not(target_os = "macos"))]
pub(crate) async fn run_network_speed_test_async(
    cancel_flag: Arc<AtomicBool>,
    _cancel_notify: Arc<Notify>,
) -> Result<NetworkSpeedTestResult, DomainError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(speed_test_cancelled_error());
    }
    Err(DomainError::ProviderFailure {
        provider: "metrics".to_string(),
        message: "当前操作系统不支持 macOS networkQuality 测速".to_string(),
    })
}

/// 并发等待测速子进程退出、有界超时或取消唤醒，并在异常中断时显式 kill 与 wait 回收。
#[cfg(target_os = "macos")]
async fn await_speed_test_child(
    child: &mut tokio::process::Child,
    cancel_flag: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<std::process::ExitStatus, DomainError> {
    let notified = cancel_notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if cancel_flag.load(Ordering::SeqCst) {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(speed_test_cancelled_error());
    }
    let deadline = tokio::time::sleep(NETWORK_QUALITY_TIMEOUT);
    tokio::pin!(deadline);

    tokio::select! {
        res = child.wait() => res.map_err(|err| DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: format!("等待 networkQuality 子进程退出失败：{err}"),
        }),
        _ = &mut notified => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(speed_test_cancelled_error())
        }
        _ = &mut deadline => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(DomainError::ProviderFailure {
                provider: "metrics".to_string(),
                message: "networkQuality 网络测速超时".to_string(),
            })
        }
    }
}

/// 构造网络测速被调用方主动取消时返回的统一领域错误。
fn speed_test_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "metrics".to_string(),
        message: "network speed test cancelled".to_string(),
    }
}

/// 按接口优先级（en0 → 物理网卡 → 非虚拟接口 → 兜底接口）选定主网络接口统计数据。
#[cfg(unix)]
fn select_primary_interface(
    ipv4_by_iface: &HashMap<String, String>,
    link_by_iface: &HashMap<String, (u64, u64, bool)>,
) -> NetworkRawCounters {
    let mut candidates: Vec<&String> = ipv4_by_iface.keys().collect();
    candidates.sort_by_key(|name| (interface_priority(name), name.as_str()));

    if let Some(best) = candidates.into_iter().next() {
        let (rx_bytes, tx_bytes, link_up) =
            link_by_iface.get(best).copied().unwrap_or((0, 0, true));
        return NetworkRawCounters {
            interface_name: Some(best.clone()),
            rx_bytes,
            tx_bytes,
            local_ip: ipv4_by_iface.get(best).cloned(),
            link_up,
        };
    }

    let mut link_names: Vec<&String> = link_by_iface.keys().collect();
    link_names.sort_by_key(|name| (interface_priority(name), name.as_str()));
    if let Some(fallback) = link_names.into_iter().next() {
        let (rx_bytes, tx_bytes, link_up) = link_by_iface[fallback];
        return NetworkRawCounters {
            interface_name: Some(fallback.clone()),
            rx_bytes,
            tx_bytes,
            local_ip: None,
            link_up,
        };
    }

    NetworkRawCounters::default()
}

/// 为网络接口分配主链路选择优先级数值（越小越优先）。
#[cfg(unix)]
fn interface_priority(name: &str) -> u8 {
    if name == "en0" {
        return 0;
    }
    if name.starts_with("en") || name.starts_with("eth") || name.starts_with("wlan") {
        return 1;
    }
    if name.starts_with("awdl")
        || name.starts_with("llw")
        || name.starts_with("anpi")
        || name.starts_with("bridge")
        || name.starts_with("ap")
        || name.starts_with("gif")
        || name.starts_with("stf")
    {
        return 4;
    }
    if name.starts_with("utun") || name.starts_with("tun") || name.starts_with("wg") {
        return 3;
    }
    2
}

/// 在非 macOS Unix 平台上通过 getifaddrs 收集各非回环接口的 IPv4 地址映射表。
#[cfg(all(unix, not(target_os = "macos")))]
fn read_unix_ipv4_map() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }
    let _guard = IfAddrsGuard(head);
    let mut cursor = head;
    while !cursor.is_null() {
        let ifa = unsafe { &*cursor };
        cursor = ifa.ifa_next;
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as i32;
        let is_up = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_LOOPBACK) == 0;
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        if is_up && family == libc::AF_INET {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !ip.is_loopback() {
                out.entry(name).or_insert(ip.to_string());
            }
        }
    }
    out
}
