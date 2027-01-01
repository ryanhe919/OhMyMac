//! 网络接口 64 位字节计数器探测（NET_RT_IFLIST2 / /proc/net/dev）与有界可取消 networkQuality 测速模块。

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::CStr;
#[cfg(unix)]
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::path::Path;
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
use tokio::task::JoinHandle;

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
#[cfg(target_os = "macos")]
const MAX_SPEED_TEST_PIPE_BYTES: u64 = 256 * 1024; // 单条测速输出管道允许读取的最大字节上限（256 KiB）
#[cfg(target_os = "macos")]
const SYSCTL_IFLIST_RETRIES: usize = 2; // 读取 NET_RT_IFLIST2 路由表发生长度增长时的最大重试次数

/// 单次网络接口计数器底层探测结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NetworkRawCounters {
    /// 选定的活跃主网络接口名称。
    pub interface_name: Option<String>,
    /// 该接口累计下行接收字节数（64 位无回绕）。
    pub rx_bytes: u64,
    /// 该接口累计上行发送字节数（64 位无回绕）。
    pub tx_bytes: u64,
    /// 当前接口分配的 IPv4 局域网地址。
    pub local_ip: Option<String>,
    /// 当前主接口链路是否处于启动且连通状态。
    pub link_up: bool,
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

/// 在作用域退出时自动中止尚未完成的管道读取异步任务的 RAII 守卫。
#[cfg(target_os = "macos")]
struct AbortOnDropGuard(Option<JoinHandle<Vec<u8>>>);

#[cfg(target_os = "macos")]
impl AbortOnDropGuard {
    /// 将子进程管道读取任务托管至自动中止守卫中。
    fn new(handle: JoinHandle<Vec<u8>>) -> Self {
        Self(Some(handle))
    }

    /// 在有界时间内等待管道读取任务结束，若超时或异常则显式中止任务并返回空缓冲区。
    async fn finish_or_abort(mut self, wait_timeout: Duration) -> Vec<u8> {
        let Some(mut handle) = self.0.take() else {
            return Vec::new();
        };
        match tokio::time::timeout(wait_timeout, &mut handle).await {
            Ok(Ok(buf)) => buf,
            _ => {
                handle.abort();
                Vec::new()
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for AbortOnDropGuard {
    /// 中止尚未被消费的后台管道读取任务以防止任务脱离泄漏。
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// 通过 macOS NET_RT_IFLIST2（64 位 if_data64）与 getifaddrs 读取主网络接口流量与 IPv4 地址。
#[cfg(target_os = "macos")]
pub(crate) fn read_network_counters() -> NetworkRawCounters {
    let ipv4_by_iface = read_unix_ipv4_map();
    let link_by_iface = read_macos_iflist2_counters();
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

/// 异步调用 macOS /usr/bin/networkQuality -c 执行按需网络测速并严格限制管道内存与回收子进程。
#[cfg(target_os = "macos")]
pub(crate) async fn run_network_speed_test_async(
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) -> Result<NetworkSpeedTestResult, DomainError> {
    run_network_speed_test_with_bin(
        Path::new(NETWORK_QUALITY_BIN),
        &["-c", "-M", NETWORK_QUALITY_MAX_RUNTIME],
        NETWORK_QUALITY_TIMEOUT,
        cancel_flag,
        cancel_notify,
    )
    .await
}

/// 使用指定可执行路径与超时上限异步运行网络测速命令并解析 JSON 输出。
#[cfg(target_os = "macos")]
pub(crate) async fn run_network_speed_test_with_bin(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) -> Result<NetworkSpeedTestResult, DomainError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(speed_test_cancelled_error());
    }
    let started = Instant::now();
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| DomainError::ProviderFailure {
        provider: "metrics".to_string(),
        message: format!("无法启动 networkQuality 测速进程：{err}"),
    })?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: "无法获取 networkQuality 标准输出管道".to_string(),
        })?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: "无法获取 networkQuality 错误输出管道".to_string(),
        })?;

    let stdout_guard = AbortOnDropGuard::new(tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .take(MAX_SPEED_TEST_PIPE_BYTES)
            .read_to_end(&mut buf)
            .await;
        buf
    }));
    let stderr_guard = AbortOnDropGuard::new(tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .take(MAX_SPEED_TEST_PIPE_BYTES)
            .read_to_end(&mut buf)
            .await;
        buf
    }));

    let status = await_speed_test_child(&mut child, timeout, &cancel_flag, &cancel_notify).await?;
    let drain_wait = Duration::from_millis(DRAIN_ABORT_WAIT_MS);
    let stdout_bytes = stdout_guard.finish_or_abort(drain_wait).await;
    let stderr_bytes = stderr_guard.finish_or_abort(drain_wait).await;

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
    timeout: Duration,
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
    let deadline = tokio::time::sleep(timeout);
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

/// 在 macOS 上通过 sysctl NET_RT_IFLIST2 与 read_unaligned 读取全部非回环接口的 64 位收发字节数。
#[cfg(target_os = "macos")]
fn read_macos_iflist2_counters() -> HashMap<String, (u64, u64, bool)> {
    let mut out = HashMap::new();
    let Some(buf) = fetch_macos_iflist2_buffer() else {
        return out;
    };
    let min_hdr = std::mem::size_of::<libc::if_msghdr>();
    let hdr2_size = std::mem::size_of::<libc::if_msghdr2>();
    let mut offset: usize = 0;

    while offset.saturating_add(min_hdr) <= buf.len() {
        let base_hdr =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<libc::if_msghdr>()) };
        let msglen = usize::from(base_hdr.ifm_msglen);
        if msglen == 0 || offset.saturating_add(msglen) > buf.len() {
            break;
        }
        if i32::from(base_hdr.ifm_type) == libc::RTM_IFINFO2 && msglen >= hdr2_size {
            let hdr = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<libc::if_msghdr2>())
            };
            record_iflist2_entry(&hdr, &mut out);
        }
        offset = offset.saturating_add(msglen);
    }
    out
}

/// 从单个 RTM_IFINFO2 消息记录提取非回环接口名称与 64 位收发字节统计。
#[cfg(target_os = "macos")]
fn record_iflist2_entry(hdr: &libc::if_msghdr2, out: &mut HashMap<String, (u64, u64, bool)>) {
    if (hdr.ifm_flags & libc::IFF_LOOPBACK) != 0 {
        return;
    }
    let Some(name) = resolve_interface_name(u32::from(hdr.ifm_index)) else {
        return;
    };
    let is_up = (hdr.ifm_flags & libc::IFF_UP) != 0 && (hdr.ifm_flags & libc::IFF_RUNNING) != 0;
    out.insert(
        name,
        (hdr.ifm_data.ifi_ibytes, hdr.ifm_data.ifi_obytes, is_up),
    );
}

/// 通过两次 sysctl 调用拉取 NET_RT_IFLIST2 原始路由接口字节流并支持长度动态增长重试。
#[cfg(target_os = "macos")]
fn fetch_macos_iflist2_buffer() -> Option<Vec<u8>> {
    let mut mib: [libc::c_int; 6] = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
    for _ in 0..SYSCTL_IFLIST_RETRIES {
        let mut len: usize = 0;
        let probe = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if probe != 0 || len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len];
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(len);
            return Some(buf);
        }
    }
    None
}

/// 将内核接口索引号转换为 ASCII 接口名称字符串（如 en0）。
#[cfg(target_os = "macos")]
fn resolve_interface_name(index: u32) -> Option<String> {
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(index, name_buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(name_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    (!name.is_empty()).then_some(name)
}

/// 按链路活跃态、接口层级、真实流量与名称确定性选定主网络接口统计数据（避免离线 en0 压过活跃有线网卡）。
#[cfg(unix)]
pub(crate) fn select_primary_interface(
    ipv4_by_iface: &HashMap<String, String>,
    link_by_iface: &HashMap<String, (u64, u64, bool)>,
) -> NetworkRawCounters {
    let mut candidates: Vec<&String> = ipv4_by_iface.keys().collect();
    candidates.sort_by_key(|name| {
        let (rx, tx, link_up) = link_by_iface.get(*name).copied().unwrap_or((0, 0, true));
        (
            !link_up,
            interface_priority(name),
            std::cmp::Reverse(rx.saturating_add(tx)),
            name.as_str() != "en0",
            name.as_str(),
        )
    });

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
    link_names.sort_by_key(|name| {
        let (rx, tx, link_up) = link_by_iface[*name];
        (
            !link_up,
            interface_priority(name),
            std::cmp::Reverse(rx.saturating_add(tx)),
            name.as_str() != "en0",
            name.as_str(),
        )
    });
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

/// 为网络接口分配主链路选择优先级数值（越小越优先，物理以太网与 Wi-Fi 同属最高优先级）。
#[cfg(unix)]
fn interface_priority(name: &str) -> u8 {
    if name.starts_with("en") || name.starts_with("eth") || name.starts_with("wlan") {
        return 0;
    }
    if name.starts_with("awdl")
        || name.starts_with("llw")
        || name.starts_with("anpi")
        || name.starts_with("bridge")
        || name.starts_with("ap")
        || name.starts_with("gif")
        || name.starts_with("stf")
    {
        return 3;
    }
    if name.starts_with("utun") || name.starts_with("tun") || name.starts_with("wg") {
        return 2;
    }
    1
}

/// 通过 getifaddrs 与 read_unaligned 安全收集各活跃非回环接口的 IPv4 局域网地址映射表。
#[cfg(unix)]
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
        let is_up = (flags & libc::IFF_UP) != 0
            && (flags & libc::IFF_RUNNING) != 0
            && (flags & libc::IFF_LOOPBACK) == 0;
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        if !is_up || family != libc::AF_INET {
            continue;
        }
        if let Some(ip) = read_ipv4_from_sockaddr(ifa.ifa_addr)
            && !ip.is_loopback()
            && !ip.is_link_local()
        {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            out.entry(name).or_insert(ip.to_string());
        }
    }
    out
}

/// 校验地址结构长度并以 read_unaligned 安全提取 IPv4 地址避免未对齐引用未定义行为。
#[cfg(unix)]
fn read_ipv4_from_sockaddr(addr: *const libc::sockaddr) -> Option<Ipv4Addr> {
    #[cfg(target_os = "macos")]
    {
        let sa_len = usize::from(unsafe { (*addr).sa_len });
        if sa_len < std::mem::size_of::<libc::sockaddr_in>() {
            return None;
        }
    }
    let sin = unsafe { std::ptr::read_unaligned(addr.cast::<libc::sockaddr_in>()) };
    Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
}
