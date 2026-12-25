//! 实现 Chromium Native Messaging 常驻宿主循环、父进程浏览器权威归属、异步无阻塞标准输出写线程与同 UID 套接字限流分发。

use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{ChromiumBrowserKind, DomainError};
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::browser_care_process::detect_parent_chromium_browser;
use crate::browser_care_protocol::{
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeProtocolError,
    read_async_native_frame, read_native_message, validate_action_opcode,
    validate_action_result_payload, validate_domain_label, validate_idle_minutes,
    validate_request_id, write_async_native_frame, write_native_message,
};
use crate::browser_care_store::{
    current_effective_uid, ensure_secure_bridge_dir, resolve_bridge_dir, write_snapshot_atomic,
};

const STDIN_CHANNEL_CAPACITY: usize = 64; // 标准输入消息队列的有界缓冲容量
const STDOUT_CHANNEL_CAPACITY: usize = 64; // 标准输出非阻塞写线程队列的有界缓冲容量
const IPC_CHANNEL_CAPACITY: usize = 64; // 本地套接字并发指令队列的有界缓冲容量
const MAX_CONCURRENT_IPC_CONNS: usize = 16; // 本地套接字同时在途读取的最大并发连接数上限
const MAX_PENDING_IPC_REQUESTS: usize = 64; // 等待扩展回执的未决请求映射表最大容量上限
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96; // macOS sun_path 安全字节长度上限（预留边界余量）
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(2); // 读取本地客户端指令帧的超时上限
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(2); // 向本地客户端回写回执帧的超时上限
const ACTION_REPLY_TIMEOUT: Duration = Duration::from_secs(5); // 等待扩展返回动作结果回执的超时上限
const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(100); // 优雅响应 SIGTERM/SIGINT 的轮询间隔

static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false); // 收到终止信号后触发宿主优雅退出的异步安全标记

/// 区分本地套接字动作派发的离线拒绝连接与真实协议错误。
pub(crate) enum IpcDispatchError {
    /// 目标浏览器宿主套接字不存在或已关闭（ConnectionRefused / NotFound）。
    Disconnected,
    /// 通信超时、鉴权失败或回执校验失败。
    Failed(DomainError),
}

/// 表示桌面端或 CLI 经由同 UID 本地 Unix 套接字发送给 Native Messaging 宿主的动作请求载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BrowserCareIpcRequest {
    /// 单次请求的唯一关联编号。
    pub request_id: String,
    /// 允许列表内的动作操作码。
    pub action: String,
    /// 休眠不活跃标签页时的最小闲置分钟数。
    pub min_idle_minutes: u32,
    /// 按域名关闭时的标准化目标域名。
    pub domain: Option<String>,
}

/// 返回指定浏览器在桥接目录中的短文件名 Unix 域套接字路径。
pub fn socket_path_for_browser(bridge_dir: &Path, browser: ChromiumBrowserKind) -> PathBuf {
    bridge_dir.join(format!("bc_{}.sock", browser.id()))
}

/// 校验 Unix Domain Socket 对端进程 UID 与当前有效 UID 完全一致（跨 macOS 与 Linux 通用）。
pub fn verify_unix_peer_uid(stream: &UnixStream) -> Result<(), DomainError> {
    let expected_uid = current_effective_uid();
    let cred = stream.peer_cred().map_err(|err| {
        DomainError::InvalidArgument(format!("failed to read unix peer credentials: {err}"))
    })?;
    if cred.uid() != expected_uid {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from("browser-care.sock"),
            reason: format!(
                "unix peer UID {} does not match expected UID {expected_uid}",
                cred.uid()
            ),
        });
    }
    Ok(())
}

/// 通过同 UID 本地 Unix 套接字向单个浏览器宿主发送帧化动作请求并严格校验回执载荷与请求编号。
pub(crate) async fn dispatch_ipc_action(
    sock_path: &Path,
    request: &BrowserCareIpcRequest,
) -> Result<NativeActionResultPayload, IpcDispatchError> {
    let encoded = serde_json::to_vec(request).map_err(|err| {
        IpcDispatchError::Failed(DomainError::InvalidArgument(format!(
            "failed to encode IPC request: {err}"
        )))
    })?;
    let mut stream = connect_verified_ipc_socket(sock_path).await?;

    tokio::time::timeout(
        ACTION_REPLY_TIMEOUT,
        write_async_native_frame(&mut stream, &encoded),
    )
    .await
    .map_err(|_| {
        IpcDispatchError::Failed(DomainError::ProviderFailure {
            provider: "browser_care".to_string(),
            message: "timed out writing action to Browser Care native host".to_string(),
        })
    })?
    .map_err(|err| IpcDispatchError::Failed(err.into()))?;

    let response_bytes =
        tokio::time::timeout(ACTION_REPLY_TIMEOUT, read_async_native_frame(&mut stream))
            .await
            .map_err(|_| {
                IpcDispatchError::Failed(DomainError::ProviderFailure {
                    provider: "browser_care".to_string(),
                    message: "timed out waiting for Browser Care extension action result"
                        .to_string(),
                })
            })?
            .map_err(|err| IpcDispatchError::Failed(err.into()))?
            .ok_or_else(|| {
                IpcDispatchError::Failed(DomainError::ProviderFailure {
                    provider: "browser_care".to_string(),
                    message: "Browser Care native host closed socket before replying".to_string(),
                })
            })?;

    let mut reply: NativeActionResultPayload =
        serde_json::from_slice(&response_bytes).map_err(|err| {
            IpcDispatchError::Failed(DomainError::ProviderFailure {
                provider: "browser_care".to_string(),
                message: format!("invalid action result from native host: {err}"),
            })
        })?;
    validate_action_result_payload(&mut reply)
        .map_err(|err| IpcDispatchError::Failed(err.into()))?;
    if reply.request_id != request.request_id {
        return Err(IpcDispatchError::Failed(DomainError::ProviderFailure {
            provider: "browser_care".to_string(),
            message: "mismatched request_id in native host action result".to_string(),
        }));
    }
    Ok(reply)
}

/// 持有已绑定本地 Unix 套接字的 (path, dev, ino) 身份，在宿主退出时仅清理属于自身的套接字文件。
struct SocketCleanupGuard {
    entries: Vec<(PathBuf, u64, u64)>,
}

impl SocketCleanupGuard {
    /// 创建空的套接字路径清理守卫。
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// 登记由本宿主新绑定套接字的绝对路径及其设备号与 inode 编号。
    fn track(&mut self, path: PathBuf, dev: u64, ino: u64) {
        self.entries.retain(|(existing, _, _)| existing != &path);
        self.entries.push((path, dev, ino));
    }
}

impl Drop for SocketCleanupGuard {
    /// 在宿主退出时核验 dev/ino 身份一致后仅移除本进程绑定的套接字文件。
    fn drop(&mut self) {
        for (path, expected_dev, expected_ino) in &self.entries {
            if let Ok(meta) = fs::symlink_metadata(path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
                && meta.dev() == *expected_dev
                && meta.ino() == *expected_ino
            {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// 封装来自本地桌面端或 CLI 套接字连接的单次已校验待转发动作请求与回传通道。
struct PendingSocketCommand {
    request: BrowserCareIpcRequest,
    stream: UnixStream,
}

/// 聚合 Native Messaging 宿主循环所需的桥接目录、权威浏览器、监听句柄、等待表与非阻塞输出发送器。
struct NativeHostRuntime {
    bridge_dir: PathBuf,
    authoritative_browser: Option<ChromiumBrowserKind>,
    ipc_tx: mpsc::Sender<PendingSocketCommand>,
    stdout_tx: mpsc::Sender<NativeOutboundMessage>,
    bound_browsers: HashMap<ChromiumBrowserKind, tokio::task::JoinHandle<()>>,
    socket_guard: SocketCleanupGuard,
    pending_map: Arc<Mutex<HashMap<String, oneshot::Sender<NativeActionResultPayload>>>>,
}

impl NativeHostRuntime {
    /// 初始化宿主运行时状态容器。
    fn new(
        bridge_dir: PathBuf,
        authoritative_browser: Option<ChromiumBrowserKind>,
        ipc_tx: mpsc::Sender<PendingSocketCommand>,
        stdout_tx: mpsc::Sender<NativeOutboundMessage>,
    ) -> Self {
        Self {
            bridge_dir,
            authoritative_browser,
            ipc_tx,
            stdout_tx,
            bound_browsers: HashMap::new(),
            socket_guard: SocketCleanupGuard::new(),
            pending_map: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 处理来自 Chromium 扩展的单条入站消息并按权威浏览器身份规范化存储归属。
    fn handle_inbound(&mut self, message: NativeInboundMessage) -> Result<(), DomainError> {
        match message {
            NativeInboundMessage::TelemetrySnapshot(mut payload) => {
                if let Some(auth) = self.authoritative_browser {
                    payload.browser = auth;
                }
                self.ensure_listener(payload.browser)?;
                let _ = write_snapshot_atomic(&self.bridge_dir, &payload)?;
            }
            NativeInboundMessage::ActionResult(mut result) => {
                if let Some(auth) = self.authoritative_browser {
                    result.browser = auth;
                }
                if let Some(ref mut snapshot) = result.snapshot {
                    if let Some(auth) = self.authoritative_browser {
                        snapshot.browser = auth;
                    }
                    self.ensure_listener(snapshot.browser)?;
                    let _ = write_snapshot_atomic(&self.bridge_dir, snapshot)?;
                }
                if let Ok(mut guard) = self.pending_map.lock()
                    && let Some(tx) = guard.remove(&result.request_id)
                {
                    let _ = tx.send(result);
                }
            }
            NativeInboundMessage::Ping { request_id } => {
                let pong = NativeOutboundMessage::Pong {
                    request_id,
                    host_version: env!("CARGO_PKG_VERSION").to_string(),
                };
                self.enqueue_outbound(pong);
            }
        }
        Ok(())
    }

    /// 确保目标浏览器在桥接目录中拥有已绑定且校验同 UID 的 0600 本地 Unix 套接字监听任务。
    fn ensure_listener(&mut self, browser: ChromiumBrowserKind) -> Result<(), DomainError> {
        if self.bound_browsers.contains_key(&browser) {
            return Ok(());
        }
        let sock_path = socket_path_for_browser(&self.bridge_dir, browser);
        validate_socket_path_len(&sock_path)?;
        prepare_socket_path(&sock_path)?;

        let listener = UnixListener::bind(&sock_path).map_err(|source| DomainError::Io {
            path: sock_path.clone(),
            source,
        })?;
        if let Err(source) = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&sock_path);
            return Err(DomainError::Io {
                path: sock_path,
                source,
            });
        }
        let meta = fs::symlink_metadata(&sock_path).map_err(|source| DomainError::Io {
            path: sock_path.clone(),
            source,
        })?;
        self.socket_guard.track(sock_path, meta.dev(), meta.ino());

        let tx = self.ipc_tx.clone();
        let handle = tokio::spawn(async move {
            accept_ipc_loop(listener, tx).await;
        });
        self.bound_browsers.insert(browser, handle);
        Ok(())
    }

    /// 将本地套接字动作请求在容量与去重保护下登记并异步转发给扩展，超时或满载时干净回绝。
    fn dispatch_socket_command(&self, cmd: PendingSocketCommand) {
        let request_id = cmd.request.request_id.clone();
        let (reply_tx, reply_rx) = oneshot::channel::<NativeActionResultPayload>();
        let inserted = if let Ok(mut guard) = self.pending_map.lock() {
            if guard.len() >= MAX_PENDING_IPC_REQUESTS || guard.contains_key(&request_id) {
                false
            } else {
                guard.insert(request_id.clone(), reply_tx);
                true
            }
        } else {
            false
        };
        if !inserted {
            return;
        }

        let outbound = NativeOutboundMessage::ExecuteAction {
            request_id: request_id.clone(),
            action: cmd.request.action.clone(),
            min_idle_minutes: Some(cmd.request.min_idle_minutes),
            domain: cmd.request.domain.clone(),
        };
        if self.stdout_tx.try_send(outbound).is_err() {
            if let Ok(mut guard) = self.pending_map.lock() {
                guard.remove(&request_id);
            }
            return;
        }

        let map_clone = Arc::clone(&self.pending_map);
        let mut stream = cmd.stream;
        tokio::spawn(async move {
            let reply_opt = tokio::time::timeout(ACTION_REPLY_TIMEOUT, reply_rx).await;
            if let Ok(Ok(reply)) = reply_opt
                && let Ok(encoded) = serde_json::to_vec(&reply)
            {
                let _ = tokio::time::timeout(
                    IPC_WRITE_TIMEOUT,
                    write_async_native_frame(&mut stream, &encoded),
                )
                .await;
            } else if let Ok(mut guard) = map_clone.lock() {
                guard.remove(&request_id);
            }
        });
    }

    /// 以非阻塞 try_send 将出站消息投递至专用标准输出写线程，避免慢管道阻塞事件循环。
    fn enqueue_outbound(&self, message: NativeOutboundMessage) {
        let _ = self.stdout_tx.try_send(message);
    }
}

impl Drop for NativeHostRuntime {
    /// 无论正常退出或提前错误返回均立即中止全部监听任务并释放本地套接字。
    fn drop(&mut self) {
        for (_, handle) in self.bound_browsers.drain() {
            handle.abort();
        }
    }
}

/// 启动长生命周期 Chromium Native Messaging 宿主循环，结合权威父浏览器检测与优雅信号退出。
pub async fn run_native_messaging_host(
    bridge_dir: Option<PathBuf>,
    default_browser: Option<ChromiumBrowserKind>,
) -> Result<(), DomainError> {
    install_shutdown_signal_handlers();
    let resolved = resolve_bridge_dir(bridge_dir.as_deref())?;
    let secure_dir = ensure_secure_bridge_dir(&resolved)?;
    let authoritative_browser = default_browser.or_else(detect_parent_chromium_browser);

    let (stdin_tx, mut stdin_rx) =
        mpsc::channel::<Result<NativeInboundMessage, NativeProtocolError>>(STDIN_CHANNEL_CAPACITY);
    let (stdout_tx, stdout_rx) = mpsc::channel::<NativeOutboundMessage>(STDOUT_CHANNEL_CAPACITY);
    let (ipc_tx, mut ipc_rx) = mpsc::channel::<PendingSocketCommand>(IPC_CHANNEL_CAPACITY);
    let mut runtime = NativeHostRuntime::new(secure_dir, authoritative_browser, ipc_tx, stdout_tx);

    if let Some(browser) = authoritative_browser {
        runtime.ensure_listener(browser)?;
    }
    spawn_stdin_reader_thread(stdin_tx);
    let _writer_handle = spawn_stdout_writer_thread(stdout_rx);

    let mut signal_tick = tokio::time::interval(SIGNAL_POLL_INTERVAL);
    let mut exit_result: Result<(), DomainError> = Ok(());
    loop {
        tokio::select! {
            _ = signal_tick.tick() => {
                if SHUTDOWN_SIGNALED.load(Ordering::Relaxed) {
                    break;
                }
            }
            maybe_msg = stdin_rx.recv() => {
                match maybe_msg {
                    None => break,
                    Some(Ok(message)) => runtime.handle_inbound(message)?,
                    Some(Err(err)) => {
                        if is_fatal_framing_error(&err) {
                            exit_result = Err(err.into());
                            break;
                        }
                        runtime.enqueue_outbound(NativeOutboundMessage::Ack {
                            ok: false,
                            message: err.to_string(),
                        });
                    }
                }
            }
            maybe_cmd = ipc_rx.recv() => {
                if let Some(cmd) = maybe_cmd {
                    runtime.dispatch_socket_command(cmd);
                }
            }
        }
    }

    drop(runtime);
    exit_result
}

/// 连接本地 Unix 域套接字并校验对端同 UID 身份，离线拒绝连接统一归类为 Disconnected。
async fn connect_verified_ipc_socket(sock_path: &Path) -> Result<UnixStream, IpcDispatchError> {
    let stream = tokio::time::timeout(ACTION_REPLY_TIMEOUT, UnixStream::connect(sock_path))
        .await
        .map_err(|_| {
            IpcDispatchError::Failed(DomainError::ProviderFailure {
                provider: "browser_care".to_string(),
                message: "timed out connecting to Browser Care native host socket".to_string(),
            })
        })?
        .map_err(|source| {
            if matches!(
                source.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound
            ) {
                IpcDispatchError::Disconnected
            } else {
                IpcDispatchError::Failed(DomainError::Io {
                    path: sock_path.to_path_buf(),
                    source,
                })
            }
        })?;
    verify_unix_peer_uid(&stream).map_err(IpcDispatchError::Failed)?;
    Ok(stream)
}

/// 持续接收本地同 UID 域套接字连接，在信号量并发限流保护下异步校验并转发指令。
async fn accept_ipc_loop(listener: UnixListener, tx: mpsc::Sender<PendingSocketCommand>) {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            continue;
        };
        let tx_clone = tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_accepted_ipc_stream(stream, tx_clone).await;
        });
    }
}

/// 校验单条已接受套接字连接的同 UID 身份、帧大小边界与动作请求合法性。
async fn handle_accepted_ipc_stream(
    mut stream: UnixStream,
    tx: mpsc::Sender<PendingSocketCommand>,
) {
    if verify_unix_peer_uid(&stream).is_err() {
        return;
    }
    let frame_res =
        tokio::time::timeout(IPC_READ_TIMEOUT, read_async_native_frame(&mut stream)).await;
    let Ok(Ok(Some(bytes))) = frame_res else {
        return;
    };
    let Ok(mut request) = serde_json::from_slice::<BrowserCareIpcRequest>(&bytes) else {
        return;
    };
    if validate_ipc_request(&mut request).is_err() {
        return;
    }
    let _ = tx.send(PendingSocketCommand { request, stream }).await;
}

/// 校验来自本地套接字的动作指令字段合法性（请求编号、白名单操作码、闲置阈值与域名格式）。
fn validate_ipc_request(request: &mut BrowserCareIpcRequest) -> Result<(), NativeProtocolError> {
    request.request_id = validate_request_id(&request.request_id)?;
    validate_action_opcode(&request.action)?;
    request.min_idle_minutes = validate_idle_minutes(request.min_idle_minutes)?;
    if request.action == "close_domain_tabs" {
        let raw_domain = request.domain.as_deref().ok_or_else(|| {
            NativeProtocolError::InvalidPayload("close_domain_tabs requires domain".to_string())
        })?;
        request.domain = Some(validate_domain_label(raw_domain)?);
    } else {
        request.domain = None;
    }
    Ok(())
}

/// 校验本地 Unix 域套接字路径长度未超出 macOS/POSIX sun_path 安全字节上限。
fn validate_socket_path_len(sock_path: &Path) -> Result<(), DomainError> {
    let byte_len = sock_path.as_os_str().as_bytes().len();
    if byte_len > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(DomainError::InvalidArgument(format!(
            "unix socket path length {byte_len} exceeds safe limit {MAX_UNIX_SOCKET_PATH_BYTES}: {}",
            sock_path.display()
        )));
    }
    Ok(())
}

/// 绑定新套接字前校验路径安全并仅清理非符号链接的旧套接字残留文件。
fn prepare_socket_path(sock_path: &Path) -> Result<(), DomainError> {
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(DomainError::ProtectedPath {
                path: sock_path.to_path_buf(),
                reason: "refusing to overwrite non-socket or symlink socket path".to_string(),
            });
        }
        fs::remove_file(sock_path).map_err(|source| DomainError::Io {
            path: sock_path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// 启动独立操作系统线程阻塞读取 stdin 上的 4 字节小端长度前缀 Native Messaging 帧。
fn spawn_stdin_reader_thread(
    stdin_tx: mpsc::Sender<Result<NativeInboundMessage, NativeProtocolError>>,
) {
    let _ = std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        loop {
            match read_native_message(&mut locked) {
                Ok(Some(msg)) => {
                    if stdin_tx.blocking_send(Ok(msg)).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let fatal = is_fatal_framing_error(&err);
                    if stdin_tx.blocking_send(Err(err)).is_err() || fatal {
                        break;
                    }
                }
            }
        }
    });
}

/// 启动独立操作系统线程串行将出站 Native Messaging 帧写入 stdout，避免阻塞 Tokio 调度器。
fn spawn_stdout_writer_thread(
    mut stdout_rx: mpsc::Receiver<NativeOutboundMessage>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let stdout = io::stdout();
        let mut locked = stdout.lock();
        while let Some(message) = stdout_rx.blocking_recv() {
            if write_native_message(&mut locked, &message).is_err() {
                break;
            }
        }
    })
}

/// 注册异步信号安全的 SIGTERM 与 SIGINT 处理器以在宿主被终止时清理本地套接字。
fn install_shutdown_signal_handlers() {
    SHUTDOWN_SIGNALED.store(false, Ordering::SeqCst);
    unsafe {
        let _ = libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        let _ = libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

/// 异步信号安全回调：仅置位全局退出标志位。
extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNALED.store(true, Ordering::SeqCst);
}

/// 判断协议错误是否会导致字节流帧边界永久失步并需要立即终止读取循环。
fn is_fatal_framing_error(err: &NativeProtocolError) -> bool {
    matches!(
        err,
        NativeProtocolError::EmptyPayload
            | NativeProtocolError::PayloadTooLarge { .. }
            | NativeProtocolError::TruncatedHeader
            | NativeProtocolError::TruncatedPayload
            | NativeProtocolError::Io(_)
    )
}
