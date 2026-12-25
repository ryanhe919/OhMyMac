//! 实现 Chromium Native Messaging 常驻宿主循环、本地同 UID Unix 域套接字鉴权与帧化动作分发。

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{ChromiumBrowserKind, DomainError};
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::browser_care::{
    current_effective_uid, ensure_secure_bridge_dir, resolve_bridge_dir, write_snapshot_atomic,
};
use crate::browser_care_protocol::{
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeProtocolError,
    read_async_native_frame, read_native_message, write_async_native_frame, write_native_message,
};

const STDIN_CHANNEL_CAPACITY: usize = 64; // 标准输入消息队列的有界缓冲容量
const IPC_CHANNEL_CAPACITY: usize = 64; // 本地套接字并发连接队列的有界缓冲容量
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(2); // 读取本地客户端指令帧的超时上限
const ACTION_REPLY_TIMEOUT: Duration = Duration::from_secs(5); // 等待扩展返回动作结果回执的超时上限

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

/// 通过同 UID 本地 Unix 套接字向单个浏览器宿主发送帧化动作请求并限时等待回执。
pub(crate) async fn dispatch_ipc_action(
    sock_path: &Path,
    request: &BrowserCareIpcRequest,
) -> Result<NativeActionResultPayload, DomainError> {
    let encoded = serde_json::to_vec(request).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to encode IPC request: {err}"))
    })?;
    let mut stream = tokio::time::timeout(ACTION_REPLY_TIMEOUT, UnixStream::connect(sock_path))
        .await
        .map_err(|_| DomainError::ProviderFailure {
            provider: "browser_care".to_string(),
            message: "timed out connecting to Browser Care native host socket".to_string(),
        })?
        .map_err(|source| DomainError::Io {
            path: sock_path.to_path_buf(),
            source,
        })?;
    verify_unix_peer_uid(&stream)?;

    tokio::time::timeout(
        ACTION_REPLY_TIMEOUT,
        write_async_native_frame(&mut stream, &encoded),
    )
    .await
    .map_err(|_| DomainError::ProviderFailure {
        provider: "browser_care".to_string(),
        message: "timed out writing action to Browser Care native host".to_string(),
    })??;

    let response_bytes =
        tokio::time::timeout(ACTION_REPLY_TIMEOUT, read_async_native_frame(&mut stream))
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "browser_care".to_string(),
                message: "timed out waiting for Browser Care extension action result".to_string(),
            })??
            .ok_or_else(|| DomainError::ProviderFailure {
                provider: "browser_care".to_string(),
                message: "Browser Care native host closed socket before replying".to_string(),
            })?;

    serde_json::from_slice::<NativeActionResultPayload>(&response_bytes).map_err(|err| {
        DomainError::ProviderFailure {
            provider: "browser_care".to_string(),
            message: format!("invalid action result from native host: {err}"),
        }
    })
}

/// 持有已绑定本地 Unix 套接字路径并在宿主进程退出时自动清理残留套接字文件的 RAII 守卫。
struct SocketCleanupGuard {
    paths: Vec<PathBuf>,
}

impl SocketCleanupGuard {
    /// 创建空的套接字路径清理守卫。
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    /// 登记需要在退出时自动删除的套接字绝对路径。
    fn track(&mut self, path: PathBuf) {
        if !self.paths.contains(&path) {
            self.paths.push(path);
        }
    }
}

impl Drop for SocketCleanupGuard {
    /// 在宿主退出时安全移除全部由本进程绑定的套接字文件。
    fn drop(&mut self) {
        for path in &self.paths {
            if let Ok(meta) = fs::symlink_metadata(path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// 封装来自本地桌面端或 CLI 套接字连接的单次待转发动作请求与结果回传通道。
struct PendingSocketCommand {
    request: BrowserCareIpcRequest,
    stream: UnixStream,
}

/// 聚合 Native Messaging 宿主循环所需的桥接目录、套接字监听句柄、等待表与标准输出锁。
struct NativeHostRuntime {
    bridge_dir: PathBuf,
    ipc_tx: mpsc::Sender<PendingSocketCommand>,
    bound_browsers: HashMap<ChromiumBrowserKind, tokio::task::JoinHandle<()>>,
    socket_guard: SocketCleanupGuard,
    pending_map: Arc<Mutex<HashMap<String, oneshot::Sender<NativeActionResultPayload>>>>,
    stdout_lock: Arc<Mutex<io::Stdout>>,
}

impl NativeHostRuntime {
    /// 初始化宿主运行时状态容器。
    fn new(bridge_dir: PathBuf, ipc_tx: mpsc::Sender<PendingSocketCommand>) -> Self {
        Self {
            bridge_dir,
            ipc_tx,
            bound_browsers: HashMap::new(),
            socket_guard: SocketCleanupGuard::new(),
            pending_map: Arc::new(Mutex::new(HashMap::new())),
            stdout_lock: Arc::new(Mutex::new(io::stdout())),
        }
    }

    /// 处理来自 Chromium 扩展的单条入站消息（遥测快照、动作回执或心跳探测）。
    fn handle_inbound(&mut self, message: NativeInboundMessage) -> Result<(), DomainError> {
        match message {
            NativeInboundMessage::TelemetrySnapshot(payload) => {
                self.ensure_listener(payload.browser)?;
                let _ = write_snapshot_atomic(&self.bridge_dir, &payload)?;
            }
            NativeInboundMessage::ActionResult(result) => {
                if let Some(ref snapshot) = result.snapshot {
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
                write_stdout_message(&self.stdout_lock, &pong)?;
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
        prepare_socket_path(&sock_path)?;

        let listener = UnixListener::bind(&sock_path).map_err(|source| DomainError::Io {
            path: sock_path.clone(),
            source,
        })?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            DomainError::Io {
                path: sock_path.clone(),
                source,
            }
        })?;
        self.socket_guard.track(sock_path);

        let tx = self.ipc_tx.clone();
        let handle = tokio::spawn(async move {
            accept_ipc_loop(listener, tx).await;
        });
        self.bound_browsers.insert(browser, handle);
        Ok(())
    }

    /// 将本地套接字动作请求登记至等待表并经由 stdout 帧化转发给浏览器扩展，随后异步回写结果。
    fn dispatch_socket_command(&self, cmd: PendingSocketCommand) {
        let request_id = cmd.request.request_id.clone();
        let (reply_tx, reply_rx) = oneshot::channel::<NativeActionResultPayload>();
        if let Ok(mut guard) = self.pending_map.lock() {
            guard.insert(request_id.clone(), reply_tx);
        }

        let outbound = NativeOutboundMessage::ExecuteAction {
            request_id: request_id.clone(),
            action: cmd.request.action.clone(),
            min_idle_minutes: Some(cmd.request.min_idle_minutes),
            domain: cmd.request.domain.clone(),
        };
        if write_stdout_message(&self.stdout_lock, &outbound).is_err() {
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
                let _ = write_async_native_frame(&mut stream, &encoded).await;
            } else if let Ok(mut guard) = map_clone.lock() {
                guard.remove(&request_id);
            }
        });
    }

    /// 中止全部本地套接字监听任务，配合 RAII 守卫清理套接字文件。
    fn shutdown(self) {
        for (_, handle) in self.bound_browsers {
            handle.abort();
        }
    }
}

/// 启动长生命周期 Chromium Native Messaging 宿主循环，在 stdin/stdout 与私有本地套接字之间安全桥接消息。
pub async fn run_native_messaging_host(
    bridge_dir: Option<PathBuf>,
    default_browser: Option<ChromiumBrowserKind>,
) -> Result<(), DomainError> {
    let resolved = resolve_bridge_dir(bridge_dir.as_deref())?;
    let secure_dir = ensure_secure_bridge_dir(&resolved)?;

    let (stdin_tx, mut stdin_rx) =
        mpsc::channel::<Result<NativeInboundMessage, NativeProtocolError>>(STDIN_CHANNEL_CAPACITY);
    let (ipc_tx, mut ipc_rx) = mpsc::channel::<PendingSocketCommand>(IPC_CHANNEL_CAPACITY);
    let mut runtime = NativeHostRuntime::new(secure_dir, ipc_tx);

    if let Some(browser) = default_browser {
        runtime.ensure_listener(browser)?;
    }
    spawn_stdin_reader_thread(stdin_tx);

    let mut exit_result: Result<(), DomainError> = Ok(());
    loop {
        tokio::select! {
            maybe_msg = stdin_rx.recv() => {
                match maybe_msg {
                    None => break,
                    Some(Ok(message)) => runtime.handle_inbound(message)?,
                    Some(Err(err)) => {
                        if is_fatal_framing_error(&err) {
                            exit_result = Err(err.into());
                            break;
                        }
                        let _ = write_stdout_message(
                            &runtime.stdout_lock,
                            &NativeOutboundMessage::Ack {
                                ok: false,
                                message: err.to_string(),
                            },
                        );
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

    runtime.shutdown();
    exit_result
}

/// 持续接收本地同 UID 域套接字连接、校验对端身份并读取帧化动作指令。
async fn accept_ipc_loop(listener: UnixListener, tx: mpsc::Sender<PendingSocketCommand>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        if verify_unix_peer_uid(&stream).is_err() {
            continue;
        }
        let frame_res =
            tokio::time::timeout(IPC_READ_TIMEOUT, read_async_native_frame(&mut stream)).await;
        let Ok(Ok(Some(bytes))) = frame_res else {
            continue;
        };
        let Ok(request) = serde_json::from_slice::<BrowserCareIpcRequest>(&bytes) else {
            continue;
        };
        if tx
            .send(PendingSocketCommand { request, stream })
            .await
            .is_err()
        {
            break;
        }
    }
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

/// 原子加锁向标准输出写入一条 4 字节小端长度前缀的 Native Messaging 响应帧。
fn write_stdout_message(
    stdout_lock: &Arc<Mutex<io::Stdout>>,
    message: &NativeOutboundMessage,
) -> Result<(), DomainError> {
    let guard = stdout_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut handle = guard.lock();
    write_native_message(&mut handle, message).map_err(Into::into)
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
