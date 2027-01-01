//! 管理员权限临时授权桥接服务。

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use omm_domain::{DomainError, OperationLogEvent, SudoPromptRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex as TokioMutex;
use tokio::task::{JoinHandle, JoinSet};

use crate::cancellation::CancellationSignal;

/// 请求管理员授权密码的回调类型。
pub type SudoAskpassCallback = Arc<dyn Fn(SudoPromptRequest) -> Option<String> + Send + Sync>;

const MAX_ASKPASS_ATTEMPTS: u32 = 3; // 单次操作允许的最大密码校验尝试次数
const RANDOM_TOKEN_BYTES: usize = 32; // 一次性授权令牌的随机字节长度
const MAX_SOCKET_PATH_BYTES: usize = 96; // 临时套接字路径允许的最大字节数
const MAX_HTTP_REQUEST_BYTES: usize = 8192; // 单次授权请求允许的最大字节数
const REQUEST_READ_TIMEOUT_SECS: u64 = 5; // 读取授权请求的超时秒数

/// 管理单次特权操作生命周期内的临时管理员授权桥接器。
pub(crate) struct AskpassBridge {
    dir: PathBuf,
    script_path: PathBuf,
    server_task: JoinHandle<()>,
}

/// 保存单次授权桥接服务连接处理所需的共享上下文。
#[derive(Clone)]
struct ConnectionContext {
    operation_id: String,
    expected_token: Arc<String>,
    attempts: Arc<AtomicU32>,
    max_attempts: u32,
    handler: SudoAskpassCallback,
    on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync>,
    cancel_signal: Arc<CancellationSignal>,
}

impl AskpassBridge {
    /// 启动面向单次操作的临时管理员授权桥接服务。
    pub(crate) fn start(
        operation_id: String,
        handler: SudoAskpassCallback,
        on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync>,
        cancel_signal: Arc<CancellationSignal>,
    ) -> Result<Self, DomainError> {
        Self::start_with_max_attempts(
            operation_id,
            handler,
            on_log,
            cancel_signal,
            MAX_ASKPASS_ATTEMPTS,
        )
    }

    /// 按自定义最大授权次数上限启动临时管理员授权桥接服务（用于多步骤批量提权操作）。
    pub(crate) fn start_with_max_attempts(
        operation_id: String,
        handler: SudoAskpassCallback,
        on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync>,
        cancel_signal: Arc<CancellationSignal>,
        max_attempts: u32,
    ) -> Result<Self, DomainError> {
        let token = generate_random_hex_token(RANDOM_TOKEN_BYTES).map_err(|err| {
            DomainError::ProviderFailure {
                provider: "sudo_askpass".to_string(),
                message: format!("无法生成一次性授权令牌: {err}"),
            }
        })?;
        let dir_suffix = token.get(..8).unwrap_or(&token);
        let dir = prepare_bridge_directory(dir_suffix)?;
        let (listener, sock_path) = bind_bridge_socket(&dir)?;
        let script_path = dir.join("askpass.sh");
        write_askpass_script(&script_path, &sock_path, &token).map_err(|source| {
            let _ = fs::remove_dir_all(&dir);
            DomainError::Io {
                path: script_path.clone(),
                source,
            }
        })?;

        let ctx = ConnectionContext {
            operation_id,
            expected_token: Arc::new(token),
            attempts: Arc::new(AtomicU32::new(0)),
            max_attempts: max_attempts.max(1),
            handler,
            on_log,
            cancel_signal,
        };
        let server_task = spawn_askpass_server(listener, ctx);

        Ok(Self {
            dir,
            script_path,
            server_task,
        })
    }

    /// 返回当前授权桥接监听套接字的文件路径供测试直接发起协议边界验证。
    #[cfg(test)]
    pub(crate) fn socket_path(&self) -> PathBuf {
        self.dir.join("s")
    }

    /// 返回当前授权桥接辅助脚本的文件路径。
    pub(crate) fn script_path(&self) -> &Path {
        &self.script_path
    }
}

impl Drop for AskpassBridge {
    /// 销毁桥接服务并清理临时授权目录。
    fn drop(&mut self) {
        self.server_task.abort();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// 创建仅当前用户可访问的临时授权目录。
fn prepare_bridge_directory(dir_suffix: &str) -> Result<PathBuf, DomainError> {
    let base_tmp = std::env::temp_dir();
    let candidate_dir = base_tmp.join(format!("omm-ap-{}-{dir_suffix}", std::process::id()));
    let dir = if candidate_dir.join("s").to_string_lossy().len() <= MAX_SOCKET_PATH_BYTES {
        candidate_dir
    } else {
        PathBuf::from("/tmp").join(format!("omm-ap-{}-{dir_suffix}", std::process::id()))
    };

    let _ = fs::remove_dir_all(&dir);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|source| DomainError::Io {
            path: dir.clone(),
            source,
        })?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

/// 在临时授权目录内绑定本地通信监听套接字。
fn bind_bridge_socket(dir: &Path) -> Result<(UnixListener, PathBuf), DomainError> {
    let sock_path = dir.join("s");
    let listener = UnixListener::bind(&sock_path).map_err(|source| {
        let _ = fs::remove_dir_all(dir);
        DomainError::Io {
            path: sock_path.clone(),
            source,
        }
    })?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    Ok((listener, sock_path))
}

/// 启动后台授权请求接收与串行调度任务。
fn spawn_askpass_server(listener: UnixListener, ctx: ConnectionContext) -> JoinHandle<()> {
    let prompt_gate = Arc::new(TokioMutex::new(()));
    tokio::spawn(async move {
        let mut active_conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = ctx.cancel_signal.cancelled() => {
                    active_conns.abort_all();
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let conn_ctx = ctx.clone();
                    let gate = Arc::clone(&prompt_gate);
                    active_conns.spawn(async move {
                        let _guard = gate.lock().await;
                        handle_connection(stream, conn_ctx).await;
                    });
                }
            }
        }
    })
}

/// 处理单次管理员授权连接请求并返回结果。
async fn handle_connection(mut stream: UnixStream, ctx: ConnectionContext) {
    let Some(prompt) = authenticate_request(&mut stream, &ctx.expected_token).await else {
        let _ = write_forbidden(&mut stream).await;
        return;
    };

    let attempt = ctx.attempts.fetch_add(1, Ordering::SeqCst) + 1;
    if attempt > ctx.max_attempts {
        let _ = write_forbidden(&mut stream).await;
        return;
    }

    let clean_prompt = if prompt.trim().is_empty() {
        "Password:".to_string()
    } else {
        prompt.trim().to_string()
    };
    emit_attempt_log(&ctx, attempt);

    let req = SudoPromptRequest {
        operation_id: ctx.operation_id.clone(),
        prompt: clean_prompt,
        attempt,
    };
    let handler = Arc::clone(&ctx.handler);
    let mut blocking = tokio::task::spawn_blocking(move || handler(req));
    let password_opt = tokio::select! {
        _ = ctx.cancel_signal.cancelled() => None,
        res = &mut blocking => res.ok().flatten(),
    };

    match password_opt {
        Some(password) => write_password_response(&mut stream, password).await,
        None => {
            let _ = write_forbidden(&mut stream).await;
        }
    }
}

/// 校验来访连接身份与一次性令牌并提取授权提示文案。
async fn authenticate_request(stream: &mut UnixStream, expected_token: &str) -> Option<String> {
    let expected_uid = unsafe { libc::geteuid() };
    let peer_ok = stream
        .peer_cred()
        .map(|cred| cred.uid() == expected_uid)
        .unwrap_or(false);
    if !peer_ok {
        return None;
    }

    let raw_req = read_bounded_http_request(stream, MAX_HTTP_REQUEST_BYTES).await?;
    let (provided_token, prompt) = parse_askpass_http_request(&raw_req)?;
    if !constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
        return None;
    }
    Some(prompt)
}

/// 上报等待管理员授权的状态日志。
fn emit_attempt_log(ctx: &ConnectionContext, attempt: u32) {
    let line = if attempt == 1 {
        "检测到操作需要管理员权限（sudo），等待授权…".to_string()
    } else {
        format!("管理员权限校验重试（第 {attempt} 次），等待授权…")
    };
    (ctx.on_log)(OperationLogEvent {
        operation_id: ctx.operation_id.clone(),
        stream: "status".to_string(),
        line,
        progress: None,
        is_finished: false,
        succeeded: None,
    });
}

/// 将授权密码写回请求连接并清空敏感内存。
async fn write_password_response(stream: &mut UnixStream, mut password: String) {
    let trimmed_len = password.trim_end_matches(['\r', '\n']).len();
    password.truncate(trimmed_len);
    let mut body = Vec::with_capacity(password.len() + 1);
    body.extend_from_slice(password.as_bytes());
    body.push(b'\n');

    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;

    zeroize_bytes(unsafe { password.as_bytes_mut() });
    zeroize_bytes(&mut body);
}

/// 向未授权或已取消的请求返回拒绝响应。
async fn write_forbidden(stream: &mut UnixStream) -> std::io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await?;
    stream.flush().await
}

/// 在长度与超时边界内读取完整授权请求报文。
async fn read_bounded_http_request(stream: &mut UnixStream, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut content_length: Option<usize> = None;
    let mut header_end: Option<usize> = None;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(REQUEST_READ_TIMEOUT_SECS);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let n = match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            _ => return None,
        };
        if buf.len() + n > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);

        if header_end.is_none()
            && let Some(pos) = find_subsequence(&buf, b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            content_length = extract_content_length(&buf[..pos]);
        }

        if let Some(end) = header_end
            && buf.len() >= end + content_length.unwrap_or(0)
        {
            break;
        }
    }

    String::from_utf8(buf).ok()
}

/// 从请求头字节片段中提取内容长度字段。
pub(crate) fn extract_content_length(header_bytes: &[u8]) -> Option<usize> {
    let headers_str = String::from_utf8_lossy(header_bytes);
    for line in headers_str.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse::<usize>().ok();
        }
    }
    None
}

/// 从授权请求报文中解析令牌与提示文本。
pub(crate) fn parse_askpass_http_request(raw: &str) -> Option<(String, String)> {
    let (headers, body) = raw.split_once("\r\n\r\n")?;
    let mut token: Option<String> = None;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-omm-token")
        {
            token = Some(v.trim().to_string());
            break;
        }
    }
    Some((token?, body.to_string()))
}

/// 生成具备严格权限控制的临时授权辅助脚本。
fn write_askpass_script(script_path: &Path, sock_path: &Path, token: &str) -> std::io::Result<()> {
    let escaped_sock = sock_path.to_string_lossy().replace('\'', "'\\''");
    let script = format!(
        "#!/bin/sh\n\
         PROMPT=\"${{1:-Password:}}\"\n\
         exec /usr/bin/curl --silent --fail --max-time 300 \\\n\
           --unix-socket '{escaped_sock}' \\\n\
           --request POST \\\n\
           --data-raw \"${{PROMPT}}\" \\\n\
           --config - \\\n\
           http://localhost/askpass <<'OMM_ASKPASS_EOF'\n\
         header = \"X-OMM-Token: {token}\"\n\
         OMM_ASKPASS_EOF\n"
    );
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o700)
        .open(script_path)?;
    file.write_all(script.as_bytes())?;
    file.flush()?;
    let _ = fs::set_permissions(script_path, fs::Permissions::from_mode(0o700));
    Ok(())
}

/// 生成指定字节长度的十六进制随机令牌。
fn generate_random_hex_token(num_bytes: usize) -> std::io::Result<String> {
    let mut file = fs::File::open("/dev/urandom")?;
    let mut bytes = vec![0u8; num_bytes];
    file.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// 按常量时间比较两段字节切片是否相等。
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 强制擦除字节切片中的敏感数据。
fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// 在字节切片中查找目标子序列的首次出现位置。
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证授权桥接器能够正确传递密码并在销毁时清理临时目录。
    #[tokio::test]
    async fn askpass_bridge_delivers_password_and_cleans_up_on_drop() {
        let cancel = Arc::new(CancellationSignal::new());
        let received_prompt = Arc::new(std::sync::Mutex::new(String::new()));
        let prompt_ref = Arc::clone(&received_prompt);

        let handler: SudoAskpassCallback = Arc::new(move |req| {
            *prompt_ref.lock().unwrap() = req.prompt;
            Some("test-secret-pw".to_string())
        });
        let logs = Arc::new(std::sync::Mutex::new(Vec::<OperationLogEvent>::new()));
        let logs_ref = Arc::clone(&logs);

        let bridge = AskpassBridge::start(
            "op-askpass-1".to_string(),
            handler,
            Arc::new(move |evt| logs_ref.lock().unwrap().push(evt)),
            cancel,
        )
        .expect("bridge should start");

        let script_path = bridge.script_path().to_path_buf();
        let dir_path = script_path.parent().unwrap().to_path_buf();

        let dir_mode = fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
        let script_mode = fs::metadata(&script_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(script_mode, 0o700);

        let output = tokio::process::Command::new(&script_path)
            .arg("Password for Prosys OPC UA Browser:")
            .output()
            .await
            .expect("askpass helper should run");

        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), "test-secret-pw\n");
        assert_eq!(
            *received_prompt.lock().unwrap(),
            "Password for Prosys OPC UA Browser:"
        );
        assert!(!logs.lock().unwrap().is_empty());

        drop(bridge);
        assert!(
            !dir_path.exists(),
            "ephemeral askpass directory must be deleted on drop"
        );
    }

    /// 验证用户取消授权时辅助脚本以非零状态退出且不输出内容。
    #[tokio::test]
    async fn askpass_bridge_returns_nonzero_when_user_cancels() {
        let cancel = Arc::new(CancellationSignal::new());
        let handler: SudoAskpassCallback = Arc::new(|_| None);

        let bridge = AskpassBridge::start(
            "op-askpass-cancel".to_string(),
            handler,
            Arc::new(|_| {}),
            cancel,
        )
        .expect("bridge should start");

        let output = tokio::process::Command::new(bridge.script_path())
            .arg("Password:")
            .output()
            .await
            .expect("askpass helper should run");

        assert!(
            !output.status.success(),
            "cancelled prompt must exit non-zero so sudo aborts"
        );
        assert!(
            output.stdout.is_empty(),
            "cancelled prompt must write nothing to stdout"
        );
    }
}
