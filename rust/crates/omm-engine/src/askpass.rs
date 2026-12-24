use std::fs::{self, OpenOptions};
use std::io::Write;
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

use crate::CancellationSignal;

pub type SudoAskpassCallback = Arc<dyn Fn(SudoPromptRequest) -> Option<String> + Send + Sync>;

/// Ephemeral, owner-only (`0700`) Unix-socket `SUDO_ASKPASS` bridge for `brew upgrade --cask`.
///
/// Security invariants:
/// - Helper script and Unix socket live in an `0700` per-operation temp directory.
/// - The 256-bit random auth token is passed to `/usr/bin/curl` via `--config -` stdin heredoc
///   (never present in `ps aux` argv or child environment variables).
/// - Peer UID is verified via `SO_PEERCRED` / `LOCAL_PEERCRED` (`stream.peer_cred()`).
/// - Passwords travel solely over the local Unix socket in memory and are zeroed immediately after write.
/// - The temp directory, socket, and helper script are unconditionally deleted on `Drop`.
const MAX_ASKPASS_ATTEMPTS: u32 = 3;

pub(crate) struct AskpassBridge {
    dir: PathBuf,
    script_path: PathBuf,
    server_task: JoinHandle<()>,
}

impl AskpassBridge {
    pub fn start(
        operation_id: String,
        handler: SudoAskpassCallback,
        on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync>,
        cancel_signal: Arc<CancellationSignal>,
    ) -> Result<Self, DomainError> {
        let token = generate_random_hex_token(32).map_err(|err| DomainError::ProviderFailure {
            provider: "sudo_askpass".to_string(),
            message: format!("无法生成一次性授权令牌: {err}"),
        })?;
        let dir_suffix = &token[..8];
        // Guard against macOS 104-byte sockaddr_un.sun_path limit when TMPDIR is long.
        let base_tmp = std::env::temp_dir();
        let candidate_dir = base_tmp.join(format!("omm-ap-{}-{dir_suffix}", std::process::id()));
        let dir = if candidate_dir.join("s").to_string_lossy().len() <= 96 {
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

        let sock_path = dir.join("s");
        let listener = UnixListener::bind(&sock_path).map_err(|source| {
            let _ = fs::remove_dir_all(&dir);
            DomainError::Io {
                path: sock_path.clone(),
                source,
            }
        })?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));

        let script_path = dir.join("askpass.sh");
        write_askpass_script(&script_path, &sock_path, &token).map_err(|source| {
            let _ = fs::remove_dir_all(&dir);
            DomainError::Io {
                path: script_path.clone(),
                source,
            }
        })?;

        let attempt_counter = Arc::new(AtomicU32::new(0));
        let expected_token = Arc::new(token);
        // Serialize incoming socket requests so concurrent sudo calls never overwrite Swift's single continuation.
        let prompt_gate = Arc::new(TokioMutex::new(()));

        let server_task = tokio::spawn(async move {
            let mut active_conns = JoinSet::new();
            loop {
                tokio::select! {
                    _ = cancel_signal.cancelled() => {
                        active_conns.abort_all();
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let op_id = operation_id.clone();
                        let cb = Arc::clone(&handler);
                        let log_cb = Arc::clone(&on_log);
                        let token_ref = Arc::clone(&expected_token);
                        let attempts = Arc::clone(&attempt_counter);
                        let cancel_ref = Arc::clone(&cancel_signal);
                        let gate = Arc::clone(&prompt_gate);

                        active_conns.spawn(async move {
                            let _guard = gate.lock().await;
                            handle_connection(
                                stream,
                                op_id,
                                token_ref,
                                attempts,
                                cb,
                                log_cb,
                                cancel_ref,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            dir,
            script_path,
            server_task,
        })
    }

    pub fn script_path(&self) -> &Path {
        &self.script_path
    }
}

impl Drop for AskpassBridge {
    fn drop(&mut self) {
        self.server_task.abort();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    operation_id: String,
    expected_token: Arc<String>,
    attempts: Arc<AtomicU32>,
    handler: SudoAskpassCallback,
    on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync>,
    cancel_signal: Arc<CancellationSignal>,
) {
    // 1. Verify peer UID matches our effective UID via kernel credentials.
    let expected_uid = unsafe { libc::geteuid() };
    let peer_ok = stream
        .peer_cred()
        .map(|cred| cred.uid() == expected_uid)
        .unwrap_or(false);
    if !peer_ok {
        let _ = write_forbidden(&mut stream).await;
        return;
    }

    // 2. Read bounded HTTP request from helper curl process.
    let Some(raw_req) = read_bounded_http_request(&mut stream, 8192).await else {
        let _ = write_forbidden(&mut stream).await;
        return;
    };

    // 3. Authenticate one-time session token in constant time.
    let Some((provided_token, prompt)) = parse_askpass_http_request(&raw_req) else {
        let _ = write_forbidden(&mut stream).await;
        return;
    };
    if !constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
        let _ = write_forbidden(&mut stream).await;
        return;
    }

    let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
    if attempt > MAX_ASKPASS_ATTEMPTS {
        let _ = write_forbidden(&mut stream).await;
        return;
    }
    let clean_prompt = if prompt.trim().is_empty() {
        "Password:".to_string()
    } else {
        prompt.trim().to_string()
    };

    on_log(OperationLogEvent {
        operation_id: operation_id.clone(),
        stream: "status".to_string(),
        line: if attempt == 1 {
            "检测到安装步骤需要管理员权限（sudo），等待授权…".to_string()
        } else {
            format!("管理员权限校验重试（第 {attempt} 次），等待授权…")
        },
        progress: None,
        is_finished: false,
        succeeded: None,
    });

    // 4. Invoke blocking Swift/UI callback on Tokio blocking pool, interruptible by task cancel.
    let req = SudoPromptRequest {
        operation_id: operation_id.clone(),
        prompt: clean_prompt,
        attempt,
    };
    let mut blocking = tokio::task::spawn_blocking(move || handler(req));

    let password_opt = tokio::select! {
        _ = cancel_signal.cancelled() => None,
        res = &mut blocking => res.ok().flatten(),
    };

    match password_opt {
        Some(mut password) => {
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

            // Zeroize secret buffers immediately after transmitting over the Unix socket.
            zeroize_bytes(unsafe { password.as_bytes_mut() });
            zeroize_bytes(&mut body);
        }
        None => {
            let _ = write_forbidden(&mut stream).await;
        }
    }
}

async fn write_forbidden(stream: &mut UnixStream) -> std::io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await?;
    stream.flush().await
}

async fn read_bounded_http_request(stream: &mut UnixStream, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut content_length: Option<usize> = None;
    let mut header_end: Option<usize> = None;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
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
            let headers_str = String::from_utf8_lossy(&buf[..pos]);
            for line in headers_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().ok();
                }
            }
        }

        if let Some(end) = header_end {
            let expected = content_length.unwrap_or(0);
            if buf.len() >= end + expected {
                break;
            }
        }
    }

    String::from_utf8(buf).ok()
}

fn parse_askpass_http_request(raw: &str) -> Option<(String, String)> {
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

fn generate_random_hex_token(num_bytes: usize) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = fs::File::open("/dev/urandom")?;
    let mut bytes = vec![0u8; num_bytes];
    file.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Check strict 0700 permissions on dir & helper script.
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
