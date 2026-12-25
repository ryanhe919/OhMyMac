//! 实现 Chromium Native Messaging 4 字节小端长度前缀 JSON 协议编解码、控制字符净化与严格边界安全校验。

use std::fmt;
use std::io::{ErrorKind, Read, Write};

use omm_domain::{BrowserCareDomainSummary, ChromiumBrowserKind, DomainError};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_NATIVE_MESSAGE_BYTES: usize = 256 * 1024; // Native Messaging 单帧允许的最大字节长度上限（256 KiB）
pub const MAX_NATIVE_TABS_PER_SNAPSHOT: usize = 2_000; // 单次快照允许携带或声明的最大标签页数量上限
pub const MAX_NATIVE_DOMAINS_PER_SNAPSHOT: usize = 500; // 单次快照允许携带的最大域名汇总条目数上限
const MAX_DOMAIN_LEN: usize = 253; // 标准化主机域名允许的最大字节长度
const MAX_REQUEST_ID_LEN: usize = 128; // 协议请求追踪编号允许的最大字节长度
const MAX_SUMMARY_LEN: usize = 512; // 协议回执摘要与错误说明允许的最大字节长度
const MAX_IDLE_MINUTES_BOUND: u32 = 10_080; // 休眠闲置分钟阈值的安全上限（7 天）

/// 描述 Native Messaging 帧协议解析与校验过程中可能触发的安全或格式错误。
#[derive(Debug)]
pub enum NativeProtocolError {
    /// 长度前缀声明为 0 的空载荷帧。
    EmptyPayload,
    /// 长度前缀超过 256 KiB 安全上限（在分配内存前即刻拦截）。
    PayloadTooLarge {
        /// 帧头声明的字节长度。
        length: usize,
        /// 协议允许的最大字节长度。
        max: usize,
    },
    /// 帧头不足 4 字节发生意外截断。
    TruncatedHeader,
    /// 载荷正文长度不足帧头声明字节数。
    TruncatedPayload,
    /// 载荷字节流不是合法的 UTF-8 编码。
    InvalidUtf8,
    /// 载荷正文不是合法的 JSON 结构。
    InvalidJson(String),
    /// 消息类型或动作操作码不在白名单内。
    UnknownOpcode(String),
    /// 消息字段取值越界或违反隐私/格式不变量。
    InvalidPayload(String),
    /// 底层管道或套接字读写 I/O 错误。
    Io(std::io::Error),
}

impl fmt::Display for NativeProtocolError {
    /// 格式化协议错误的人类可读诊断文案。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPayload => write!(f, "native messaging frame length cannot be zero"),
            Self::PayloadTooLarge { length, max } => {
                write!(
                    f,
                    "native messaging frame length {length} exceeds maximum {max} bytes"
                )
            }
            Self::TruncatedHeader => write!(f, "truncated 4-byte native messaging length header"),
            Self::TruncatedPayload => write!(f, "truncated native messaging payload before EOF"),
            Self::InvalidUtf8 => write!(f, "native messaging payload is not valid UTF-8"),
            Self::InvalidJson(msg) => write!(f, "invalid native messaging JSON: {msg}"),
            Self::UnknownOpcode(op) => write!(f, "unknown native messaging opcode: {op}"),
            Self::InvalidPayload(msg) => write!(f, "invalid native messaging payload: {msg}"),
            Self::Io(err) => write!(f, "native messaging I/O failure: {err}"),
        }
    }
}

impl std::error::Error for NativeProtocolError {}

impl From<NativeProtocolError> for DomainError {
    /// 将协议错误统一映射为领域层的参数非法错误。
    fn from(err: NativeProtocolError) -> Self {
        DomainError::InvalidArgument(err.to_string())
    }
}

/// 表示由扩展上报的单个域名聚合统计载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeTelemetryDomain {
    /// 脱敏标准化后的纯小写主机域名。
    pub domain: String,
    /// 该域名下打开的标签总数。
    pub tab_count: u32,
    /// 该域名下可关闭的重复标签数。
    pub duplicate_count: u32,
    /// 该域名下可休眠的不活跃标签数。
    pub inactive_count: u32,
    /// 该域名下可安全批量关闭的标签数。
    pub closable_count: u32,
}

impl From<NativeTelemetryDomain> for BrowserCareDomainSummary {
    /// 将协议层域名聚合项转换为领域模型结构体。
    fn from(value: NativeTelemetryDomain) -> Self {
        Self {
            domain: value.domain,
            tab_count: value.tab_count,
            duplicate_count: value.duplicate_count,
            inactive_count: value.inactive_count,
            closable_count: value.closable_count,
        }
    }
}

/// 表示浏览器扩展通过 Native Messaging 定期推送的脱敏标签页遥测快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeTelemetryPayload {
    /// 上报快照的 Chromium 浏览器种类。
    pub browser: ChromiumBrowserKind,
    /// 扩展生成快照的 Unix 秒级时间戳。
    pub updated_epoch_secs: i64,
    /// 当前标签页总数。
    pub total_tabs: u32,
    /// 当前活跃标签页数量。
    #[serde(default)]
    pub active_tabs: u32,
    /// 当前固定标签页数量。
    #[serde(default)]
    pub pinned_tabs: u32,
    /// 当前播放音频标签页数量。
    #[serde(default)]
    pub audible_tabs: u32,
    /// 当前已休眠标签页数量。
    #[serde(default)]
    pub discarded_tabs: u32,
    /// 当前可关闭的重复标签页数量。
    #[serde(default)]
    pub duplicate_tabs: u32,
    /// 当前可休眠的不活跃标签页数量。
    #[serde(default)]
    pub inactive_tabs: u32,
    /// 按域名聚合的统计列表。
    #[serde(default)]
    pub domains: Vec<NativeTelemetryDomain>,
    /// 可选的原始标签元数据数组（用于边界限流校验，绝不持久化敏感字段）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tabs: Vec<serde_json::Value>,
}

/// 表示浏览器扩展执行完桌面下发清理指令后返回的动作回执载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeActionResultPayload {
    /// 对应的请求关联追踪编号。
    pub request_id: String,
    /// 执行动作的浏览器类型。
    pub browser: ChromiumBrowserKind,
    /// 已执行的治理操作码。
    pub action: String,
    /// 动作是否执行成功。
    pub succeeded: bool,
    /// 实际关闭或休眠的标签页数。
    #[serde(default)]
    pub affected_tabs: u32,
    /// 因受保护规则跳过的标签页数。
    #[serde(default)]
    pub skipped_protected_tabs: u32,
    /// 简短结果摘要。
    #[serde(default)]
    pub summary: String,
    /// 可选错误信息。
    #[serde(default)]
    pub error: Option<String>,
    /// 可选的动作完成后最新遥测快照。
    #[serde(default)]
    pub snapshot: Option<NativeTelemetryPayload>,
}

/// 表示 Native Messaging 宿主从浏览器扩展标准输入接收的合法消息类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeInboundMessage {
    /// 浏览器定期或事件驱动推送的脱敏标签遥测快照。
    TelemetrySnapshot(NativeTelemetryPayload),
    /// 浏览器执行清理指令后的结构化结果回执。
    ActionResult(NativeActionResultPayload),
    /// 扩展侧发起的心跳探测消息。
    Ping {
        /// 可选的探测请求追踪编号。
        request_id: Option<String>,
    },
}

/// 表示 Native Messaging 宿主向浏览器扩展标准输出发送的合法消息类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeOutboundMessage {
    /// 下发单次标签治理动作指令。
    ExecuteAction {
        /// 请求关联追踪编号。
        request_id: String,
        /// 允许列表内的动作操作码。
        action: String,
        /// 可选的休眠闲置分钟阈值。
        #[serde(skip_serializing_if = "Option::is_none")]
        min_idle_minutes: Option<u32>,
        /// 可选的按域名批量关闭目标域名。
        #[serde(skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
    },
    /// 响应扩展心跳探测的存活确认消息。
    Pong {
        /// 原样回传的请求追踪编号。
        #[serde(skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        /// 当前宿主程序版本号。
        host_version: String,
    },
    /// 对单条输入消息的轻量确认或错误告知。
    Ack {
        /// 是否成功处理。
        ok: bool,
        /// 简短说明文案。
        message: String,
    },
}

/// 严格校验并标准化域名字符串，拦截协议前缀、路径、查询参数、空白与控制字符。
pub fn validate_domain_label(raw: &str) -> Result<String, NativeProtocolError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
        return Err(NativeProtocolError::InvalidPayload(
            "domain must be between 1 and 253 ASCII characters".to_string(),
        ));
    }
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || trimmed.contains("..")
    {
        return Err(NativeProtocolError::InvalidPayload(format!(
            "invalid domain boundary syntax: {trimmed}"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(NativeProtocolError::InvalidPayload(format!(
            "domain contains forbidden characters: {trimmed}"
        )));
    }
    Ok(trimmed)
}

/// 校验请求追踪编号的字符白名单与长度上限。
pub fn validate_request_id(raw: &str) -> Result<String, NativeProtocolError> {
    if raw.is_empty() || raw.len() > MAX_REQUEST_ID_LEN {
        return Err(NativeProtocolError::InvalidPayload(
            "request_id must be 1..=128 ASCII characters".to_string(),
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(NativeProtocolError::InvalidPayload(
            "request_id contains invalid characters".to_string(),
        ));
    }
    Ok(raw.to_string())
}

/// 校验协议动作操作码是否位于受控白名单内。
pub fn validate_action_opcode(raw: &str) -> Result<(), NativeProtocolError> {
    let valid = matches!(
        raw,
        "close_duplicates" | "discard_inactive" | "close_domain_tabs" | "ping"
    );
    if !valid {
        return Err(NativeProtocolError::UnknownOpcode(raw.to_string()));
    }
    Ok(())
}

/// 校验并归一化休眠闲置分钟阈值。
pub fn validate_idle_minutes(minutes: u32) -> Result<u32, NativeProtocolError> {
    if minutes == 0 || minutes > MAX_IDLE_MINUTES_BOUND {
        return Err(NativeProtocolError::InvalidPayload(format!(
            "min_idle_minutes must be within 1..={MAX_IDLE_MINUTES_BOUND}"
        )));
    }
    Ok(minutes)
}

/// 剥离 ANSI 转义序列与 ASCII 控制字符并按 UTF-8 边界安全截断展示文案。
pub fn sanitize_display_text(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            skip_ansi_csi_sequence(&mut chars);
            continue;
        }
        if ch.is_control() {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > max_bytes {
            break;
        }
        cleaned.push(ch);
    }
    cleaned
}

/// 跳过紧随 ESC 字符之后的 ANSI CSI 转义序列直至终止字节。
fn skip_ansi_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    if chars.peek() != Some(&'[') {
        return;
    }
    let _ = chars.next();
    for seq_ch in chars.by_ref() {
        if ('@'..='~').contains(&seq_ch) {
            break;
        }
    }
}

/// 同步读取单帧 4 字节小端长度前缀的原始字节载荷（自动重试 EINTR 并在分配前严格拦截至 256 KiB）。
pub fn read_raw_native_frame<R: Read>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NativeProtocolError> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(NativeProtocolError::Io(err)),
        }
    }

    let mut rest = [0u8; 3];
    reader.read_exact(&mut rest).map_err(|err| {
        if err.kind() == ErrorKind::UnexpectedEof {
            NativeProtocolError::TruncatedHeader
        } else {
            NativeProtocolError::Io(err)
        }
    })?;

    let header = [first[0], rest[0], rest[1], rest[2]];
    let len = u32::from_le_bytes(header) as usize;
    validate_frame_length(len)?;

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|err| {
        if err.kind() == ErrorKind::UnexpectedEof {
            NativeProtocolError::TruncatedPayload
        } else {
            NativeProtocolError::Io(err)
        }
    })?;
    Ok(Some(buf))
}

/// 同步写入单帧 4 字节小端长度前缀的原始字节载荷并立即刷新缓冲区。
pub fn write_raw_native_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), NativeProtocolError> {
    validate_frame_length(payload.len())?;
    let header = (payload.len() as u32).to_le_bytes();
    writer.write_all(&header).map_err(NativeProtocolError::Io)?;
    writer.write_all(payload).map_err(NativeProtocolError::Io)?;
    writer.flush().map_err(NativeProtocolError::Io)?;
    Ok(())
}

/// 异步读取单帧 4 字节小端长度前缀的原始字节载荷，适用于本地 Unix 套接字通信。
pub async fn read_async_native_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NativeProtocolError> {
    let mut first = [0u8; 1];
    match reader.read(&mut first).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(err) => return Err(NativeProtocolError::Io(err)),
    }

    let mut rest = [0u8; 3];
    reader.read_exact(&mut rest).await.map_err(|err| {
        if err.kind() == ErrorKind::UnexpectedEof {
            NativeProtocolError::TruncatedHeader
        } else {
            NativeProtocolError::Io(err)
        }
    })?;

    let header = [first[0], rest[0], rest[1], rest[2]];
    let len = u32::from_le_bytes(header) as usize;
    validate_frame_length(len)?;

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|err| {
        if err.kind() == ErrorKind::UnexpectedEof {
            NativeProtocolError::TruncatedPayload
        } else {
            NativeProtocolError::Io(err)
        }
    })?;
    Ok(Some(buf))
}

/// 异步写入单帧 4 字节小端长度前缀的原始字节载荷并刷新流。
pub async fn write_async_native_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), NativeProtocolError> {
    validate_frame_length(payload.len())?;
    let header = (payload.len() as u32).to_le_bytes();
    writer
        .write_all(&header)
        .await
        .map_err(NativeProtocolError::Io)?;
    writer
        .write_all(payload)
        .await
        .map_err(NativeProtocolError::Io)?;
    writer.flush().await.map_err(NativeProtocolError::Io)?;
    Ok(())
}

/// 同步读取并严格校验单条 Chromium Native Messaging 入站 JSON 消息。
pub fn read_native_message<R: Read>(
    reader: &mut R,
) -> Result<Option<NativeInboundMessage>, NativeProtocolError> {
    let Some(bytes) = read_raw_native_frame(reader)? else {
        return Ok(None);
    };
    parse_native_inbound_bytes(&bytes).map(Some)
}

/// 将单条出站消息序列化为合法 UTF-8 JSON 并以 4 字节小端长度前缀写出。
pub fn write_native_message<W: Write>(
    writer: &mut W,
    message: &NativeOutboundMessage,
) -> Result<(), NativeProtocolError> {
    let encoded = serde_json::to_vec(message)
        .map_err(|err| NativeProtocolError::InvalidJson(err.to_string()))?;
    write_raw_native_frame(writer, &encoded)
}

/// 对已读入的单帧原始字节流执行 UTF-8、JSON 结构、白名单操作码与数组上限校验。
pub fn parse_native_inbound_bytes(
    bytes: &[u8],
) -> Result<NativeInboundMessage, NativeProtocolError> {
    validate_frame_length(bytes.len())?;
    let text = std::str::from_utf8(bytes).map_err(|_| NativeProtocolError::InvalidUtf8)?;
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|err| NativeProtocolError::InvalidJson(err.to_string()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| NativeProtocolError::InvalidPayload("root must be JSON object".into()))?;
    let opcode = obj
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| NativeProtocolError::InvalidPayload("missing string 'type' field".into()))?;

    match opcode {
        "telemetry_snapshot" => {
            let mut payload: NativeTelemetryPayload = serde_json::from_value(value)
                .map_err(|err| NativeProtocolError::InvalidJson(err.to_string()))?;
            validate_telemetry_payload(&mut payload)?;
            Ok(NativeInboundMessage::TelemetrySnapshot(payload))
        }
        "action_result" => {
            let mut payload: NativeActionResultPayload = serde_json::from_value(value)
                .map_err(|err| NativeProtocolError::InvalidJson(err.to_string()))?;
            validate_action_result_payload(&mut payload)?;
            Ok(NativeInboundMessage::ActionResult(payload))
        }
        "ping" => {
            let request_id = match obj.get("request_id").and_then(|v| v.as_str()) {
                Some(raw) => Some(validate_request_id(raw)?),
                None => None,
            };
            Ok(NativeInboundMessage::Ping { request_id })
        }
        other => Err(NativeProtocolError::UnknownOpcode(other.to_string())),
    }
}

/// 校验遥测快照中的全部标签计数、域名数组长度与各域名格式并清空非持久化临时数组。
pub fn validate_telemetry_payload(
    payload: &mut NativeTelemetryPayload,
) -> Result<(), NativeProtocolError> {
    let max_tabs = MAX_NATIVE_TABS_PER_SNAPSHOT as u32;
    if payload.tabs.len() > MAX_NATIVE_TABS_PER_SNAPSHOT {
        return Err(NativeProtocolError::InvalidPayload(format!(
            "tabs count {} exceeds maximum {}",
            payload.tabs.len(),
            MAX_NATIVE_TABS_PER_SNAPSHOT
        )));
    }
    let counters = [
        payload.total_tabs,
        payload.active_tabs,
        payload.pinned_tabs,
        payload.audible_tabs,
        payload.discarded_tabs,
        payload.duplicate_tabs,
        payload.inactive_tabs,
    ];
    if counters.into_iter().any(|c| c > max_tabs) {
        return Err(NativeProtocolError::InvalidPayload(format!(
            "telemetry tab counter exceeds maximum {max_tabs}"
        )));
    }
    if payload.domains.len() > MAX_NATIVE_DOMAINS_PER_SNAPSHOT {
        return Err(NativeProtocolError::InvalidPayload(format!(
            "domains count {} exceeds maximum {}",
            payload.domains.len(),
            MAX_NATIVE_DOMAINS_PER_SNAPSHOT
        )));
    }
    for entry in &mut payload.domains {
        entry.domain = validate_domain_label(&entry.domain)?;
        if [
            entry.tab_count,
            entry.duplicate_count,
            entry.inactive_count,
            entry.closable_count,
        ]
        .into_iter()
        .any(|c| c > max_tabs)
        {
            return Err(NativeProtocolError::InvalidPayload(format!(
                "domain '{}' tab counter exceeds maximum {max_tabs}",
                entry.domain
            )));
        }
    }
    payload.tabs.clear();
    Ok(())
}

/// 校验扩展动作执行回执中的请求编号、白名单操作码、控制字符净化与内嵌快照。
pub fn validate_action_result_payload(
    payload: &mut NativeActionResultPayload,
) -> Result<(), NativeProtocolError> {
    payload.request_id = validate_request_id(&payload.request_id)?;
    validate_action_opcode(&payload.action)?;
    payload.summary = sanitize_display_text(&payload.summary, MAX_SUMMARY_LEN);
    if let Some(ref err_text) = payload.error {
        payload.error = Some(sanitize_display_text(err_text, MAX_SUMMARY_LEN));
    }
    if let Some(ref mut snapshot) = payload.snapshot {
        validate_telemetry_payload(snapshot)?;
    }
    Ok(())
}

/// 在任何堆内存分配之前校验帧长度是否位于 1..=256 KiB 安全区间内。
fn validate_frame_length(len: usize) -> Result<(), NativeProtocolError> {
    if len == 0 {
        return Err(NativeProtocolError::EmptyPayload);
    }
    if len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(NativeProtocolError::PayloadTooLarge {
            length: len,
            max: MAX_NATIVE_MESSAGE_BYTES,
        });
    }
    Ok(())
}
