//! 纯 Rust 零正文 IMAP 邮件头与 BODYSTRUCTURE 附件元数据解析器（16 MiB 有界且绝不保留邮件正文）。

use std::collections::HashMap;

use omm_domain::{DomainError, MailAttachmentMeta, MailHeaderEnvelope};
use serde::Deserialize;
use serde_json::Value;

use crate::MAX_IMAP_PAYLOAD_BYTES;
use crate::imap_date::{decode_rfc2047_header_value, parse_rfc2822_date_epoch};

const MAX_BODYSTRUCTURE_DEPTH: usize = 16; // BODYSTRUCTURE S-表达式递归解析最大嵌套深度上限
const MAX_BODYSTRUCTURE_NODES: usize = 2_048; // 单封邮件 BODYSTRUCTURE 最大节点数上限

/// 表示单封邮件从 IMAP FETCH 响应提取的原始零正文输入块（供 Swift 传输层与离线 JSON 共用）。
#[derive(Debug, Clone, Deserialize)]
pub struct ImapFetchInput {
    /// 邮件 IMAP UID。
    pub uid: u32,
    /// 所属邮箱文件夹名称。
    #[serde(default = "default_inbox_name")]
    pub mailbox: String,
    /// IMAP FLAGS 列表或原始标志字符串。
    #[serde(default)]
    pub flags: Vec<String>,
    /// 可选原始 FLAGS 文本（如 `(\Seen \Flagged)`）。
    #[serde(default)]
    pub flags_raw: Option<String>,
    /// IMAP `RFC822.SIZE` 整封邮件估算字节数。
    #[serde(default)]
    pub size_bytes: u64,
    /// 仅包含邮件头的 RFC 5322 原始文本（严禁包含邮件正文）。
    #[serde(default)]
    pub raw_headers: String,
    /// 可选 IMAP `BODYSTRUCTURE` 原始 S-表达式文本。
    #[serde(default)]
    pub bodystructure: Option<String>,
}

/// 封装批量 JSON 输入的可选包装对象。
#[derive(Debug, Deserialize)]
struct MailHeadersBatchWrapper {
    envelopes: Option<Vec<Value>>,
    messages: Option<Vec<Value>>,
}

/// 描述 IMAP `BODYSTRUCTURE` S-表达式词法抽象节点。
#[derive(Debug, Clone)]
enum SExpr {
    Nil,
    Atom(String),
    List(Vec<SExpr>),
}

/// 有界解析 JSON 格式的零正文邮件头信封数组或原始 IMAP FETCH 元数据块列表。
pub fn parse_mail_headers_json(raw_json: &str) -> Result<Vec<MailHeaderEnvelope>, DomainError> {
    if raw_json.len() > MAX_IMAP_PAYLOAD_BYTES {
        return Err(DomainError::InvalidArgument(format!(
            "IMAP headers JSON payload exceeds {MAX_IMAP_PAYLOAD_BYTES} byte safety cap"
        )));
    }
    let root: Value = serde_json::from_str(raw_json)
        .map_err(|err| DomainError::InvalidArgument(format!("invalid mail headers JSON: {err}")))?;
    let items: Vec<Value> = if let Some(array) = root.as_array() {
        array.clone()
    } else {
        let wrapper: MailHeadersBatchWrapper = serde_json::from_value(root).map_err(|err| {
            DomainError::InvalidArgument(format!("invalid mail headers batch object: {err}"))
        })?;
        wrapper.envelopes.or(wrapper.messages).ok_or_else(|| {
            DomainError::InvalidArgument(
                "mail headers JSON must be an array or object with 'envelopes' or 'messages'"
                    .to_string(),
            )
        })?
    };
    let mut envelopes = Vec::with_capacity(items.len());
    for item in items {
        if let Some(env) = decode_single_json_item(item)? {
            envelopes.push(env);
        }
    }
    Ok(envelopes)
}

/// 解析单封邮件的 IMAP 头部文本、FLAGS、尺寸与 BODYSTRUCTURE，绝不提取或持久化邮件正文。
pub fn parse_imap_fetch_block(input: &ImapFetchInput) -> Result<MailHeaderEnvelope, DomainError> {
    if input.raw_headers.len() > MAX_IMAP_PAYLOAD_BYTES {
        return Err(DomainError::InvalidArgument(format!(
            "raw IMAP header block exceeds {MAX_IMAP_PAYLOAD_BYTES} byte safety cap"
        )));
    }
    let header_only = strip_any_body_after_blank_line(&input.raw_headers);
    let headers = parse_rfc5322_headers(header_only);
    let (sender_name, sender_email) = headers
        .get("from")
        .map(|val| parse_from_header(val))
        .unwrap_or_default();
    let subject = headers
        .get("subject")
        .map(|val| decode_rfc2047_header_value(val).trim().to_string())
        .unwrap_or_default();
    let received_epoch_secs = headers
        .get("date")
        .and_then(|val| parse_rfc2822_date_epoch(val))
        .unwrap_or(0);
    let message_id = headers
        .get("message-id")
        .map(|val| val.trim().to_string())
        .unwrap_or_default();
    let (is_seen, is_draft_flag, is_flagged) =
        parse_imap_flags(&input.flags, input.flags_raw.as_deref());
    let mailbox = if input.mailbox.trim().is_empty() {
        "INBOX".to_string()
    } else {
        input.mailbox.trim().to_string()
    };
    let is_draft = is_draft_flag || is_draft_mailbox(&mailbox);
    let is_in_trash = is_trash_mailbox(&mailbox);
    let attachments = match input.bodystructure.as_deref() {
        Some(raw_bs) => parse_bodystructure_attachments(raw_bs)?,
        None => Vec::new(),
    };
    let has_attachments = !attachments.is_empty();
    Ok(MailHeaderEnvelope {
        uid: input.uid,
        mailbox,
        message_id,
        sender_email,
        sender_name,
        subject,
        received_epoch_secs,
        size_bytes: input.size_bytes,
        is_seen,
        is_draft,
        is_in_trash,
        is_flagged,
        has_attachments,
        attachments,
        list_unsubscribe_raw: headers.get("list-unsubscribe").cloned(),
        list_unsubscribe_post_raw: headers.get("list-unsubscribe-post").cloned(),
        auto_submitted: headers.get("auto-submitted").cloned(),
        precedence: headers.get("precedence").cloned(),
        x_auto_response_suppress: headers.get("x-auto-response-suppress").cloned(),
    })
}

/// 递归解析受深度与节点上限保护的 IMAP `BODYSTRUCTURE` S-表达式并提取全部附件元数据。
pub fn parse_bodystructure_attachments(
    raw_bodystructure: &str,
) -> Result<Vec<MailAttachmentMeta>, DomainError> {
    if raw_bodystructure.len() > MAX_IMAP_PAYLOAD_BYTES {
        return Err(DomainError::InvalidArgument(format!(
            "BODYSTRUCTURE exceeds {MAX_IMAP_PAYLOAD_BYTES} byte safety cap"
        )));
    }
    let trimmed = raw_bodystructure.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    let mut cursor = 0_usize;
    let mut node_budget = MAX_BODYSTRUCTURE_NODES;
    let expr = parse_sexpr(bytes, &mut cursor, 0, &mut node_budget)?;
    let mut attachments = Vec::new();
    collect_attachments_from_sexpr(&expr, 0, &mut attachments);
    Ok(attachments)
}

/// 返回默认收件箱文件夹名。
fn default_inbox_name() -> String {
    "INBOX".to_string()
}

/// 将单条 JSON 对象解码为 `MailHeaderEnvelope`，自动过滤已标记 `\Deleted` 的非 MOVE 回退残影消息。
fn decode_single_json_item(value: Value) -> Result<Option<MailHeaderEnvelope>, DomainError> {
    if value.get("raw_headers").is_some() {
        let input: ImapFetchInput = serde_json::from_value(value).map_err(|err| {
            DomainError::InvalidArgument(format!("invalid raw IMAP fetch item: {err}"))
        })?;
        if has_deleted_flag(&input.flags, input.flags_raw.as_deref()) {
            return Ok(None);
        }
        return parse_imap_fetch_block(&input).map(Some);
    }
    let mut envelope: MailHeaderEnvelope = serde_json::from_value(value).map_err(|err| {
        DomainError::InvalidArgument(format!("invalid MailHeaderEnvelope JSON item: {err}"))
    })?;
    envelope.sender_email = envelope.sender_email.trim().to_ascii_lowercase();
    envelope.subject = decode_rfc2047_header_value(&envelope.subject);
    envelope.sender_name = decode_rfc2047_header_value(&envelope.sender_name);
    if !envelope.attachments.is_empty() {
        envelope.has_attachments = true;
    }
    if is_trash_mailbox(&envelope.mailbox) {
        envelope.is_in_trash = true;
    }
    if is_draft_mailbox(&envelope.mailbox) {
        envelope.is_draft = true;
    }
    Ok(Some(envelope))
}

/// 检查 IMAP FLAGS 数组或原始括号标志字符串中是否包含 `\Deleted` 标志。
fn has_deleted_flag(flags: &[String], flags_raw: Option<&str>) -> bool {
    if flags
        .iter()
        .any(|f| f.trim().eq_ignore_ascii_case("\\deleted"))
    {
        return true;
    }
    let Some(raw) = flags_raw else {
        return false;
    };
    raw.trim()
        .trim_matches(|c| c == '(' || c == ')')
        .split_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case("\\deleted"))
}

/// 在最早出现的空行边界（`\r\n\r\n` 或 `\n\n`）处截断输入，绝不保留任何邮件正文文本。
fn strip_any_body_after_blank_line(raw: &str) -> &str {
    match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(crlf_pos), Some(lf_pos)) => &raw[..crlf_pos.min(lf_pos)],
        (Some(crlf_pos), None) => &raw[..crlf_pos],
        (None, Some(lf_pos)) => &raw[..lf_pos],
        (None, None) => raw,
    }
}

/// 展开 RFC 5322 折行邮件头并解析为小写键名映射表。
fn parse_rfc5322_headers(raw_headers: &str) -> HashMap<String, String> {
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut current_key: Option<String> = None;
    for raw_line in raw_headers.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(ref key) = current_key
                && let Some(val) = headers.get_mut(key)
            {
                val.push(' ');
                val.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let trimmed_val = value.trim().to_string();
            headers
                .entry(key.clone())
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&trimmed_val);
                })
                .or_insert(trimmed_val);
            current_key = Some(key);
        }
    }
    headers
}

/// 解析 `From` 邮件头并提取 RFC 2047 解码后的显示名称与归一化小写邮箱地址。
fn parse_from_header(raw_from: &str) -> (String, String) {
    let trimmed = raw_from.trim();
    if let Some(open_idx) = trimmed.rfind('<')
        && let Some(close_rel) = trimmed[open_idx + 1..].find('>')
    {
        let email = trimmed[open_idx + 1..open_idx + 1 + close_rel]
            .trim()
            .to_ascii_lowercase();
        let name_part = trimmed[..open_idx].trim().trim_matches('"').trim();
        let decoded_name = decode_rfc2047_header_value(name_part).trim().to_string();
        let display_name = if decoded_name.is_empty() {
            email.clone()
        } else {
            decoded_name
        };
        return (display_name, email);
    }
    let email = trimmed.trim_matches('"').trim().to_ascii_lowercase();
    (email.clone(), email)
}

/// 解析 IMAP FLAGS 数组或原始括号标志字符串为 `(is_seen, is_draft, is_flagged)`。
fn parse_imap_flags(flags: &[String], flags_raw: Option<&str>) -> (bool, bool, bool) {
    let mut is_seen = false;
    let mut is_draft = false;
    let mut is_flagged = false;
    for flag in flags {
        apply_single_flag(flag, &mut is_seen, &mut is_draft, &mut is_flagged);
    }
    if let Some(raw) = flags_raw {
        let stripped = raw.trim().trim_matches(|c| c == '(' || c == ')');
        for token in stripped.split_whitespace() {
            apply_single_flag(token, &mut is_seen, &mut is_draft, &mut is_flagged);
        }
    }
    (is_seen, is_draft, is_flagged)
}

/// 按单个 IMAP 标志名更新已读、草稿与星标状态位。
fn apply_single_flag(token: &str, is_seen: &mut bool, is_draft: &mut bool, is_flagged: &mut bool) {
    match token.trim().to_ascii_lowercase().as_str() {
        "\\seen" => *is_seen = true,
        "\\draft" => *is_draft = true,
        "\\flagged" => *is_flagged = true,
        _ => {}
    }
}

/// 判断邮箱文件夹名称是否属于废纸篓/已删除目录。
fn is_trash_mailbox(mailbox: &str) -> bool {
    let lower = mailbox.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "trash"
            | "deleted"
            | "deleted messages"
            | "deleted items"
            | "bin"
            | "[gmail]/trash"
            | "[gmail]/bin"
    ) || lower.ends_with("/trash")
        || lower.ends_with("/deleted")
        || mailbox.contains("已删除")
        || mailbox.contains("废纸篓")
}

/// 判断邮箱文件夹名称是否属于草稿箱目录。
fn is_draft_mailbox(mailbox: &str) -> bool {
    let lower = mailbox.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "drafts" | "draft" | "[gmail]/drafts")
        || lower.ends_with("/drafts")
        || mailbox.contains("草稿")
}

/// 递归解析受深度与节点预算约束的 IMAP S-表达式。
fn parse_sexpr(
    bytes: &[u8],
    cursor: &mut usize,
    depth: usize,
    budget: &mut usize,
) -> Result<SExpr, DomainError> {
    if depth > MAX_BODYSTRUCTURE_DEPTH {
        return Err(DomainError::InvalidArgument(
            "BODYSTRUCTURE nesting depth exceeds safety limit".to_string(),
        ));
    }
    if *budget == 0 {
        return Err(DomainError::InvalidArgument(
            "BODYSTRUCTURE node count exceeds safety limit".to_string(),
        ));
    }
    *budget -= 1;
    skip_sexpr_ws(bytes, cursor);
    if *cursor >= bytes.len() {
        return Ok(SExpr::Nil);
    }
    if bytes[*cursor] == b'(' {
        *cursor += 1;
        let mut items = Vec::new();
        loop {
            skip_sexpr_ws(bytes, cursor);
            if *cursor >= bytes.len() || bytes[*cursor] == b')' {
                if *cursor < bytes.len() {
                    *cursor += 1;
                }
                break;
            }
            items.push(parse_sexpr(bytes, cursor, depth + 1, budget)?);
        }
        return Ok(SExpr::List(items));
    }
    if bytes[*cursor] == b'"' {
        return Ok(SExpr::Atom(parse_quoted_sexpr_string(bytes, cursor)));
    }
    if bytes[*cursor] == b'{' {
        return Ok(SExpr::Atom(parse_literal_sexpr_string(bytes, cursor)?));
    }
    let atom = parse_unquoted_sexpr_atom(bytes, cursor);
    if atom.eq_ignore_ascii_case("NIL") {
        Ok(SExpr::Nil)
    } else {
        Ok(SExpr::Atom(atom))
    }
}

/// 跳过 S-表达式中的连续 ASCII 空白字节。
fn skip_sexpr_ws(bytes: &[u8], cursor: &mut usize) {
    while *cursor < bytes.len() && bytes[*cursor].is_ascii_whitespace() {
        *cursor += 1;
    }
}

/// 解析 S-表达式带双引号的字符串原子并按原始 UTF-8 字节流解码以防国际化文件名乱码。
fn parse_quoted_sexpr_string(bytes: &[u8], cursor: &mut usize) -> String {
    *cursor += 1;
    let mut raw = Vec::new();
    while *cursor < bytes.len() {
        let ch = bytes[*cursor];
        *cursor += 1;
        if ch == b'\\' && *cursor < bytes.len() {
            raw.push(bytes[*cursor]);
            *cursor += 1;
            continue;
        }
        if ch == b'"' {
            break;
        }
        raw.push(ch);
    }
    String::from_utf8_lossy(&raw).into_owned()
}

/// 解析 IMAP S-表达式中的 `{len}\r\n<len bytes>` 字面量字符串并按 UTF-8 解码。
fn parse_literal_sexpr_string(bytes: &[u8], cursor: &mut usize) -> Result<String, DomainError> {
    *cursor += 1;
    let len_start = *cursor;
    while *cursor < bytes.len() && bytes[*cursor].is_ascii_digit() {
        *cursor += 1;
    }
    let len_str = std::str::from_utf8(&bytes[len_start..*cursor]).map_err(|_| {
        DomainError::InvalidArgument("malformed IMAP literal length in BODYSTRUCTURE".to_string())
    })?;
    let literal_len = len_str.parse::<usize>().map_err(|_| {
        DomainError::InvalidArgument("invalid IMAP literal length in BODYSTRUCTURE".to_string())
    })?;
    if literal_len > MAX_IMAP_PAYLOAD_BYTES || *cursor >= bytes.len() || bytes[*cursor] != b'}' {
        return Err(DomainError::InvalidArgument(
            "BODYSTRUCTURE literal exceeds cap or missing closing brace".to_string(),
        ));
    }
    *cursor += 1;
    if *cursor < bytes.len() && bytes[*cursor] == b'\r' {
        *cursor += 1;
    }
    if *cursor < bytes.len() && bytes[*cursor] == b'\n' {
        *cursor += 1;
    }
    let end = cursor.saturating_add(literal_len).min(bytes.len());
    let text = String::from_utf8_lossy(&bytes[*cursor..end]).into_owned();
    *cursor = end;
    Ok(text)
}

/// 解析 S-表达式非引号原子标记。
fn parse_unquoted_sexpr_atom(bytes: &[u8], cursor: &mut usize) -> String {
    let start = *cursor;
    while *cursor < bytes.len()
        && !bytes[*cursor].is_ascii_whitespace()
        && !matches!(bytes[*cursor], b'(' | b')')
    {
        *cursor += 1;
    }
    String::from_utf8_lossy(&bytes[start..*cursor]).into_owned()
}

/// 递归遍历 S-表达式节点树并提取所有非内联文本的附件文件名、MIME 类型与估算字节数。
fn collect_attachments_from_sexpr(
    expr: &SExpr,
    depth: usize,
    attachments: &mut Vec<MailAttachmentMeta>,
) {
    if depth > MAX_BODYSTRUCTURE_DEPTH {
        return;
    }
    let SExpr::List(items) = expr else {
        return;
    };
    if items.is_empty() {
        return;
    }
    if matches!(items[0], SExpr::List(_)) {
        for child in items {
            if matches!(child, SExpr::List(_)) {
                collect_attachments_from_sexpr(child, depth + 1, attachments);
            }
        }
        return;
    }
    if let Some(meta) = extract_single_part_attachment(items) {
        attachments.push(meta);
    }
}

/// 从单个 MIME 叶子部件节点提取附件元数据（识别 disposition=attachment 或具名二进制部件）。
fn extract_single_part_attachment(items: &[SExpr]) -> Option<MailAttachmentMeta> {
    let major = sexpr_as_str(items.first()?)?.to_ascii_lowercase();
    let minor = sexpr_as_str(items.get(1)?)?.to_ascii_lowercase();
    let params = items.get(2);
    let encoding = items
        .get(5)
        .and_then(sexpr_as_str)
        .unwrap_or("")
        .to_ascii_uppercase();
    let raw_octets = items
        .get(6)
        .and_then(sexpr_as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let (disp_type, disp_filename) = extract_disposition_info(items);
    let param_filename = params.and_then(|p| find_kv_pair_in_sexpr(p, "name"));
    let filename_raw = disp_filename.or(param_filename);
    let is_attachment_disp = disp_type
        .as_deref()
        .is_some_and(|d| d.eq_ignore_ascii_case("attachment"));
    let is_non_text_named = filename_raw.is_some() && major != "text";
    if !is_attachment_disp && !is_non_text_named {
        return None;
    }
    let decoded_name = filename_raw
        .map(|name| decode_rfc2047_header_value(&name).trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("attachment.{minor}"));
    let decoded_size = if encoding == "BASE64" {
        raw_octets.saturating_mul(3) / 4
    } else {
        raw_octets
    };
    Some(MailAttachmentMeta {
        filename: decoded_name,
        mime_type: format!("{major}/{minor}"),
        size_bytes: decoded_size,
    })
}

/// 在单部件的扩展字段中查找 `("ATTACHMENT" ("FILENAME" "..."))` 处置对。
fn extract_disposition_info(items: &[SExpr]) -> (Option<String>, Option<String>) {
    for expr in items.iter().skip(7) {
        let SExpr::List(pair) = expr else {
            continue;
        };
        if let Some(disp) = pair.first().and_then(sexpr_as_str)
            && (disp.eq_ignore_ascii_case("attachment") || disp.eq_ignore_ascii_case("inline"))
        {
            let filename = pair
                .get(1)
                .and_then(|params| find_kv_pair_in_sexpr(params, "filename"));
            return (Some(disp.to_string()), filename);
        }
    }
    (None, None)
}

/// 在 IMAP 成对参数列表 `("KEY" "VAL" ...)` 中不区分大小写地查找目标键值。
fn find_kv_pair_in_sexpr(expr: &SExpr, target_key: &str) -> Option<String> {
    let SExpr::List(entries) = expr else {
        return None;
    };
    let mut idx = 0;
    while idx + 1 < entries.len() {
        if let Some(key) = sexpr_as_str(&entries[idx])
            && key.eq_ignore_ascii_case(target_key)
            && let Some(val) = sexpr_as_str(&entries[idx + 1])
        {
            return Some(val.to_string());
        }
        idx += 2;
    }
    None
}

/// 提取 `SExpr::Atom` 对应的字符串切片。
fn sexpr_as_str(expr: &SExpr) -> Option<&str> {
    match expr {
        SExpr::Atom(val) => Some(val.as_str()),
        SExpr::Nil | SExpr::List(_) => None,
    }
}
