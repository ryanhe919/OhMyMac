//! 定义面向 Swift 宿主的邮箱智能清理、通用 IMAPS 预设与 RFC 8058 退订 UniFFI 模型。

/// 标识跨语言桥接的邮箱服务商预设枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMailProviderPresetKind {
    /// Apple iCloud Mail。
    ICloud,
    /// Microsoft Outlook / Hotmail。
    Outlook,
    /// 腾讯 QQ 邮箱。
    QQMail,
    /// 网易 163 邮箱。
    NetEase163,
    /// Google Gmail 应用专用密码模式。
    GmailAppPassword,
    /// Google Gmail 用户自备 BYO OAuth 2.0 PKCE 模式。
    GmailOAuthByo,
    /// 自定义纯 TLS IMAPS 服务器。
    CustomImap,
}

/// 标识跨语言桥接的邮箱认证协议方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMailAuthKind {
    /// 标准 IMAPS 应用专用密码或授权码认证。
    ImapPassword,
    /// Gmail BYO OAuth 2.0 `XOAUTH2` 认证。
    GmailXOAuth2Byo,
}

/// 标识跨语言桥接的五大邮箱可清理分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMailCategory {
    /// 旧促销与营销邮件。
    OldPromotions,
    /// 系统自动通知与账单邮件。
    AutomatedEmails,
    /// 长期遗忘未读邮件。
    ForgottenEmails,
    /// 大附件邮件。
    LargeAttachments,
    /// 草稿箱与废纸篓冗余邮件。
    DraftsAndTrash,
}

/// 标识跨语言桥接的可逆邮箱清理动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMailCleanupActionKind {
    /// 安全归档邮件。
    Archive,
    /// 可逆移入邮箱废纸篓。
    MoveToTrash,
}

/// 描述跨语言传递的单个内置邮箱 IMAPS 预设配置。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailServerPreset {
    /// 服务商预设枚举。
    pub preset: FfiMailProviderPresetKind,
    /// 服务商展示名称。
    pub display_name: String,
    /// 官方 IMAPS 服务器主机名。
    pub imap_host: String,
    /// 官方 IMAPS 端口号（默认 993）。
    pub imap_port: u16,
    /// 是否强制要求 TLS 加密传输。
    pub tls_required: bool,
    /// 认证协议类型。
    pub auth_kind: FfiMailAuthKind,
    /// 默认归档文件夹名称。
    pub default_archive_mailbox: String,
    /// 默认废纸篓文件夹名称。
    pub default_trash_mailbox: String,
    /// 应用密码或授权码获取提示。
    pub app_password_help_hint: String,
}

/// 描述跨语言传递的非敏感邮箱服务器连接配置。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailServerConfig {
    /// 服务商预设枚举。
    pub preset: FfiMailProviderPresetKind,
    /// 邮箱账号地址。
    pub email: String,
    /// IMAPS 服务器主机名。
    pub imap_host: String,
    /// IMAPS 端口号。
    pub imap_port: u16,
    /// 是否强制要求 TLS 加密传输。
    pub tls_required: bool,
    /// 归档文件夹名称。
    pub archive_mailbox: String,
    /// 废纸篓文件夹名称。
    pub trash_mailbox: String,
}

/// 描述跨语言传递的单条邮件附件元数据。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailAttachmentMeta {
    /// 解码后的附件文件名。
    pub filename: String,
    /// 附件 MIME 类型。
    pub mime_type: String,
    /// 附件估算原始字节体积。
    pub size_bytes: u64,
}

/// 描述跨语言传递的零正文邮件头信封模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailHeaderEnvelope {
    /// IMAP UID。
    pub uid: u32,
    /// 所属文件夹名称。
    pub mailbox: String,
    /// RFC 5322 Message-ID。
    pub message_id: String,
    /// 发件人邮箱地址。
    pub sender_email: String,
    /// 发件人展示名称。
    pub sender_name: String,
    /// 邮件主题。
    pub subject: String,
    /// 接收时间戳（Unix 秒）。
    pub received_epoch_secs: i64,
    /// 整封邮件估算字节数。
    pub size_bytes: u64,
    /// 是否已读。
    pub is_seen: bool,
    /// 是否草稿。
    pub is_draft: bool,
    /// 是否位于废纸篓。
    pub is_in_trash: bool,
    /// 是否已加星标。
    pub is_flagged: bool,
    /// 是否包含附件。
    pub has_attachments: bool,
    /// 附件元数据列表。
    pub attachments: Vec<FfiMailAttachmentMeta>,
    /// 原始 `List-Unsubscribe` 头部。
    pub list_unsubscribe_raw: Option<String>,
    /// 原始 `List-Unsubscribe-Post` 头部。
    pub list_unsubscribe_post_raw: Option<String>,
    /// 原始 `Auto-Submitted` 头部。
    pub auto_submitted: Option<String>,
    /// 原始 `Precedence` 头部。
    pub precedence: Option<String>,
    /// 原始 `X-Auto-Response-Suppress` 头部。
    pub x_auto_response_suppress: Option<String>,
}

/// 描述跨语言传递的安全 HTTPS / RFC 8058 退订目标。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailUnsubscribeTarget {
    /// 经 SSRF 校验的公网 HTTPS 退订地址。
    pub https_url: String,
    /// 可选 RFC 8058 POST 表单正文。
    pub one_click_post_body: Option<String>,
    /// 是否支持 RFC 8058 一键退订。
    pub supports_rfc8058_one_click: bool,
}

/// 描述跨语言传递的单封已分类邮件条目。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailClassifiedMessage {
    /// 确定性消息唯一标识。
    pub id: String,
    /// IMAP UID。
    pub uid: u32,
    /// 所属文件夹名称。
    pub mailbox: String,
    /// 发件人邮箱。
    pub sender_email: String,
    /// 发件人名称。
    pub sender_name: String,
    /// 邮件主题。
    pub subject: String,
    /// 接收时间戳（Unix 秒）。
    pub received_epoch_secs: i64,
    /// 留存天数。
    pub age_days: u32,
    /// 邮件体积（字节）。
    pub size_bytes: u64,
    /// 附件合计体积（字节）。
    pub attachment_bytes: u64,
    /// 唯一清理分类。
    pub category: FfiMailCategory,
    /// 命中分类原因说明。
    pub reason: String,
    /// 是否已读。
    pub is_seen: bool,
    /// 是否已位于邮箱废纸篓文件夹。
    pub is_in_trash: bool,
    /// 安全退订目标。
    pub unsubscribe: Option<FfiMailUnsubscribeTarget>,
}

/// 描述跨语言传递的按发件人聚合的可清理邮件分组。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailSenderGroup {
    /// 发件人邮箱地址。
    pub sender_email: String,
    /// 发件人展示名称。
    pub sender_name: String,
    /// 主导清理分类。
    pub primary_category: FfiMailCategory,
    /// 组内邮件总数。
    pub message_count: u64,
    /// 组内总字节体积。
    pub total_bytes: u64,
    /// 组内附件总字节体积。
    pub attachment_bytes: u64,
    /// 组内最久远邮件留存天数。
    pub oldest_age_days: u32,
    /// 是否支持 RFC 8058 一键安全退订。
    pub supports_one_click_unsubscribe: bool,
    /// 最优退订目标。
    pub unsubscribe_target: Option<FfiMailUnsubscribeTarget>,
    /// 组内邮件明细列表。
    pub messages: Vec<FfiMailClassifiedMessage>,
}

/// 描述跨语言传递的邮箱扫描分析阈值配置。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailScanConfig {
    /// 旧促销邮件最小留存天数。
    pub promotion_min_age_days: u32,
    /// 遗忘未读邮件最小留存天数。
    pub forgotten_min_age_days: u32,
    /// 大附件邮件最小字节阈值。
    pub large_attachment_min_bytes: u64,
    /// 最大扫描消息上限。
    pub max_messages: u32,
    /// 分析基准 Unix 秒级时间戳。
    pub now_epoch_secs: i64,
}

/// 描述跨语言传递的单个分类统计汇总。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailCategorySummary {
    /// 邮箱清理分类。
    pub category: FfiMailCategory,
    /// 分类邮件数量。
    pub message_count: u64,
    /// 分类合计字节体积。
    pub total_bytes: u64,
}

/// 描述跨语言传递的单个邮箱账号本地规则分析完整报告。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMailAnalysisReport {
    /// 账号本地唯一标识。
    pub account_id: String,
    /// 邮箱账号地址。
    pub account_email: String,
    /// 服务商预设类型。
    pub provider: FfiMailProviderPresetKind,
    /// 纳入分析的邮件头总数。
    pub total_scanned_messages: u64,
    /// 合计可释放字节数。
    pub total_reclaimable_bytes: u64,
    /// 附件合计字节数。
    pub total_attachment_bytes: u64,
    /// 支持一键退订的发件人分组数。
    pub unsubscribable_sender_count: u64,
    /// 五大分类统计摘要列表。
    pub category_summaries: Vec<FfiMailCategorySummary>,
    /// 按体积降序排列的发件人聚合分组列表。
    pub sender_groups: Vec<FfiMailSenderGroup>,
    /// 是否触发硬上限截断。
    pub truncated: bool,
    /// 非致命告警说明列表。
    pub warnings: Vec<String>,
    /// 本地分析耗时（毫秒）。
    pub duration_ms: u64,
}
