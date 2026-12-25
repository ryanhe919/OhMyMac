//! 定义邮箱智能清理、通用 IMAP 预设、大附件元数据与 RFC 8058 一键退订的核心领域模型。

use serde::{Deserialize, Serialize};

pub const DEFAULT_MAIL_PROMOTION_MIN_AGE_DAYS: u32 = 30; // 旧促销邮件默认最小留存天数阈值
pub const DEFAULT_MAIL_FORGOTTEN_MIN_AGE_DAYS: u32 = 90; // 遗忘未读邮件默认最小留存天数阈值
pub const DEFAULT_MAIL_LARGE_ATTACHMENT_MIN_BYTES: u64 = 5_000_000; // 大附件邮件默认最小字节阈值（5 MB）
pub const DEFAULT_MAIL_MAX_MESSAGES: u32 = 2_000; // 单次邮箱扫描默认最大邮件数上限
pub const HARD_MAIL_MAX_MESSAGES: u32 = 5_000; // 单次邮箱扫描允许的最大邮件数硬上限

/// 标识内置支持的通用 IMAPS 邮箱服务商预设及可选 Gmail BYO OAuth 模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailProviderPresetKind {
    /// Apple iCloud Mail（应用专用密码 + IMAPS 993）。
    ICloud,
    /// Microsoft Outlook / Hotmail（IMAPS 993）。
    Outlook,
    /// 腾讯 QQ 邮箱（IMAP 授权码 + IMAPS 993）。
    QQMail,
    /// 网易 163 邮箱（IMAP 授权码 + IMAPS 993）。
    NetEase163,
    /// Google Gmail 应用专用密码模式（零 CASA 审计，IMAPS 993）。
    GmailAppPassword,
    /// Google Gmail 可选用户自备 BYO OAuth 2.0 PKCE 模式（XOAUTH2）。
    GmailOAuthByo,
    /// 自定义纯 TLS IMAPS 邮箱服务器。
    CustomImap,
}

impl MailProviderPresetKind {
    /// 返回全部邮箱服务商预设的稳定有序列表。
    pub fn all() -> Vec<Self> {
        vec![
            Self::ICloud,
            Self::Outlook,
            Self::QQMail,
            Self::NetEase163,
            Self::GmailAppPassword,
            Self::GmailOAuthByo,
            Self::CustomImap,
        ]
    }

    /// 返回邮箱服务商预设的稳定下划线标识符。
    pub fn id(self) -> &'static str {
        match self {
            Self::ICloud => "icloud",
            Self::Outlook => "outlook",
            Self::QQMail => "qq_mail",
            Self::NetEase163 => "netease_163",
            Self::GmailAppPassword => "gmail_app_password",
            Self::GmailOAuthByo => "gmail_oauth_byo",
            Self::CustomImap => "custom_imap",
        }
    }

    /// 返回邮箱服务商预设用于命令行的短横线标识符。
    pub fn slug(self) -> &'static str {
        match self {
            Self::ICloud => "icloud",
            Self::Outlook => "outlook",
            Self::QQMail => "qq-mail",
            Self::NetEase163 => "163-mail",
            Self::GmailAppPassword => "gmail-app-password",
            Self::GmailOAuthByo => "gmail-oauth-byo",
            Self::CustomImap => "custom-imap",
        }
    }

    /// 返回邮箱服务商预设的标准展示名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::ICloud => "iCloud Mail",
            Self::Outlook => "Outlook / Hotmail",
            Self::QQMail => "QQ Mail",
            Self::NetEase163 => "163 Mail",
            Self::GmailAppPassword => "Gmail (App Password)",
            Self::GmailOAuthByo => "Gmail (BYO OAuth)",
            Self::CustomImap => "Custom IMAPS",
        }
    }

    /// 从配置或命令行字符串解析邮箱服务商预设枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "icloud" | "icloud-mail" | "icloud_mail" => Some(Self::ICloud),
            "outlook" | "hotmail" | "office365" => Some(Self::Outlook),
            "qq" | "qq_mail" | "qq-mail" | "qqmail" => Some(Self::QQMail),
            "163" | "netease" | "netease_163" | "netease-163" | "163-mail" => {
                Some(Self::NetEase163)
            }
            "gmail" | "gmail_app_password" | "gmail-app-password" => Some(Self::GmailAppPassword),
            "gmail_oauth" | "gmail_oauth_byo" | "gmail-oauth-byo" => Some(Self::GmailOAuthByo),
            "custom" | "custom_imap" | "custom-imap" | "imaps" => Some(Self::CustomImap),
            _ => None,
        }
    }
}

/// 标识邮箱连接使用的认证协议方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailAuthKind {
    /// 标准 IMAPS 应用专用密码或授权码认证（`LOGIN`）。
    ImapPassword,
    /// 可选用户自备 BYO OAuth 2.0 PKCE 令牌认证（`AUTHENTICATE XOAUTH2`）。
    GmailXOAuth2Byo,
}

/// 描述单个内置邮箱服务商预设的 TLS IMAPS 连接参数与默认文件夹配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailServerPreset {
    /// 预设服务商类型标识。
    pub preset: MailProviderPresetKind,
    /// 面向界面与命令行展示的服务商名称。
    pub display_name: String,
    /// 官方 IMAPS 服务器主机名（自定义模式下为空）。
    pub imap_host: String,
    /// IMAPS TLS 端口号（默认 993）。
    pub imap_port: u16,
    /// 指示是否强制启用 TLS 加密传输（恒为 true）。
    pub tls_required: bool,
    /// 该预设对应的认证协议方式。
    pub auth_kind: MailAuthKind,
    /// 默认用于安全归档的目标邮箱文件夹名称。
    pub default_archive_mailbox: String,
    /// 默认用于可逆移入废纸篓的目标邮箱文件夹名称。
    pub default_trash_mailbox: String,
    /// 获取应用专用密码或授权码的简明操作提示。
    pub app_password_help_hint: String,
}

/// 描述经过规范化校验的邮箱连接配置（仅含非敏感服务器参数，绝不包含密码或令牌）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailServerConfig {
    /// 所属邮箱服务商预设类型。
    pub preset: MailProviderPresetKind,
    /// 规范化后的用户邮箱账号地址。
    pub email: String,
    /// 经安全校验的 IMAPS 服务器域名。
    pub imap_host: String,
    /// 经安全校验的 IMAPS TLS 端口号。
    pub imap_port: u16,
    /// 是否强制要求 TLS 1.2+ 加密连接。
    pub tls_required: bool,
    /// 经防注入校验的归档文件夹名称。
    pub archive_mailbox: String,
    /// 经防注入校验的废纸篓文件夹名称。
    pub trash_mailbox: String,
}

/// 标识邮箱本地规则引擎划分的五大可清理邮件分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailCategory {
    /// 超过留存阈值的旧促销、营销与订阅邮件。
    OldPromotions,
    /// 系统自动发送的通知、账单回执、验证码与机器人邮件。
    AutomatedEmails,
    /// 长期未读且已超过遗忘天数的积压邮件。
    ForgottenEmails,
    /// 携带超过体积阈值大附件的空间占用邮件。
    LargeAttachments,
    /// 草稿箱与废纸篓中的冗余堆积邮件。
    DraftsAndTrash,
}

impl MailCategory {
    /// 返回全部五大邮件清理分类的固定展示顺序。
    pub fn all() -> Vec<Self> {
        vec![
            Self::OldPromotions,
            Self::AutomatedEmails,
            Self::ForgottenEmails,
            Self::LargeAttachments,
            Self::DraftsAndTrash,
        ]
    }

    /// 返回分类的稳定下划线字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::OldPromotions => "old_promotions",
            Self::AutomatedEmails => "automated_emails",
            Self::ForgottenEmails => "forgotten_emails",
            Self::LargeAttachments => "large_attachments",
            Self::DraftsAndTrash => "drafts_and_trash",
        }
    }

    /// 返回分类的默认英文展示标题。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::OldPromotions => "Old Promotions",
            Self::AutomatedEmails => "Automated Emails",
            Self::ForgottenEmails => "Forgotten Emails",
            Self::LargeAttachments => "Large Attachments",
            Self::DraftsAndTrash => "Drafts & Trash",
        }
    }
}

/// 标识邮箱清理支持的可逆处置动作（严禁永久 EXPUNGE 收件箱邮件）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailCleanupActionKind {
    /// 将邮件移至归档文件夹（保留完整历史且完全可逆）。
    Archive,
    /// 将邮件移至邮箱废纸篓文件夹（可在邮箱客户端随时恢复）。
    MoveToTrash,
}

/// 描述从 IMAP BODYSTRUCTURE 解析得到的单个邮件附件元数据（不含附件实体内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAttachmentMeta {
    /// 经 RFC 2047 解码后的附件文件名。
    pub filename: String,
    /// 规范化小写 MIME 类型（如 application/pdf）。
    pub mime_type: String,
    /// 附件估算原始字节体积。
    pub size_bytes: u64,
}

/// 描述仅拉取邮件头、IMAP FLAGS、尺寸与 BODYSTRUCTURE 元数据的零正文信封模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailHeaderEnvelope {
    /// 所在文件夹内的 IMAP 唯一 UID。
    pub uid: u32,
    /// 所属邮箱文件夹名称（如 INBOX、Drafts、Trash）。
    pub mailbox: String,
    /// RFC 5322 Message-ID 标识。
    pub message_id: String,
    /// 归一化小写发件人邮箱地址。
    pub sender_email: String,
    /// 解码后的发件人显示名称。
    pub sender_name: String,
    /// 解码后的邮件主题文本。
    pub subject: String,
    /// 邮件接收时间的 Unix 秒级时间戳。
    pub received_epoch_secs: i64,
    /// IMAP RFC822.SIZE 整封邮件估算体积（字节）。
    pub size_bytes: u64,
    /// 指示是否已包含 `\Seen` 已读标志。
    pub is_seen: bool,
    /// 指示是否包含 `\Draft` 草稿标志或位于草稿箱。
    pub is_draft: bool,
    /// 指示是否位于废纸篓/已删除文件夹。
    pub is_in_trash: bool,
    /// 指示是否被用户加星标（`\Flagged`），用于防误删安全保护。
    pub is_flagged: bool,
    /// 指示邮件是否包含附件部件。
    pub has_attachments: bool,
    /// 从 BODYSTRUCTURE 解析出的附件元数据列表。
    pub attachments: Vec<MailAttachmentMeta>,
    /// 原始 `List-Unsubscribe` 邮件头值（未持久化正文）。
    pub list_unsubscribe_raw: Option<String>,
    /// 原始 `List-Unsubscribe-Post` 邮件头值。
    pub list_unsubscribe_post_raw: Option<String>,
    /// 原始 `Auto-Submitted` 邮件头值。
    pub auto_submitted: Option<String>,
    /// 原始 `Precedence` 邮件头值。
    pub precedence: Option<String>,
    /// 原始 `X-Auto-Response-Suppress` 邮件头值。
    #[serde(default)]
    pub x_auto_response_suppress: Option<String>,
}

/// 描述经严格 SSRF 与 RFC 8058 规范校验的安全 HTTPS 退订目标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailUnsubscribeTarget {
    /// 已通过 HTTPS 与公网域名安全校验的退订目标地址。
    pub https_url: String,
    /// 当支持 RFC 8058 一键退订时固定为 `List-Unsubscribe=One-Click`。
    pub one_click_post_body: Option<String>,
    /// 指示发件方同时声明了合法 HTTPS 地址与 `List-Unsubscribe=One-Click` POST 头部。
    pub supports_rfc8058_one_click: bool,
}

/// 描述经本地规则引擎完成单类别归属判定后的单封可清理邮件条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailClassifiedMessage {
    /// 跨文件夹确定性去重唯一标识。
    pub id: String,
    /// 邮件在所属文件夹内的 IMAP UID。
    pub uid: u32,
    /// 所属邮箱文件夹名称。
    pub mailbox: String,
    /// 归一化发件人邮箱地址。
    pub sender_email: String,
    /// 发件人显示名称。
    pub sender_name: String,
    /// 邮件主题摘要。
    pub subject: String,
    /// 邮件接收 Unix 秒级时间戳。
    pub received_epoch_secs: i64,
    /// 距分析基准时间的留存天数。
    pub age_days: u32,
    /// 整封邮件大小（字节）。
    pub size_bytes: u64,
    /// 附件元数据合计体积（字节）。
    pub attachment_bytes: u64,
    /// 本地规则引擎唯一判定的清理分类。
    pub category: MailCategory,
    /// 命中的本地分类原因说明。
    pub reason: String,
    /// 邮件是否已读。
    pub is_seen: bool,
    /// 邮件是否已位于邮箱废纸篓文件夹（防止重复自移动）。
    #[serde(default)]
    pub is_in_trash: bool,
    /// 该邮件解析出的安全退订目标（若存在）。
    pub unsubscribe: Option<MailUnsubscribeTarget>,
}

/// 描述按发件人邮箱聚合后的可清理邮件分组及最佳 RFC 8058 退订目标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSenderGroup {
    /// 归一化小写发件人邮箱地址。
    pub sender_email: String,
    /// 发件人展示名称。
    pub sender_name: String,
    /// 该发件人分组的主导清理分类。
    pub primary_category: MailCategory,
    /// 分组内匹配的可清理邮件数量。
    pub message_count: u64,
    /// 分组内匹配邮件总字节体积。
    pub total_bytes: u64,
    /// 分组内附件合计字节体积。
    pub attachment_bytes: u64,
    /// 分组内最久远邮件的留存天数。
    pub oldest_age_days: u32,
    /// 指示该发件人是否支持 RFC 8058 一键 HTTPS POST 退订。
    pub supports_one_click_unsubscribe: bool,
    /// 该发件人最优的有效 HTTPS 退订目标。
    pub unsubscribe_target: Option<MailUnsubscribeTarget>,
    /// 按体积与时间降序排列的组内分类邮件明细。
    pub messages: Vec<MailClassifiedMessage>,
}

/// 描述邮箱本地规则分析的留存天数阈值、大附件门槛、消息数上限与基准时间配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailScanConfig {
    /// 旧促销邮件最小留存天数阈值（默认 30 天）。
    pub promotion_min_age_days: u32,
    /// 遗忘未读邮件最小留存天数阈值（默认 90 天）。
    pub forgotten_min_age_days: u32,
    /// 大附件邮件最小字节阈值（默认 5 MB）。
    pub large_attachment_min_bytes: u64,
    /// 单次扫描允许纳入分析的最大邮件数（默认 2000，硬上限 5000）。
    pub max_messages: u32,
    /// 计算邮件留存天数的 Unix 秒级基准时间戳（0 表示使用当前系统时间）。
    pub now_epoch_secs: i64,
}

impl Default for MailScanConfig {
    /// 构造默认 30 天促销、90 天遗忘未读、5 MB 大附件与 2000 封上限的邮箱扫描配置。
    fn default() -> Self {
        Self {
            promotion_min_age_days: DEFAULT_MAIL_PROMOTION_MIN_AGE_DAYS,
            forgotten_min_age_days: DEFAULT_MAIL_FORGOTTEN_MIN_AGE_DAYS,
            large_attachment_min_bytes: DEFAULT_MAIL_LARGE_ATTACHMENT_MIN_BYTES,
            max_messages: DEFAULT_MAIL_MAX_MESSAGES,
            now_epoch_secs: 0,
        }
    }
}

/// 描述单个邮件清理分类下的统计汇总信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailCategorySummary {
    /// 邮件清理分类。
    pub category: MailCategory,
    /// 属于该分类的邮件数量。
    pub message_count: u64,
    /// 属于该分类的邮件合计字节体积。
    pub total_bytes: u64,
}

/// 描述单个邮箱账号完成零正文头部本地分析后的完整清理报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAnalysisReport {
    /// 账号本地唯一标识。
    pub account_id: String,
    /// 邮箱账号地址。
    pub account_email: String,
    /// 所属邮箱服务商预设类型。
    pub provider: MailProviderPresetKind,
    /// 纳入分析的邮件头总数（去重并截断后）。
    pub total_scanned_messages: u64,
    /// 命中五大清理分类的合计可释放估算字节数。
    pub total_reclaimable_bytes: u64,
    /// 命中邮件中的附件合计估算字节数。
    pub total_attachment_bytes: u64,
    /// 支持 RFC 8058 一键安全退订的发件人分组数。
    pub unsubscribable_sender_count: u64,
    /// 全部五大清理分类的汇总统计列表。
    pub category_summaries: Vec<MailCategorySummary>,
    /// 按总体积与邮件数降序排列的发件人聚合分组列表。
    pub sender_groups: Vec<MailSenderGroup>,
    /// 指示输入邮件头数量是否触发硬上限截断。
    pub truncated: bool,
    /// 分析过程中的非致命告警信息列表。
    pub warnings: Vec<String>,
    /// 本地规则分类耗时（毫秒）。
    pub duration_ms: u64,
}
