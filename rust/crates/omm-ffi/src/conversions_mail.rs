//! 实现邮箱智能清理领域模型与 UniFFI 跨语言传输模型之间的双向转换。

use omm_domain::{
    MailAnalysisReport, MailAttachmentMeta, MailAuthKind, MailCategory, MailCategorySummary,
    MailClassifiedMessage, MailCleanupActionKind, MailHeaderEnvelope, MailProviderPresetKind,
    MailScanConfig, MailSenderGroup, MailServerConfig, MailServerPreset, MailUnsubscribeTarget,
};

use crate::models_mail::{
    FfiMailAnalysisReport, FfiMailAttachmentMeta, FfiMailAuthKind, FfiMailCategory,
    FfiMailCategorySummary, FfiMailClassifiedMessage, FfiMailCleanupActionKind,
    FfiMailHeaderEnvelope, FfiMailProviderPresetKind, FfiMailScanConfig, FfiMailSenderGroup,
    FfiMailServerConfig, FfiMailServerPreset, FfiMailUnsubscribeTarget,
};

impl From<MailProviderPresetKind> for FfiMailProviderPresetKind {
    /// 将领域邮箱服务商预设枚举转换为 FFI 枚举。
    fn from(value: MailProviderPresetKind) -> Self {
        match value {
            MailProviderPresetKind::ICloud => Self::ICloud,
            MailProviderPresetKind::Outlook => Self::Outlook,
            MailProviderPresetKind::QQMail => Self::QQMail,
            MailProviderPresetKind::NetEase163 => Self::NetEase163,
            MailProviderPresetKind::GmailAppPassword => Self::GmailAppPassword,
            MailProviderPresetKind::GmailOAuthByo => Self::GmailOAuthByo,
            MailProviderPresetKind::CustomImap => Self::CustomImap,
        }
    }
}

impl From<FfiMailProviderPresetKind> for MailProviderPresetKind {
    /// 将 FFI 邮箱服务商预设枚举转换为领域枚举。
    fn from(value: FfiMailProviderPresetKind) -> Self {
        match value {
            FfiMailProviderPresetKind::ICloud => Self::ICloud,
            FfiMailProviderPresetKind::Outlook => Self::Outlook,
            FfiMailProviderPresetKind::QQMail => Self::QQMail,
            FfiMailProviderPresetKind::NetEase163 => Self::NetEase163,
            FfiMailProviderPresetKind::GmailAppPassword => Self::GmailAppPassword,
            FfiMailProviderPresetKind::GmailOAuthByo => Self::GmailOAuthByo,
            FfiMailProviderPresetKind::CustomImap => Self::CustomImap,
        }
    }
}

impl From<MailAuthKind> for FfiMailAuthKind {
    /// 将领域邮箱认证方式枚举转换为 FFI 枚举。
    fn from(value: MailAuthKind) -> Self {
        match value {
            MailAuthKind::ImapPassword => Self::ImapPassword,
            MailAuthKind::GmailXOAuth2Byo => Self::GmailXOAuth2Byo,
        }
    }
}

impl From<MailCategory> for FfiMailCategory {
    /// 将领域邮件清理分类枚举转换为 FFI 枚举。
    fn from(value: MailCategory) -> Self {
        match value {
            MailCategory::OldPromotions => Self::OldPromotions,
            MailCategory::AutomatedEmails => Self::AutomatedEmails,
            MailCategory::ForgottenEmails => Self::ForgottenEmails,
            MailCategory::LargeAttachments => Self::LargeAttachments,
            MailCategory::DraftsAndTrash => Self::DraftsAndTrash,
        }
    }
}

impl From<MailCleanupActionKind> for FfiMailCleanupActionKind {
    /// 将领域邮箱可逆清理动作枚举转换为 FFI 枚举。
    fn from(value: MailCleanupActionKind) -> Self {
        match value {
            MailCleanupActionKind::Archive => Self::Archive,
            MailCleanupActionKind::MoveToTrash => Self::MoveToTrash,
        }
    }
}

impl From<MailServerPreset> for FfiMailServerPreset {
    /// 将领域邮箱服务商预设模型转换为 FFI 模型。
    fn from(value: MailServerPreset) -> Self {
        Self {
            preset: value.preset.into(),
            display_name: value.display_name,
            imap_host: value.imap_host,
            imap_port: value.imap_port,
            tls_required: value.tls_required,
            auth_kind: value.auth_kind.into(),
            default_archive_mailbox: value.default_archive_mailbox,
            default_trash_mailbox: value.default_trash_mailbox,
            app_password_help_hint: value.app_password_help_hint,
        }
    }
}

impl From<MailServerConfig> for FfiMailServerConfig {
    /// 将领域邮箱服务器配置模型转换为 FFI 模型。
    fn from(value: MailServerConfig) -> Self {
        Self {
            preset: value.preset.into(),
            email: value.email,
            imap_host: value.imap_host,
            imap_port: value.imap_port,
            tls_required: value.tls_required,
            archive_mailbox: value.archive_mailbox,
            trash_mailbox: value.trash_mailbox,
        }
    }
}

impl From<FfiMailServerConfig> for MailServerConfig {
    /// 将 FFI 邮箱服务器配置模型转换为领域模型。
    fn from(value: FfiMailServerConfig) -> Self {
        Self {
            preset: value.preset.into(),
            email: value.email,
            imap_host: value.imap_host,
            imap_port: value.imap_port,
            tls_required: value.tls_required,
            archive_mailbox: value.archive_mailbox,
            trash_mailbox: value.trash_mailbox,
        }
    }
}

impl From<MailAttachmentMeta> for FfiMailAttachmentMeta {
    /// 将领域附件元数据模型转换为 FFI 模型。
    fn from(value: MailAttachmentMeta) -> Self {
        Self {
            filename: value.filename,
            mime_type: value.mime_type,
            size_bytes: value.size_bytes,
        }
    }
}

impl From<FfiMailAttachmentMeta> for MailAttachmentMeta {
    /// 将 FFI 附件元数据模型转换为领域模型。
    fn from(value: FfiMailAttachmentMeta) -> Self {
        Self {
            filename: value.filename,
            mime_type: value.mime_type,
            size_bytes: value.size_bytes,
        }
    }
}

impl From<MailHeaderEnvelope> for FfiMailHeaderEnvelope {
    /// 将领域零正文邮件头信封模型转换为 FFI 模型。
    fn from(value: MailHeaderEnvelope) -> Self {
        Self {
            uid: value.uid,
            mailbox: value.mailbox,
            message_id: value.message_id,
            sender_email: value.sender_email,
            sender_name: value.sender_name,
            subject: value.subject,
            received_epoch_secs: value.received_epoch_secs,
            size_bytes: value.size_bytes,
            is_seen: value.is_seen,
            is_draft: value.is_draft,
            is_in_trash: value.is_in_trash,
            is_flagged: value.is_flagged,
            has_attachments: value.has_attachments,
            attachments: value.attachments.into_iter().map(Into::into).collect(),
            list_unsubscribe_raw: value.list_unsubscribe_raw,
            list_unsubscribe_post_raw: value.list_unsubscribe_post_raw,
            auto_submitted: value.auto_submitted,
            precedence: value.precedence,
            x_auto_response_suppress: value.x_auto_response_suppress,
        }
    }
}

impl From<FfiMailHeaderEnvelope> for MailHeaderEnvelope {
    /// 将 FFI 零正文邮件头信封模型转换为领域模型。
    fn from(value: FfiMailHeaderEnvelope) -> Self {
        Self {
            uid: value.uid,
            mailbox: value.mailbox,
            message_id: value.message_id,
            sender_email: value.sender_email,
            sender_name: value.sender_name,
            subject: value.subject,
            received_epoch_secs: value.received_epoch_secs,
            size_bytes: value.size_bytes,
            is_seen: value.is_seen,
            is_draft: value.is_draft,
            is_in_trash: value.is_in_trash,
            is_flagged: value.is_flagged,
            has_attachments: value.has_attachments,
            attachments: value.attachments.into_iter().map(Into::into).collect(),
            list_unsubscribe_raw: value.list_unsubscribe_raw,
            list_unsubscribe_post_raw: value.list_unsubscribe_post_raw,
            auto_submitted: value.auto_submitted,
            precedence: value.precedence,
            x_auto_response_suppress: value.x_auto_response_suppress,
        }
    }
}

impl From<MailUnsubscribeTarget> for FfiMailUnsubscribeTarget {
    /// 将领域安全退订目标转换为 FFI 模型。
    fn from(value: MailUnsubscribeTarget) -> Self {
        Self {
            https_url: value.https_url,
            one_click_post_body: value.one_click_post_body,
            supports_rfc8058_one_click: value.supports_rfc8058_one_click,
        }
    }
}

impl From<MailClassifiedMessage> for FfiMailClassifiedMessage {
    /// 将领域已分类邮件条目转换为 FFI 模型。
    fn from(value: MailClassifiedMessage) -> Self {
        Self {
            id: value.id,
            uid: value.uid,
            mailbox: value.mailbox,
            sender_email: value.sender_email,
            sender_name: value.sender_name,
            subject: value.subject,
            received_epoch_secs: value.received_epoch_secs,
            age_days: value.age_days,
            size_bytes: value.size_bytes,
            attachment_bytes: value.attachment_bytes,
            category: value.category.into(),
            reason: value.reason,
            is_seen: value.is_seen,
            is_in_trash: value.is_in_trash,
            unsubscribe: value.unsubscribe.map(Into::into),
        }
    }
}

impl From<MailSenderGroup> for FfiMailSenderGroup {
    /// 将领域发件人聚合分组转换为 FFI 模型。
    fn from(value: MailSenderGroup) -> Self {
        Self {
            sender_email: value.sender_email,
            sender_name: value.sender_name,
            primary_category: value.primary_category.into(),
            message_count: value.message_count,
            total_bytes: value.total_bytes,
            attachment_bytes: value.attachment_bytes,
            oldest_age_days: value.oldest_age_days,
            supports_one_click_unsubscribe: value.supports_one_click_unsubscribe,
            unsubscribe_target: value.unsubscribe_target.map(Into::into),
            messages: value.messages.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<FfiMailScanConfig> for MailScanConfig {
    /// 将 FFI 邮箱分析配置转换为领域配置。
    fn from(value: FfiMailScanConfig) -> Self {
        Self {
            promotion_min_age_days: value.promotion_min_age_days,
            forgotten_min_age_days: value.forgotten_min_age_days,
            large_attachment_min_bytes: value.large_attachment_min_bytes,
            max_messages: value.max_messages,
            now_epoch_secs: value.now_epoch_secs,
        }
    }
}

impl From<MailCategorySummary> for FfiMailCategorySummary {
    /// 将领域分类统计摘要转换为 FFI 模型。
    fn from(value: MailCategorySummary) -> Self {
        Self {
            category: value.category.into(),
            message_count: value.message_count,
            total_bytes: value.total_bytes,
        }
    }
}

impl From<MailAnalysisReport> for FfiMailAnalysisReport {
    /// 将领域邮箱本地分析汇总报告转换为 FFI 报告模型。
    fn from(value: MailAnalysisReport) -> Self {
        Self {
            account_id: value.account_id,
            account_email: value.account_email,
            provider: value.provider.into(),
            total_scanned_messages: value.total_scanned_messages,
            total_reclaimable_bytes: value.total_reclaimable_bytes,
            total_attachment_bytes: value.total_attachment_bytes,
            unsubscribable_sender_count: value.unsubscribable_sender_count,
            category_summaries: value
                .category_summaries
                .into_iter()
                .map(Into::into)
                .collect(),
            sender_groups: value.sender_groups.into_iter().map(Into::into).collect(),
            truncated: value.truncated,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
        }
    }
}
