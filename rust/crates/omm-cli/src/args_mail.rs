//! 邮箱智能清理、通用 IMAPS 预设查询与 RFC 8058 退订安全校验命令行子命令参数定义。

use std::path::PathBuf;

use clap::{Args, Subcommand};

/// 邮箱清理与安全校验子命令集合。
#[derive(Debug, Subcommand)]
pub enum MailCommand {
    /// List built-in TLS-only IMAPS 993 provider presets and optional Gmail BYO OAuth mode
    Presets,
    /// Analyze header-only mail envelopes JSON locally without storing or reading message bodies
    Analyze(MailAnalyzeArgs),
    /// Validate an RFC 8058 List-Unsubscribe HTTPS URL against SSRF and scheme rules
    ValidateUnsubscribe(MailValidateUnsubscribeArgs),
}

/// 离线零正文邮件头 JSON 本地分析子命令参数集合。
#[derive(Debug, Args)]
pub struct MailAnalyzeArgs {
    /// Regular JSON file path containing header envelopes or raw IMAP FETCH header blocks (no symlinks)
    #[arg(long)]
    pub input: PathBuf,
    /// Minimum age in days for promotional/newsletter emails (default 30)
    #[arg(long, default_value_t = 30)]
    pub promo_days: u32,
    /// Minimum unread age in days for forgotten emails (default 90)
    #[arg(long, default_value_t = 90)]
    pub forgotten_days: u32,
    /// Minimum attachment size in decimal MB for large-attachment classification (default 5)
    #[arg(long, default_value_t = 5)]
    pub min_attachment_mb: u64,
    /// Optional provider preset identifier (e.g. icloud, outlook, qq-mail, 163-mail, gmail-app-password)
    #[arg(long, default_value = "icloud")]
    pub provider: String,
    /// Optional account email label for the generated report
    #[arg(long, default_value = "local-cli@example.com")]
    pub account_email: String,
    /// Optional fixed Unix epoch timestamp for deterministic age calculations
    #[arg(long, default_value_t = 0)]
    pub now_epoch_secs: i64,
}

/// RFC 8058 退订链接防 SSRF 安全校验子命令参数集合。
#[derive(Debug, Args)]
pub struct MailValidateUnsubscribeArgs {
    /// Candidate unsubscribe URL to validate (must be public HTTPS on port 443)
    #[arg(long)]
    pub url: String,
}
