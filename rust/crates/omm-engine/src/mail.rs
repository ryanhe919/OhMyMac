//! 编排邮箱智能清理预设查询、IMAPS 安全校验、零正文头部解析、RFC 8058 防 SSRF 校验与本地分类分析接口。

use omm_domain::{
    DomainError, MailAnalysisReport, MailHeaderEnvelope, MailProviderPresetKind, MailScanConfig,
    MailServerConfig, MailServerPreset,
};

use crate::OhMyMacEngine;

impl OhMyMacEngine {
    /// 返回全部内置通用 IMAPS 993 与可选 Gmail BYO OAuth 邮箱预设列表。
    pub fn list_mail_provider_presets(&self) -> Vec<MailServerPreset> {
        omm_mail::list_mail_provider_presets()
    }

    /// 校验并规范化邮箱 IMAPS 服务器连接配置（强制 TLS、拒绝明文端口与内网/IP 主机）。
    pub fn validate_mail_server_config(
        &self,
        config: &MailServerConfig,
    ) -> Result<MailServerConfig, DomainError> {
        omm_mail::validate_mail_server_config(config)
    }

    /// 校验 IMAP 文件夹名称不含 CRLF、空字节或引号命令注入字符。
    pub fn validate_imap_mailbox_name(&self, raw_name: &str) -> Result<String, DomainError> {
        omm_mail::validate_imap_mailbox_name(raw_name)
    }

    /// 校验并压缩非空正整数 IMAP UID 序列集合字符串。
    pub fn validate_imap_uids(&self, uids: &[u32]) -> Result<String, DomainError> {
        omm_mail::validate_imap_uids(uids)
    }

    /// 将纯 ASCII 且不含控制字符的字符串编码为防 CRLF 注入的 IMAP 引号参数。
    pub fn build_imap_quoted_string(&self, value: &str) -> Result<String, DomainError> {
        omm_mail::build_imap_quoted_string(value)
    }

    /// 构造仅拉取头部、FLAGS、尺寸与 BODYSTRUCTURE 的零正文 `BODY.PEEK` 指令。
    pub fn build_imap_header_fetch_command(
        &self,
        tag: &str,
        uid_set: &str,
    ) -> Result<String, DomainError> {
        omm_mail::build_imap_header_fetch_command(tag, uid_set)
    }

    /// 构造防注入的可逆 `UID MOVE` 归档或移入邮箱废纸篓指令。
    pub fn build_imap_move_command(
        &self,
        tag: &str,
        uid_set: &str,
        target_mailbox: &str,
    ) -> Result<String, DomainError> {
        omm_mail::build_imap_move_command(tag, uid_set, target_mailbox)
    }

    /// 严格校验 RFC 8058 一键退订 URL 满足纯 ASCII `https://`、443 端口与公网域名防 SSRF 规则。
    pub fn validate_mail_unsubscribe_url(&self, raw_url: &str) -> Result<String, DomainError> {
        omm_mail::validate_unsubscribe_https_url(raw_url)
    }

    /// Fail-Closed 校验退订目标主机经 DNS 解析得到的全部 IP 均属于公网单播地址。
    pub fn validate_mail_unsubscribe_resolved_ips(
        &self,
        ips: &[String],
    ) -> Result<(), DomainError> {
        omm_mail::validate_unsubscribe_resolved_ips(ips)
    }

    /// 对邮箱诊断文本或日志中的 IMAP 密码、XOAUTH2 与 OAuth 令牌执行全量脱敏。
    pub fn redact_mail_secrets(&self, input: &str, extra_secrets: &[String]) -> String {
        omm_mail::redact_mail_secrets(input, extra_secrets)
    }

    /// 有界解析 JSON 格式的零正文邮件头信封列表或原始 IMAP FETCH 元数据块。
    pub fn parse_mail_headers_json(
        &self,
        raw_json: &str,
    ) -> Result<Vec<MailHeaderEnvelope>, DomainError> {
        omm_mail::parse_mail_headers_json(raw_json)
    }

    /// 在阻塞线程池异步执行 100% 本地邮箱规则分类、发件人聚合与统计分析。
    pub async fn analyze_mail_envelopes(
        &self,
        account_id: String,
        account_email: String,
        provider: MailProviderPresetKind,
        envelopes: Vec<MailHeaderEnvelope>,
        config: MailScanConfig,
    ) -> Result<MailAnalysisReport, DomainError> {
        tokio::task::spawn_blocking(move || {
            omm_mail::analyze_mail_envelopes(
                &account_id,
                &account_email,
                provider,
                envelopes,
                &config,
            )
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: "omm-mail".to_string(),
            message: format!("mail analyzer join error: {err}"),
        })
    }
}
