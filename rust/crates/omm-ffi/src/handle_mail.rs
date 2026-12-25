//! 面向 Swift 宿主暴露的邮箱预设、IMAPS 校验、零正文头部解析、RFC 8058 防 SSRF 校验与本地分类 FFI 方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_mail::{
    FfiMailAnalysisReport, FfiMailHeaderEnvelope, FfiMailProviderPresetKind, FfiMailScanConfig,
    FfiMailServerConfig, FfiMailServerPreset,
};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 返回全部内置通用 IMAPS 993 与可选 Gmail BYO OAuth 邮箱预设列表。
    pub fn list_mail_provider_presets(&self) -> Vec<FfiMailServerPreset> {
        self.engine
            .list_mail_provider_presets()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// 严格校验邮箱 IMAPS 服务器连接配置并返回规范化结果。
    pub fn validate_mail_server_config(
        &self,
        config: FfiMailServerConfig,
    ) -> Result<FfiMailServerConfig, FfiError> {
        let domain_cfg = config.into();
        let validated = self.engine.validate_mail_server_config(&domain_cfg)?;
        Ok(validated.into())
    }

    /// 校验 IMAP 文件夹名称不含 CRLF、空字节或引号命令注入字符。
    pub fn validate_imap_mailbox_name(&self, raw_name: String) -> Result<String, FfiError> {
        Ok(self.engine.validate_imap_mailbox_name(&raw_name)?)
    }

    /// 校验并压缩非空正整数 IMAP UID 序列集合。
    pub fn validate_imap_uids(&self, uids: Vec<u32>) -> Result<String, FfiError> {
        Ok(self.engine.validate_imap_uids(&uids)?)
    }

    /// 将纯 ASCII 且不含控制字符的参数安全编码为防 CRLF 注入的 IMAP 引号字符串。
    pub fn build_imap_quoted_string(&self, value: String) -> Result<String, FfiError> {
        Ok(self.engine.build_imap_quoted_string(&value)?)
    }

    /// 构造仅拉取头部、FLAGS、尺寸与附件元数据的零正文 `BODY.PEEK` IMAP 指令。
    pub fn build_imap_header_fetch_command(
        &self,
        tag: String,
        uid_set: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .build_imap_header_fetch_command(&tag, &uid_set)?)
    }

    /// 构造防注入的可逆 `UID MOVE` 归档或移入邮箱废纸篓 IMAP 指令。
    pub fn build_imap_move_command(
        &self,
        tag: String,
        uid_set: String,
        target_mailbox: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .build_imap_move_command(&tag, &uid_set, &target_mailbox)?)
    }

    /// 严格校验 RFC 8058 一键退订 URL 满足纯 HTTPS、默认端口与公网域名防 SSRF 约束。
    pub fn validate_mail_unsubscribe_url(&self, raw_url: String) -> Result<String, FfiError> {
        Ok(self.engine.validate_mail_unsubscribe_url(&raw_url)?)
    }

    /// Fail-Closed 校验退订主机经 DNS 解析得到的全部 IP 均属于公网单播地址。
    pub fn validate_mail_unsubscribe_resolved_ips(
        &self,
        ips: Vec<String>,
    ) -> Result<bool, FfiError> {
        self.engine.validate_mail_unsubscribe_resolved_ips(&ips)?;
        Ok(true)
    }

    /// 对邮箱日志或错误文本中的 IMAP 密码、XOAUTH2 与 OAuth 令牌执行全量脱敏。
    pub fn redact_mail_secrets(&self, input: String, extra_secrets: Vec<String>) -> String {
        self.engine.redact_mail_secrets(&input, &extra_secrets)
    }

    /// 有界解析 JSON 格式的零正文邮件头或原始 IMAP FETCH 元数据块列表。
    pub fn parse_mail_headers_json(
        &self,
        raw_json: String,
    ) -> Result<Vec<FfiMailHeaderEnvelope>, FfiError> {
        let envelopes = self.engine.parse_mail_headers_json(&raw_json)?;
        Ok(envelopes.into_iter().map(Into::into).collect())
    }

    /// 异步执行 100% 本地邮箱五大规则分类、发件人聚合与退订目标提取。
    pub async fn analyze_mail_envelopes(
        &self,
        account_id: String,
        account_email: String,
        provider: FfiMailProviderPresetKind,
        envelopes: Vec<FfiMailHeaderEnvelope>,
        config: FfiMailScanConfig,
    ) -> Result<FfiMailAnalysisReport, FfiError> {
        let domain_envelopes = envelopes.into_iter().map(Into::into).collect();
        let report = self
            .engine
            .analyze_mail_envelopes(
                account_id,
                account_email,
                provider.into(),
                domain_envelopes,
                config.into(),
            )
            .await?;
        Ok(report.into())
    }
}
