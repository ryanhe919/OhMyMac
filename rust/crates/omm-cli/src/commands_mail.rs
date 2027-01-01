//! 邮箱清理命令行子命令处理器：列出 IMAPS 预设、安全读取离线邮件头 JSON 本地分类及校验退订 URL。

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use omm_domain::{
    DEFAULT_MAIL_MAX_MESSAGES, MailAnalysisReport, MailProviderPresetKind, MailScanConfig,
    MailServerPreset,
};
use omm_engine::OhMyMacEngine;
use serde::Serialize;

use crate::args_mail::{MailAnalyzeArgs, MailCommand, MailValidateUnsubscribeArgs};
use crate::output::{format_bytes, print_json_result, truncate};

const MAX_CLI_MAIL_INPUT_BYTES: usize = 16 * 1024 * 1024; // 命令行邮箱分析输入文件最大允许字节上限（16 MiB）
const BYTES_PER_DECIMAL_MB: u64 = 1_000_000; // 大附件兆字节换算乘数
const MAIL_TABLE_WIDTH: usize = 104; // 邮箱命令行表格分隔线宽度

/// 封装 `omm mail validate-unsubscribe --json` 的结构化校验回执。
#[derive(Debug, Serialize)]
struct UnsubscribeValidationOutput {
    url: String,
    valid: bool,
    error: Option<String>,
}

/// 路由执行 `omm mail` 下属全部子命令。
pub async fn run_mail(engine: &OhMyMacEngine, action: MailCommand, json: bool) -> ExitCode {
    match action {
        MailCommand::Presets => run_mail_presets(engine, json),
        MailCommand::Analyze(args) => run_mail_analyze(engine, args, json).await,
        MailCommand::ValidateUnsubscribe(args) => run_mail_validate_unsubscribe(engine, args, json),
    }
}

/// 列出全部内置纯 TLS IMAPS 993 邮箱预设与默认文件夹配置。
fn run_mail_presets(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let presets = engine.list_mail_provider_presets();
    if json {
        return print_json_result(serde_json::to_string_pretty(&presets));
    }
    print_mail_presets_table(&presets);
    ExitCode::SUCCESS
}

/// 以 `O_NOFOLLOW | O_NONBLOCK` 有界读取零正文邮件头 JSON 并输出五大分类与发件人聚合报告。
async fn run_mail_analyze(engine: &OhMyMacEngine, args: MailAnalyzeArgs, json: bool) -> ExitCode {
    let Some(provider) = MailProviderPresetKind::from_id(&args.provider) else {
        eprintln!(
            "Error: unknown mail provider '{}'. Expected one of: icloud, outlook, qq-mail, 163-mail, gmail-app-password, gmail-oauth-byo, custom-imap",
            args.provider
        );
        return ExitCode::FAILURE;
    };

    let raw_json = match read_bounded_no_follow(&args.input) {
        Ok(content) => content,
        Err(message) => {
            eprintln!("Error: {message}");
            return ExitCode::FAILURE;
        }
    };

    let envelopes = match engine.parse_mail_headers_json(&raw_json) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let config = MailScanConfig {
        promotion_min_age_days: args.promo_days,
        forgotten_min_age_days: args.forgotten_days,
        large_attachment_min_bytes: args.min_attachment_mb.saturating_mul(BYTES_PER_DECIMAL_MB),
        max_messages: DEFAULT_MAIL_MAX_MESSAGES,
        now_epoch_secs: args.now_epoch_secs,
    };

    let report = match engine
        .analyze_mail_envelopes(
            format!("cli-{}", provider.id()),
            args.account_email,
            provider,
            envelopes,
            config,
        )
        .await
    {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if json {
        return print_json_result(serde_json::to_string_pretty(&report));
    }
    print_mail_analysis_table(&report);
    ExitCode::SUCCESS
}

/// 校验单个候选 RFC 8058 退订链接的 HTTPS 与防 SSRF 安全性并返回退出码。
fn run_mail_validate_unsubscribe(
    engine: &OhMyMacEngine,
    args: MailValidateUnsubscribeArgs,
    json: bool,
) -> ExitCode {
    match engine.validate_mail_unsubscribe_url(&args.url) {
        Ok(validated) => {
            if json {
                let payload = UnsubscribeValidationOutput {
                    url: validated,
                    valid: true,
                    error: None,
                };
                return print_json_result(serde_json::to_string_pretty(&payload));
            }
            println!("VALID RFC 8058 HTTPS unsubscribe URL: {validated}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            if json {
                let payload = UnsubscribeValidationOutput {
                    url: args.url,
                    valid: false,
                    error: Some(err.to_string()),
                };
                let _ = print_json_result(serde_json::to_string_pretty(&payload));
            } else {
                eprintln!("REJECTED unsubscribe URL: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

/// 使用 `O_NOFOLLOW | O_NONBLOCK` 拒绝符号链接与 FIFO 并以 16 MiB 上限读取常规 JSON 文件。
pub(crate) fn read_bounded_no_follow(path: &Path) -> Result<String, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            format!(
                "failed to open '{}' without following symlinks: {err}",
                path.display()
            )
        })?;
    let metadata = file
        .metadata()
        .map_err(|err| format!("failed to inspect '{}': {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let mut buffer = Vec::new();
    file.take((MAX_CLI_MAIL_INPUT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    if buffer.len() > MAX_CLI_MAIL_INPUT_BYTES {
        return Err(format!(
            "input file '{}' exceeds {} byte safety cap",
            path.display(),
            MAX_CLI_MAIL_INPUT_BYTES
        ));
    }
    String::from_utf8(buffer).map_err(|err| format!("input file is not valid UTF-8: {err}"))
}

/// 以表格形式打印全部内置纯 TLS IMAPS 邮箱预设信息。
fn print_mail_presets_table(presets: &[MailServerPreset]) {
    println!("OhMyMac Email Cleanup — Universal IMAPS 993 Presets (Zero Body Storage)");
    println!(
        "\n{:<22} {:<26} {:<6} {:<16} TRASH",
        "PROVIDER", "IMAPS HOST", "PORT", "ARCHIVE"
    );
    println!("{}", "-".repeat(MAIL_TABLE_WIDTH));
    for preset in presets {
        let host = if preset.imap_host.is_empty() {
            "<custom-fqdn>"
        } else {
            preset.imap_host.as_str()
        };
        println!(
            "{:<22} {:<26} {:<6} {:<16} {}",
            truncate(&preset.display_name, 22),
            truncate(host, 26),
            preset.imap_port,
            truncate(&preset.default_archive_mailbox, 16),
            preset.default_trash_mailbox
        );
    }
}

/// 以清晰汇总表格打印本地零正文邮箱清理分析结果与发件人分组列表。
pub(crate) fn print_mail_analysis_table(report: &MailAnalysisReport) {
    println!(
        "{} ({}) — scanned {} headers, reclaimable {}, attachments {}, 1-click senders {}, {} ms",
        report.provider.display_name(),
        report.account_email,
        report.total_scanned_messages,
        format_bytes(report.total_reclaimable_bytes),
        format_bytes(report.total_attachment_bytes),
        report.unsubscribable_sender_count,
        report.duration_ms
    );
    if !report.sender_groups.is_empty() {
        println!(
            "\n{:<12} {:<8} {:<18} {:<10} SENDER",
            "SIZE", "MSGS", "CATEGORY", "RFC8058"
        );
        println!("{}", "-".repeat(MAIL_TABLE_WIDTH));
        for group in report.sender_groups.iter().take(20) {
            println!(
                "{:<12} {:<8} {:<18} {:<10} {}",
                format_bytes(group.total_bytes),
                group.message_count,
                truncate(group.primary_category.display_name(), 18),
                if group.supports_one_click_unsubscribe {
                    "ONE-CLICK"
                } else {
                    "-"
                },
                truncate(&group.sender_email, 48)
            );
        }
    }
}
