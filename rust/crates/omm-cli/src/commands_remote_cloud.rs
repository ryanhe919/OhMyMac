//! 第三方云盘 OAuth 2.0 描述符查询与离线 JSON 导出分析命令行子命令实现。

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    DEFAULT_REMOTE_CLOUD_MAX_ITEMS, OAuthProviderDescriptor, RemoteCloudAnalysisReport,
    RemoteCloudFile, RemoteCloudProvider, RemoteCloudQuota, RemoteCloudScanConfig,
};
use omm_engine::OhMyMacEngine;
use serde::Deserialize;
use serde_json::Value;

use crate::args::CloudAnalyzeRemoteArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const MAX_CLI_INPUT_BYTES: usize = 16 * 1024 * 1024; // 命令行分析输入 JSON 文件的最大允许字节上限（16 MiB）
const BYTES_PER_DECIMAL_MB: u64 = 1_000_000; // 命令行大文件阈值兆字节换算乘数
const REMOTE_TABLE_WIDTH: usize = 108; // 第三方云盘命令行表格分隔线宽度

/// 列出全部受支持第三方云盘提供方的官方 OAuth 2.0 PKCE 描述符（零敏感凭证）。
pub fn run_cloud_oauth_providers(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let descriptors = engine.all_remote_cloud_oauth_descriptors();
    if json {
        return print_json_result(serde_json::to_string_pretty(&descriptors));
    }
    print_oauth_providers_table(&descriptors);
    ExitCode::SUCCESS
}

/// 使用 `O_NOFOLLOW` 安全读取有界本地 JSON 导出文件并输出第三方云盘分析报告。
pub async fn run_cloud_analyze_remote(
    engine: &OhMyMacEngine,
    args: CloudAnalyzeRemoteArgs,
    json: bool,
) -> ExitCode {
    let Some(provider) = RemoteCloudProvider::from_id(&args.provider) else {
        eprintln!(
            "Error: unknown remote cloud provider '{}'. Expected one of: google-drive, onedrive, dropbox",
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

    let now_secs = current_epoch_secs();
    let (quota, files, now_override) =
        match decode_remote_fixture(engine, provider, &raw_json, now_secs) {
            Ok(parsed) => parsed,
            Err(message) => {
                eprintln!("Error: {message}");
                return ExitCode::FAILURE;
            }
        };

    let config = RemoteCloudScanConfig {
        large_file_min_bytes: args.min_size_mb.saturating_mul(BYTES_PER_DECIMAL_MB),
        stale_min_age_days: args.min_age_days,
        max_items: DEFAULT_REMOTE_CLOUD_MAX_ITEMS,
        now_epoch_secs: now_override.unwrap_or(now_secs),
    };

    let report = match engine
        .analyze_remote_cloud_files(provider, quota, files, config)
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
    print_remote_analysis_table(&report);
    ExitCode::SUCCESS
}

/// 描述离线分析 JSON 夹具的可选复合封装结构。
#[derive(Debug, Deserialize)]
struct RemoteFixtureEnvelope {
    quota: Option<Value>,
    files: Option<Vec<RemoteCloudFile>>,
    pages: Option<Vec<Value>>,
    now_epoch_secs: Option<i64>,
}

/// 以 `O_NOFOLLOW | O_NONBLOCK` 拒绝符号链接与阻塞 FIFO 并按 16 MiB 上限读取常规 JSON 文件文本。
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
    file.take((MAX_CLI_INPUT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    if buffer.len() > MAX_CLI_INPUT_BYTES {
        return Err(format!(
            "input file '{}' exceeds {} byte safety cap",
            path.display(),
            MAX_CLI_INPUT_BYTES
        ));
    }
    String::from_utf8(buffer).map_err(|err| format!("input file is not valid UTF-8: {err}"))
}

/// 解析离线夹具封装 JSON 或原始提供方分页 JSON 并组装配额与文件列表。
pub(crate) fn decode_remote_fixture(
    engine: &OhMyMacEngine,
    provider: RemoteCloudProvider,
    raw_json: &str,
    now_secs: i64,
) -> Result<(RemoteCloudQuota, Vec<RemoteCloudFile>, Option<i64>), String> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|err| format!("invalid JSON input: {err}"))?;
    let is_envelope = root.get("quota").is_some()
        || root.get("pages").is_some()
        || root
            .get("files")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.is_empty() || arr[0].get("remote_id").is_some());

    if is_envelope {
        let envelope: RemoteFixtureEnvelope = serde_json::from_value(root)
            .map_err(|err| format!("invalid remote fixture envelope: {err}"))?;
        let effective_now = envelope.now_epoch_secs.unwrap_or(now_secs);
        let files = decode_envelope_files(engine, provider, &envelope, effective_now)?;
        let quota = decode_envelope_quota(engine, provider, envelope.quota.as_ref(), &files)?;
        return Ok((quota, files, envelope.now_epoch_secs));
    }

    let page = engine
        .parse_remote_cloud_files_page_json(provider, raw_json, now_secs)
        .map_err(|err| err.to_string())?;
    let quota = synthesize_default_quota(provider, &page.files);
    Ok((quota, page.files, None))
}

/// 从复合夹具封装对象提取规范文件数组或解析多页原始提供方响应。
fn decode_envelope_files(
    engine: &OhMyMacEngine,
    provider: RemoteCloudProvider,
    envelope: &RemoteFixtureEnvelope,
    now_secs: i64,
) -> Result<Vec<RemoteCloudFile>, String> {
    if let Some(ref direct_files) = envelope.files {
        return Ok(direct_files.clone());
    }
    let Some(ref pages) = envelope.pages else {
        return Err("fixture JSON must contain either 'files' or 'pages'".to_string());
    };
    let mut all_files = Vec::new();
    for page_val in pages {
        let page_str = serde_json::to_string(page_val)
            .map_err(|err| format!("serialize page failed: {err}"))?;
        let parsed = engine
            .parse_remote_cloud_files_page_json(provider, &page_str, now_secs)
            .map_err(|err| err.to_string())?;
        all_files.extend(parsed.files);
    }
    Ok(all_files)
}

/// 从夹具封装对象解析领域配额或提供方原始配额 JSON，缺省时按文件总大小合成。
fn decode_envelope_quota(
    engine: &OhMyMacEngine,
    provider: RemoteCloudProvider,
    quota_value: Option<&Value>,
    files: &[RemoteCloudFile],
) -> Result<RemoteCloudQuota, String> {
    let Some(val) = quota_value else {
        return Ok(synthesize_default_quota(provider, files));
    };
    if let Ok(domain_quota) = serde_json::from_value::<RemoteCloudQuota>(val.clone()) {
        return Ok(domain_quota);
    }
    let raw = serde_json::to_string(val).map_err(|err| format!("serialize quota failed: {err}"))?;
    engine
        .parse_remote_cloud_quota_json(provider, &raw)
        .map_err(|err| err.to_string())
}

/// 当输入仅包含文件列表时基于文件体积汇总合成只读配额占位模型。
fn synthesize_default_quota(
    provider: RemoteCloudProvider,
    files: &[RemoteCloudFile],
) -> RemoteCloudQuota {
    let used = files
        .iter()
        .filter(|f| !f.is_trashed)
        .fold(0_u64, |acc, f| acc.saturating_add(f.size_bytes));
    let trash = files
        .iter()
        .filter(|f| f.is_trashed)
        .fold(0_u64, |acc, f| acc.saturating_add(f.size_bytes));
    RemoteCloudQuota {
        provider,
        account_email: String::new(),
        account_display_name: provider.display_name().to_string(),
        used_bytes: used,
        total_bytes: 0,
        trash_bytes: trash,
    }
}

/// 返回当前宿主机系统的 Unix 秒级时间戳。
fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 以表格形式打印第三方云盘官方 OAuth 2.0 PKCE 端点描述符与最小作用域列表。
fn print_oauth_providers_table(descriptors: &[OAuthProviderDescriptor]) {
    println!("OhMyMac Cloud Direct — Official OAuth 2.0 PKCE Providers (Zero Relay Server)");
    println!(
        "\n{:<14} {:<6} {:<30} {:<36} SCOPES",
        "PROVIDER", "PKCE", "API BASE", "REDIRECT URI"
    );
    println!("{}", "-".repeat(REMOTE_TABLE_WIDTH));
    for desc in descriptors {
        println!(
            "{:<14} {:<6} {:<30} {:<36} {}",
            desc.provider.display_name(),
            if desc.pkce_required { "S256" } else { "NO" },
            truncate(&desc.api_base_url, 30),
            truncate(&desc.redirect_uri, 36),
            desc.default_scopes.join(", ")
        );
    }
}

/// 以清晰汇总格式打印第三方云盘离线分析报告。
pub(crate) fn print_remote_analysis_table(report: &RemoteCloudAnalysisReport) {
    println!(
        "{} Remote Analysis — {} files ({}), large: {} ({}), stale: {} ({}), dup groups: {} ({}), trash: {} ({}), {} ms",
        report.provider.display_name(),
        report.total_scanned_files,
        format_bytes(report.total_scanned_bytes),
        report.large_files.len(),
        format_bytes(report.reclaimable_large_bytes),
        report.stale_files.len(),
        format_bytes(report.reclaimable_stale_bytes),
        report.duplicate_groups.len(),
        format_bytes(report.reclaimable_duplicate_bytes),
        report.trashed_files.len(),
        format_bytes(report.trash_bytes),
        report.duration_ms
    );
    if !report.large_files.is_empty() {
        println!("\n{:<12} {:<8} {:<36} PATH", "SIZE", "AGE", "NAME");
        println!("{}", "-".repeat(REMOTE_TABLE_WIDTH));
        for file in report.large_files.iter().take(20) {
            println!(
                "{:<12} {:<8} {:<36} {}",
                format_bytes(file.size_bytes),
                format!("{}d", file.age_days),
                truncate(&file.name, 36),
                truncate(&file.path_display, 48)
            );
        }
    }
}
