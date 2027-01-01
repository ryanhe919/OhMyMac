//! Homebrew 过期检查、版本固定与定向缓存清理。

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use omm_domain::{BrewOutdatedEntry, DomainError, InstallSource, OperationLogEvent, SoftwareItem};
use omm_providers::HomebrewProvider;
use serde_json::Value;
use tokio::process::Command;

use crate::OhMyMacEngine;
use crate::brew_upgrade::is_valid_brew_token;
use crate::process_exec::{apply_homebrew_env, resolve_homebrew_cache_dir};

const BREW_OUTDATED_TIMEOUT_SECS: u64 = 60; // 查询过期软件列表的超时秒数
const BREW_PIN_TIMEOUT_SECS: u64 = 30; // 固定或解除固定版本的超时秒数
const BREW_CLEANUP_TIMEOUT_SECS: u64 = 60; // 定向清理软件包缓存的超时秒数
const MAX_CLEANUP_LOG_LINES: usize = 20; // 单次清理最多上报的标准输出行数
const HOMEBREW_CLEANUP_ITEM_ID: &str = "devcache:homebrew_cache"; // 深度清理中 Homebrew 全局缓存条目固定标识

impl OhMyMacEngine {
    /// 查询本机过期的 Homebrew 软件包并关联手动安装状态。
    pub async fn check_brew_outdated(
        &self,
        greedy: bool,
    ) -> Result<Vec<BrewOutdatedEntry>, DomainError> {
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Ok(Vec::new());
        };
        self.check_brew_outdated_with_bin(&brew_bin, greedy).await
    }

    /// 使用指定 Homebrew 可执行文件查询过期软件包并解析 JSON 输出。
    pub(crate) async fn check_brew_outdated_with_bin(
        &self,
        brew_bin: &Path,
        greedy: bool,
    ) -> Result<Vec<BrewOutdatedEntry>, DomainError> {
        let mut cmd = Command::new(brew_bin);
        cmd.arg("outdated").arg("--json=v2").kill_on_drop(true);
        if greedy {
            cmd.arg("--greedy");
        }
        apply_homebrew_env(&mut cmd);

        let output = tokio::time::timeout(
            Duration::from_secs(BREW_OUTDATED_TIMEOUT_SECS),
            cmd.output(),
        )
        .await
        .map_err(|_| DomainError::ProviderFailure {
            provider: "homebrew".to_string(),
            message: "brew outdated 执行超时（60s），请检查网络或代理状态".to_string(),
        })?
        .map_err(|err| DomainError::ProviderFailure {
            provider: "homebrew".to_string(),
            message: format!("failed to execute brew outdated: {err}"),
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!(
                    "brew outdated exited with {}: {}",
                    output.status,
                    stderr.trim()
                ),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let requested_formulae = collect_requested_formulae(self.storage.list_all());
        parse_brew_outdated_json(&stdout, &requested_formulae)
    }

    /// 固定或取消固定指定 Homebrew 软件包的当前版本。
    pub async fn run_brew_pin(
        &self,
        token: &str,
        is_cask: bool,
        pin: bool,
    ) -> Result<(), DomainError> {
        if !is_valid_brew_token(token) {
            return Err(DomainError::InvalidArgument(format!(
                "invalid brew token: {token}"
            )));
        }
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "未检测到 Homebrew 可执行文件".to_string(),
            });
        };
        self.run_brew_pin_with_bin(&brew_bin, token, is_cask, pin)
            .await
    }

    /// 使用指定 Homebrew 可执行文件执行版本固定或取消固定命令。
    pub(crate) async fn run_brew_pin_with_bin(
        &self,
        brew_bin: &Path,
        token: &str,
        is_cask: bool,
        pin: bool,
    ) -> Result<(), DomainError> {
        let mut cmd = Command::new(brew_bin);
        cmd.arg(if pin { "pin" } else { "unpin" })
            .arg(if is_cask { "--cask" } else { "--formula" })
            .arg(token)
            .kill_on_drop(true);
        apply_homebrew_env(&mut cmd);

        let output = tokio::time::timeout(Duration::from_secs(BREW_PIN_TIMEOUT_SECS), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "brew pin/unpin 执行超时".to_string(),
            })?
            .map_err(|e| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("无法运行 brew pin/unpin: {e}"),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!(
                    "brew {} 失败: {}",
                    if pin { "pin" } else { "unpin" },
                    stderr.trim()
                ),
            });
        }
        self.invalidate_outdated_software_cache();
        Ok(())
    }

    /// 仅清理指定已升级 Homebrew 软件包产生的下载缓存与旧版本。
    pub async fn run_brew_cleanup_tokens<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        if tokens.is_empty() {
            return Ok(true);
        }
        for token in &tokens {
            if !is_valid_brew_token(token) {
                return Err(DomainError::InvalidArgument(format!(
                    "invalid brew token: {token}"
                )));
            }
        }
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Ok(false);
        };
        self.run_brew_cleanup_tokens_with_bin(&brew_bin, operation_id, tokens, on_log)
            .await
    }

    /// 使用指定 Homebrew 可执行文件定向清理软件包缓存并流式上报输出。
    pub(crate) async fn run_brew_cleanup_tokens_with_bin<F>(
        &self,
        brew_bin: &Path,
        operation_id: String,
        tokens: Vec<String>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let mut args = vec!["cleanup".to_string(), "-s".to_string()];
        args.extend(tokens.iter().cloned());

        on_log(OperationLogEvent {
            operation_id: operation_id.clone(),
            stream: "status".to_string(),
            line: format!("$ brew {}", args.join(" ")),
            progress: Some(0.96),
            is_finished: false,
            succeeded: None,
        });

        let mut cmd = Command::new(brew_bin);
        cmd.args(&args).kill_on_drop(true);
        apply_homebrew_env(&mut cmd);

        let output =
            tokio::time::timeout(Duration::from_secs(BREW_CLEANUP_TIMEOUT_SECS), cmd.output())
                .await
                .map_err(|_| DomainError::ProviderFailure {
                    provider: "homebrew".to_string(),
                    message: "brew cleanup 执行超时".to_string(),
                })?
                .map_err(|e| DomainError::ProviderFailure {
                    provider: "homebrew".to_string(),
                    message: format!("无法执行 brew cleanup: {e}"),
                })?;

        let ok = output.status.success();
        if ok {
            self.reconcile_homebrew_cache_cleanup();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().take(MAX_CLEANUP_LOG_LINES) {
            if !line.trim().is_empty() {
                on_log(OperationLogEvent {
                    operation_id: operation_id.clone(),
                    stream: "stdout".to_string(),
                    line: line.to_string(),
                    progress: None,
                    is_finished: false,
                    succeeded: None,
                });
            }
        }
        on_log(OperationLogEvent {
            operation_id,
            stream: "status".to_string(),
            line: if ok {
                "已自动清理本次更新产生的 Homebrew 安装包缓存".to_string()
            } else {
                "自动清理本次 Homebrew 缓存未完全完成（不影响更新结果）".to_string()
            },
            progress: Some(1.0),
            is_finished: true,
            succeeded: Some(ok),
        });
        Ok(ok)
    }

    /// 在 Homebrew 缓存清理成功后同步裁剪深度清理与智能养护中的过期 Homebrew 缓存条目。
    pub(crate) fn reconcile_homebrew_cache_cleanup(&self) {
        let mut targets = vec![HOMEBREW_CLEANUP_ITEM_ID.to_string()];
        if let Some(cache_dir) = resolve_homebrew_cache_dir() {
            targets.push(cache_dir.to_string_lossy().to_string());
        }
        self.prune_cleanup_and_smart_care_for_ignored_targets(&targets);
    }
}

/// 收集缓存软件清单中由用户主动安装的 Formula 名称集合。
pub(crate) fn collect_requested_formulae(items: Vec<SoftwareItem>) -> HashSet<String> {
    items
        .into_iter()
        .filter(|i| {
            i.source == InstallSource::HomebrewFormula && i.installed_on_request == Some(true)
        })
        .filter_map(|i| i.brew_token)
        .collect()
}

/// 解析 Homebrew 过期检查结果中的 Formula 与 Cask 条目列表。
pub(crate) fn parse_brew_outdated_json(
    stdout: &str,
    requested_formulae: &HashSet<String>,
) -> Result<Vec<BrewOutdatedEntry>, DomainError> {
    let json_slice = stdout.find('{').map(|idx| &stdout[idx..]).unwrap_or(stdout);
    let parsed: Value =
        serde_json::from_str(json_slice).map_err(|err| DomainError::ProviderFailure {
            provider: "homebrew".to_string(),
            message: format!("failed to parse brew outdated JSON: {err}"),
        })?;

    let mut results = Vec::new();
    append_outdated_entries(&parsed, "formulae", false, requested_formulae, &mut results);
    append_outdated_entries(&parsed, "casks", true, requested_formulae, &mut results);
    Ok(results)
}

/// 将指定分组下的过期软件包记录解析并追加至结果列表。
fn append_outdated_entries(
    parsed: &Value,
    key: &str,
    is_cask: bool,
    requested_formulae: &HashSet<String>,
    results: &mut Vec<BrewOutdatedEntry>,
) {
    let Some(entries) = parsed.get(key).and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        if let Some(parsed_entry) = parse_outdated_entry(entry, is_cask, requested_formulae) {
            results.push(parsed_entry);
        }
    }
}

/// 将单条过期检查记录转换为领域层过期条目对象。
fn parse_outdated_entry(
    entry: &Value,
    is_cask: bool,
    requested_formulae: &HashSet<String>,
) -> Option<BrewOutdatedEntry> {
    let token = entry.get("name").and_then(Value::as_str)?;
    let installed_versions = entry
        .get("installed_versions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let current_version = entry
        .get("current_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let pinned = entry
        .get("pinned")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let installed_on_request =
        is_cask || requested_formulae.is_empty() || requested_formulae.contains(token);

    Some(BrewOutdatedEntry {
        token: token.to_string(),
        is_cask,
        installed_versions,
        current_version,
        pinned,
        installed_on_request,
    })
}
