//! 本地人工智能模型缓存与自动化浏览器内核缓存的扫描与移除。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel, MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{
    calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs,
    run_command_output_sync,
};
use rayon::prelude::*;
use tokio::time::timeout;

use crate::active_guard::ActiveUsageSnapshot;
use crate::ai_agent_caches::{
    filter_safe_ai_items, has_symlink_between, is_protected_ai_user_data_path_in,
    scan_extended_ai_clutter_with_guard,
};
use crate::docker::parse_human_size;

const MIN_AI_BYTES: u64 = 50 * 1_048_576; // 模型与相关缓存纳入扫描的最小体积阈值
const OLLAMA_REMOVE_TIMEOUT: Duration = Duration::from_secs(30); // 移除本地模型命令超时时间
const OLLAMA_LIST_TIMEOUT: Duration = Duration::from_secs(5); // 扫描 Ollama 本地模型列表的同步超时时长

/// 描述单个附加模型或自动化浏览器缓存目录的扫描规则。
struct ExtraAiCacheRule {
    id: &'static str,
    subcategory: &'static str,
    title: &'static str,
    rel_path: &'static str,
    safe: bool,
    reason: &'static str,
    rebuild_hint: &'static str,
}

const EXTRA_AI_CACHE_RULES: &[ExtraAiCacheRule] = &[
    // 常见机器学习框架与自动化浏览器内核缓存规则表
    ExtraAiCacheRule {
        id: "torch",
        subcategory: "PyTorch",
        title: "PyTorch 预训练模型与 Hub 缓存",
        rel_path: ".cache/torch",
        safe: false,
        reason: "包含 torch.hub / torchvision 预训练权重缓存，请确认后清理",
        rebuild_hint: "再次加载模型时自动重新下载",
    },
    ExtraAiCacheRule {
        id: "whisper",
        subcategory: "Whisper",
        title: "Whisper 本地语音模型缓存",
        rel_path: ".cache/whisper",
        safe: false,
        reason: "本地 Whisper 语音识别模型权重文件，请确认后清理",
        rebuild_hint: "再次运行 Whisper 时自动重新下载",
    },
    ExtraAiCacheRule {
        id: "playwright_mac",
        subcategory: "Playwright",
        title: "Playwright 浏览器内核缓存",
        rel_path: "Library/Caches/ms-playwright",
        safe: true,
        reason: "Playwright 自动化测试下载的多版本 Chromium/WebKit/Firefox 二进制，常占 1–5 GB",
        rebuild_hint: "随时可通过 `npx playwright install` 重新安装",
    },
    ExtraAiCacheRule {
        id: "puppeteer",
        subcategory: "Puppeteer",
        title: "Puppeteer 浏览器内核缓存",
        rel_path: ".cache/puppeteer",
        safe: true,
        reason: "Puppeteer 自动下载的浏览器二进制缓存",
        rebuild_hint: "重新安装或运行 Puppeteer 时自动拉取",
    },
];

/// 扫描当前用户主目录下的本地模型与相关缓存。
pub fn scan_ai_models_and_caches(config: &CleanupConfig) -> Vec<CleanupItem> {
    scan_ai_models_and_caches_with_guard(config, &ActiveUsageSnapshot::default())
}

/// 结合活跃进程快照扫描当前用户主目录下的本地模型与相关缓存。
pub fn scan_ai_models_and_caches_with_guard(
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_ai_models_and_caches_in_with_guard(&home, config, active_guard, MIN_AI_BYTES)
}

/// 在指定主目录与体积阈值下扫描本地模型与相关缓存。
pub fn scan_ai_models_and_caches_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    scan_ai_models_and_caches_in_with_guard(
        home,
        config,
        &ActiveUsageSnapshot::default(),
        min_bytes,
    )
}

/// 在指定主目录、体积阈值与活跃应用保护快照下扫描本地模型与相关缓存。
pub fn scan_ai_models_and_caches_in_with_guard(
    home: &Path,
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let mut items = Vec::new();

    items.extend(scan_huggingface_cache(home, config, min_bytes, now));
    items.extend(scan_ollama_models(config));
    items.extend(scan_extra_ai_caches(home, config, min_bytes, now));
    items.extend(scan_extended_ai_clutter_with_guard(
        home,
        config,
        active_guard,
        min_bytes,
        now,
    ));

    let mut safe_items = filter_safe_ai_items(items, Some(home));
    safe_items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    safe_items
}

/// 扫描本地 Hugging Face 仓库模型与数据集缓存目录（严禁跟随符号链接）。
fn scan_huggingface_cache(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    if has_symlink_between(home, ".cache/huggingface/hub") {
        return Vec::new();
    }
    let hf_hub = home.join(".cache/huggingface/hub");
    let Ok(hub_meta) = fs::symlink_metadata(&hf_hub) else {
        return Vec::new();
    };
    if hub_meta.file_type().is_symlink() || !hub_meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&hf_hub) else {
        return Vec::new();
    };
    let dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let Ok(meta) = fs::symlink_metadata(p) else {
                return false;
            };
            !meta.file_type().is_symlink()
                && meta.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("models--") || n.starts_with("datasets--"))
        })
        .collect();

    dirs.into_par_iter()
        .filter_map(|dir| build_hf_cache_item(home, dir, config, min_bytes, now))
        .collect()
}

/// 为单个 Hugging Face 缓存目录构建清理项并校验规范路径与硬安全护栏。
fn build_hf_cache_item(
    home: &Path,
    dir: PathBuf,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Option<CleanupItem> {
    let raw_name = dir.file_name()?.to_str()?;
    let item_id = format!("ai:hf:{raw_name}");
    let raw_str = dir.to_string_lossy().to_string();
    if config.is_ignored(&raw_str) || config.is_ignored(&item_id) {
        return None;
    }
    let canonical = fs::canonicalize(&dir).ok()?;
    let canon_str = canonical.to_string_lossy().to_string();
    let guard = MacOsSafetyGuard;
    if config.is_ignored(&canon_str)
        || is_protected_ai_user_data_path_in(&canonical, Some(home))
        || guard.validate_removable(&canonical).is_err()
    {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(&canonical);
    if size_bytes < min_bytes {
        return None;
    }
    let (kind_label, pretty_name) = format_hf_cache_name(raw_name);
    let mtime = mtime_epoch_secs(&canonical);
    let inactive = mtime.map(|ts| days_since(ts, now));

    Some(CleanupItem {
        id: item_id,
        category: CleanupCategory::AiModelsAndCaches,
        subcategory: format!("Hugging Face {kind_label}"),
        title: pretty_name.clone(),
        target_path: canon_str.clone(),
        resource_id: canon_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: inactive,
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: format!(
            "本地 Hugging Face {kind_label}权重缓存（{pretty_name}），若不再使用该模型可移入废纸篓释放空间"
        ),
        rebuild_hint: Some(
            "移入废纸篓可还原；重新加载该模型时会自动从 Hugging Face 下载".to_string(),
        ),
        group_id: Some("ai:huggingface".to_string()),
        group_title: Some("Hugging Face 本地模型与数据集缓存".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("仓库：{pretty_name}"),
            format!("缓存目录：{raw_name}"),
        ],
    })
}

/// 扫描其他常见框架权重及自动化浏览器内核缓存（严格拒绝符号链接逃逸）。
fn scan_extra_ai_caches(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let guard = MacOsSafetyGuard;
    let mut items = Vec::new();
    for rule in EXTRA_AI_CACHE_RULES {
        if has_symlink_between(home, rule.rel_path) {
            continue;
        }
        let path = home.join(rule.rel_path);
        let item_id = format!("ai:{}", rule.id);
        let raw_str = path.to_string_lossy().to_string();
        if config.is_ignored(&raw_str) || config.is_ignored(&item_id) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(&path) else {
            continue;
        };
        let canon_str = canonical.to_string_lossy().to_string();
        if config.is_ignored(&canon_str)
            || is_protected_ai_user_data_path_in(&canonical, Some(home))
            || guard.validate_removable(&canonical).is_err()
        {
            continue;
        }
        let size_bytes = calculate_path_size_bytes(&canonical);
        if size_bytes < min_bytes {
            continue;
        }
        let mtime = mtime_epoch_secs(&canonical);
        items.push(CleanupItem {
            id: item_id,
            category: CleanupCategory::AiModelsAndCaches,
            subcategory: rule.subcategory.to_string(),
            title: rule.title.to_string(),
            target_path: canon_str.clone(),
            resource_id: canon_str,
            size_bytes,
            last_modified_epoch_secs: mtime,
            inactive_days: mtime.map(|ts| days_since(ts, now)),
            risk: if rule.safe {
                CleanupRiskLevel::Safe
            } else {
                CleanupRiskLevel::ReviewRequired
            },
            action: CleanupActionKind::MoveToTrash,
            recommended_selected: false,
            reason: rule.reason.to_string(),
            rebuild_hint: Some(rule.rebuild_hint.to_string()),
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![format!("工具：{}", rule.subcategory)],
        });
    }
    items
}

/// 将 Hugging Face 缓存目录名转换为可读的类别标签与仓库名称。
fn format_hf_cache_name(raw: &str) -> (&'static str, String) {
    if let Some(rest) = raw.strip_prefix("models--") {
        ("模型", rest.replace("--", "/"))
    } else if let Some(rest) = raw.strip_prefix("datasets--") {
        ("数据集", rest.replace("--", "/"))
    } else {
        ("缓存", raw.to_string())
    }
}

/// 在绝对路径且非全局可写的 `$PATH` 目录及默认安装路径中安全查找 Ollama 可执行文件。
fn find_ollama_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !is_safe_ollama_dir(&dir) {
                continue;
            }
            let candidate = dir.join("ollama");
            if is_safe_ollama_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    [
        PathBuf::from("/opt/homebrew/bin/ollama"),
        PathBuf::from("/usr/local/bin/ollama"),
        PathBuf::from("/Applications/Ollama.app/Contents/Resources/ollama"),
    ]
    .into_iter()
    .find(|p| is_safe_ollama_file(p))
}

/// 校验 Ollama 搜索目录为绝对路径且不可全局写入。
fn is_safe_ollama_dir(dir: &Path) -> bool {
    dir.is_absolute()
        && fs::metadata(dir)
            .map(|m| m.is_dir() && (m.permissions().mode() & 0o002) == 0)
            .unwrap_or(false)
}

/// 校验 Ollama 候选二进制为常规可执行文件且不可全局写入。
fn is_safe_ollama_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| {
            let mode = m.permissions().mode();
            m.is_file() && (mode & 0o111) != 0 && (mode & 0o002) == 0
        })
        .unwrap_or(false)
}

/// 在有界超时内查询本机已安装的 Ollama 模型并生成清理项列表。
fn scan_ollama_models(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(bin) = find_ollama_binary() else {
        return Vec::new();
    };
    let Ok(output) = run_command_output_sync(&bin, &["list"], OLLAMA_LIST_TIMEOUT) else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .skip(1)
        .filter_map(|line| parse_ollama_model_row(line, config))
        .collect()
}

/// 解析单行 Ollama 模型列表文本并构造清理项。
fn parse_ollama_model_row(line: &str, config: &CleanupConfig) -> Option<CleanupItem> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cols: Vec<&str> = trimmed.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let name = cols[0].to_string();
    let item_id = format!("ai:ollama:{name}");
    if config.is_ignored(&name) || config.is_ignored(&item_id) {
        return None;
    }
    let id_short = cols[1].to_string();
    let size_str = format!("{} {}", cols[2], cols[3]);
    let size_bytes = parse_human_size(&size_str);
    let modified_desc = if cols.len() > 4 {
        cols[4..].join(" ")
    } else {
        "未知".to_string()
    };

    Some(CleanupItem {
        id: item_id,
        category: CleanupCategory::AiModelsAndCaches,
        subcategory: "Ollama 本地模型".to_string(),
        title: name.clone(),
        target_path: format!("ollama://{name}"),
        resource_id: name.clone(),
        size_bytes,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::OllamaModelRemove,
        recommended_selected: false,
        reason: format!(
            "Ollama 本地部署模型（上次更新：{modified_desc}），将通过 `ollama rm` 安全移除共享 Blob"
        ),
        rebuild_hint: Some(format!(
            "若需恢复，可执行 `ollama pull {name}`（移除不可移入废纸篓）"
        )),
        group_id: Some("ai:ollama".to_string()),
        group_title: Some("Ollama 本地大模型".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("模型：{name}"),
            format!("Digest：{id_short}"),
            format!("记录时间：{modified_desc}"),
        ],
    })
}

/// 校验 Ollama 模型名称仅包含安全字符且不包含选项前缀或路径穿越段。
fn is_valid_ollama_model_name(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 256
        && !model.starts_with('-')
        && !model.starts_with('.')
        && !model.contains("..")
        && model.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'@' | b'-')
        })
}

/// 执行单个 Ollama 本地模型的移除操作并返回执行结果。
pub async fn execute_ollama_remove(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let Some(bin) = find_ollama_binary() else {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: "未找到 Ollama CLI".to_string(),
        };
    };
    let model = request.resource_id.trim();
    if !is_valid_ollama_model_name(model) {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("无效的 Ollama 模型名：{model}"),
        };
    }

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(["rm", model]).kill_on_drop(true);
    match timeout(OLLAMA_REMOVE_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: true,
            reclaimed_bytes: 0,
            message: format!("已移除 Ollama 模型 {model}"),
        },
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("not found") || lower.contains("no such") {
                return CleanupActionOutcome {
                    item_id: request.item_id.clone(),
                    succeeded: true,
                    reclaimed_bytes: 0,
                    message: format!("Ollama 模型 {model} 此前已移除，已自动同步"),
                };
            }
            CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: false,
                reclaimed_bytes: 0,
                message: stderr,
            }
        }
        Ok(Err(e)) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("执行 ollama rm 失败：{e}"),
        },
        Err(_) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: "执行 ollama rm 超时".to_string(),
        },
    }
}

#[cfg(test)]
#[path = "ai_caches_tests.rs"]
mod tests;
