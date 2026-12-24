use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;
use tokio::time::timeout;

use crate::docker::parse_human_size;

const MIN_AI_BYTES: u64 = 50 * 1_048_576; // 50 MB

pub fn scan_ai_models_and_caches(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_ai_models_and_caches_in(&home, config, MIN_AI_BYTES)
}

pub fn scan_ai_models_and_caches_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let mut items = Vec::new();

    // 1. Hugging Face Hub models & datasets (~/.cache/huggingface/hub)
    let hf_hub = home.join(".cache/huggingface/hub");
    if hf_hub.is_dir()
        && let Ok(entries) = fs::read_dir(&hf_hub)
    {
        let dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("models--") || n.starts_with("datasets--"))
            })
            .collect();

        let hf_items: Vec<CleanupItem> = dirs
            .into_par_iter()
            .filter_map(|dir| {
                let path_str = dir.to_string_lossy().to_string();
                if config.is_ignored(&path_str) {
                    return None;
                }
                let size_bytes = calculate_path_size_bytes(&dir);
                if size_bytes < min_bytes {
                    return None;
                }
                let raw_name = dir.file_name()?.to_str()?;
                let (kind_label, pretty_name) = format_hf_cache_name(raw_name);
                let mtime = mtime_epoch_secs(&dir);
                let inactive = mtime.map(|ts| days_since(ts, now));

                Some(CleanupItem {
                    id: format!("ai:hf:{raw_name}"),
                    category: CleanupCategory::AiModelsAndCaches,
                    subcategory: format!("Hugging Face {kind_label}"),
                    title: pretty_name.clone(),
                    target_path: path_str.clone(),
                    resource_id: path_str,
                    size_bytes,
                    last_modified_epoch_secs: mtime,
                    inactive_days: inactive,
                    risk: CleanupRiskLevel::ReviewRequired,
                    action: CleanupActionKind::MoveToTrash,
                    recommended_selected: false,
                    reason: format!(
                        "本地 Hugging Face {kind_label}权重缓存（{}），若不再使用该模型可移入废纸篓释放空间",
                        pretty_name
                    ),
                    rebuild_hint: Some("移入废纸篓可还原；重新加载该模型时会自动从 Hugging Face 下载".to_string()),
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
            })
            .collect();

        items.extend(hf_items);
    }

    // 2. Ollama installed models via `ollama list` (uses safe `ollama rm` action!)
    items.extend(scan_ollama_models(config));

    // 3. PyTorch, Whisper, Playwright, Puppeteer caches
    let extra_caches = [
        (
            "torch",
            "PyTorch",
            "PyTorch 预训练模型与 Hub 缓存",
            ".cache/torch",
            false,
            "包含 torch.hub / torchvision 预训练权重缓存，请确认后清理",
            "再次加载模型时自动重新下载",
        ),
        (
            "whisper",
            "Whisper",
            "Whisper 本地语音模型缓存",
            ".cache/whisper",
            false,
            "本地 Whisper 语音识别模型权重文件，请确认后清理",
            "再次运行 Whisper 时自动重新下载",
        ),
        (
            "playwright_mac",
            "Playwright",
            "Playwright 浏览器内核缓存",
            "Library/Caches/ms-playwright",
            true,
            "Playwright 自动化测试下载的多版本 Chromium/WebKit/Firefox 二进制，常占 1–5 GB",
            "随时可通过 `npx playwright install` 重新安装",
        ),
        (
            "puppeteer",
            "Puppeteer",
            "Puppeteer 浏览器内核缓存",
            ".cache/puppeteer",
            true,
            "Puppeteer 自动下载的浏览器二进制缓存",
            "重新安装或运行 Puppeteer 时自动拉取",
        ),
    ];

    for (id, sub, title, rel, safe, reason, hint) in extra_caches {
        let path = home.join(rel);
        let path_str = path.to_string_lossy().to_string();
        if path.is_dir() && !config.is_ignored(&path_str) {
            let size_bytes = calculate_path_size_bytes(&path);
            if size_bytes >= min_bytes {
                let mtime = mtime_epoch_secs(&path);
                items.push(CleanupItem {
                    id: format!("ai:{id}"),
                    category: CleanupCategory::AiModelsAndCaches,
                    subcategory: sub.to_string(),
                    title: title.to_string(),
                    target_path: path_str.clone(),
                    resource_id: path_str,
                    size_bytes,
                    last_modified_epoch_secs: mtime,
                    inactive_days: mtime.map(|ts| days_since(ts, now)),
                    risk: if safe {
                        CleanupRiskLevel::Safe
                    } else {
                        CleanupRiskLevel::ReviewRequired
                    },
                    action: CleanupActionKind::MoveToTrash,
                    recommended_selected: false, // AI/browser binaries stay opt-in by default
                    reason: reason.to_string(),
                    rebuild_hint: Some(hint.to_string()),
                    group_id: None,
                    group_title: None,
                    is_group_primary: false,
                    project_root: None,
                    protection_reason: None,
                    metadata_notes: vec![format!("工具：{sub}")],
                });
            }
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

fn format_hf_cache_name(raw: &str) -> (&'static str, String) {
    if let Some(rest) = raw.strip_prefix("models--") {
        ("模型", rest.replace("--", "/"))
    } else if let Some(rest) = raw.strip_prefix("datasets--") {
        ("数据集", rest.replace("--", "/"))
    } else {
        ("缓存", raw.to_string())
    }
}

fn find_ollama_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("ollama");
            if candidate.is_file() {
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
    .find(|p| p.is_file())
}

fn scan_ollama_models(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(bin) = find_ollama_binary() else {
        return Vec::new();
    };
    let Ok(output) = Command::new(&bin).arg("list").output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut items = Vec::new();
    for line in stdout.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Columns: NAME   ID   SIZE(e.g. "4.7 GB")   MODIFIED(e.g. "3 weeks ago")
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let name = cols[0].to_string();
        if config.is_ignored(&name) {
            continue;
        }
        let id_short = cols[1].to_string();
        let size_str = format!("{} {}", cols[2], cols[3]);
        let size_bytes = parse_human_size(&size_str);
        let modified_desc = if cols.len() > 4 {
            cols[4..].join(" ")
        } else {
            "未知".to_string()
        };

        items.push(CleanupItem {
            id: format!("ai:ollama:{name}"),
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
            reason: format!("Ollama 本地部署模型（上次更新：{modified_desc}），将通过 `ollama rm` 安全移除共享 Blob"),
            rebuild_hint: Some(format!("若需恢复，可执行 `ollama pull {name}`（移除不可移入废纸篓）")),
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
        });
    }
    items
}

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
    if model.is_empty() || model.starts_with('-') {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("无效的 Ollama 模型名：{model}"),
        };
    }

    let fut = tokio::process::Command::new(&bin)
        .args(["rm", model])
        .output();
    match timeout(Duration::from_secs(30), fut).await {
        Ok(Ok(out)) if out.status.success() => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: true,
            reclaimed_bytes: 0,
            message: format!("已移除 Ollama 模型 {model}"),
        },
        Ok(Ok(out)) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        },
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
