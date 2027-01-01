//! 验证本地 AI 模型缓存、Hugging Face/Ollama 解析与 AI 编程工具缓存活跃保护的完整边界。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};

use crate::active_guard::ActiveUsageSnapshot;
use crate::ai_agent_caches::{
    filter_safe_ai_items, has_symlink_between, scan_extended_ai_clutter_in,
};

use super::{
    format_hf_cache_name, is_valid_ollama_model_name, parse_ollama_model_row,
    scan_ai_models_and_caches_in, scan_ai_models_and_caches_in_with_guard,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 创建父目录并写入指定大小的测试填充文件。
fn write_blob(path: &Path, bytes: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![0x2Au8; bytes])?;
    Ok(())
}

/// 验证 Hugging Face 目录名格式化、Ollama 行解析与模型名合法性校验的全部正负例。
#[test]
fn hf_name_ollama_row_parser_and_model_name_validator_cover_all_branches() {
    assert_eq!(
        format_hf_cache_name("models--meta-llama--Llama-3"),
        ("模型", "meta-llama/Llama-3".to_string())
    );
    assert_eq!(
        format_hf_cache_name("datasets--allenai--c4"),
        ("数据集", "allenai/c4".to_string())
    );
    assert_eq!(
        format_hf_cache_name("misc-cache"),
        ("缓存", "misc-cache".to_string())
    );

    assert!(is_valid_ollama_model_name("llama3.2:latest"));
    assert!(is_valid_ollama_model_name("registry.io/org/model:q4_k_m"));
    assert!(!is_valid_ollama_model_name(""));
    assert!(!is_valid_ollama_model_name("-f"));
    assert!(!is_valid_ollama_model_name(".hidden"));
    assert!(!is_valid_ollama_model_name("foo..bar"));
    assert!(!is_valid_ollama_model_name("bad model"));
    assert!(!is_valid_ollama_model_name(&"x".repeat(257)));

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths.push("qwen2:7b".to_string());
    assert!(parse_ollama_model_row("   ", &cfg).is_none());
    assert!(parse_ollama_model_row("too few cols", &cfg).is_none());
    assert!(parse_ollama_model_row("qwen2:7b deadbeef 4.4 GB 3 days ago", &cfg).is_none());

    let parsed = parse_ollama_model_row("llama3:8b 365c0bd3c000 4.7 GB 2 weeks ago", &cfg);
    assert!(parsed.is_some());
    if let Some(item) = parsed {
        assert_eq!(item.id, "ai:ollama:llama3:8b");
        assert_eq!(item.size_bytes, 4_700_000_000);
        assert_eq!(item.action, CleanupActionKind::OllamaModelRemove);
        assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(item.reason.contains("2 weeks ago"));
    }

    let four_cols = parse_ollama_model_row("mistral:7b abcdef123456 4.1 GB", &cfg);
    assert!(four_cols.is_some());
    if let Some(item) = four_cols {
        assert!(item.reason.contains("未知"));
    }
}

/// 构造包含 Hugging Face、通用框架与 AI 编程工具缓存及符号链接的测试主目录。
fn populate_ai_cache_fixture(home: &Path) -> TestResult {
    write_blob(
        &home.join(".cache/huggingface/hub/models--openai--whisper-tiny/model.bin"),
        4_096,
    )?;
    write_blob(
        &home.join(".cache/huggingface/hub/datasets--org--sample/data.parquet"),
        4_096,
    )?;
    write_blob(
        &home.join(".cache/huggingface/hub/models--org--ignored/model.bin"),
        4_096,
    )?;
    write_blob(
        &home.join(".cache/huggingface/hub/models--org--tiny/a.bin"),
        64,
    )?;
    write_blob(
        &home.join(".cache/huggingface/hub/other--folder/a.bin"),
        4_096,
    )?;
    let external_dir = home.join("ExternalWeights");
    write_blob(&external_dir.join("w.bin"), 4_096)?;
    symlink(
        &external_dir,
        home.join(".cache/huggingface/hub/models--evil--symlink"),
    )?;

    write_blob(&home.join(".cache/torch/hub/resnet.pt"), 4_096)?;
    write_blob(
        &home.join("Library/Caches/ms-playwright/chromium/bin"),
        4_096,
    )?;
    symlink(&external_dir, home.join(".cache/whisper"))?;
    write_blob(&home.join(".cache/puppeteer"), 4_096)?;

    write_blob(&home.join(".lmstudio/models/llama.gguf"), 4_096)?;
    write_blob(&home.join("ComfyUI/temp/preview.png"), 4_096)?;
    write_blob(
        &home.join("Library/Application Support/Cursor/Cache/data.bin"),
        4_096,
    )?;
    write_blob(
        &home.join("Library/Application Support/Windsurf/GPUCache/shader.bin"),
        4_096,
    )?;
    write_blob(
        &home.join("Library/Application Support/Claude/Cache/entry.bin"),
        4_096,
    )?;
    write_blob(
        &home.join("Library/Application Support/Antigravity/GPUCache/g.bin"),
        4_096,
    )?;
    write_blob(&home.join("Library/Caches/com.openai.codex/c.bin"), 4_096)?;
    Ok(())
}

/// 验证 Hugging Face、PyTorch/Playwright、LM Studio 与 AI 编程工具缓存扫描、忽略规则及符号链接防御。
#[test]
fn ai_caches_scan_covers_hf_extra_extended_symlinks_and_running_app_protection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    populate_ai_cache_fixture(&home)?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths
        .push("ai:hf:models--org--ignored".to_string());
    cfg.ignored_paths
        .push("ai:ext:antigravity_gpu_cache".to_string());

    let guard = ActiveUsageSnapshot::default().with_running_apps(vec![
        (
            Some("com.todesktop.cursor".to_string()),
            "Cursor".to_string(),
        ),
        (
            Some("com.exafunction.windsurf".to_string()),
            "Windsurf".to_string(),
        ),
        (
            Some("com.anthropic.claudefordesktop".to_string()),
            "Claude".to_string(),
        ),
        (Some("com.openai.codex".to_string()), "Codex".to_string()),
    ]);

    let items = scan_ai_models_and_caches_in_with_guard(&home, &cfg, &guard, 1_024);
    assert!(
        items
            .iter()
            .any(|i| i.id == "ai:hf:models--openai--whisper-tiny")
    );
    assert!(items.iter().any(|i| i.id == "ai:hf:datasets--org--sample"));
    assert!(items.iter().all(|i| i.id != "ai:hf:models--org--ignored"));
    assert!(items.iter().all(|i| i.id != "ai:hf:models--evil--symlink"));
    assert!(items.iter().all(|i| i.id != "ai:whisper"));
    assert!(items.iter().all(|i| i.id != "ai:puppeteer"));
    assert!(
        items
            .iter()
            .any(|i| i.id == "ai:torch" && i.risk == CleanupRiskLevel::ReviewRequired)
    );
    assert!(
        items
            .iter()
            .any(|i| i.id == "ai:playwright_mac" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(items.iter().any(|i| {
        i.id == "ai:ext:cursor_cache"
            && i.risk == CleanupRiskLevel::Protected
            && i.action == CleanupActionKind::AdvisoryOnly
    }));
    assert!(items.iter().any(|i| {
        i.id == "ai:ext:comfyui_temp" && i.risk == CleanupRiskLevel::Safe && i.recommended_selected
    }));

    let no_guard_items = scan_ai_models_and_caches_in(&home, &cfg, 1_024);
    assert!(
        no_guard_items
            .iter()
            .any(|i| { i.id == "ai:ext:cursor_cache" && i.risk == CleanupRiskLevel::Safe })
    );
    assert!(!scan_extended_ai_clutter_in(&home, &cfg, 1_024, 0).is_empty());
    assert!(has_symlink_between(&home, ".cache/whisper"));
    assert!(!has_symlink_between(&home, ".cache/nonexistent/deep"));
    Ok(())
}

/// 验证安全过滤器准确移除用户受保护 AI 配置路径并放行非文件系统资源路径。
#[test]
fn filter_safe_ai_items_blocks_protected_user_data_and_keeps_virtual_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let protected_item = CleanupItem {
        id: "ai:bad".to_string(),
        category: CleanupCategory::AiModelsAndCaches,
        subcategory: "Claude".to_string(),
        title: "Protected".to_string(),
        target_path: home
            .join(".claude/settings.json")
            .to_string_lossy()
            .to_string(),
        resource_id: "bad".to_string(),
        size_bytes: 100,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: "r".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    };
    let mut non_fs_item = protected_item.clone();
    non_fs_item.id = "ai:ollama:llama3".to_string();
    non_fs_item.target_path = "ollama://llama3:latest".to_string();
    non_fs_item.action = CleanupActionKind::OllamaModelRemove;

    let filtered = filter_safe_ai_items(vec![protected_item, non_fs_item.clone()], Some(&home));
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].target_path, "ollama://llama3:latest");
    assert_eq!(filter_safe_ai_items(vec![non_fs_item], None).len(), 1);
    Ok(())
}

/// 验证当 Hugging Face 缓存中间路径包含符号链接时整个目录被安全跳过。
#[test]
fn ai_caches_blocks_symlink_intermediate_dir_for_hf_and_extra() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let outside = home.join("OutsideCache");
    write_blob(
        &outside.join("huggingface/hub/models--evil--x/weights.bin"),
        4_096,
    )?;
    write_blob(&outside.join("torch/model.pt"), 4_096)?;
    symlink(&outside, home.join(".cache"))?;

    let cfg = CleanupConfig::default_macos();
    let items = scan_ai_models_and_caches_in(&home, &cfg, 1);
    assert!(items.iter().all(|i| !i.id.starts_with("ai:hf:")));
    assert!(items.iter().all(|i| i.id != "ai:torch"));
    Ok(())
}
