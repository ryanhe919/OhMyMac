//! 扩展扫描 LM Studio、MLX、ComfyUI 与主流 AI 编程工具的严格可重建缓存，并硬性隔离用户对话与配置数据。

use std::fs;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs};

/// 描述单个扩展 AI 模型目录或 AI 编程工具严格可重建缓存目录的扫描规则。
struct AiExtendedRule {
    id: &'static str,
    subcategory: &'static str,
    title: &'static str,
    rel_path: &'static str,
    safe: bool,
    auto_select: bool,
    reason: &'static str,
    rebuild_hint: &'static str,
}

const AI_MODEL_EXTENSION_RULES: &[AiExtendedRule] = &[
    // LM Studio、MLX 与 ComfyUI 本地模型及临时渲染缓存规则表
    AiExtendedRule {
        id: "lmstudio_models",
        subcategory: "LM Studio",
        title: "LM Studio 本地大模型权重",
        rel_path: ".lmstudio/models",
        safe: false,
        auto_select: false,
        reason: "LM Studio 下载的本地 GGUF / MLX 模型权重目录，体积常达数 GB，请按需审阅后移入废纸篓",
        rebuild_hint: "移入废纸篓可随时还原，或在 LM Studio 中重新下载",
    },
    AiExtendedRule {
        id: "lmstudio_cache_models",
        subcategory: "LM Studio",
        title: "LM Studio 缓存目录模型权重",
        rel_path: ".cache/lm-studio/models",
        safe: false,
        auto_select: false,
        reason: "LM Studio 旧版缓存路径中的本地模型权重文件，请确认不再使用后清理",
        rebuild_hint: "可在 LM Studio 应用中重新下载所需模型",
    },
    AiExtendedRule {
        id: "mlx_dot_cache",
        subcategory: "MLX",
        title: "Apple MLX 本地推理缓存",
        rel_path: ".cache/mlx",
        safe: false,
        auto_select: false,
        reason: "Apple Silicon MLX 推理与量化权重缓存目录，请确认后清理",
        rebuild_hint: "再次运行 mlx-lm 或 MLX 任务时自动重新拉取",
    },
    AiExtendedRule {
        id: "mlx_library_cache",
        subcategory: "MLX",
        title: "Apple MLX 系统缓存目录",
        rel_path: "Library/Caches/mlx",
        safe: false,
        auto_select: false,
        reason: "位于 ~/Library/Caches/mlx 的 Apple MLX 模型与编译缓存",
        rebuild_hint: "下次调用 MLX 推理时自动重建",
    },
    AiExtendedRule {
        id: "comfyui_models",
        subcategory: "ComfyUI",
        title: "ComfyUI 本地生图模型权重",
        rel_path: "ComfyUI/models",
        safe: false,
        auto_select: false,
        reason: "ComfyUI Checkpoints / LoRA / VAE 权重目录，请审阅确认不再使用后移入废纸篓",
        rebuild_hint: "移入废纸篓可还原；重新下载大模型耗时较长请谨慎核对",
    },
    AiExtendedRule {
        id: "comfyui_docs_models",
        subcategory: "ComfyUI",
        title: "ComfyUI 文稿目录模型权重",
        rel_path: "Documents/ComfyUI/models",
        safe: false,
        auto_select: false,
        reason: "位于文稿目录的 ComfyUI 本地模型权重，请审阅确认后清理",
        rebuild_hint: "移入废纸篓可还原",
    },
    AiExtendedRule {
        id: "comfyui_temp",
        subcategory: "ComfyUI",
        title: "ComfyUI 临时预览缓存",
        rel_path: "ComfyUI/temp",
        safe: true,
        auto_select: true,
        reason: "ComfyUI 节点运行生成的临时预览图像缓存，可安全清理",
        rebuild_hint: "重新运行工作流时自动生成，不影响已保存输出与模型",
    },
    AiExtendedRule {
        id: "comfyui_docs_temp",
        subcategory: "ComfyUI",
        title: "ComfyUI 文稿临时预览缓存",
        rel_path: "Documents/ComfyUI/temp",
        safe: true,
        auto_select: true,
        reason: "位于文稿目录的 ComfyUI 临时预览缓存，可安全清理",
        rebuild_hint: "重新运行工作流时自动生成，不影响已保存输出与模型",
    },
];

const AI_CODING_AGENT_CACHE_RULES: &[AiExtendedRule] = &[
    // AI 编程工具与 Agent 仅限严格可重建缓存/GPUCache/Code Cache/日志的白名单规则表
    AiExtendedRule {
        id: "cursor_cache",
        subcategory: "AI 编程缓存",
        title: "Cursor HTTP 与渲染缓存",
        rel_path: "Library/Application Support/Cursor/Cache",
        safe: true,
        auto_select: true,
        reason: "Cursor 编辑器可重建 HTTP/渲染缓存，不含对话历史、扩展配置或密钥",
        rebuild_hint: "重启 Cursor 时自动重建",
    },
    AiExtendedRule {
        id: "cursor_cached_data",
        subcategory: "AI 编程缓存",
        title: "Cursor V8 字节码缓存 (CachedData)",
        rel_path: "Library/Application Support/Cursor/CachedData",
        safe: true,
        auto_select: true,
        reason: "Cursor 多版本升级遗留的 V8 字节码编译缓存，可安全清理",
        rebuild_hint: "启动 Cursor 时自动按当前版本重建",
    },
    AiExtendedRule {
        id: "cursor_code_cache",
        subcategory: "AI 编程缓存",
        title: "Cursor 代码编译缓存 (Code Cache)",
        rel_path: "Library/Application Support/Cursor/Code Cache",
        safe: true,
        auto_select: true,
        reason: "Cursor 界面脚本编译缓存，不含任何项目或对话状态",
        rebuild_hint: "下次启动自动重建",
    },
    AiExtendedRule {
        id: "cursor_gpu_cache",
        subcategory: "AI 编程缓存",
        title: "Cursor GPU 着色器缓存 (GPUCache)",
        rel_path: "Library/Application Support/Cursor/GPUCache",
        safe: true,
        auto_select: true,
        reason: "Chromium GPU 着色器缓存，可安全移入废纸篓",
        rebuild_hint: "下次启动自动重建",
    },
    AiExtendedRule {
        id: "cursor_logs",
        subcategory: "AI 编程缓存",
        title: "Cursor 运行诊断日志",
        rel_path: "Library/Application Support/Cursor/logs",
        safe: true,
        auto_select: true,
        reason: "历史诊断日志文件，不影响工作区与 AI 对话记录",
        rebuild_hint: "运行后按需重新生成日志",
    },
    AiExtendedRule {
        id: "windsurf_cache",
        subcategory: "AI 编程缓存",
        title: "Windsurf HTTP 与渲染缓存",
        rel_path: "Library/Application Support/Windsurf/Cache",
        safe: true,
        auto_select: true,
        reason: "Windsurf 编辑器可重建渲染缓存，绝不触碰配置与会话数据",
        rebuild_hint: "重启 Windsurf 时自动重建",
    },
    AiExtendedRule {
        id: "windsurf_cached_data",
        subcategory: "AI 编程缓存",
        title: "Windsurf 字节码缓存 (CachedData)",
        rel_path: "Library/Application Support/Windsurf/CachedData",
        safe: true,
        auto_select: true,
        reason: "Windsurf 历史版本残留字节码缓存，可安全清理",
        rebuild_hint: "下次启动自动重建",
    },
    AiExtendedRule {
        id: "windsurf_gpu_cache",
        subcategory: "AI 编程缓存",
        title: "Windsurf GPU 着色器缓存 (GPUCache)",
        rel_path: "Library/Application Support/Windsurf/GPUCache",
        safe: true,
        auto_select: true,
        reason: "Windsurf GPU 渲染缓存，可安全重建",
        rebuild_hint: "下次启动自动重建",
    },
    AiExtendedRule {
        id: "claude_desktop_cache",
        subcategory: "AI 编程缓存",
        title: "Claude Desktop 渲染缓存",
        rel_path: "Library/Application Support/Claude/Cache",
        safe: true,
        auto_select: true,
        reason: "Claude Desktop 可重建浏览器缓存，绝不触碰 ~/.claude 配置与对话记录",
        rebuild_hint: "重新打开 Claude Desktop 时自动重建",
    },
    AiExtendedRule {
        id: "claude_desktop_code_cache",
        subcategory: "AI 编程缓存",
        title: "Claude Desktop 代码缓存 (Code Cache)",
        rel_path: "Library/Application Support/Claude/Code Cache",
        safe: true,
        auto_select: true,
        reason: "Claude Desktop 脚本编译缓存，不含账号凭据或会话记录",
        rebuild_hint: "重新打开 Claude Desktop 时自动重建",
    },
    AiExtendedRule {
        id: "claude_desktop_gpu_cache",
        subcategory: "AI 编程缓存",
        title: "Claude Desktop GPU 缓存 (GPUCache)",
        rel_path: "Library/Application Support/Claude/GPUCache",
        safe: true,
        auto_select: true,
        reason: "Claude Desktop GPU 渲染缓存，可安全清理",
        rebuild_hint: "重新打开 Claude Desktop 时自动重建",
    },
    AiExtendedRule {
        id: "claude_desktop_logs",
        subcategory: "AI 编程缓存",
        title: "Claude Desktop 运行日志",
        rel_path: "Library/Application Support/Claude/logs",
        safe: true,
        auto_select: true,
        reason: "Claude Desktop 诊断日志目录，不含本地配置或会话数据",
        rebuild_hint: "应用运行时按需自动生成",
    },
    AiExtendedRule {
        id: "copilot_library_cache",
        subcategory: "AI 编程缓存",
        title: "GitHub Copilot 语言服务缓存",
        rel_path: "Library/Caches/github-copilot",
        safe: true,
        auto_select: true,
        reason: "GitHub Copilot 本地临时缓存目录，不含 ~/.config/github-copilot 登录令牌",
        rebuild_hint: "下次启用 Copilot 补全时自动重建",
    },
    AiExtendedRule {
        id: "codex_library_cache",
        subcategory: "AI 编程缓存",
        title: "Codex 应用可重建缓存",
        rel_path: "Library/Caches/com.openai.codex",
        safe: true,
        auto_select: true,
        reason: "仅清理系统 Caches 目录下的临时缓存，严禁触碰 ~/.codex 历史与配置",
        rebuild_hint: "下次启动时自动重建",
    },
    AiExtendedRule {
        id: "antigravity_gpu_cache",
        subcategory: "AI 编程缓存",
        title: "Antigravity GPU 与渲染缓存",
        rel_path: "Library/Application Support/Antigravity/GPUCache",
        safe: true,
        auto_select: true,
        reason: "仅清理可重建 GPUCache，严禁触碰 ~/.gemini 配置、会话与工作区数据",
        rebuild_hint: "下次启动时自动重建",
    },
    AiExtendedRule {
        id: "antigravity_code_cache",
        subcategory: "AI 编程缓存",
        title: "Antigravity 代码缓存 (Code Cache)",
        rel_path: "Library/Application Support/Antigravity/Code Cache",
        safe: true,
        auto_select: true,
        reason: "仅清理可重建脚本编译缓存，绝不触碰用户会话与配置文件",
        rebuild_hint: "下次启动时自动重建",
    },
];

const PROTECTED_AI_DOTDIRS: &[&str] = &[
    // 严禁触碰的 AI Agent 用户配置、会话历史与凭据隐藏目录列表
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".windsurf",
    ".config/github-copilot",
    ".openai",
    ".anthropic",
];

const PROTECTED_AI_APP_USER_PREFIXES: &[&str] = &[
    // 严禁纳入清理或自定义扫描的 AI 桌面应用用户数据目录前缀
    "library/application support/cursor/user",
    "library/application support/windsurf/user",
    "library/application support/claude/local storage",
    "library/application support/claude/indexeddb",
    "library/application support/claude/session storage",
    "library/application support/antigravity/user",
];

const PROTECTED_AI_EXACT_SEGMENTS: &[&str] = &[
    // 严禁纳入清理候选的用户会话、状态数据库、配置与存储目录精确名称
    "settings.json",
    "config.json",
    "auth.json",
    "credentials",
    ".env",
    "local storage",
    "indexeddb",
    "cookies",
    "globalstorage",
    "workspacestorage",
    "state.vscdb",
];

const PROTECTED_AI_SEGMENT_TOKENS: &[&str] = &[
    // 按词边界切分后严禁命中的用户会话、历史与密钥词元（避免误伤 chatterjee/wechat 等普通词）
    "token",
    "secret",
    "credentials",
    "history",
    "conversation",
    "conversations",
    "session",
    "sessions",
    "chat",
    "chats",
    "transcript",
    "transcripts",
];

const PROTECTED_AI_EXTENSIONS: &[&str] = &[
    // 严禁纳入清理候选的数据库与密钥文件后缀
    "sqlite", "sqlite3", "db", "vscdb", "keychain", "pem", "key", "env",
];

/// 判断目标路径是否触碰受保护的 AI 用户对话记录、配置文件、数据库或 API 密钥（跳过 /Users/<用户名> 段防误伤）。
pub fn is_protected_ai_user_data_path(path: &Path) -> bool {
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    is_protected_ai_user_data_path_in(path, env_home.as_deref())
}

/// 在指定主目录基准下判断目标路径是否触碰受保护的 AI 用户数据目录、会话库或密钥文件。
pub fn is_protected_ai_user_data_path_in(path: &Path, home: Option<&Path>) -> bool {
    let relative_segments = extract_user_relative_segments(path, home);
    if relative_segments.is_empty() {
        return false;
    }

    if matches_protected_sequence(&relative_segments, PROTECTED_AI_DOTDIRS)
        || matches_protected_sequence(&relative_segments, PROTECTED_AI_APP_USER_PREFIXES)
    {
        return true;
    }

    for seg in &relative_segments {
        if is_protected_segment_name(seg) {
            return true;
        }
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && PROTECTED_AI_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return true;
    }

    false
}

/// 判断相对路径分段列表中是否包含任意受保护的连续路径前缀序列。
fn matches_protected_sequence(segments: &[String], sequences: &[&str]) -> bool {
    for pattern in sequences {
        let parts: Vec<&str> = pattern.split('/').collect();
        if parts.is_empty() || parts.len() > segments.len() {
            continue;
        }
        if segments
            .windows(parts.len())
            .any(|window| window.iter().zip(parts.iter()).all(|(a, b)| a == b))
        {
            return true;
        }
    }
    false
}

/// 判断单个路径分段是否命中受保护的配置文件名、.env 变体或敏感词元。
fn is_protected_segment_name(seg: &str) -> bool {
    if seg.starts_with(".env.") || PROTECTED_AI_EXACT_SEGMENTS.contains(&seg) {
        return true;
    }
    seg.split(['_', '-', '.', ' '])
        .any(|token| !token.is_empty() && PROTECTED_AI_SEGMENT_TOKENS.contains(&token))
}

/// 校验从基准目录到目标相对路径之间的所有中间目录与末级路径均非符号链接。
pub(crate) fn has_symlink_between(base: &Path, rel_path: &str) -> bool {
    let mut cursor = base.to_path_buf();
    for comp in Path::new(rel_path).components() {
        cursor.push(comp);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// 在指定主目录下扫描 LM Studio、MLX、ComfyUI 与 AI 编程工具严格可重建缓存。
pub fn scan_extended_ai_clutter_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let guard = MacOsSafetyGuard;
    let mut items = Vec::new();
    for rule in AI_MODEL_EXTENSION_RULES
        .iter()
        .chain(AI_CODING_AGENT_CACHE_RULES.iter())
    {
        if let Some(item) = evaluate_ai_extended_rule(home, rule, config, &guard, min_bytes, now) {
            items.push(item);
        }
    }
    items
}

/// 按单条扩展 AI 规则安全检查目录边界、中间符号链接与硬保护清单并构造清理候选项。
fn evaluate_ai_extended_rule(
    home: &Path,
    rule: &AiExtendedRule,
    config: &CleanupConfig,
    guard: &dyn SafetyGuard,
    min_bytes: u64,
    now: i64,
) -> Option<CleanupItem> {
    if has_symlink_between(home, rule.rel_path) {
        return None;
    }
    let path = home.join(rule.rel_path);
    let path_str = path.to_string_lossy().to_string();
    if config.is_ignored(&path_str) || is_protected_ai_user_data_path_in(&path, Some(home)) {
        return None;
    }

    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }

    let canonical = fs::canonicalize(&path).ok()?;
    let canon_str = canonical.to_string_lossy().to_string();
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

    let mtime = mtime_epoch_secs(&canonical);

    Some(CleanupItem {
        id: format!("ai:ext:{}", rule.id),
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
        recommended_selected: rule.auto_select,
        reason: rule.reason.to_string(),
        rebuild_hint: Some(rule.rebuild_hint.to_string()),
        group_id: Some(format!(
            "ai:group:{}",
            rule.subcategory.to_ascii_lowercase().replace(' ', "_")
        )),
        group_title: Some(format!("{} 本地资源", rule.subcategory)),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("分类：{}", rule.subcategory),
            if rule.safe {
                "严格可重建缓存（已排除用户配置与会话）".to_string()
            } else {
                "本地下载模型权重（需用户手动审阅）".to_string()
            },
        ],
    })
}

/// 过滤 AI 清理候选列表，确保任意文件系统路径均不命中受保护用户对话、配置或密钥规则。
pub fn filter_safe_ai_items(items: Vec<CleanupItem>, home: Option<&Path>) -> Vec<CleanupItem> {
    let env_home = if home.is_none() {
        std::env::var_os("HOME").map(PathBuf::from)
    } else {
        None
    };
    let effective_home = home.or(env_home.as_deref());
    items
        .into_iter()
        .filter(|item| {
            if !item.target_path.starts_with('/') {
                return true;
            }
            let target = Path::new(&item.target_path);
            !is_protected_ai_user_data_path_in(target, effective_home)
        })
        .collect()
}

/// 提取剔除主目录或 /Users/<用户名> 前缀后的小写相对路径分段列表。
fn extract_user_relative_segments(path: &Path, home: Option<&Path>) -> Vec<String> {
    if let Some(home_dir) = home {
        if let Ok(rel) = path.strip_prefix(home_dir) {
            return normal_segments_lower(rel);
        }
        if let Ok(canon_home) = fs::canonicalize(home_dir)
            && let Ok(rel) = path.strip_prefix(&canon_home)
        {
            return normal_segments_lower(rel);
        }
    }

    let all = normal_segments_lower(path);
    if all.len() >= 2 && (all[0] == "users" || all[0] == "home") {
        return all[2..].to_vec();
    }
    all
}

/// 提取路径中全部普通目录与文件分段并规整为小写字符串。
fn normal_segments_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => Some(seg.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}
