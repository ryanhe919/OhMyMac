//! 开发者工具链与包管理器全局缓存目录扫描。

use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;

const MIN_CACHE_BYTES: u64 = 5 * 1_048_576; // 开发者缓存纳入扫描的最小体积阈值

/// 描述单个开发者工具缓存目录的扫描与风险规则。
struct DevCacheRule {
    id: &'static str,
    ecosystem: &'static str,
    title: &'static str,
    rel_path: &'static str,
    safe: bool,
    reason: &'static str,
    rebuild_hint: &'static str,
}

const DEV_CACHE_RULES: &[DevCacheRule] = &[
    // 常见开发者包管理与构建工具全局缓存规则表
    DevCacheRule {
        id: "homebrew_cache",
        ecosystem: "Homebrew",
        title: "Homebrew 下载缓存",
        rel_path: "Library/Caches/Homebrew",
        safe: true,
        reason: "Homebrew 安装/更新软件包后留下的压缩包缓存，不影响已安装软件",
        rebuild_hint: "下次执行 `brew install` 或 `brew upgrade` 时按需重新下载",
    },
    DevCacheRule {
        id: "pip_cache_mac",
        ecosystem: "Python (pip)",
        title: "pip 下载缓存 (Library)",
        rel_path: "Library/Caches/pip",
        safe: true,
        reason: "Python pip 安装包缓存，清理不影响任何现有虚拟环境",
        rebuild_hint: "下次执行 `pip install` 时按需重新下载",
    },
    DevCacheRule {
        id: "pip_cache_xdg",
        ecosystem: "Python (pip)",
        title: "pip 下载缓存 (~/.cache)",
        rel_path: ".cache/pip",
        safe: true,
        reason: "Python pip XDG 缓存目录，可安全清理",
        rebuild_hint: "下次执行 `pip install` 时按需重新下载",
    },
    DevCacheRule {
        id: "uv_cache",
        ecosystem: "Python (uv)",
        title: "uv 包与 Wheel 缓存",
        rel_path: ".cache/uv",
        safe: true,
        reason: "Astral uv 全局包缓存，随项目增多容易累积数 GB 至数十 GB",
        rebuild_hint: "下次运行 `uv sync` / `uv pip install` 自动重新拉取",
    },
    DevCacheRule {
        id: "poetry_cache",
        ecosystem: "Python (Poetry)",
        title: "Poetry 包缓存",
        rel_path: "Library/Caches/pypoetry/cache",
        safe: true,
        reason: "Poetry 仓库元数据与依赖包缓存",
        rebuild_hint: "下次运行 `poetry install` 自动重建",
    },
    DevCacheRule {
        id: "poetry_artifacts",
        ecosystem: "Python (Poetry)",
        title: "Poetry 构建产物缓存",
        rel_path: "Library/Caches/pypoetry/artifacts",
        safe: true,
        reason: "Poetry 下载的 wheel 与源码包缓存",
        rebuild_hint: "下次运行 `poetry install` 自动重新下载",
    },
    DevCacheRule {
        id: "conda_pkgs_home",
        ecosystem: "Conda",
        title: "Conda 软件包缓存 (~/.conda/pkgs)",
        rel_path: ".conda/pkgs",
        safe: false,
        reason: "Conda 下载与解压的包缓存（部分环境可能硬链接到此目录，建议确认后再清理）",
        rebuild_hint: "也可使用 `conda clean --all` 精细回收未引用包",
    },
    DevCacheRule {
        id: "miniconda_pkgs",
        ecosystem: "Miniconda",
        title: "Miniconda 软件包缓存",
        rel_path: "miniconda3/pkgs",
        safe: false,
        reason: "Miniconda 包缓存，可能包含历史压缩包与未引用包，请确认后清理",
        rebuild_hint: "也可使用 `conda clean --all` 清理",
    },
    DevCacheRule {
        id: "anaconda_pkgs",
        ecosystem: "Anaconda",
        title: "Anaconda 软件包缓存",
        rel_path: "anaconda3/pkgs",
        safe: false,
        reason: "Anaconda 包缓存目录，请确认后清理",
        rebuild_hint: "也可使用 `conda clean --all` 清理",
    },
    DevCacheRule {
        id: "miniforge_pkgs",
        ecosystem: "Miniforge",
        title: "Miniforge 软件包缓存",
        rel_path: "miniforge3/pkgs",
        safe: false,
        reason: "Miniforge 包缓存目录，请确认后清理",
        rebuild_hint: "也可使用 `conda clean --all` 清理",
    },
    DevCacheRule {
        id: "npm_cacache",
        ecosystem: "Node.js (npm)",
        title: "npm 全局下载缓存",
        rel_path: ".npm/_cacache",
        safe: true,
        reason: "npm 下载过的包压缩缓存，清理不影响现有项目 node_modules",
        rebuild_hint: "下次 `npm install` 按需重新下载",
    },
    DevCacheRule {
        id: "yarn_cache",
        ecosystem: "Node.js (Yarn)",
        title: "Yarn 全局缓存",
        rel_path: "Library/Caches/Yarn",
        safe: true,
        reason: "Yarn 包管理器全局下载缓存",
        rebuild_hint: "下次 `yarn install` 按需重新下载",
    },
    DevCacheRule {
        id: "pnpm_cache",
        ecosystem: "Node.js (pnpm)",
        title: "pnpm 元数据缓存",
        rel_path: "Library/Caches/pnpm",
        safe: true,
        reason: "pnpm 元数据与临时下载缓存，不影响硬链接 store",
        rebuild_hint: "下次 `pnpm install` 自动重建",
    },
    DevCacheRule {
        id: "bun_cache",
        ecosystem: "Bun",
        title: "Bun 全局包缓存",
        rel_path: ".bun/install/cache",
        safe: true,
        reason: "Bun 包安装缓存目录",
        rebuild_hint: "下次 `bun install` 按需重新拉取",
    },
    DevCacheRule {
        id: "cargo_registry_cache",
        ecosystem: "Rust (Cargo)",
        title: "Cargo Crate 归档缓存",
        rel_path: ".cargo/registry/cache",
        safe: true,
        reason: "Cargo 下载的 `.crate` 压缩归档缓存，清理不影响已编译二进制",
        rebuild_hint: "下次 `cargo build` 按需重新拉取",
    },
    DevCacheRule {
        id: "cargo_registry_src",
        ecosystem: "Rust (Cargo)",
        title: "Cargo 解压源码缓存",
        rel_path: ".cargo/registry/src",
        safe: true,
        reason: "Cargo 解压的第三方依赖源码，常年开发易占数 GB",
        rebuild_hint: "下次 `cargo build` 自动从 registry 恢复",
    },
    DevCacheRule {
        id: "cargo_git_checkouts",
        ecosystem: "Rust (Cargo)",
        title: "Cargo Git 依赖检出缓存",
        rel_path: ".cargo/git/checkouts",
        safe: true,
        reason: "Cargo Git 仓库依赖检出目录，可安全重建",
        rebuild_hint: "下次构建时自动重新检出",
    },
    DevCacheRule {
        id: "go_mod_cache",
        ecosystem: "Go",
        title: "Go Module 下载缓存",
        rel_path: "go/pkg/mod/cache",
        safe: true,
        reason: "Go 模块下载压缩缓存目录",
        rebuild_hint: "下次 `go mod download` / `go build` 自动拉取",
    },
    DevCacheRule {
        id: "gradle_caches",
        ecosystem: "Java/Kotlin (Gradle)",
        title: "Gradle 全局构建与依赖缓存",
        rel_path: ".gradle/caches",
        safe: true,
        reason: "Gradle 多版本依赖与构建缓存，长期使用常达 5–20 GB",
        rebuild_hint: "下次执行 `./gradlew` 时自动重新下载所需依赖",
    },
    DevCacheRule {
        id: "maven_repo",
        ecosystem: "Java (Maven)",
        title: "Maven 本地仓库 (~/.m2/repository)",
        rel_path: ".m2/repository",
        safe: false,
        reason: "Maven 本地依赖仓库，可能包含私有库或大型历史依赖，默认需人工复核",
        rebuild_hint: "清理后下次 `mvn` 构建会重新拉取公共依赖",
    },
    DevCacheRule {
        id: "swiftpm_cache",
        ecosystem: "SwiftPM",
        title: "Swift Package Manager 缓存",
        rel_path: "Library/Caches/org.swift.swiftpm",
        safe: true,
        reason: "SwiftPM 仓库镜像与依赖缓存",
        rebuild_hint: "下次 `swift build` / Xcode 解析包依赖时自动重建",
    },
];

/// 扫描当前用户主目录下的常见开发者工具缓存。
pub fn scan_dev_tool_caches(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_dev_tool_caches_in(&home, config, MIN_CACHE_BYTES)
}

/// 在指定主目录与最小体积阈值下扫描开发者工具缓存。
pub fn scan_dev_tool_caches_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();

    let mut items: Vec<CleanupItem> = DEV_CACHE_RULES
        .par_iter()
        .filter_map(|rule| build_dev_cache_item(home, rule, config, min_bytes, now))
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

/// 根据单条开发者缓存规则评估目录并构造清理项。
fn build_dev_cache_item(
    home: &Path,
    rule: &DevCacheRule,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Option<CleanupItem> {
    let path = home.join(rule.rel_path);
    if !path.is_dir() {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if config.is_ignored(&path_str) {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(&path);
    if size_bytes < min_bytes {
        return None;
    }
    let mtime = mtime_epoch_secs(&path);
    let inactive = mtime.map(|ts| days_since(ts, now));

    Some(CleanupItem {
        id: format!("devcache:{}", rule.id),
        category: CleanupCategory::DevToolCaches,
        subcategory: rule.ecosystem.to_string(),
        title: rule.title.to_string(),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: inactive,
        risk: if rule.safe {
            CleanupRiskLevel::Safe
        } else {
            CleanupRiskLevel::ReviewRequired
        },
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: rule.safe,
        reason: rule.reason.to_string(),
        rebuild_hint: Some(rule.rebuild_hint.to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("工具链：{}", rule.ecosystem),
            "类型：全局包管理下载缓存".to_string(),
        ],
    })
}
