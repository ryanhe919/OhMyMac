use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    calculate_path_size_bytes, days_since, is_macos_package_bundle, mtime_epoch_secs,
    now_epoch_secs,
};
use rayon::prelude::*;

use crate::active_guard::ActiveUsageSnapshot;

#[derive(Debug, Clone, Copy)]
struct ArtifactRule {
    language: &'static str,
    dir_name: &'static str,
    /// Prefix match support (e.g. `cmake-build-`)
    is_prefix: bool,
    /// Manifest files at the same project root proving this artifact belongs to a real rebuildable project.
    required_manifests: &'static [&'static str],
    /// Optional extension match for manifests (e.g. `.csproj`, `.tf`).
    required_manifest_exts: &'static [&'static str],
    safe_by_default: bool,
    rebuild_hint: &'static str,
}

const ARTIFACT_RULES: &[ArtifactRule] = &[
    // Python
    ArtifactRule {
        language: "Python",
        dir_name: ".venv",
        is_prefix: false,
        required_manifests: &[
            "pyproject.toml",
            "requirements.txt",
            "requirements-dev.txt",
            "setup.py",
            "setup.cfg",
            "Pipfile",
            "poetry.lock",
            "uv.lock",
            "environment.yml",
        ],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "可用 `uv sync` / `python -m venv .venv && pip install -r requirements.txt` 重建虚拟环境",
    },
    ArtifactRule {
        language: "Python",
        dir_name: "venv",
        is_prefix: false,
        required_manifests: &[
            "pyproject.toml",
            "requirements.txt",
            "setup.py",
            "Pipfile",
            "poetry.lock",
            "uv.lock",
            "environment.yml",
        ],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "可用 `python -m venv venv && pip install -r requirements.txt` 重建虚拟环境",
    },
    ArtifactRule {
        language: "Python",
        dir_name: ".tox",
        is_prefix: false,
        required_manifests: &["tox.ini", "pyproject.toml", "setup.cfg"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "下次运行 `tox` 会自动重建测试环境",
    },
    ArtifactRule {
        language: "Python",
        dir_name: ".nox",
        is_prefix: false,
        required_manifests: &["noxfile.py", "pyproject.toml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "下次运行 `nox` 会自动重建测试环境",
    },
    ArtifactRule {
        language: "Python",
        dir_name: "__pycache__",
        is_prefix: false,
        required_manifests: &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
        required_manifest_exts: &["py"],
        safe_by_default: true,
        rebuild_hint: "Python 字节码缓存，运行时自动重新生成",
    },
    ArtifactRule {
        language: "Python",
        dir_name: ".mypy_cache",
        is_prefix: false,
        required_manifests: &[
            "pyproject.toml",
            "mypy.ini",
            "setup.cfg",
            "requirements.txt",
        ],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "mypy 类型检查缓存，运行 `mypy` 时自动重建",
    },
    ArtifactRule {
        language: "Python",
        dir_name: ".pytest_cache",
        is_prefix: false,
        required_manifests: &["pyproject.toml", "pytest.ini", "requirements.txt"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "pytest 运行缓存，重新测试时自动生成",
    },
    ArtifactRule {
        language: "Python",
        dir_name: ".ruff_cache",
        is_prefix: false,
        required_manifests: &["pyproject.toml", "ruff.toml", ".ruff.toml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Ruff 代码检查缓存，运行 `ruff` 时自动重建",
    },
    // JavaScript / TypeScript
    ArtifactRule {
        language: "Node.js",
        dir_name: "node_modules",
        is_prefix: false,
        required_manifests: &["package.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "可通过 `npm ci` / `pnpm install` / `yarn` / `bun install` 一键恢复依赖",
    },
    ArtifactRule {
        language: "Next.js",
        dir_name: ".next",
        is_prefix: false,
        required_manifests: &["package.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Next.js 构建与开发缓存，运行 `next build` / `next dev` 自动重建",
    },
    ArtifactRule {
        language: "Nuxt",
        dir_name: ".nuxt",
        is_prefix: false,
        required_manifests: &["package.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Nuxt 生成目录，运行 `nuxt prepare` / `nuxt dev` 自动重建",
    },
    ArtifactRule {
        language: "SvelteKit",
        dir_name: ".svelte-kit",
        is_prefix: false,
        required_manifests: &["package.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "SvelteKit 构建缓存，开发或构建时自动生成",
    },
    ArtifactRule {
        language: "Turborepo",
        dir_name: ".turbo",
        is_prefix: false,
        required_manifests: &["package.json", "turbo.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Turborepo 本地构建缓存，重新运行任务自动生成",
    },
    ArtifactRule {
        language: "JS/TS",
        dir_name: ".parcel-cache",
        is_prefix: false,
        required_manifests: &["package.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Parcel 打包缓存，重新构建自动生成",
    },
    ArtifactRule {
        language: "Angular",
        dir_name: ".angular",
        is_prefix: false,
        required_manifests: &["angular.json", "package.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Angular CLI 持久化构建缓存，构建时自动重建",
    },
    ArtifactRule {
        language: "JS/TS",
        dir_name: "dist",
        is_prefix: false,
        required_manifests: &["package.json"],
        required_manifest_exts: &[],
        safe_by_default: false,
        rebuild_hint: "前端构建产物目录，请确认未存放手动拷贝资产后可用 `npm run build` 重建",
    },
    // Rust
    ArtifactRule {
        language: "Rust",
        dir_name: "target",
        is_prefix: false,
        required_manifests: &["Cargo.toml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Cargo 编译产物，可用 `cargo build` 按需重建",
    },
    // Swift / Apple
    ArtifactRule {
        language: "SwiftPM",
        dir_name: ".build",
        is_prefix: false,
        required_manifests: &["Package.swift"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Swift Package Manager 编译缓存，可用 `swift build` 重建",
    },
    ArtifactRule {
        language: "CocoaPods",
        dir_name: "Pods",
        is_prefix: false,
        required_manifests: &["Podfile"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "CocoaPods 依赖目录，可用 `pod install` 一键恢复",
    },
    ArtifactRule {
        language: "Carthage",
        dir_name: "Carthage",
        is_prefix: false,
        required_manifests: &["Cartfile"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Carthage 依赖缓存，可用 `carthage bootstrap` 恢复",
    },
    // Java / Kotlin / Scala
    ArtifactRule {
        language: "Maven",
        dir_name: "target",
        is_prefix: false,
        required_manifests: &["pom.xml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Maven 编译产物，可用 `mvn compile` 重建",
    },
    ArtifactRule {
        language: "Gradle",
        dir_name: ".gradle",
        is_prefix: false,
        required_manifests: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Gradle 项目级缓存，下次构建自动重建",
    },
    ArtifactRule {
        language: "Gradle",
        dir_name: "build",
        is_prefix: false,
        required_manifests: &["build.gradle", "build.gradle.kts"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Gradle 构建输出，可用 `./gradlew build` 重建",
    },
    ArtifactRule {
        language: "Scala/sbt",
        dir_name: "target",
        is_prefix: false,
        required_manifests: &["build.sbt"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "sbt 编译产物，运行 `sbt compile` 自动重建",
    },
    // Flutter / Dart
    ArtifactRule {
        language: "Flutter/Dart",
        dir_name: ".dart_tool",
        is_prefix: false,
        required_manifests: &["pubspec.yaml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Dart/Flutter 工具缓存，运行 `flutter pub get` 自动恢复",
    },
    ArtifactRule {
        language: "Flutter/Dart",
        dir_name: "build",
        is_prefix: false,
        required_manifests: &["pubspec.yaml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Flutter 构建产物，可用 `flutter build` 重建",
    },
    // C/C++/CMake/Zig
    ArtifactRule {
        language: "CMake",
        dir_name: "cmake-build-",
        is_prefix: true,
        required_manifests: &["CMakeLists.txt"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "CLion/CMake 构建目录，重新配置 CMake 即可重建",
    },
    ArtifactRule {
        language: "CMake",
        dir_name: "build",
        is_prefix: false,
        required_manifests: &["CMakeLists.txt"],
        required_manifest_exts: &[],
        safe_by_default: false,
        rebuild_hint: "CMake 构建目录，请确认未存放手写脚本后可用 `cmake -B build` 重建",
    },
    ArtifactRule {
        language: "Zig",
        dir_name: ".zig-cache",
        is_prefix: false,
        required_manifests: &["build.zig"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Zig 编译缓存，运行 `zig build` 自动重建",
    },
    ArtifactRule {
        language: "Zig",
        dir_name: "zig-out",
        is_prefix: false,
        required_manifests: &["build.zig"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Zig 构建产物，运行 `zig build` 自动重建",
    },
    // Go / PHP / Ruby / .NET / Elixir / Terraform
    ArtifactRule {
        language: "Go",
        dir_name: "vendor",
        is_prefix: false,
        required_manifests: &["go.mod"],
        required_manifest_exts: &[],
        safe_by_default: false,
        rebuild_hint: "Go vendor 依赖（部分仓库提交进 Git），请确认后可用 `go mod vendor` 重建",
    },
    ArtifactRule {
        language: "PHP Composer",
        dir_name: "vendor",
        is_prefix: false,
        required_manifests: &["composer.json"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Composer 依赖目录，可用 `composer install` 一键恢复",
    },
    ArtifactRule {
        language: "Elixir",
        dir_name: "_build",
        is_prefix: false,
        required_manifests: &["mix.exs"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Mix 编译输出，可用 `mix compile` 重建",
    },
    ArtifactRule {
        language: "Elixir",
        dir_name: "deps",
        is_prefix: false,
        required_manifests: &["mix.exs"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Mix 依赖目录，可用 `mix deps.get` 恢复",
    },
    ArtifactRule {
        language: ".NET",
        dir_name: "obj",
        is_prefix: false,
        required_manifests: &[],
        required_manifest_exts: &["csproj", "fsproj", "sln"],
        safe_by_default: true,
        rebuild_hint: ".NET 中间编译产物，运行 `dotnet build` 自动重建",
    },
    ArtifactRule {
        language: ".NET",
        dir_name: "bin",
        is_prefix: false,
        required_manifests: &[],
        required_manifest_exts: &["csproj", "fsproj"],
        safe_by_default: true,
        rebuild_hint: ".NET 编译输出目录，运行 `dotnet build` 自动重建",
    },
    ArtifactRule {
        language: "Terraform",
        dir_name: ".terraform",
        is_prefix: false,
        required_manifests: &[],
        required_manifest_exts: &["tf"],
        safe_by_default: true,
        rebuild_hint: "Terraform Provider 缓存，可用 `terraform init` 重新下载",
    },
    ArtifactRule {
        language: "Direnv",
        dir_name: ".direnv",
        is_prefix: false,
        required_manifests: &[".envrc"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "direnv 局部环境缓存，重新进入目录执行 `direnv allow` 自动重建",
    },
];

const MAX_SEARCH_DEPTH: usize = 5;
const DEFAULT_MIN_ARTIFACT_BYTES: u64 = 1_048_576; // 1 MB in production

struct CandidateArtifact {
    project_root: PathBuf,
    artifact_path: PathBuf,
    rule: ArtifactRule,
}

pub fn scan_stale_projects(
    roots: &[PathBuf],
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> Vec<CleanupItem> {
    scan_stale_projects_with_threshold(
        roots,
        config,
        active_guard,
        DEFAULT_MIN_ARTIFACT_BYTES,
        now_epoch_secs(),
    )
}

pub fn scan_stale_projects_with_threshold(
    roots: &[PathBuf],
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_artifact_bytes: u64,
    now_secs: i64,
) -> Vec<CleanupItem> {
    let mut candidates = Vec::new();
    let mut visited_dirs = HashSet::new();

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        discover_candidates(root, 0, config, &mut visited_dirs, &mut candidates);
    }

    // Deduplicate candidate artifact paths
    let mut seen_artifacts = HashSet::new();
    candidates.retain(|c| seen_artifacts.insert(c.artifact_path.clone()));

    // Evaluate project activity, size, and active service protection in parallel
    let mut items: Vec<CleanupItem> = candidates
        .into_par_iter()
        .filter_map(|cand| {
            evaluate_candidate(cand, config, active_guard, min_artifact_bytes, now_secs)
        })
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

fn discover_candidates(
    dir: &Path,
    depth: usize,
    config: &CleanupConfig,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<CandidateArtifact>,
) {
    if depth > MAX_SEARCH_DEPTH {
        return;
    }
    let dir_str = dir.to_string_lossy();
    if config.is_ignored(&dir_str) {
        return;
    }
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(canon) {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    let mut file_names: Vec<String> = Vec::new();
    let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if meta.is_file() {
            file_names.push(name.to_string());
        } else if meta.is_dir() {
            if name == ".git" || name == ".Trash" || is_macos_package_bundle(&path) {
                continue;
            }
            child_dirs.push((name.to_string(), path));
        }
    }

    let mut matched_artifact_paths: HashSet<PathBuf> = HashSet::new();
    for (child_name, child_path) in &child_dirs {
        if config.is_ignored(&child_path.to_string_lossy()) {
            continue;
        }
        if let Some(rule) = match_artifact_rule(child_name, &file_names) {
            // Extra check for Python `venv`: make sure it actually contains pyvenv.cfg or bin/python
            if rule.language == "Python"
                && matches!(rule.dir_name, ".venv" | "venv")
                && !child_path.join("pyvenv.cfg").exists()
                && !child_path.join("bin/python").exists()
                && !child_path.join("bin/python3").exists()
            {
                continue;
            }
            matched_artifact_paths.insert(child_path.clone());
            out.push(CandidateArtifact {
                project_root: dir.to_path_buf(),
                artifact_path: child_path.clone(),
                rule,
            });
        }
    }

    // Recurse into non-artifact child directories (supporting nested workspaces & monorepos)
    for (child_name, child_path) in child_dirs {
        if matched_artifact_paths.contains(&child_path) {
            continue;
        }
        // Skip heavy known dependency/hidden folders even if manifest wasn't matched at this exact level
        if matches!(
            child_name.as_str(),
            "node_modules"
                | ".venv"
                | "venv"
                | "target"
                | ".build"
                | "Pods"
                | ".git"
                | "__pycache__"
                | ".next"
                | ".nuxt"
                | ".gradle"
                | ".dart_tool"
                | ".terraform"
        ) {
            continue;
        }
        // Avoid descending into hidden dotfiles folders other than known workspace dirs
        if child_name.starts_with('.') {
            continue;
        }
        discover_candidates(&child_path, depth + 1, config, visited, out);
    }
}

fn match_artifact_rule(dir_name: &str, sibling_files: &[String]) -> Option<ArtifactRule> {
    for rule in ARTIFACT_RULES {
        let name_matches = if rule.is_prefix {
            dir_name.starts_with(rule.dir_name)
        } else {
            dir_name == rule.dir_name
        };
        if !name_matches {
            continue;
        }

        let manifest_matches = rule
            .required_manifests
            .iter()
            .any(|req| sibling_files.iter().any(|f| f == req))
            || rule.required_manifest_exts.iter().any(|ext| {
                sibling_files.iter().any(|f| {
                    Path::new(f)
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
                })
            });

        if manifest_matches {
            return Some(*rule);
        }
    }
    None
}

fn evaluate_candidate(
    cand: CandidateArtifact,
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_artifact_bytes: u64,
    now_secs: i64,
) -> Option<CleanupItem> {
    let latest_activity = compute_project_latest_activity(&cand.project_root)?;
    let inactive_days = days_since(latest_activity, now_secs);
    if inactive_days < config.stale_project_days {
        return None;
    }

    let size_bytes = calculate_path_size_bytes(&cand.artifact_path);
    if size_bytes < min_artifact_bytes {
        return None;
    }

    let project_name = cand
        .project_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Project")
        .to_string();
    let artifact_name = cand
        .artifact_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cand.rule.dir_name)
        .to_string();
    let artifact_path_str = cand.artifact_path.to_string_lossy().to_string();
    let project_root_str = cand.project_root.to_string_lossy().to_string();

    let protection = active_guard.check_protection(Some(&cand.project_root), &cand.artifact_path);
    let (risk, action, recommended_selected, reason) = if let Some(ref prot) = protection {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            false,
            format!(
                "项目已 {inactive_days} 天未修改，但检测到正在运行或已配置为本地服务，已自动保护：{prot}"
            ),
        )
    } else if cand.rule.safe_by_default {
        (
            CleanupRiskLevel::Safe,
            CleanupActionKind::MoveToTrash,
            true,
            format!(
                "项目「{project_name}」已 {inactive_days} 天未修改源码（阈值 {} 天），且无运行进程/常驻服务占用",
                config.stale_project_days
            ),
        )
    } else {
        (
            CleanupRiskLevel::ReviewRequired,
            CleanupActionKind::MoveToTrash,
            false,
            format!(
                "项目「{project_name}」已 {inactive_days} 天未修改，请确认 {artifact_name} 目录内无手工文件后再清理"
            ),
        )
    };

    let mut notes = vec![
        format!("语言/工具：{}", cand.rule.language),
        format!("项目目录：{project_root_str}"),
        format!("源码已休眠：{inactive_days} 天"),
    ];
    if protection.is_none() {
        notes.push("活跃检测：无运行进程、Launchd 服务或容器挂载".to_string());
    }

    Some(CleanupItem {
        id: format!("stale:{artifact_path_str}"),
        category: CleanupCategory::StaleProjectArtifacts,
        subcategory: format!("{} ({artifact_name})", cand.rule.language),
        title: format!("{project_name} / {artifact_name}"),
        target_path: artifact_path_str.clone(),
        resource_id: artifact_path_str,
        size_bytes,
        last_modified_epoch_secs: Some(latest_activity),
        inactive_days: Some(inactive_days),
        risk,
        action,
        recommended_selected,
        reason,
        rebuild_hint: Some(cand.rule.rebuild_hint.to_string()),
        group_id: Some(format!("project:{project_root_str}")),
        group_title: Some(format!(
            "休眠项目 · {project_name}（{inactive_days} 天未开发）"
        )),
        is_group_primary: false,
        project_root: Some(project_root_str),
        protection_reason: protection,
        metadata_notes: notes,
    })
}

/// Computes the latest modification timestamp of a project's source/manifest/git metadata,
/// excluding build/dependency artifact directories so dependency caches do not mask inactivity.
fn compute_project_latest_activity(project_root: &Path) -> Option<i64> {
    let mut latest: Option<i64> = None;

    // 1. Always inspect git activity signals if `.git` exists
    for rel in [
        ".git/HEAD",
        ".git/index",
        ".git/logs/HEAD",
        ".git/FETCH_HEAD",
    ] {
        if let Some(ts) = mtime_epoch_secs(&project_root.join(rel)) {
            latest = Some(latest.map_or(ts, |cur| cur.max(ts)));
        }
    }

    // 2. Traverse project source files up to a generous cap, skipping artifact dirs and `.git`
    let mut stack = vec![(project_root.to_path_buf(), 0usize)];
    let mut inspected_files = 0usize;
    const MAX_INSPECTED_FILES: usize = 3000;
    const MAX_SOURCE_DEPTH: usize = 6;

    while let Some((dir, depth)) = stack.pop() {
        if inspected_files >= MAX_INSPECTED_FILES || depth > MAX_SOURCE_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if meta.is_dir() {
                if name == ".git"
                    || is_excluded_artifact_dir_name(name)
                    || is_macos_package_bundle(&path)
                {
                    continue;
                }
                stack.push((path, depth + 1));
            } else if meta.is_file() {
                inspected_files += 1;
                if let Some(ts) = mtime_epoch_secs(&path) {
                    latest = Some(latest.map_or(ts, |cur| cur.max(ts)));
                }
                if inspected_files >= MAX_INSPECTED_FILES {
                    break;
                }
            }
        }
    }

    latest.or_else(|| mtime_epoch_secs(project_root))
}

fn is_excluded_artifact_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".venv"
            | "venv"
            | ".tox"
            | ".nox"
            | "__pycache__"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".ruff_cache"
            | "node_modules"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".turbo"
            | ".parcel-cache"
            | ".angular"
            | "dist"
            | "build"
            | "target"
            | ".build"
            | "Pods"
            | "Carthage"
            | ".gradle"
            | ".dart_tool"
            | ".zig-cache"
            | "zig-out"
            | "vendor"
            | "_build"
            | "deps"
            | "obj"
            | "bin"
            | ".terraform"
            | ".direnv"
    ) || name.starts_with("cmake-build-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, SystemTime};

    fn touch_with_age_days(path: &Path, age_days: u64) {
        let target = SystemTime::now() - Duration::from_secs(age_days * 86_400);
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(target).unwrap();
    }

    #[test]
    fn detects_stale_python_and_node_artifacts_and_protects_live_service() {
        let tmp = tempfile::tempdir().unwrap();
        let now = now_epoch_secs();

        // 1. Stale Python project (60 days old, NOT running)
        let py_proj = tmp.path().join("old-ml-script");
        fs::create_dir_all(py_proj.join(".venv/bin")).unwrap();
        fs::write(py_proj.join("pyproject.toml"), "[project]\nname='old'\n").unwrap();
        fs::write(py_proj.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        let mut wheel = fs::File::create(py_proj.join(".venv/lib_blob.bin")).unwrap();
        wheel.write_all(&vec![1u8; 4096]).unwrap();
        touch_with_age_days(&py_proj.join("pyproject.toml"), 60);

        // 2. Active Node project (2 days old -> should NOT be flagged)
        let active_js = tmp.path().join("active-webapp");
        fs::create_dir_all(active_js.join("node_modules/pkg")).unwrap();
        fs::write(active_js.join("package.json"), "{}").unwrap();
        fs::write(
            active_js.join("node_modules/pkg/index.js"),
            "console.log(1)",
        )
        .unwrap();

        // 3. Stale locally deployed Python service (90 days old, BUT running process uses .venv)
        let live_svc = tmp.path().join("local-bot-service");
        fs::create_dir_all(live_svc.join(".venv/bin")).unwrap();
        fs::write(live_svc.join("requirements.txt"), "fastapi\n").unwrap();
        fs::write(live_svc.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        fs::write(live_svc.join(".venv/bin/python3"), "bin").unwrap();
        touch_with_age_days(&live_svc.join("requirements.txt"), 90);

        let guard = ActiveUsageSnapshot::from_references(vec![(
            live_svc.join(".venv/bin/python3"),
            "运行中进程 python3 (PID 9999)".into(),
        )]);

        let mut cfg = CleanupConfig::default_macos();
        cfg.stale_project_days = 30;

        let items =
            scan_stale_projects_with_threshold(&[tmp.path().to_path_buf()], &cfg, &guard, 0, now);

        // old-ml-script/.venv should be Safe & recommended
        let py_item = items
            .iter()
            .find(|i| i.title.contains("old-ml-script"))
            .expect("stale python detected");
        assert_eq!(py_item.risk, CleanupRiskLevel::Safe);
        assert_eq!(py_item.action, CleanupActionKind::MoveToTrash);
        assert!(py_item.recommended_selected);
        assert!(py_item.inactive_days.unwrap() >= 59);

        // active-webapp should NOT appear
        assert!(!items.iter().any(|i| i.title.contains("active-webapp")));

        // local-bot-service/.venv MUST be Protected & AdvisoryOnly & NOT selected
        let svc_item = items
            .iter()
            .find(|i| i.title.contains("local-bot-service"))
            .expect("protected service surfaced");
        assert_eq!(svc_item.risk, CleanupRiskLevel::Protected);
        assert_eq!(svc_item.action, CleanupActionKind::AdvisoryOnly);
        assert!(!svc_item.recommended_selected);
        assert!(svc_item.protection_reason.is_some());
    }
}
