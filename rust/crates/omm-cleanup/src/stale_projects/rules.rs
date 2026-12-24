//! 多语言休眠项目构建产物匹配规则与目录过滤表。

use std::path::Path;

/// 描述单类编程语言或构建工具的可重建项目产物识别规则。
#[derive(Debug, Clone, Copy)]
pub(super) struct ArtifactRule {
    pub(super) language: &'static str,
    pub(super) dir_name: &'static str,
    pub(super) is_prefix: bool,
    pub(super) required_manifests: &'static [&'static str],
    pub(super) required_manifest_exts: &'static [&'static str],
    pub(super) safe_by_default: bool,
    pub(super) rebuild_hint: &'static str,
}

const ARTIFACT_RULES: &[ArtifactRule] = &[
    // 各类开发语言与工具链的可重建依赖和构建产物规则表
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
    ArtifactRule {
        language: "Rust",
        dir_name: "target",
        is_prefix: false,
        required_manifests: &["Cargo.toml"],
        required_manifest_exts: &[],
        safe_by_default: true,
        rebuild_hint: "Cargo 编译产物，可用 `cargo build` 按需重建",
    },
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

const EXCLUDED_ARTIFACT_DIR_NAMES: &[&str] = &[
    // 计算项目活跃度时忽略的依赖与构建产物目录名集合
    ".venv",
    "venv",
    ".tox",
    ".nox",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".parcel-cache",
    ".angular",
    "dist",
    "build",
    "target",
    ".build",
    "Pods",
    "Carthage",
    ".gradle",
    ".dart_tool",
    ".zig-cache",
    "zig-out",
    "vendor",
    "_build",
    "deps",
    "obj",
    "bin",
    ".terraform",
    ".direnv",
];

const SKIP_DESCENT_DIR_NAMES: &[&str] = &[
    // 候选产物递归扫描时无需继续下钻的重型依赖目录名集合
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".build",
    "Pods",
    ".git",
    "__pycache__",
    ".next",
    ".nuxt",
    ".gradle",
    ".dart_tool",
    ".terraform",
];

/// 根据子目录名与同级清单文件匹配对应的产物清理规则。
pub(super) fn match_artifact_rule(
    dir_name: &str,
    sibling_files: &[String],
) -> Option<ArtifactRule> {
    for rule in ARTIFACT_RULES {
        let name_matches = if rule.is_prefix {
            dir_name.starts_with(rule.dir_name)
        } else {
            dir_name == rule.dir_name
        };
        if !name_matches {
            continue;
        }
        if has_matching_manifest(rule, sibling_files) {
            return Some(*rule);
        }
    }
    None
}

/// 检查同级文件列表中是否存在满足规则要求的清单文件名或后缀。
fn has_matching_manifest(rule: &ArtifactRule, sibling_files: &[String]) -> bool {
    let exact_match = rule
        .required_manifests
        .iter()
        .any(|req| sibling_files.iter().any(|f| f == req));
    if exact_match {
        return true;
    }
    rule.required_manifest_exts.iter().any(|ext| {
        sibling_files.iter().any(|f| {
            Path::new(f)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(ext))
        })
    })
}

/// 判断目录名是否属于计算项目活跃度时应排除的产物目录。
pub(super) fn is_excluded_artifact_dir_name(name: &str) -> bool {
    EXCLUDED_ARTIFACT_DIR_NAMES.contains(&name) || name.starts_with("cmake-build-")
}

/// 判断目录名在递归发现项目产物时是否应跳过深入遍历。
pub(super) fn should_skip_descent_dir(name: &str) -> bool {
    name.starts_with('.') || SKIP_DESCENT_DIR_NAMES.contains(&name)
}
