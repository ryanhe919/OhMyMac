# OhMyMac CI/CD、企业级规范与版本发布指南

## 1. 企业级静态代码质量、安全与风格门禁

仓库统一在 `.github/workflows/ci.yml` 与本地 `just lint`（调用 `scripts/check-style.sh`）中强制校验完整规范（详细规则见 [docs/code-standards.md](code-standards.md)）：

| 维度 | 校验工具与配置 | 强制基线 |
| :--- | :--- | :--- |
| **注释与复杂度** | `scripts/check_code_quality.py` | 统一中文功能注释（文件头 + 全量类/函数 + 常量行内说明）、函数体内零注释、单文件 ≤ 600 行、单函数 ≤ 100 行、嵌套深度 ≤ 4、常规函数参数 ≤ 6 |
| **Swift 风格与安全** | `swift format lint --strict` + `swift format format`（`.swift-format`） | Google Swift 规范、Swift 6 严格并发、零强制解包（`NeverForceUnwrap`）、零 `try!`/`as!`、零隐式解包可选值 |
| **Rust 风格与安全** | `cargo fmt --check` + `cargo clippy`（`rust/clippy.toml`） | `-D warnings`、命名规范、`too_many_arguments (≤6)`、`too_many_lines (≤100)`、生产代码零 `unwrap()`/`expect()` |
| **供应链与静态安全** | `cargo-deny`（`rust/deny.toml`）+ `scripts/quality/rules_security.py` | CVE 漏洞与许可证合规、防密钥泄露、Entitlements / Info.plist 最小权限不变量、Workflow 最小 `permissions` |
| **架构分层边界** | `scripts/quality/rules_architecture.py` | Swift 单向分层（`OhMyMacUI` 禁引 `OhMyMacCore`、`Feature*` 禁引 FFI 绑定）、Rust 单向 DAG、零未使用依赖、中英文本地化键 100% 一致 |
| **Shell 与 Python** | `shellcheck scripts/*.sh` + `scripts/check_code_quality.py` | 严格模式 `set -euo pipefail`、AST 复杂度与命名校验 |

### 本地常用命令

```bash
# 安装本地 Git pre-commit 静态质量门禁钩子
just install-hooks

# 一键格式化全部 Swift 与 Rust 代码
just format

# 运行完整企业级规范检查（注释/行数/复杂度/架构/安全/风格/Clippy/ShellCheck）
just lint

# 快速运行静态质量门禁（毫秒级）
just lint-fast

# 按维度独立运行五大类测试
just test-unit
just test-security
just test-stress
just test-e2e
just visual-test

# 运行全量测试矩阵并生成分类耗时报告（输出至 build/test-report.md）
just test-report
```

---

## 2. 高并发企业级 CI 流水线（充分利用 GitHub 开源并发）

每次向 `main` 推送或提交 Pull Request 时，`.github/workflows/ci.yml` 以最小权限（顶层 `permissions: contents: read`）驱动 **15 个细粒度并行 Job**，按三阶段 DAG 扇出执行：

### Stage 1（T=0 立即并行启动，平台无关门禁下沉 `ubuntu-latest`）
1. **`static-quality-gate`**（`ubuntu-latest`）：`scripts/check_code_quality.py` 全量门禁 + `shellcheck`。
2. **`rust-supply-chain-audit`**（`ubuntu-latest`）：`cargo fmt --check` + `cargo-deny`（CVE / 许可证 / 来源校验）。
3. **`swift-format-and-lint`**（`macos-26`）：全仓 Swift 严格风格 Lint 与格式比对。
4. **`rust-clippy-and-unit`**（`macos-26`）：全工作区严格 Clippy + Rust 全部 `lib` 与 `unit_*` 单元测试。
5. **`rust-security-tests`**（`macos-26`）：Rust 安全对抗测试套件（路径穿越/符号链接逃逸/命令注入防护）。
6. **`rust-stress-and-cli-e2e`**（`macos-26`）：Rust 高容量压力测试 + `omm` CLI 黑盒端到端测试。
7. **`swift-ui-unit-tests`**（`macos-26`）：`OhMyMacUI` 独立单元测试与覆盖率（无 Rust 依赖，零等待并行启动）。
8. **`build-rust-ffi`**（`macos-26`）：单次编译 Rust `omm-ffi` 并打包 `OhMyMacCoreFFI.xcframework` + UniFFI Swift 绑定，作为 Artifact 供 Stage 2 共享，避免下游重复编译 Rust。

### Stage 2（下载预编译 FFI Artifact 后 6 路完全并行扇出）
9. **`swift-core-unit-and-coverage`**（`macos-26`）：`OhMyMacCore` 单元测试并输出行覆盖率至 `$GITHUB_STEP_SUMMARY`。
10. **`swift-core-security-e2e-stress`**（`macos-26`）：`OhMyMacCore` 安全性、UniFFI E2E 与并发吞吐压测套件。
11. **`swift-feature-software-tests`**（`macos-26`）：`FeatureSoftware` 单元测试 + 高容量压测与覆盖率。
12. **`swift-feature-cleanup-tests`**（`macos-26`）：`FeatureCleanup` 单元测试 + 高容量压测与覆盖率。
13. **`swift-visual-regression`**（`macos-26`）：`OhMyMacShell` 视觉稳定性、0.0pt 防抖与严格像素/感知哈希回归测试，上传截图与 `visual-regression-report.json` 产物。
14. **`app-build-and-e2e-smoke`**（`macos-26`）：XcodeGen 生成工程 + `xcodebuild` 构建 `OhMyMac.app` + `scripts/verify-app-bundle.sh` 产物结构/架构/本地化冒烟校验。

### Stage 3（统一汇总门禁）
15. **`ci-gate-summary`**（`ubuntu-latest`）：汇总全部 14 个并行 Job 结果并输出 Markdown 报表至 `$GITHUB_STEP_SUMMARY`，可作为分支保护的单一必选检查项。

---

## 3. 通过 Git Tag 发布新版本与自动打包 `.dmg`（CD）

### 发布操作步骤

只需推送符合 SemVer 格式的 Tag（如 `v0.2.0` 或预发布版本 `v0.2.0-beta.1`）：

```bash
git tag v0.2.0
git push origin v0.2.0
```

`.github/workflows/release.yml` 顶层遵循最小只读权限，仅在最终发布 Job 按需申请 `contents: write`，流程包括：

1. **Pre-Release 门禁**：完整运行企业级静态门禁、Rust 全量测试与全部 5 个 Swift Package 测试。
2. **版本注入**：自动提取 Tag 版本号并注入 `OhMyMac.app` 的 `CFBundleShortVersionString` / `CFBundleVersion` 与 Rust 内核 `OHMYMAC_RELEASE_VERSION`。
3. **打包与校验**：运行 `scripts/package-dmg.sh` 生成 `OhMyMac-<version>-arm64.dmg` 与 `.sha256`。
4. **发布 GitHub Release**：自动生成 Release Notes 并上传资产；预发布版本自动标记 Pre-release。

### 可选：Apple Developer ID 签名与公证（Notarization）

未配置证书 Secret 时自动采用 Ad-hoc 签名；配置 `MACOS_CERTIFICATE_P12`、`MACOS_CERTIFICATE_PASSWORD`、`DEVELOPER_ID_APPLICATION`（以及可选的 `APPLE_ID`、`APPLE_APP_SPECIFIC_PASSWORD`、`APPLE_TEAM_ID`）后自动启用正式签名与公证。

---

## 4. 软件内更新识别与国际化（i18n）架构

- **公开仓库免密更新**：`AppUpdateManager` 按 SemVer 2.0.0 比对公开 GitHub Releases，支持流式下载 `.dmg`、自动核验 `.sha256`、定时检查频率配置与跳过版本。
- **中 / 英双语实时切换**：`OhMyMacCore`（`LocalizationStore` + `L10n`）与 `OhMyMacUI`（`UILocalizer`）各自维护 `zh-Hans.lproj` / `en.lproj`，由静态架构门禁与 `LocalizationTests` 双重校验键覆盖率与格式化占位符一致性。
