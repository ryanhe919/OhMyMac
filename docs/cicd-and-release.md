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

## 2. 高并发企业级 CI 流水线（精准匹配 GitHub 开源并发配额）

GitHub 开源免费额度总并发为 20（Linux Runner 秒级启动，`macos-15` GA Apple Silicon 池满配 5 并发且内置 Xcode 26.3 / macOS 26.2 SDK，彻底避开 `macos-26` 预览节点排队拥塞）。`.github/workflows/ci.yml` 顶层声明最小权限 `permissions: contents: read`，采用 **9 个三阶段并行 Job**（3 个 Linux 零排队门禁 + Stage 1 单路 macOS + Stage 2 四路 macOS 满速扇出）：

### Stage 1（T=0 立即并行启动：3 路 Linux + 1 路 macOS）
1. **`static-quality-gate`**（`ubuntu-latest`）：`scripts/check_code_quality.py` 全量门禁 + `shellcheck`（约 6–8s）。
2. **`rust-supply-chain-audit`**（`ubuntu-latest`）：`cargo fmt --check` + `cargo-deny`（CVE / 许可证 / 来源校验，约 8s）。
3. **`rust-clippy-linux`**（`ubuntu-latest`）：全工作区严格 Clippy 门禁（约 19s，不占用 macOS 配额）。
4. **`rust-macos-tests-and-ffi`**（`macos-15` + Xcode 26）：单台热缓存 macOS Runner 连续运行 Rust Unit / Security / Stress / `omm` CLI E2E，并**单次**编译 `OhMyMacCoreFFI.xcframework` + UniFFI Swift 绑定上传为 Artifact 供 Stage 2 共享。

### Stage 2（下载预编译 FFI Artifact 后 4 路 GA macOS 并行扇出，严守 ≤ 5 并发上限）
5. **`swift-core-tests`**（`macos-15` + Xcode 26）：`OhMyMacCore` 单元测试（输出行覆盖率）+ 安全对抗 + UniFFI E2E + 并发吞吐压测。
6. **`swift-style-ui-features`**（`macos-15` + Xcode 26）：全仓 Swift 严格风格与 4 路并发格式化比对 + `OhMyMacUI` + `FeatureSoftware` + `FeatureCleanup` 单元与压测。
7. **`swift-visual-regression`**（`macos-15` + Xcode 26）：`OhMyMacShell` 视觉稳定性、0.0pt 防抖与严格像素/感知哈希回归，上传截图与 `visual-regression-report.json`。
8. **`app-build-and-e2e-smoke`**（`macos-15` + Xcode 26）：XcodeGen 生成工程 + `xcodebuild` 构建 `OhMyMac.app` + `scripts/verify-app-bundle.sh` 产物冒烟校验。

### Stage 3（统一汇总门禁）
9. **`ci-gate-summary`**（`ubuntu-latest`）：汇总全部 8 个上游 Job 状态写入 `$GITHUB_STEP_SUMMARY`，作为分支保护单一必选门禁。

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

### 可选：Apple 代码签名（Developer ID / Apple Development）与公证

- **Developer ID 正式签名与公证（推荐）**：配置 `MACOS_CERTIFICATE_P12`、`MACOS_CERTIFICATE_PASSWORD`、`DEVELOPER_ID_APPLICATION`（以及可选的 `APPLE_ID`、`APPLE_APP_SPECIFIC_PASSWORD`、`APPLE_TEAM_ID`）后，自动启用 Developer ID 签名与公证。
- **稳定 Apple Development 签名（保留跨版本 TCC / 钥匙串授权）**：配置 `MACOS_SIGNING_IDENTITY`（证书 SHA-1 指纹或完整名称；云端 Runner 需同时配置 `MACOS_CERTIFICATE_P12` 与 `MACOS_CERTIFICATE_PASSWORD`，自托管 macOS Runner 可直接使用本机已解锁钥匙串中的对应证书）。该模式下自动跳过 Apple 公证，并由自更新器按 Apple 信任根 + 同 Team ID + SHA-256 严格核验后续升级包。
- **Ad-hoc 回退**：未配置任何签名身份时自动回退为 Ad-hoc 签名；若已配置签名身份但证书不可用，发版流水线将故障关闭（不会静默降级为 Ad-hoc 破坏已授权状态）。

---

## 4. 软件内更新识别与国际化（i18n）架构

- **公开仓库免密更新**：`AppUpdateManager` 按 SemVer 2.0.0 比对公开 GitHub Releases，支持流式下载 `.dmg`、自动核验 `.sha256`、定时检查频率配置与跳过版本。
- **中 / 英双语实时切换**：`OhMyMacCore`（`LocalizationStore` + `L10n`）与 `OhMyMacUI`（`UILocalizer`）各自维护 `zh-Hans.lproj` / `en.lproj`，由静态架构门禁与 `LocalizationTests` 双重校验键覆盖率与格式化占位符一致性。
