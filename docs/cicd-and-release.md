# OhMyMac CI/CD、Google 规范与版本发布指南

## 1. Google 开源代码风格与命名检查（CI）

仓库统一在 `.github/workflows/ci.yml` 与本地 `just lint`（调用 `scripts/check-style.sh`）中强制校验以下规则：

| 语言 | 规范基线 | 校验工具与配置 | 文件 / 符号命名要求 |
| :--- | :--- | :--- | :--- |
| **Swift** | Google Swift Style Guide | `swift format lint --strict` + `swift format format`（`.swift-format`：2 空格缩进、100 列宽、导入排序、`AlwaysUseLowerCamelCase`、`TypeNamesShouldBeCapitalized`、`IdentifiersMustBeASCII`） | 文件：`UpperCamelCase.swift` 或 `Type+Category.swift`；类型：`UpperCamelCase`；函数：`lowerCamelCase` |
| **Rust** | Google / Official Rust Style | `cargo fmt --all -- --check`（`rust/rustfmt.toml`）+ `cargo clippy --workspace --all-targets -- -D warnings -D non_snake_case -D non_camel_case_types -D non_upper_case_globals` | Crate 目录：`kebab-case`；文件：`snake_case.rs`；函数：`snake_case`；类型：`UpperCamelCase` |
| **Shell** | Google Shell Style Guide | `shellcheck scripts/*.sh` + `scripts/check_naming.py` | 文件：小写 `kebab-case.sh` / `snake_case.sh`；必须含 `#!/usr/bin/env bash` 与 `set -euo pipefail`；函数：`snake_case` |
| **Python** | Google Python Style Guide | `scripts/check_naming.py`（AST 静态分析） | 文件：`snake_case.py`；类：`UpperCamelCase`；函数：`snake_case` |

### 本地常用命令

```bash
# 一键按 Google 规范自动格式化 Swift 与 Rust 代码
just format

# 运行完整规范检查（命名 + 格式化 + Lint + Clippy + ShellCheck）
just lint

# 运行全部测试（Rust 单元测试 + Swift UniFFI/更新器测试 + 视觉回归测试）
just test

# 完整模拟 CI（规范检查 + 全部测试）
just check
```

---

## 2. CI 测试矩阵

每次向 `main` 推送或提交 Pull Request 时，`.github/workflows/ci.yml` 在 Apple Silicon `macos-26` Runner 上并行执行：

1. **Google Style & Naming**：命名规范、`swift format lint --strict`、格式一致性、`cargo fmt`、`cargo clippy -D warnings`、`shellcheck`。
2. **Rust Workspace Tests & CLI Smoke**：`cargo test --workspace --all-targets` + `omm ping` / `omm check-safety` 冒烟测试。
3. **Swift Tests, Visual Verification & App Build**：编译 Rust UniFFI `XCFramework` → 运行 `OhMyMacCore`（含 UniFFI 集成与更新器单元测试）→ 运行 `OhMyMacShell`（23 组视觉与防抖测试，截图作为 Artifact 上传）→ XcodeGen 生成工程并 `xcodebuild` 验证完整 `OhMyMac.app` 编译通过。

---

## 3. 通过 Git Tag 发布新版本与自动打包 `.dmg`（CD）

### 发布操作步骤

只需推送符合 SemVer 格式的 Tag（如 `v0.2.0` 或预发布版本 `v0.2.0-beta.1`）：

```bash
git tag v0.2.0
git push origin v0.2.0
```

`.github/workflows/release.yml` 会自动执行：

1. **Pre-Release 门禁**：完整运行 Google 规范检查与 Rust/Swift 全部测试，全部通过后才进入打包阶段。
2. **版本注入**：自动提取 Tag 版本号（`v0.2.0` → `0.2.0`）并注入：
   - `OhMyMac.app` 的 `CFBundleShortVersionString`（`MARKETING_VERSION`）与 `CFBundleVersion`（基于提交计数）
   - Rust 内核 `omm-engine` 的 `OHMYMAC_RELEASE_VERSION`（应用与内核版本号自动一致）
3. **打包与校验**：运行 `scripts/package-dmg.sh`（本地也可通过 `just package-dmg 0.2.0` 复现），生成：
   - `OhMyMac-<version>-arm64.dmg`（含 `OhMyMac.app` 与 `Applications` 快捷方式）
   - `OhMyMac-<version>-arm64.dmg.sha256`（SHA-256 完整性摘要）
4. **发布 GitHub Release**：自动生成 Release Notes 并上传 `.dmg` 与 `.sha256` 资产；含 `-` 的版本（如 `v0.2.0-beta.1`）自动标记为 Pre-release。

### 可选：升级到 Apple Developer ID 签名与公证（Notarization）

默认在未配置证书 Secret 时自动采用 **Ad-hoc 签名**，开箱即用。后续获取 Apple Developer 账号后，只需在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中添加以下 Secrets，Release 流水线即会自动启用正式签名与 Apple 公证（无需改代码）：

| Secret 名称 | 说明 |
| :--- | :--- |
| `MACOS_CERTIFICATE_P12` | Base64 编码的 Developer ID Application `.p12` 证书 |
| `MACOS_CERTIFICATE_PASSWORD` | `.p12` 证书导出密码 |
| `DEVELOPER_ID_APPLICATION` | 签名身份全称（如 `Developer ID Application: Your Name (TEAMID)`） |
| `APPLE_ID` | 用于 `notarytool` 公证的 Apple ID 邮箱（可选） |
| `APPLE_APP_SPECIFIC_PASSWORD` | Apple ID 专用密码（可选） |
| `APPLE_TEAM_ID` | Apple Developer Team ID（可选） |

---

## 4. 软件内更新识别与定时检查功能

- **版本识别**：`AppUpdateManager` 读取应用包内 `CFBundleShortVersionString` 与 `OhMyMacGitHubRepository`，按 SemVer 2.0.0 规则比对 GitHub Releases 中的最新 Tag。
- **定时检查更新**：
  - 打开 **OhMyMac → 设置（`⌘,`）** 或点击侧边栏右上角齿轮图标，可配置：
    - 开启 / 关闭 **自动定时检查更新**
    - 检查频率：**仅启动时检查** / **每 6 小时** / **每天一次** / **每周一次**
    - 是否接收 **Pre-release 预发布版本**
  - 支持从菜单栏 **OhMyMac → 检查更新…** 或设置页随时手动立即检查。
- **应用内更新提醒与 `.dmg` 下载校验**：
  - 发现新版本后，侧边栏底部会自动浮现「发现新版本 vX.Y.Z」液态玻璃卡片。
  - 点击可查看更新日志、**应用内流式下载 `.dmg`**（实时显示进度与字节数，支持随时取消）、自动核对 `.dmg.sha256` 摘要，并一键调用系统挂载打开 `.dmg` 完成拖拽覆盖升级；也可选择「跳过此版本」或「稍后」。
- **私有仓库支持**：
  - 当前仓库公开后无需任何配置即可直接更新；
  - 若仓库保持私有状态，可在 **设置 → 私有仓库访问凭证（可选）** 中填入仅具 `Contents: Read` 权限的 Fine-grained GitHub Token（安全加密保存在 macOS 钥匙串 Keychain 中，跨主机重定向至对象存储时自动剥离 `Authorization` 头）。
