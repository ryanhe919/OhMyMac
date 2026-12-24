# OhMyMac

一个基于 **SwiftUI + Swift 6 + Rust (UniFFI)** 构建的原生 macOS 软件与系统管理工具，兼顾原生桌面体验与高性能并发扫描，并具备完整的企业级代码规范、五大类测试体系与高并发 CI/CD 流水线。

## 核心技术栈

- **UI 与 macOS 集成**：SwiftUI + Swift 6（`@Observable`、`Swift Concurrency`、`NSWorkspace`、Local Swift Packages）
- **高性能核心引擎**：Rust Workspace（`tokio`、`rayon`、`plist`、`blake3`，全部能力复用于 `omm-cli`）
- **跨语言桥接**：Mozilla UniFFI → `OhMyMacCoreFFI.xcframework`
- **工程、规范与构建**：XcodeGen（`project.yml`）+ `justfile` + 企业级静态质量/安全门禁 + 15 路并行 GitHub Actions CI

## 文档

- 企业级代码与测试规范：[docs/code-standards.md](docs/code-standards.md)
- 架构设计与 ADR 决策记录：[docs/architecture.md](docs/architecture.md)
- 并行 CI/CD、安全审计、Tag 发布 `.dmg` 与应用内更新：[docs/cicd-and-release.md](docs/cicd-and-release.md)

## 快速开始

### 前置依赖
- macOS（Apple Silicon）+ Xcode（Swift 6+）
- Rust 工具链（`rustup` / `cargo`，目标 `aarch64-apple-darwin`）
- `xcodegen`、`just`、`shellcheck`（`brew install xcodegen just shellcheck`）

### 常用命令

```bash
# 1. 安装本地 Git pre-commit 静态质量门禁钩子
just install-hooks

# 2. 编译 Rust 内核、生成 UniFFI Swift 绑定并打包 XCFramework
just build-core

# 3. 生成 Xcode 工程并打开
just gen-xcode
open OhMyMac.xcodeproj

# 4. 运行完整企业级规范检查（注释、行数、复杂度、架构边界、安全、Clippy、Swift Format）
just lint

# 5. 运行五大类测试并输出分类耗时报告（build/test-report.md）
just test-report

# 6. 本地构建并打包带 SHA-256 校验的 Apple Silicon .dmg 安装包
just package-dmg 0.1.0

# 7. 直接运行复用同一内核的 CLI
just cli -- --help
just cli -- ping --json
```
