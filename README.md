# OhMyMac

一个基于 **SwiftUI + Swift 6 + Rust (UniFFI)** 构建的原生 macOS 软件与系统管理工具，兼顾原生桌面体验与极致扫描/处理性能，并支持以模块化方式持续扩展新功能。

## 核心技术栈

- **UI 与 macOS 集成**：SwiftUI + Swift 6（`@Observable`、`Swift Concurrency`、`NSWorkspace`、Local Swift Packages）
- **高性能核心引擎**：Rust Workspace（`tokio`、`rayon`、`plist`、SQLite/FTS5 等，所有功能可复用至 `omm-cli`）
- **跨语言桥接**：Mozilla UniFFI → `OhMyMacCoreFFI.xcframework`
- **工程与构建**：XcodeGen（`project.yml`）+ `justfile`（非沙盒、默认面向 Apple Silicon `arm64`）

## 文档

- 架构设计与 ADR 决策记录：[docs/architecture.md](docs/architecture.md)
- CI/CD、Google 规范检查、Tag 发布 `.dmg` 与应用内更新：[docs/cicd-and-release.md](docs/cicd-and-release.md)

## 快速开始

### 前置依赖
- macOS（Apple Silicon）+ Xcode（Swift 6+）
- Rust 工具链（`rustup` / `cargo`，目标 `aarch64-apple-darwin`）
- `xcodegen` 与 `just`（`brew install xcodegen just`）

### 常用命令

```bash
# 1. 编译 Rust 内核、生成 UniFFI Swift 绑定并打包 XCFramework
just build-core

# 2. 生成 Xcode 工程并打开
just gen-xcode
open OhMyMac.xcodeproj

# 3. 检查 Google 代码风格与命名规范（自动格式化使用 `just format`）
just lint

# 4. 运行全部测试（Rust + Swift Core/更新器 + 视觉稳定测试）
just test

# 5. 本地构建并打包带 SHA-256 校验的 Apple Silicon .dmg 安装包
just package-dmg 0.1.0

# 6. 直接运行复用同一内核的 CLI
just cli -- --help
just cli -- ping
```
