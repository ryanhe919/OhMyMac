# OhMyMac 架构设计文档

> **状态**：M0 骨架已落地并通过本地编译与 Swift ↔ Rust (UniFFI) 集成测试  
> **目标平台**：macOS（Apple Silicon `arm64` 优先，非沙盒独立分发）  
> **核心技术栈**：SwiftUI + Swift 6 + Rust Workspace + UniFFI (`XCFramework`) + XcodeGen + `just`

---

## 1. 产品定位与演进目标

**OhMyMac** 是一款面向 macOS 用户的原生软件与系统管理工具，第一阶段（MVP）聚焦**全机已安装软件资产管理**，并从第一天起按模块化插件架构设计，支持后续持续平滑扩展系统治理能力。

### MVP（阶段 1–2）核心能力范围
1. **全机 `.app` 应用盘点**：并行扫描 `/Applications`、`~/Applications` 等目录，快速解析路径、版本、Bundle ID、Mach-O 架构（Apple Silicon / Intel / Universal）、APFS 真实磁盘占用与安装来源（App Store / Homebrew Cask / 独立安装 / 系统应用）。
2. **Homebrew（Formula / Cask）管理**：直读 `/opt/homebrew` 本地元数据实现瞬时展示，并通过异步任务流执行 `outdated`、`upgrade`、`install`、`uninstall` 并实时推送日志。
3. **应用关联残留扫描与安全卸载**：基于 Bundle ID、Container、Group Container、LaunchAgents 与启发式规则发现关联文件，按置信度分级呈现，默认通过 macOS 废纸篓安全移除。
4. **同源命令行工具（`omm-cli`）**：直接复用同一套 Rust 核心引擎（`omm-engine`），既方便开发期无 GUI 调试和压测，也满足终端重度用户的自动化脚本需求。

### 后续可扩展能力（阶段 3+）
- **启动项与后台服务管理**：Login Items、`LaunchAgents`、`LaunchDaemons`。
- **开发缓存与空间治理**：Xcode DerivedData、Cargo、Homebrew Cache、npm/pnpm、Docker/Simulator 等可重建缓存分析与清理。
- **Mac 环境快照与迁移**：导出/恢复 `OhMyMac Manifest`（应用清单 + Brewfile + 关键配置）。
- **菜单栏与轻量系统监控**：`MenuBarExtra` 快捷面板、进程与资源状态。

---

## 2. 架构决策记录（ADR）

### ADR-001：Swift / SwiftUI 与 Rust 的职责边界
- **决策**：采用四层架构，UI、状态协调与 Apple 专属系统框架留在 Swift 侧；高并发文件系统 I/O、二进制/配置解析、包管理适配、残留规则引擎、SQLite 索引与子进程流式调度下沉到 Rust 侧。
- **理由**：
  - `NSWorkspace`（App 图标、运行态进程、在 Finder 中显示）、`FileManager.trashItem`（可撤销移入废纸篓）、`SMAppService` 等属于 Apple 原生生态，在 Swift 侧调用最稳定且零桥接损耗。
  - 并行遍历成千上万个目录、解析 `Info.plist`/Mach-O、计算 APFS 真实块占用、运行 FTS5 检索与规则匹配属于计算与 I/O 密集型任务，Rust 的无 GC 内存可控性与 `rayon`/`tokio` 并发模型能确保极速响应与极低内存占用。

### ADR-002：采用 UniFFI + XCFramework 作为跨语言桥接
- **决策**：使用 Mozilla `uniffi`（proc-macro 模式）自动生成 Swift 6 绑定，将 Rust 静态库打包为 `OhMyMacCoreFFI.xcframework`，封装在本地 Swift Package `OhMyMacCore` 内部。
- **隔离原则**：
  - 业务 UI 模块（`Feature*`）**严禁**直接 import 底层 FFI 符号，统一面向 `OhMyMacCore` 暴露的 Swift 原生协议 `OhMyMacEngineProtocol`。
  - 提供 `MockOhMyMacEngine`，确保日常迭代 SwiftUI 界面和 Xcode Previews 无需反复编译 Rust。

### ADR-003：非沙盒独立分发，优先 Apple Silicon (`arm64`)
- **决策**：关闭 App Sandbox（`com.apple.security.app-sandbox = false`），定位独立分发（后续支持 Developer ID 签名 + Apple Notarization + Sparkle 2 自动更新 + Homebrew Cask）。
- **架构策略**：M0–M2 阶段默认只构建 `aarch64-apple-darwin`，保持极快的日常编译循环；构建脚本保留扩展为 `arm64 + x86_64` Universal Binary 的清晰钩子。

### ADR-004：双侧插件化扩展模型
- **Rust 侧**：核心引擎依赖 `omm-domain` 中的 Trait（`SoftwareProvider`、`CleanupAnalyzer`、`SafetyGuard`），新增软件来源（如 `CargoProvider`、`MiseProvider`、`NixProvider`）只需实现 Trait 并在 `omm-engine` 注册。
- **Swift 侧**：主 App 作为极薄容器，通过 `OhMyMacShell` 侧边栏注册表装配各个本地 Swift Package（`FeatureSoftware`、`FeatureCleanup` 等），各 Feature 仅依赖 `OhMyMacCore` 与 `OhMyMacUI`，相互解耦；全机权限引导（完全磁盘访问权限）统一由 `OhMyMacShell` 托管并挂载至设置页与各模块受限提示入口。

### ADR-005：删除与系统改动的安全红线
- **决策**：
  1. **废纸篓优先**：所有卸载与清理操作默认由 Rust 产出经过校验的待删除清单，由 Swift 侧调用 `FileManager.default.trashItem(at:resultingItemURL:)` 移入废纸篓，确保可撤销。
  2. **系统保护硬护栏**：Rust 侧维护不可绕过的安全校验器，禁止修改 `/System/*`、SIP 保护目录、macOS 关键系统组件及 OhMyMac 自身运行文件。
  3. **置信度分级**：关联残留文件必须标注 `Exact`（精确匹配 Bundle ID / Container）或 `Heuristic`（名称启发式匹配），UI 默认仅预选高置信度安全项，启发式项需用户显式勾选确认。
  4. **提权按需延后**：早期操作全部运行在普通用户权限下；涉及 `/Library/LaunchDaemons` 或 root 属主文件时，再引入受签名的 `SMAppService` 特权 XPC Helper。

### ADR-006：Monorepo + XcodeGen + `justfile`
- **决策**：Swift 与 Rust 共处单一仓库，使用 `project.yml`（XcodeGen）生成 `.xcodeproj`（不提交 `.xcodeproj` 进 Git），所有构建、绑定生成与测试命令统一收口至 `justfile`。

---

## 3. 分层架构与核心数据流

```mermaid
flowchart TD
    UI["SwiftUI App & Feature Packages\n(OhMyMacShell / FeatureSoftware / FeatureCleanup)"]
    Proto["OhMyMacCore (Swift)\nOhMyMacEngineProtocol + @Observable Store + IconCache"]
    Mock["MockOhMyMacEngine\n(SwiftUI Previews & UI Tests)"]
    FFI["UniFFI Bindings + OhMyMacCoreFFI.xcframework"]
    Engine["Rust: omm-engine\n(TaskRunner / EventStream / Orchestrator)"]
    CLI["Rust: omm-cli\n(Headless CLI)"]
    Domain["omm-domain\n(Models / Traits / Errors)"]
    Scanner["omm-scanner\n(Parallel Walk / APFS Size / Plist / Mach-O)"]
    Providers["omm-providers\n(AppBundle / Homebrew / AppStore / ...)"]
    Uninstall["omm-uninstaller\n(Leftover Rules / SafetyGuard)"]
    Storage["omm-storage\n(SQLite + FTS5 / Manifest)"]

    UI --> Proto
    Proto -.Preview/Test.-> Mock
    Proto --> FFI
    FFI --> Engine
    CLI --> Engine
    Engine --> Domain
    Engine --> Scanner
    Engine --> Providers
    Engine --> Uninstall
    Engine --> Storage
    Scanner --> Domain
    Providers --> Domain
    Uninstall --> Domain
    Storage --> Domain
```

### 典型链路设计

1. **软件扫描链路（瞬时响应 + 流式增量更新）**
   - SwiftUI 启动后先读取 `omm-storage` 缓存（或直接触发并行扫描），Rust 通过 `ProgressObserver` 回调接口将阶段性进度（`ScanProgressEvent`）流式回传给 Swift 的 `AsyncStream`。
   - Rust 仅返回 `.app` 路径与元数据；Swift 侧按需使用 `NSWorkspace.shared.icon(forFile:)` 异步加载缩略图并缓存至 `NSCache`。
2. **Homebrew 快慢路径分离**
   - **快路径（毫秒级读）**：Rust 直接并发解析 `/opt/homebrew/Cellar/*/*/INSTALL_RECEIPT.json` 与 `/opt/homebrew/Caskroom/*/.metadata/`。
   - **慢路径（异步写/检查更新）**：通过 `tokio::process::Command` 异步调用 `/opt/homebrew/bin/brew`，逐行捕获 stdout/stderr 并以事件流推送至 SwiftUI 实时日志面板，同时支持取消任务。
3. **安全卸载链路**
   - Rust `omm-uninstaller` 扫描候选关联路径 → 经过 `SafetyGuard` 过滤受保护路径并标注置信度 → 返回至 SwiftUI 确认弹窗 → 用户勾选确认后由 Swift 侧逐项调用 `FileManager.trashItem` → 将结果反馈给 `omm-storage` 刷新缓存。

---

## 4. 目录结构与模块依赖关系

```text
OhMyMac/
├── justfile                        # 统一开发、构建、测试命令
├── project.yml                     # XcodeGen 工程声明（生成 OhMyMac.xcodeproj）
├── README.md
├── docs/
│   ├── architecture.md             # 本架构文档
│   ├── code-standards.md           # 企业级代码规范、注释、复杂度与五大类测试标准
│   └── cicd-and-release.md         # 高并发 CI/CD、供应链安全审计与发布流水线
├── scripts/
│   ├── build-rust-core.sh          # 编译 Rust -> 生成 UniFFI Swift -> 打包 XCFramework
│   ├── check-style.sh              # 企业级全量静态质量、格式化、Clippy 与 ShellCheck 门禁
│   ├── check_code_quality.py       # 注释/行数/复杂度/架构边界/静态安全检查入口（配合 scripts/quality/）
│   ├── format-all.sh               # Swift 与 Rust 一键格式化
│   ├── install-hooks.sh            # 本地 Git pre-commit 质量门禁安装脚本
│   ├── package-dmg.sh              # Release 构建、签名/公证与 DMG 打包
│   ├── run_test_report.py          # 五大类测试全量执行与分类耗时报表生成
│   └── verify-app-bundle.sh        # OhMyMac.app 产物结构、架构与本地化 E2E 冒烟校验
│
├── rust/                           # Cargo Workspace
│   ├── Cargo.toml
│   └── crates/
│       ├── omm-domain/             # 纯领域模型、错误类型、Provider/Rule Trait（无外部 IO）
│       ├── omm-scanner/            # 高速并行遍历、APFS 占用、Plist/Mach-O 解析、FSEvents
│       ├── omm-providers/          # 软件源插件实现（AppBundle / Homebrew / MAS）
│       ├── omm-uninstaller/        # 残留文件分析规则 + SafetyGuard 安全护栏
│       ├── omm-storage/            # SQLite + FTS5 本地缓存与快照读写
│       ├── omm-engine/             # 引擎门面、Tokio 运行时、任务调度、进度流分发
│       ├── omm-ffi/                # UniFFI 边界层（staticlib + uniffi-bindgen 二进制）
│       └── omm-cli/                # 复用 omm-engine 的命令行工具
│
└── apple/
    ├── OhMyMacApp/                 # 极薄 macOS App Target（@main、窗口壳、侧边栏、Entitlements）
    │   ├── App/
    │   ├── Navigation/
    │   └── Resources/
    └── Packages/                   # 本地 Swift Packages
        ├── OhMyMacCore/            # UniFFI 包装、OhMyMacEngineProtocol、MockEngine、权限与废纸篓工具
        ├── OhMyMacUI/              # 共享组件、Badge、状态胶囊、空状态、日志视图
        ├── OhMyMacShell/           # 窗口壳、侧边栏、内核诊断、设置页与完全磁盘访问权限引导
        ├── FeatureSoftware/        # [MVP] 应用管理、更新器、关联文件/缓存清理、废纸篓安全卸载与孤立残余清理
        └── FeatureCleanup/         # 深度清理工作台（休眠项目、重复文件、Docker、AI 模型与系统缓存）
```

### 依赖单向性规则
- **Rust Crate 依赖方向**：`omm-ffi` / `omm-cli` → `omm-engine` → (`omm-scanner`, `omm-providers`, `omm-uninstaller`, `omm-storage`) → `omm-domain`。禁止任何逆向或循环依赖。
- **Swift Package 依赖方向**：`OhMyMacApp` → (`Feature*`, `OhMyMacCore`, `OhMyMacUI`)；`Feature*` → (`OhMyMacCore`, `OhMyMacUI`)；`OhMyMacUI` 不依赖 `OhMyMacCore`（保持纯展示组件）。

---

## 5. UniFFI 边界契约设计（M0 基线 + M1 演进）

M0 骨架已确立以下跨语言核心模式，后续所有业务能力沿用相同范式：

- **值对象（`#[derive(uniffi::Record)]`）**：跨 FFI 传递不可变数据结构（如 `CoreHealthInfo`、`SoftwareItem`、`ScanProgressEvent`、`OperationLogEvent`），天然适配 Swift 6 `Sendable`。
- **枚举（`#[derive(uniffi::Enum)]`）**：强类型建模 `InstallSource`、`BinaryArchitecture`、`ConfidenceLevel`、`CoreError`。
- **有状态引擎对象（`#[derive(uniffi::Object)]`）**：`OhMyMacCoreHandle` 持有内部 `Arc<OhMyMacEngine>` 与受管的 `tokio::runtime::Runtime`，对外提供 `async` 方法。
- **流式回调（`#[uniffi::export(callback_interface)]`）**：Swift 侧实现 `ProgressCallback`，将 Rust 推送的进度事件桥接为 Swift 原生 `AsyncStream`，避免轮询。

---

## 6. macOS 权限与优雅降级策略

| 能力 | 所需权限 | 未授权时的行为 |
| :--- | :--- | :--- |
| 扫描 `/Applications`、`~/Applications`、Homebrew | 无特殊权限 | 开箱即用，完整可用 |
| 扫描 `~/Library/Containers` 等受保护残留目录 | Full Disk Access (FDA) | 自动跳过无权读取的受保护目录并标记“部分受限”，提供一键打开系统设置引导 |
| 卸载用户可写应用与 `~/Library` 残留 | 无特殊权限 | 通过 `FileManager.trashItem` 安全移入废纸篓 |
| 卸载 root 属主应用或 `/Library/LaunchDaemons` | 管理员授权（后期 `SMAppService` Helper） | M1–M2 清晰标记为“需管理员权限”，不执行高危 hack |

---

## 7. 里程碑检查清单

- [x] **架构规划与 ADR 确认**：确定 SwiftUI + Swift 6 + Rust (UniFFI) + XcodeGen + `just` 路线。
- [x] **M0（已完成）**：搭建完整 Monorepo 骨架，跑通 `Rust (omm-engine + omm-ffi)` → `UniFFI XCFramework` → `SwiftUI` 异步调用与进度流 + `omm-cli` 验证。
- [ ] **M1**：实现真实 `.app` 并行扫描（`Info.plist` + Mach-O 架构 + APFS 大小 + 来源识别）与 Homebrew 本地元数据快读，完成 `FeatureSoftware` 主列表与 Inspector。
- [x] **M2**：实现 Homebrew 异步升级/安装/卸载实时日志流 + `omm-uninstaller` 残留扫描引擎 + `FeatureSoftware` 废纸篓安全卸载与关联残留清理。
- [ ] **M3+**：接入 SQLite/FTS5 增量缓存与 FSEvents 监听，扩展启动项管理、开发缓存清理、环境快照与菜单栏模式。
