# OhMyMac 企业级代码与测试规范

本文档定义 OhMyMac 仓库在注释、文件与函数规模、复杂度、架构分层、编译与安全 Lint、测试体系以及 CI 质量门禁方面的强制规范。所有规范均由 `scripts/check_code_quality.py`、`scripts/check-style.sh`、`.swift-format`、`rust/clippy.toml`、`rust/deny.toml` 及 `.github/workflows/ci.yml` 自动强制校验。

---

## 1. 注释规范（统一使用中文）

所有注释均以**简洁单句功能说明**为准，仅描述“做什么（What）”，不描述“怎么做（How）”或具体实现细节。

1. **文件头功能概述**：
   - **Swift**：文件顶部（`import` 之前）使用 `// <中文功能概述>` 说明本文件职责。
   - **Rust**：文件首行使用 `//! <中文功能概述>` 模块级文档注释说明本模块职责。
   - **Python**：Shebang 之后使用模块文档字符串 `"""<中文功能概述>"""`。
   - **Shell**：`#!/usr/bin/env bash` 之后紧跟 `# <中文功能概述>`。
2. **类与函数功能注释**：
   - 每个类型（Swift `struct`/`class`/`enum`/`protocol`/`actor`、Rust `struct`/`enum`/`trait`、Python `class`）与每个函数/方法/构造器（Swift `func`/`init`、Rust `fn`、Python `def`/`async def`、Shell 函数）上方均须具备简洁中文功能注释（Swift/Rust 使用 `///`，Python 使用 docstring，Shell 使用 `#`）。
   - 注释仅说明输入意图或提供的功能，不赘述内部算法、步骤或第三方库调用细节。
3. **函数体内零注释**：
   - 严禁在任何函数/方法体内部编写 `//`、`/* */` 或 `#` 注释。逻辑应通过清晰的命名与职责拆分自解释。
4. **常量行内注释**：
   - 文件级与类型级定义的常量（Swift `static let` / 顶层 `let`、Rust `const` / `static`、Python 顶层 `UPPER_CASE`、Shell 顶层 `UPPER_CASE=`）须附带简洁中文行内注释（如 `const MAX_DEPTH: usize = 4; // 最大嵌套深度`）。

---

## 2. 规模、复杂度与命名约束

| 维度 | 强制阈值 | 适用范围 |
| :--- | :--- | :--- |
| 单文件最大行数 | **≤ 600 行** | 全部手写 Swift / Rust / Python / Shell 文件（不含生成绑定与 `.strings`） |
| 单函数最大行数 | **≤ 100 行** | 全部函数、方法与构造器 |
| 最大控制流嵌套深度 | **≤ 4 层** | 全部函数体（`else if` / `elif` 链不额外累加层级） |
| 函数最大参数个数 | **≤ 6 个** | 全部常规函数（不含 `self`/`cls` 及数据模型全字段 `init`） |
| 命名规范 | Google 开源规范 | Swift 文件与类型 `UpperCamelCase`、函数 `lowerCamelCase`；Rust crate `kebab-case`、文件与函数 `snake_case`、类型 `UpperCamelCase`；Python/Shell 函数 `snake_case` |

---

## 3. 严格编译、安全 Lint 与供应链门禁

- **Swift 严格检查**：
  - Swift 6 严格并发模式（`SWIFT_STRICT_CONCURRENCY = complete`），编译期零警告。
  - `.swift-format` 强制开启 `NeverForceUnwrap`、`NeverUseForceTry`、`NeverUseImplicitlyUnwrappedOptionals`，非测试代码禁止 `try!` / `as!`。
- **Rust 严格检查**：
  - `rust/clippy.toml` 强制 `too-many-arguments-threshold = 6`、`too-many-lines-threshold = 100`、`cognitive-complexity-threshold = 20`。
  - CI 与 `just lint` 执行 `cargo clippy --workspace --all-targets -- -D warnings -D non_snake_case -D non_camel_case_types -D non_upper_case_globals -D clippy::too_many_arguments -D clippy::too_many_lines -D clippy::unwrap_used -D clippy::expect_used`（生产代码零 `unwrap()`/`expect()`）。
- **供应链与静态安全**：
  - `rust/deny.toml` 强制执行 `cargo-deny` CVE 漏洞告警、许可证白名单与来源校验。
  - 静态密钥扫描禁止硬编码 GitHub Token、AWS Key 或私钥内容。
  - 校验 `OhMyMac.entitlements` 禁止高危动态库/未签名内存权限，`Info.plist` 禁止全局禁用 ATS。
  - 全部 `.github/workflows/*.yml` 必须显式声明顶层最小 `permissions:` 块。

---

## 4. 架构分层与依赖方向门禁

- **Swift 分层**：
  - `OhMyMacUI` 为纯展示组件层，禁止导入 `OhMyMacCore`、`OhMyMacCoreBindings`、`Feature*` 或 `OhMyMacShell`。
  - `FeatureSoftware` 与 `FeatureCleanup` 相互隔离，禁止互相导入，且禁止直接导入 `OhMyMacCoreBindings` 或 `OhMyMacShell`。
  - `OhMyMacShell` 与 `OhMyMacApp` 禁止直接导入 `OhMyMacCoreBindings`。
- **Rust 单向 DAG**：
  - `omm-ffi` / `omm-cli` → `omm-engine` → (`omm-providers`, `omm-uninstaller`, `omm-cleanup`, `omm-storage`, `omm-scanner`) → `omm-domain`。
  - 禁止逆向依赖、循环依赖以及 `Cargo.toml` 中未使用的依赖声明。
- **本地化一致性**：
  - `zh-Hans.lproj` 与 `en.lproj` 键值集合必须完全一致，且禁止存在未被源码引用的冗余键。

---

## 5. 数据流优先与逻辑判断单一真源规范

编写任何业务逻辑、条件分支、过滤守卫或校验函数之前，必须先自上而下或自下而上梳理**完整数据流**（`omm-domain` → 领域 crate → `omm-engine` → `omm-ffi` → `OhMyMacCore` → `Feature*Store` → SwiftUI View / `AIReviewSupport` / `extensions`），明确每一条判断的唯一归属层，杜绝同一判断沿链路反复编写与逐步漂移。

### 5.1 逻辑判断落位原则（Single Source of Truth）
1. **写判断前先查上下游**：新增 `if` / `guard` / `.filter` / 校验逻辑前，先核对上游模型、Core 协议与下游执行器是否已表达相同语义；能复用既有单一属性或函数的，必须直接复用。
2. **业务资格与状态派生收敛至领域模型**：
   - 例如可移除判定（`AssociatedArtifact.isSelectableForRemoval`）、可安全驱逐判定（`CloudFileItem.canSafelyEvict`）、可重置/可卸载/受保护进程判定、分组主副本保护（`isGroupPrimary`）等，统一收敛到领域模型计算属性或共享领域函数。
   - 调用方直接读取单一派生属性，禁止把属性内部子条件重新展开拼写（如禁止已判 `isSelectableForRemoval` 后再叠加 `!isProtected && !requiresAdmin`，防止各处局部修改引发漂移）。
3. **仅在真实信任边界保留双层防线（Defense-in-Depth）**：
   - 仅高危安全边界（路径删除/粉碎、提权执行、SSRF 网络访问、代码签名验证、TCC 撤销）允许在「UI 交互前置态」与「不可绕过的底层执行入口」两处把关；两处必须共享同一份规则定义或由底层单一校验器派生，禁止各自手写副本。
   - 中间编排层、Store 派生属性、AI 复核适配层与视图层**禁止重复执行**上下游已完成的安全/资格校验。
4. **渲染路径与同链路零冗余**：
   - **SwiftUI `body` 与视图渲染期保持纯计算**：禁止在会被每次重绘求值的计算属性中执行同步 UniFFI 调用、磁盘 `stat`/扫描或全量重复过滤；昂贵或跨语言判定在扫描/变更完成时物化缓存。
   - **单次动作零重复执行**：同一用户操作或事件回调链路内，禁止重复执行相同键的去重、重复调用 `reconcileRemovedPaths` / `reloadCachedReport` / `metricsCoordinator.refreshNow()` / `probeCurrentApp()`，并在 `WorkspaceMutationBus` 订阅器中通过 `source` 防止自我重入。
5. **共享基础能力全仓唯一实现**：
   - **路径标准化**：Swift 侧统一使用 `WorkspacePathMatcher.normalize`（处理 `/private/var`、`/private/tmp`、尾部斜杠与标准化），Rust 侧统一复用共享规范化函数；禁止各模块私自编写仅去尾斜杠的局部 `normalizePath`。
   - **安全与格式校验**：SSRF/私网地址校验、Bundle ID 校验、`codesign` 校验、忽略目标匹配与字节/日期格式化均保持单一共享实现，禁止跨文件拷贝后分叉演进。
   - **生命周期守卫与样板代码**：`omm-engine` 共享统一的取消守卫，各 Swift Feature 复用共享 AI 复核统计/横幅/触发组件与 Sudo Askpass 桥接工具。

---

## 6. 跨模块状态关联与数据新鲜度规范

凡涉及文件删除、驱逐、隔离、应用装卸/升级、权限/启动项/扩展变更、配置与忽略规则修改、账号解绑或后台巡检的代码，必须在编码阶段同步完成跨模块影响面核对，防止任一模块缓存、SQLite 快照或 UI 状态过时。

### 6.1 变更闭环的标准执行顺序
所有产生持久化或文件系统副作用的变更统一遵循以下顺序：
1. **仅收集真实生效结果**：逐项记录实际成功与已不存在（`alreadyGone`）的目标集合；严禁把失败、被跳过或仅原地修改内容（如 SQLite 裁剪行）的路径混入已删除集合广播。
2. **先写活动审计，再做跨模块对账**：需要记录操作历史（`recordActivity`）的动作，须先落盘活动记录，再执行 `await engine.reconcileRemovedPaths(...)` / `syncSmartCareLiveDimensions(...)`，确保健康评分中的清理间隔等指标读取到最新记录。
3. **先完成底层对账，再广播总线事件**：必须 `await` Rust 缓存与 SQLite 快照对账完成后，再通过 `WorkspaceMutationBus` 发布事件（含 `.activityRecorded`），严禁使用未等待的 `Task.detached` 导致订阅方读到未裁剪的旧快照。
4. **语义严格隔离**：物理删除（`.filesRemoved`）、iCloud 本地副本驱逐（`.cloudFilesEvicted`）、按卷清空废纸篓（`.trashEmptied`）、忽略规则增删（`.ignoreRulesChanged`）必须使用独立语义路径；新增忽略规则不得借道文件物理删除去扣减 Space Lens 或消解恶意软件告警。

### 6.2 跨模块关联与失效核对清单
新增或修改任一 Store、Coordinator、Rust 缓存或 SQLite 表时，逐项确认以下关联面：
- **总线与引擎对账**：是否同时覆盖内存缓存与 SQLite 持久化快照（含冷启动内存为空与 `omm-cli` 路径）？
- **并发与脏标记**：订阅事件到达时若当前 Store 正处于扫描/执行态，必须置位脏标记（如 `needsRefresh`）并在空闲或切回子标签页时补刷，不得静默丢弃；手动刷新完成后及时复位脏标记。
- **关联消费者检查**：逐一核对是否影响 `SmartCare`（五维卡片、健康评分、`MyActivity`）、`DeepCleanup`、`Clutter`（含主副本重选与缩略图）、`SpaceLens`（树节点、`cleanQueue` 与 `summary`）、`Shredder`、`Software`（列表、更新、扩展、启动项、TCC）、`Performance`（维护、启动项、进程、Browser Care）、`Protection`（TCC、隐私、恶意软件、隔离区、实时告警）、`Cloud & Email`、`MenuBar`、`BackgroundDaemon` 及 `AIReviewCoordinator`（含账号解绑清空与语言/模型切换）。
- **全局环境与开关联动**：验证停用菜单栏伴侣、授予完全磁盘访问权限（FDA）、弹出外置卷、退出运行中浏览器及关闭主窗口等边界场景下，数据与窗口恢复是否仍保持实时准确。
- **UI 确认与并发状态安全**：SwiftUI `.alert` / `.sheet` 确认动作必须通过参数显式捕获目标快照（不依赖异步回调中可能已被 dismiss 置空的 Store 属性）；支持并发写回的协调器使用引用计数（如 `activeMutationCount`）管理忙碌状态，避免单布尔值在并发刷新时永久锁死界面。

---

## 7. 五大类企业级测试体系

仓库将测试按质量维度清晰分层，均支持在 CI 中并行执行并在本地通过 `just` 独立触发：

1. **单元测试（Unit）**：覆盖全部 Rust crate 与全部 Swift Package（`OhMyMacCore`、`OhMyMacUI`、`FeatureSoftware`、`FeatureCleanup`、`OhMyMacShell`）。
2. **端到端测试（E2E）**：覆盖 `omm` CLI 黑盒命令契约与退出码、Swift ↔ Rust UniFFI 完整业务链路（扫描 → 详情分析 → 沙盒清理 → 更新检查 → Manifest 导出恢复）、以及 `OhMyMac.app` 打包完整性冒烟校验。
3. **安全性测试（Security）**：覆盖路径穿越与符号链接逃逸拦截、SIP/系统关键路径与运行中应用自保护、Askpass Socket `0600` 权限与同 UID 鉴权、命令参数注入防护、更新器 HTTPS 强制与 SHA-256 校验、压缩包路径穿越（ZipSlip）防护及无 FDA 权限时的优雅降级。
4. **压力与性能测试（Stress）**：覆盖数千级合成文件/应用清单的扫描、去重、过滤、排序、并发读写竞争与高频取消风暴，并断言有界执行耗时与零死锁。
5. **可视化回归测试（Visual）**：覆盖浅/深色模式、多窗口尺寸断点、中/英双语切换、刷新 0.0pt 零抖动、渲染像素非空/对比度断言以及确定性感知指纹基线回归比对。

---

## 8. 本地开发与 Pre-commit 门禁

```bash
# 安装本地 Git pre-commit 企业级质量门禁钩子
just install-hooks

# 一键格式化全部 Swift 与 Rust 代码
just format

# 运行完整静态质量门禁（注释、行数、复杂度、架构、安全、Lint）
just lint

# 运行全量测试矩阵并输出分类耗时报告
just test-report
```
