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

## 5. 五大类企业级测试体系

仓库将测试按质量维度清晰分层，均支持在 CI 中并行执行并在本地通过 `just` 独立触发：

1. **单元测试（Unit）**：覆盖全部 Rust crate 与全部 Swift Package（`OhMyMacCore`、`OhMyMacUI`、`FeatureSoftware`、`FeatureCleanup`、`OhMyMacShell`）。
2. **端到端测试（E2E）**：覆盖 `omm` CLI 黑盒命令契约与退出码、Swift ↔ Rust UniFFI 完整业务链路（扫描 → 详情分析 → 沙盒清理 → 更新检查 → Manifest 导出恢复）、以及 `OhMyMac.app` 打包完整性冒烟校验。
3. **安全性测试（Security）**：覆盖路径穿越与符号链接逃逸拦截、SIP/系统关键路径与运行中应用自保护、Askpass Socket `0600` 权限与同 UID 鉴权、命令参数注入防护、更新器 HTTPS 强制与 SHA-256 校验、压缩包路径穿越（ZipSlip）防护及无 FDA 权限时的优雅降级。
4. **压力与性能测试（Stress）**：覆盖数千级合成文件/应用清单的扫描、去重、过滤、排序、并发读写竞争与高频取消风暴，并断言有界执行耗时与零死锁。
5. **可视化回归测试（Visual）**：覆盖浅/深色模式、多窗口尺寸断点、中/英双语切换、刷新 0.0pt 零抖动、渲染像素非空/对比度断言以及确定性感知指纹基线回归比对。

---

## 6. 本地开发与 Pre-commit 门禁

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
