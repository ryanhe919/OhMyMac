// 验证核心引擎集成扫描、安全护栏、深度清理、版本比较与更新检查行为。

import Foundation
import Testing

@testable import OhMyMacCore

/// 线程安全地收集异步扫描过程中上报的进度事件。
private actor EventRecorder {
  private(set) var events: [ScanProgressEvent] = []

  /// 追加一条新接收的扫描进度事件。
  func append(_ event: ScanProgressEvent) {
    events.append(event)
  }
}

/// 覆盖核心引擎跨语言集成与基础更新检查能力的测试套件。
@Suite("OhMyMacCore UniFFI Integration")
struct OhMyMacCoreTests {
  /// 验证核心引擎健康信息、宿主机架构与已注册提供者列表。
  @Test("Rust engine reports health and registered providers")
  func rustEngineHealth() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let health = engine.health()

    #expect(!health.engineVersion.isEmpty)
    #expect(health.hostArch == "aarch64")
    #expect(health.registeredProviders.contains("app_bundle"))
    #expect(health.registeredProviders.contains("homebrew"))
  }

  /// 验证异步软件扫描流式推送进度事件并刷新本地缓存列表。
  @Test("Rust engine executes async scan and streams progress events")
  func rustEngineAsyncScanStreamsProgress() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let recorder = EventRecorder()

    let items = try await engine.scanSoftware { event in
      Task {
        await recorder.append(event)
      }
    }

    try await Task.sleep(for: .milliseconds(50))
    let events = await recorder.events

    #expect(!events.isEmpty)
    #expect(engine.cachedSoftware().count == items.count)
  }

  /// 验证跨接口路径安全护栏拒绝系统路径、版本库目录与用户顶层目录。
  @Test("Rust safety guard blocks system paths, .git, and top-level user directories")
  func rustSafetyGuardEnforcedAcrossFFI() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let allowed = try engine.validateRemovablePath("/Applications/Example.app")
    #expect(allowed)

    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemovablePath("/System/Applications/Safari.app")
    }

    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemovablePath("/Users/example/project/.git")
    }

    let home = FileManager.default.homeDirectoryForCurrentUser.path
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemovablePath("\(home)/Documents")
    }

    if FileManager.default.fileExists(atPath: "/Applications/Safari.app") {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemovablePath("/Applications/Safari.app")
      }
    }
  }

  /// 验证深度清理扫描准确识别重复文件与旧版安装包并计算可回收空间。
  @Test("Rust deep cleanup scans temp duplicates and multi-version installers across UniFFI")
  func rustDeepCleanupScanAcrossFFI() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let tmpRoot = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("ohmymac-cleanup-test-\(UUID().uuidString)", isDirectory: true)
    let docs = tmpRoot.appendingPathComponent("Documents", isDirectory: true)
    let dl = tmpRoot.appendingPathComponent("Downloads", isDirectory: true)
    try FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: dl, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpRoot) }

    let payload = Data(repeating: 0x5A, count: 4096)
    try payload.write(to: docs.appendingPathComponent("guide.pdf"))
    try payload.write(to: dl.appendingPathComponent("guide (1).pdf"))
    try Data(repeating: 0x11, count: 4096).write(
      to: dl.appendingPathComponent("Raycast-1.90.0.dmg"))
    try Data(repeating: 0x22, count: 4096).write(
      to: dl.appendingPathComponent("Raycast-1.95.0.dmg"))

    let cfg = CleanupConfig(
      staleProjectDays: 30,
      projectRoots: [],
      autoDetectProjectRoots: false,
      scanDirectories: [docs.path, dl.path],
      duplicateMinBytes: 1024,
      enabledCategories: [.duplicateFiles, .oldInstallers]
    )

    let recorder = EventRecorder()
    let report = try await engine.scanDeepCleanup(config: cfg) { event in
      Task {
        await recorder.append(event)
      }
    }

    try await Task.sleep(for: .milliseconds(50))
    let events = await recorder.events
    #expect(!events.isEmpty)

    let dupItems = report.items.filter { $0.category == .duplicateFiles }
    #expect(dupItems.count == 2)
    #expect(
      dupItems.contains(where: {
        $0.isGroupPrimary && $0.title == "guide.pdf" && !$0.recommendedSelected
      }))
    #expect(
      dupItems.contains(where: {
        !$0.isGroupPrimary && $0.title == "guide (1).pdf" && $0.recommendedSelected
      }))

    let installerItems = report.items.filter { $0.category == .oldInstallers }
    #expect(installerItems.count == 2)
    #expect(
      installerItems.contains(where: { $0.isGroupPrimary && $0.title == "Raycast-1.95.0.dmg" }))
    #expect(
      installerItems.contains(where: {
        !$0.isGroupPrimary && $0.title == "Raycast-1.90.0.dmg" && $0.recommendedSelected
      }))
    #expect(report.totalReclaimableBytes > 0)
  }

  /// 验证版本比较器对语义版本、构建号、字母补丁、预发布与修订号的排序准确性。
  @Test(
    "VersionComparator handles semantic, comma-build, patch letters, prereleases, and brew revision strings"
  )
  func versionComparatorAccuracy() {
    #expect(VersionComparator.isNewer("3.7.10", than: "3.6.11"))
    #expect(!VersionComparator.isNewer("3.6.11", than: "3.7.10"))
    #expect(VersionComparator.isNewer("2026.2.4,47", than: "2026.2.2,46"))
    #expect(VersionComparator.isNewer("2.0.1", than: "2.0,47"))
    #expect(VersionComparator.isNewer("9.1_1", than: "9.0.2_1"))
    #expect(VersionComparator.isNewer("3.8a", than: "3.8"))
    #expect(VersionComparator.isNewer("1.1.1w", than: "1.1.1"))
    #expect(VersionComparator.isNewer("1.0.0-beta.1", than: "1.0.0-alpha.9"))
    #expect(VersionComparator.isNewer("1.0.0-rc.1", than: "1.0.0-beta.2"))
    #expect(VersionComparator.isNewer("1.0.0", than: "1.0.0-rc.1"))
    #expect(VersionComparator.compare("1.99.0", "1.99") == .orderedSame)
  }

  /// 验证已自行升级领先于包管理器记录的应用不会被误报为需要更新。
  @Test("UpdateCheckService prevents false outdated alerts for self-updated Cask apps")
  func updateCheckerRespectsSelfUpdatedCasks() async {
    let selfUpdatedITerm = SoftwareItem(
      id: "app:/Applications/iTerm.app",
      name: "iTerm",
      bundleID: "com.googlecode.iterm2",
      version: "3.7.10",
      source: .homebrewCask,
      installPath: "/Applications/iTerm.app",
      brewToken: "iterm2",
      installedOnRequest: true
    )
    let staleBrew = BrewOutdatedEntry(
      token: "iterm2",
      isCask: true,
      installedVersions: ["3.6.11"],
      currentVersion: "3.6.12",
      installedOnRequest: true
    )
    let mock = MockOhMyMacEngine(
      items: [selfUpdatedITerm], simulatedDelayMs: 0, outdated: [staleBrew])
    let service = UpdateCheckService()
    let statuses = await service.checkUpdates(for: [selfUpdatedITerm], engine: mock)

    if case .upToDate(let latest, let channel, _, _) = statuses[selfUpdatedITerm.id] {
      #expect(latest == "3.7.10")
      #expect(channel == .homebrewCask)
    } else {
      Issue.record(
        "Expected self-updated Cask to report upToDate, got \(String(describing: statuses[selfUpdatedITerm.id]))"
      )
    }
  }

  /// 验证带字母补丁后缀的命令行软件包更新能够被准确识别为可用更新。
  @Test(
    "UpdateCheckService trusts brew outdated for Formulae with letter suffixes like tmux 3.8 -> 3.8a"
  )
  func updateCheckerReportsLetterSuffixedFormulaUpdates() async {
    let tmux = SoftwareItem(
      id: "brew:formula:tmux",
      name: "tmux",
      version: "3.8",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/tmux",
      brewToken: "tmux",
      installedOnRequest: true
    )
    let outdated = BrewOutdatedEntry(
      token: "tmux",
      isCask: false,
      installedVersions: ["3.8"],
      currentVersion: "3.8a",
      installedOnRequest: true
    )
    let mock = MockOhMyMacEngine(items: [tmux], simulatedDelayMs: 0, outdated: [outdated])
    let service = UpdateCheckService()
    let statuses = await service.checkUpdates(for: [tmux], engine: mock)

    if case .updateAvailable(let latest, let channel, _, _, _, let execution) = statuses[tmux.id] {
      #expect(latest == "3.8a")
      #expect(channel == .homebrewFormula)
      #expect(execution == .brewUpgrade(token: "tmux", isCask: false))
    } else {
      Issue.record(
        "Expected tmux 3.8 -> 3.8a updateAvailable, got \(String(describing: statuses[tmux.id]))")
    }
  }

  /// 验证应用存储分解扫描在存在系统权限受限目录时保持稳定返回。
  @Test("Rust engine inspects app storage breakdown and global space without crashing on TCC dirs")
  func rustStorageAndSpaceInspection() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let items = try await engine.scanSoftware(onProgress: nil)
    #expect(!items.isEmpty)
    if let sample = items.first(where: { $0.source == .appBundle || $0.source == .homebrewCask }) {
      let breakdown = try await engine.inspectAppStorage(appID: sample.id)
      #expect(breakdown.appID == sample.id)
      #expect(!breakdown.artifacts.isEmpty)
    }
  }

  /// 验证模拟引擎持久化操作历史、跨模块忽略清单与模型展示名称的契约一致性。
  @Test("Mock engine persistence APIs and localized model labels behave consistently")
  func mockEnginePersistenceContracts() throws {
    let mock = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    #expect(!ActivityModule.allCases.contains { $0.displayName.isEmpty })
    #expect(!ActivityStatus.allCases.contains { $0.displayName.isEmpty })
    #expect(!IgnoreScope.allCases.contains { $0.displayName.isEmpty })
    #expect(!IgnoreMatchKind.allCases.contains { $0.displayName.isEmpty })

    let initialSummary = try mock.activitySummary()
    #expect(initialSummary.totalEvents == UInt32(MockOhMyMacEngine.sampleActivityEvents.count))

    let addedEvent = try mock.recordActivity(
      NewActivityEvent(
        module: .smartCare,
        action: "smart_care_run",
        title: "一键智能养护",
        reclaimedBytes: 1_000_000,
        itemCount: 5,
        status: .succeeded
      )
    )
    #expect(try mock.listActivities(limit: 1, module: .smartCare).first?.id == addedEvent.id)

    let addedRule = try mock.addIgnoreRule(
      NewIgnoreRule(
        scope: .protection,
        matchKind: .exactId,
        target: "com.example.trusted.helper",
        note: "白名单测试"
      )
    )
    let dedupRule = try mock.addIgnoreRule(
      NewIgnoreRule(
        scope: .protection,
        matchKind: .exactId,
        target: "com.example.trusted.helper"
      )
    )
    #expect(dedupRule.id == addedRule.id)
    #expect(try mock.removeIgnoreRule(id: addedRule.id))
    #expect(!(try mock.removeIgnoreRule(id: addedRule.id)))
  }

  /// 验证不可用 Xcode 模拟器清理动作在模型属性、双语展示与 UniFFI 安全边界上的契约一致性。
  @Test("Xcode unavailable simulator prune action exposes CLI metadata and rejects invalid FFI IDs")
  func xcodeSimulatorPruneActionContractAcrossFFI() async throws {
    #expect(CleanupActionKind.xcodeUnavailableSimulatorsPrune.isIrreversibleCLI)
    let zhName = LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
      CleanupActionKind.xcodeUnavailableSimulatorsPrune.displayName
    }
    let enName = LocalizationStore.shared.withTemporaryLanguage(.english) {
      CleanupActionKind.xcodeUnavailableSimulatorsPrune.displayName
    }
    #expect(zhName.contains("Xcode"))
    #expect(enName.contains("Xcode"))

    let engine = try RustOhMyMacEngine(inMemory: true)
    let outcome = await engine.executeCleanupAction(
      CleanupActionRequest(
        itemID: "xcode:simctl_unavailable",
        action: .xcodeUnavailableSimulatorsPrune,
        resourceID: "invalid; rm -rf /",
        targetPath: "/private/tmp/sim"
      )
    )
    #expect(!outcome.succeeded)
    #expect(outcome.reclaimedBytes == 0)
    #expect(!outcome.message.isEmpty)
  }

  /// 验证应用语言包与通用二进制瘦身配置字段通过真实 FFI 双向转换完整往返且默认关闭。
  @Test("Binary slimming config fields default OFF and round-trip across UniFFI conversions")
  func binarySlimmingConfigRoundTripAcrossFFI() {
    let defaultCfg = CleanupConfig()
    let roundTrippedDefault = RustOhMyMacEngine.mapCleanupConfig(
      RustOhMyMacEngine.toFfiCleanupConfig(defaultCfg)
    )
    #expect(!roundTrippedDefault.enableBinarySlimming)
    #expect(roundTrippedDefault.preservedLanguages.isEmpty)

    let custom = CleanupConfig(
      enabledCategories: [.systemAndAppCaches],
      enableBinarySlimming: true,
      preservedLanguages: ["ja", "zh-Hant"]
    )
    let roundTrippedCustom = RustOhMyMacEngine.mapCleanupConfig(
      RustOhMyMacEngine.toFfiCleanupConfig(custom)
    )
    #expect(roundTrippedCustom.enableBinarySlimming)
    #expect(roundTrippedCustom.preservedLanguages == ["ja", "zh-Hant"])
    #expect(CleanupActionKind.removeAppLanguages.isExecutable)
    #expect(CleanupActionKind.thinUniversalBinary.isExecutable)
  }
}
