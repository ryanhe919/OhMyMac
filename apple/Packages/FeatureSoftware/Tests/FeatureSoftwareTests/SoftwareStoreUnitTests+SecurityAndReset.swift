// 覆盖长期未用多档阈值、遗留架构与客观签名风险筛选、后台安全采集及应用一键重置端到端测试。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Testing

/// 包装真实 Rust SQLite 引擎并记录偏好缓存清理与存储查询次数的端到端测试适配器。
private final class ResetAppE2EEngineAdapter: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private let realEngine: RustOhMyMacEngine
  private let sandboxItems: [SoftwareItem]
  private var sandboxBreakdowns: [SoftwareItem.ID: AppStorageBreakdown]
  private var clearedDefaultsBundleIDsStorage: [String] = []
  private var inspectCallsStorage: [SoftwareItem.ID] = []
  private var enrichCallsStorage: Int = 0
  private var customEnrichResult: [SoftwareItem]?

  /// 创建结合真实底层引擎校验、SQLite 持久化与沙盒存储明细的测试适配器。
  init(
    realEngine: RustOhMyMacEngine,
    items: [SoftwareItem],
    breakdowns: [SoftwareItem.ID: AppStorageBreakdown],
    customEnrichResult: [SoftwareItem]? = nil
  ) {
    self.realEngine = realEngine
    self.sandboxItems = items
    self.sandboxBreakdowns = breakdowns
    self.customEnrichResult = customEnrichResult
  }

  var clearedDefaultsBundleIDs: [String] {
    lock.withLock { clearedDefaultsBundleIDsStorage }
  }

  var inspectCalls: [SoftwareItem.ID] {
    lock.withLock { inspectCallsStorage }
  }

  var enrichCalls: Int {
    lock.withLock { enrichCallsStorage }
  }

  /// 更新指定应用在沙盒中的最新存储明细以模拟磁盘变更。
  func setBreakdown(_ breakdown: AppStorageBreakdown, for appID: SoftwareItem.ID) {
    lock.withLock { sandboxBreakdowns[appID] = breakdown }
  }

  /// 返回底层真实引擎健康信息。
  func health() -> CoreHealthInfo { realEngine.health() }

  /// 返回底层真实引擎 Homebrew 检测结果。
  func isHomebrewInstalled() -> Bool { realEngine.isHomebrewInstalled() }

  /// 返回底层真实引擎 mas 检测结果。
  func isMasInstalled() -> Bool { realEngine.isMasInstalled() }

  /// 返回沙盒软件条目列表。
  func cachedSoftware() -> [SoftwareItem] { sandboxItems }

  /// 返回沙盒软件条目列表用于刷新链路。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    sandboxItems
  }

  /// 记录安全采集调用次数并返回预设或默认结果。
  func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem] {
    lock.withLock {
      enrichCallsStorage += 1
      return customEnrichResult ?? sandboxItems
    }
  }

  /// 直接委托真实 Rust MacOsSafetyGuard 执行路径安全校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try realEngine.validateRemovablePath(path)
  }

  /// 返回预置的沙盒应用存储明细并记录查询次数。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    lock.withLock {
      inspectCallsStorage.append(appID)
      if let breakdown = sandboxBreakdowns[appID] {
        return breakdown
      }
      return AppStorageBreakdown(
        appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
    }
  }

  /// 返回空全局空间报告以避免刷新阶段扫描宿主机目录。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0,
      appCacheSummaries: [], orphanGroups: [], quickCleanItems: [])
  }

  /// 返回空 Homebrew 过期列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 返回空升级占位结果。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 委托真实引擎取消操作。
  func cancelOperation(operationID: String) -> Bool {
    realEngine.cancelOperation(operationID: operationID)
  }

  /// 记录偏好缓存清理目标并委托真实引擎执行。
  func clearAppDefaultsCache(bundleID: String) async throws -> Bool {
    lock.withLock { clearedDefaultsBundleIDsStorage.append(bundleID) }
    return try await realEngine.clearAppDefaultsCache(bundleID: bundleID)
  }

  /// 委托真实 SQLite 持久化记录用户活动事件。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try realEngine.recordActivity(event)
  }

  /// 委托真实 SQLite 读取用户活动事件列表。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    try realEngine.listActivities(limit: limit, module: module)
  }
}

extension SoftwareStoreUnitTests {
  /// 验证长期未用快捷筛选严格按 30 / 90 / 180 天可自定义阈值过滤且排除系统应用与 CLI Formula。
  @Test("Unused quick filter honors customizable 30, 90, and 180 day thresholds accurately")
  func unusedFilterRespectsCustomizableThresholds() {
    let now = Date()
    let epochDaysAgo: (Double) -> UInt64 = { days in
      UInt64(now.addingTimeInterval(-days * 24 * 3_600).timeIntervalSince1970)
    }

    let items: [SoftwareItem] = [
      SoftwareItem(
        id: "recent-10d", name: "RecentApp", source: .appBundle,
        installPath: "/Applications/RecentApp.app", lastUsedEpoch: epochDaysAgo(10)),
      SoftwareItem(
        id: "unused-35d", name: "Idle35App", source: .appBundle,
        installPath: "/Applications/Idle35App.app", lastUsedEpoch: epochDaysAgo(35)),
      SoftwareItem(
        id: "unused-100d", name: "Idle100Cask", source: .homebrewCask,
        installPath: "/Applications/Idle100Cask.app", brewToken: "idle100",
        lastUsedEpoch: epochDaysAgo(100)),
      SoftwareItem(
        id: "unused-200d", name: "Idle200Store", source: .appStore,
        installPath: "/Applications/Idle200Store.app", lastUsedEpoch: epochDaysAgo(200)),
      SoftwareItem(
        id: "system-200d", name: "Safari", source: .system,
        installPath: "/System/Applications/Safari.app", isProtected: true,
        lastUsedEpoch: epochDaysAgo(200)),
      SoftwareItem(
        id: "formula-200d", name: "ripgrep", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep",
        installedOnRequest: true, lastUsedEpoch: epochDaysAgo(200)),
    ]

    let store = makeTestStore(items: items)
    store.quickInsight = .unused

    store.unusedDaysThreshold = .days30
    #expect(store.unusedCount == 3)
    #expect(Set(store.filteredItems.map(\.id)) == ["unused-35d", "unused-100d", "unused-200d"])

    store.unusedDaysThreshold = .days90
    #expect(store.unusedCount == 2)
    #expect(Set(store.filteredItems.map(\.id)) == ["unused-100d", "unused-200d"])

    store.unusedDaysThreshold = .days180
    #expect(store.unusedCount == 1)
    #expect(store.filteredItems.map(\.id) == ["unused-200d"])
  }

  /// 验证遗留架构与客观签名公证风险筛选规则及后台签名采集更新链路。
  @Test("Legacy and objective signature risk filters plus background security enrichment")
  func legacyAndObjectiveSignatureRiskFiltersAndEnrichment() async {
    let healthySigned = SoftwareItem(
      id: "healthy-arm64", name: "HealthyApp", bundleID: "com.example.healthy",
      source: .appBundle, installPath: "/Applications/HealthyApp.app",
      architecture: .appleSilicon, codeSignStatus: .signedValid,
      signingTeamID: "TEAM112233", notarizationStatus: .notarized)
    let systemApp = SoftwareItem(
      id: "sys-app", name: "SystemTool", bundleID: "com.apple.systemtool",
      source: .system, installPath: "/System/Applications/SystemTool.app",
      architecture: .universal, isProtected: true, codeSignStatus: .signedValid,
      notarizationStatus: .notNotarized)
    let pendingUnknown = SoftwareItem(
      id: "pending-app", name: "PendingApp", bundleID: "com.example.pending",
      source: .appBundle, installPath: "/Applications/PendingApp.app",
      architecture: .universal, codeSignStatus: .unknown, notarizationStatus: .unknown)

    let allItems =
      MockOhMyMacEngine.securityAndLegacyFixtureItems + [healthySigned, systemApp, pendingUnknown]
    let mockEngine = MockOhMyMacEngine(items: allItems, simulatedDelayMs: 0)
    let store = makeTestStore(items: allItems, engine: mockEngine)

    store.quickInsight = .legacy
    let legacyIDs = Set(store.filteredItems.map(\.id))
    #expect(legacyIDs.contains("app:/Applications/Classic32Bit.app"))
    #if arch(arm64)
      #expect(legacyIDs.contains("app:/Applications/UnnotarizedHelper.app"))
      #expect(store.legacyCount == 2)
    #else
      #expect(store.legacyCount == 1)
    #endif
    #expect(!legacyIDs.contains(healthySigned.id))

    store.quickInsight = .signatureRisk
    let riskIDs = Set(store.filteredItems.map(\.id))
    #expect(
      riskIDs == [
        "app:/Applications/UnsignedTool.app",
        "app:/Applications/TamperedSuite.app",
        "app:/Applications/UnnotarizedHelper.app",
        "app:/Applications/Classic32Bit.app",
      ])
    #expect(store.signatureRiskCount == 4)
    #expect(!riskIDs.contains(healthySigned.id))
    #expect(!riskIDs.contains(systemApp.id))

    await store.enrichSecurityMetadata()
    let enrichedPending = store.items.first(where: { $0.id == pendingUnknown.id })
    #expect(enrichedPending?.codeSignStatus == .signedValid)
    #expect(enrichedPending?.notarizationStatus == .notarized)
    #expect(enrichedPending?.signingTeamID == "MOCKTEAM01")
    #expect(!store.isEnrichingSecurityMetadata)
  }

  /// 验证一键应用重置前置守卫阻断系统保护应用、升级冲突并严格剔除应用本体及包内路径。
  @Test("requestResetApp refuses protected apps and strictly excludes .app bundle artifacts")
  func requestResetAppGuardsAndStrictBundleExclusion() async throws {
    let protectedApp = SoftwareItem(
      id: "sys:calc", name: "Calculator", bundleID: "com.apple.calculator",
      source: .system, installPath: "/System/Applications/Calculator.app", isProtected: true)
    let formulaItem = SoftwareItem(
      id: "brew:formula:jq", name: "jq", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/jq", brewToken: "jq", installedOnRequest: true)
    let normalApp = SoftwareItem(
      id: "app:demo", name: "DemoApp", bundleID: "com.example.demoapp",
      source: .appBundle, installPath: "/Applications/DemoApp.app")

    let breakdown = AppStorageBreakdown(
      appID: normalApp.id,
      binaryBytes: 50_000_000,
      cacheBytes: 2_048,
      userDataBytes: 4_096,
      otherBytes: 512,
      artifacts: [
        AssociatedArtifact(
          id: "art-bin", path: "/Applications/DemoApp.app", displayName: "DemoApp.app",
          sizeBytes: 50_000_000, confidence: .exact, category: .appBinary, reason: "binary"),
        AssociatedArtifact(
          id: "art-case-bin", path: "/applications/demoapp.app", displayName: "demoapp.app",
          sizeBytes: 50_000_000, confidence: .exact, category: .userData,
          reason: "case-insensitive bundle match"),
        AssociatedArtifact(
          id: "art-parent-dir", path: "/Applications", displayName: "Applications",
          sizeBytes: 50_000_000, confidence: .exact, category: .userData,
          reason: "ancestor directory containing app"),
        AssociatedArtifact(
          id: "art-inside-bundle", path: "/Applications/DEMOAPP.APP/Contents/Info.plist",
          displayName: "Info.plist", sizeBytes: 512, confidence: .exact, category: .preferences,
          reason: "crafted inside bundle"),
        AssociatedArtifact(
          id: "art-prefs", path: "/tmp/com.example.demoapp.plist",
          displayName: "com.example.demoapp.plist", sizeBytes: 1_024, confidence: .exact,
          category: .preferences, reason: "exact prefs"),
        AssociatedArtifact(
          id: "art-cache", path: "/tmp/com.example.demoapp.cache",
          displayName: "Cache", sizeBytes: 2_048, confidence: .exact, category: .cache,
          reason: "exact cache", safeToClean: true),
        AssociatedArtifact(
          id: "art-agent", path: "/tmp/com.example.demoapp.agent.plist",
          displayName: "Agent", sizeBytes: 512, confidence: .exact, category: .launchAgent,
          reason: "launch agent"),
        AssociatedArtifact(
          id: "art-heur", path: "/tmp/demoapp-guess", displayName: "Guess",
          sizeBytes: 3_072, confidence: .heuristic, category: .userData, reason: "heuristic"),
      ]
    )

    let engine = UnitTestEngine(
      items: [protectedApp, formulaItem, normalApp],
      breakdowns: [normalApp.id: breakdown]
    )
    let store = makeTestStore(items: [protectedApp, formulaItem, normalApp], engine: engine)

    await store.requestResetApp(protectedApp)
    #expect(store.pendingTrashRequest == nil)
    #expect(store.lastError != nil)
    store.dismissError()

    await store.requestResetApp(formulaItem)
    #expect(store.pendingTrashRequest == nil)
    #expect(store.lastError != nil)
    store.dismissError()

    await store.requestResetApp(normalApp)
    let request = try #require(store.pendingTrashRequest)
    #expect(request.isAppReset)
    #expect(request.isDestructiveReset)
    #expect(!request.isDestructiveUninstall)
    #expect(request.relatedApps.map(\.id) == [normalApp.id])
    #expect(Set(request.artifacts.map(\.id)) == ["art-prefs", "art-cache"])
    #expect(!request.artifacts.contains { $0.category == .appBinary })
    #expect(
      !request.artifacts.contains { $0.path.lowercased().hasPrefix("/applications/demoapp.app") })
    #expect(!request.artifacts.contains { $0.path == "/Applications" })
  }

  /// 端到端验证一键重置应用保留磁盘 .app 本体、将偏好与缓存移入废纸篓并写入 SQLite reset_app 历史记录。
  @Test("E2E App Reset preserves .app bundle on disk, trashes prefs/caches, and logs reset_app")
  func appResetEndToEndPreservesBundleAndRecordsSqliteActivity() async throws {
    let fm = FileManager.default
    let uniqueTag = UUID().uuidString
    let sandboxRoot = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-reset-e2e-\(uniqueTag)", isDirectory: true)
    let appBundle = sandboxRoot.appendingPathComponent("ResettableApp.app", isDirectory: true)
    let appPlist = appBundle.appendingPathComponent("Contents/Info.plist")
    let prefsFile = sandboxRoot.appendingPathComponent("omm-reset-\(uniqueTag).plist")
    let cacheDir = sandboxRoot.appendingPathComponent(
      "omm-reset-cache-\(uniqueTag)", isDirectory: true)
    let cacheBlob = cacheDir.appendingPathComponent("cache.bin")

    try fm.createDirectory(
      at: appBundle.appendingPathComponent("Contents/MacOS", isDirectory: true),
      withIntermediateDirectories: true
    )
    try fm.createDirectory(at: cacheDir, withIntermediateDirectories: true)
    try Data("plist-intact".utf8).write(to: appPlist)
    try Data(repeating: 0x41, count: 1_024).write(to: prefsFile)
    try Data(repeating: 0x42, count: 2_048).write(to: cacheBlob)

    defer {
      try? fm.removeItem(at: sandboxRoot)
      let trashURL = fm.homeDirectoryForCurrentUser.appendingPathComponent(
        ".Trash", isDirectory: true)
      if let entries = try? fm.contentsOfDirectory(at: trashURL, includingPropertiesForKeys: nil) {
        for entry in entries where entry.lastPathComponent.contains(uniqueTag) {
          try? fm.removeItem(at: entry)
        }
      }
    }

    let appItem = SoftwareItem(
      id: "app:\(appBundle.path)",
      name: "ResettableApp",
      bundleID: "com.example.resettable.\(uniqueTag.lowercased())",
      version: "1.0.0",
      source: .appBundle,
      installPath: appBundle.path,
      architecture: .appleSilicon,
      diskBytes: 4_096
    )
    let breakdown = AppStorageBreakdown(
      appID: appItem.id,
      binaryBytes: 4_096,
      cacheBytes: 2_048,
      userDataBytes: 1_024,
      otherBytes: 0,
      artifacts: [
        AssociatedArtifact(
          id: "e2e-binary", path: appBundle.path, displayName: "ResettableApp.app",
          sizeBytes: 4_096, confidence: .exact, category: .appBinary, reason: "app binary"),
        AssociatedArtifact(
          id: "e2e-prefs", path: prefsFile.path, displayName: prefsFile.lastPathComponent,
          sizeBytes: 1_024, confidence: .exact, category: .preferences, reason: "exact prefs"),
        AssociatedArtifact(
          id: "e2e-cache", path: cacheDir.path, displayName: cacheDir.lastPathComponent,
          sizeBytes: 2_048, confidence: .exact, category: .cache, reason: "exact cache",
          safeToClean: true),
      ]
    )

    let realEngine = try RustOhMyMacEngine(inMemory: true)
    let adapter = ResetAppE2EEngineAdapter(
      realEngine: realEngine,
      items: [appItem],
      breakdowns: [appItem.id: breakdown]
    )
    let store = makeTestStore(items: [appItem], engine: adapter)

    await store.requestResetApp(appItem)
    let request = try #require(store.pendingTrashRequest)
    #expect(request.isDestructiveReset)
    #expect(!request.isDestructiveUninstall)
    #expect(Set(request.artifacts.map(\.id)) == ["e2e-prefs", "e2e-cache"])

    await store.executeTrash(
      artifacts: request.artifacts,
      quitRunningApps: [],
      isDestructiveReset: request.isDestructiveReset
    )

    #expect(fm.fileExists(atPath: appBundle.path))
    #expect(fm.fileExists(atPath: appPlist.path))
    #expect(!fm.fileExists(atPath: prefsFile.path))
    #expect(!fm.fileExists(atPath: cacheDir.path))

    let receipt = try #require(store.lastTrashReceipt)
    #expect(receipt.movedCount == 2)
    #expect(receipt.failures.isEmpty)

    let activities = try realEngine.listActivities(limit: 10, module: .applications)
    let resetEvent = try #require(activities.first(where: { $0.action == "reset_app" }))
    #expect(resetEvent.module == .applications)
    #expect(resetEvent.itemCount == 2)
    #expect(resetEvent.reclaimedBytes == 3_072)
    #expect(resetEvent.status == .succeeded)
    #expect(adapter.clearedDefaultsBundleIDs == [appItem.bundleID ?? ""])
    #expect(store.breakdowns[appItem.id] == nil)
  }

  /// 验证取消勾选偏好、偏好移入废纸篓失败、纵深本体拦截、空间清理隔离与预取消安全采集竞态修复。
  @Test(
    "Reset guards skip defaults flush unless prefs trashed, block ancestor/bundle, and isolate space cleanup"
  )
  func resetDefaultsSafetySpaceCleanupIsolationAndCancelRace() async throws {
    let fm = FileManager.default
    let tag = UUID().uuidString
    let sandboxRoot = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-guard-e2e-\(tag)", isDirectory: true)
    let appBundle = sandboxRoot.appendingPathComponent("GuardApp.app", isDirectory: true)
    let blockedPrefLink = sandboxRoot.appendingPathComponent("com.example.guard.plist")
    let cacheFile = sandboxRoot.appendingPathComponent("omm-guard-cache-\(tag).bin")
    let orphanFile = sandboxRoot.appendingPathComponent("omm-guard-orphan-\(tag).dat")

    try fm.createDirectory(at: appBundle, withIntermediateDirectories: true)
    try fm.createSymbolicLink(atPath: blockedPrefLink.path, withDestinationPath: "/etc/hosts")
    try Data(repeating: 0x11, count: 512).write(to: cacheFile)
    try Data(repeating: 0x22, count: 512).write(to: orphanFile)
    defer {
      try? fm.removeItem(at: sandboxRoot)
      let trashURL = fm.homeDirectoryForCurrentUser.appendingPathComponent(
        ".Trash", isDirectory: true)
      if let entries = try? fm.contentsOfDirectory(at: trashURL, includingPropertiesForKeys: nil) {
        for entry in entries where entry.lastPathComponent.contains(tag) {
          try? fm.removeItem(at: entry)
        }
      }
    }

    let app = SoftwareItem(
      id: "app:\(appBundle.path)", name: "GuardApp",
      bundleID: "com.example.guard.\(tag.lowercased())",
      source: .appBundle, installPath: appBundle.path, codeSignStatus: .unknown)
    let dupA = app.withSecurityMetadata(
      codeSignStatus: .signedValid, signingTeamID: "T1", notarizationStatus: .notarized)
    let dupB = app.withSecurityMetadata(
      codeSignStatus: .brokenSignature, signingTeamID: "T2", notarizationStatus: .notNotarized)

    let realEngine = try RustOhMyMacEngine(inMemory: true)
    let cacheOnlyBreakdown = AppStorageBreakdown(
      appID: app.id, binaryBytes: 1_024, cacheBytes: 512, userDataBytes: 0, otherBytes: 0,
      artifacts: [
        AssociatedArtifact(
          id: "g-cache", path: cacheFile.path, displayName: cacheFile.lastPathComponent,
          sizeBytes: 512, confidence: .exact, category: .cache, reason: "cache", safeToClean: true)
      ])
    let adapter = ResetAppE2EEngineAdapter(
      realEngine: realEngine,
      items: [app],
      breakdowns: [app.id: cacheOnlyBreakdown],
      customEnrichResult: [dupA, dupB]
    )
    let store = makeTestStore(items: [app], engine: adapter)

    store.startBackgroundSecurityEnrichment()
    store.cancelSecurityEnrichment()
    await Task.yield()
    #expect(!store.isEnrichingSecurityMetadata)
    #expect(adapter.enrichCalls == 0)

    await store.enrichSecurityMetadata()
    #expect(store.items.first?.codeSignStatus == .brokenSignature)

    await store.requestResetApp(app)
    let resetReq = try #require(store.pendingTrashRequest)
    let forcedBundle = AssociatedArtifact(
      id: "g-forced-bin", path: appBundle.path, displayName: "GuardApp.app",
      sizeBytes: 1_024, confidence: .exact, category: .appBinary, reason: "forced")
    let forcedParent = AssociatedArtifact(
      id: "g-forced-parent", path: sandboxRoot.path, displayName: sandboxRoot.lastPathComponent,
      sizeBytes: 1_024, confidence: .exact, category: .userData, reason: "forced parent")
    let blockedPrefs = AssociatedArtifact(
      id: "g-blocked-prefs", path: blockedPrefLink.path,
      displayName: blockedPrefLink.lastPathComponent, sizeBytes: 256, confidence: .exact,
      category: .preferences, reason: "symlinked pref actively fails trash validation")
    await store.executeTrash(
      artifacts: resetReq.artifacts + [forcedBundle, forcedParent, blockedPrefs],
      quitRunningApps: [],
      isDestructiveReset: true
    )
    #expect(fm.fileExists(atPath: appBundle.path))
    #expect(fm.fileExists(atPath: blockedPrefLink.path))
    #expect(!fm.fileExists(atPath: cacheFile.path))
    #expect(adapter.clearedDefaultsBundleIDs.isEmpty)
    #expect(store.lastTrashReceipt?.failures.count == 3)
    #expect(adapter.inspectCalls == [app.id])

    let orphanArt = AssociatedArtifact(
      id: "g-orphan", path: orphanFile.path, displayName: orphanFile.lastPathComponent,
      sizeBytes: 512, confidence: .exact, category: .userData, reason: "orphan")
    store.requestTrash(
      artifacts: [orphanArt], title: "Clean Orphans", subtitle: "Orphan leftovers",
      isDestructiveUninstall: false, isDestructiveReset: false, relatedApps: [])
    await waitUntil { store.pendingTrashRequest != nil }
    let spaceReq = try #require(store.pendingTrashRequest)
    #expect(spaceReq.actionKind == .spaceCleanup)
    #expect(!spaceReq.isAppReset)
    await store.executeTrash(
      artifacts: spaceReq.artifacts, quitRunningApps: [], isDestructiveReset: false)
    let activities = try realEngine.listActivities(limit: 10, module: .applications)
    #expect(activities.first?.action == "space_cleanup")
  }
}
