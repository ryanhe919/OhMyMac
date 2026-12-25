// 验证跨语言核心引擎健康检查、软件扫描、深度清理、配置持久化与清单恢复端到端闭环。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 管理宿主机真实深度清理配置文件的备份与自动还原。
private struct HostCleanupConfigGuard {
  let configDir: URL
  let configFile: URL
  let dirExistedBefore: Bool
  let originalBytes: Data?

  /// 捕获当前宿主机深度清理配置文件的原始快照。
  static func capture() -> HostCleanupConfigGuard {
    let fm = FileManager.default
    let configDir = fm.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/OhMyMac", isDirectory: true)
    let configFile = configDir.appendingPathComponent("cleanup_config.json")
    let dirExistedBefore = fm.fileExists(atPath: configDir.path)
    let originalBytes = try? Data(contentsOf: configFile)
    return HostCleanupConfigGuard(
      configDir: configDir,
      configFile: configFile,
      dirExistedBefore: dirExistedBefore,
      originalBytes: originalBytes
    )
  }

  /// 将宿主机深度清理配置文件完整还原至测试前状态。
  func restore() {
    let fm = FileManager.default
    if let originalBytes {
      try? fm.createDirectory(at: configDir, withIntermediateDirectories: true)
      try? originalBytes.write(to: configFile, options: .atomic)
    } else {
      try? fm.removeItem(at: configFile)
      if !dirExistedBefore {
        let remaining = (try? fm.contentsOfDirectory(atPath: configDir.path)) ?? []
        if remaining.isEmpty {
          try? fm.removeItem(at: configDir)
        }
      }
    }
  }
}

/// 覆盖核心引擎完整跨语言业务流程与快照恢复闭环的端到端测试套件。
@Suite("E2E: UniFFI Core Workflows", .serialized)
struct CoreE2ETests {
  private static let syntheticPayloadBytes = 4_096  // 合成测试文件使用的统一字节大小
  private static let duplicateMinThresholdBytes: UInt64 = 1_024  // 沙盒重复文件扫描的最小体积阈值

  /// 验证引擎健康检查、异步软件扫描进度流以及扫描缓存一致性闭环。
  @Test("RustOhMyMacEngine completes health check, streaming software scan, and cache consistency")
  func healthCheckScanStreamAndCacheConsistency() async throws {
    let engine = RustOhMyMacEngine()
    let health = engine.health()

    #expect(!health.engineVersion.isEmpty)
    #expect(!health.rustTarget.isEmpty)
    #expect(["aarch64", "x86_64"].contains(health.hostArch))
    #expect(health.registeredProviders.contains("app_bundle"))
    #expect(health.registeredProviders.contains("homebrew"))

    let progressEvents = Mutex<[ScanProgressEvent]>([])
    let scannedItems = try await engine.scanSoftware { event in
      progressEvents.withLock { $0.append(event) }
    }

    let events = progressEvents.withLock { $0 }
    #expect(!events.isEmpty)
    #expect(events.allSatisfy { $0.fractionCompleted >= 0.0 && $0.fractionCompleted <= 1.0 })
    #expect(!scannedItems.isEmpty)
    #expect(
      scannedItems.allSatisfy { !$0.id.isEmpty && !$0.name.isEmpty && !$0.installPath.isEmpty })

    let cachedItems = engine.cachedSoftware()
    #expect(cachedItems.count == scannedItems.count)
    #expect(Set(cachedItems.map(\.id)) == Set(scannedItems.map(\.id)))
  }

  /// 验证隔离沙盒中的合成重复文件与多版本旧安装包精准检出及主副本保留闭环。
  @Test(
    "RustOhMyMacEngine deep cleanup detects sandbox duplicates and old installers with primary retention"
  )
  func sandboxDeepCleanupDuplicatesAndInstallers() async throws {
    let engine = RustOhMyMacEngine()
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-e2e-cleanup-\(UUID().uuidString)", isDirectory: true)
    let docsDir = sandbox.appendingPathComponent("Documents", isDirectory: true)
    let downloadsDir = sandbox.appendingPathComponent("Downloads", isDirectory: true)
    try FileManager.default.createDirectory(at: docsDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: downloadsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let duplicatePayload = Data(repeating: 0x4D, count: Self.syntheticPayloadBytes)
    try duplicatePayload.write(to: docsDir.appendingPathComponent("architecture-spec.pdf"))
    try duplicatePayload.write(to: downloadsDir.appendingPathComponent("architecture-spec (1).pdf"))
    try duplicatePayload.write(
      to: downloadsDir.appendingPathComponent("architecture-spec copy.pdf")
    )

    try Data(repeating: 0x11, count: Self.syntheticPayloadBytes).write(
      to: downloadsDir.appendingPathComponent("Raycast-1.88.0.dmg")
    )
    try Data(repeating: 0x22, count: Self.syntheticPayloadBytes).write(
      to: downloadsDir.appendingPathComponent("Raycast-1.92.0.dmg")
    )
    try Data(repeating: 0x33, count: Self.syntheticPayloadBytes).write(
      to: downloadsDir.appendingPathComponent("Raycast-1.95.0.dmg")
    )

    let config = CleanupConfig(
      staleProjectDays: 30,
      projectRoots: [],
      autoDetectProjectRoots: false,
      scanDirectories: [docsDir.path, downloadsDir.path],
      duplicateMinBytes: Self.duplicateMinThresholdBytes,
      enabledCategories: [.duplicateFiles, .oldInstallers]
    )

    let eventsBox = Mutex<[ScanProgressEvent]>([])
    let report = try await engine.scanDeepCleanup(config: config) { event in
      eventsBox.withLock { $0.append(event) }
    }

    let events = eventsBox.withLock { $0 }
    #expect(!events.isEmpty)
    #expect(events.last?.stage == "completed")

    let cachedReport = try #require(engine.cachedCleanupReport())
    #expect(cachedReport.items.count == report.items.count)
    #expect(cachedReport.totalReclaimableBytes == report.totalReclaimableBytes)

    let dupItems = report.items.filter { $0.category == .duplicateFiles }
    #expect(dupItems.count == 3)
    #expect(dupItems.filter(\.isGroupPrimary).count == 1)
    #expect(
      dupItems.contains {
        $0.isGroupPrimary && $0.title == "architecture-spec.pdf" && !$0.recommendedSelected
      }
    )
    #expect(dupItems.filter { !$0.isGroupPrimary && $0.recommendedSelected }.count == 2)
    #expect(Set(dupItems.compactMap(\.groupID)).count == 1)

    let installerItems = report.items.filter { $0.category == .oldInstallers }
    #expect(installerItems.count == 3)
    #expect(installerItems.filter(\.isGroupPrimary).count == 1)
    #expect(
      installerItems.contains {
        $0.isGroupPrimary && $0.title == "Raycast-1.95.0.dmg" && !$0.recommendedSelected
      }
    )
    #expect(installerItems.filter { !$0.isGroupPrimary && $0.recommendedSelected }.count == 2)
    #expect(Set(installerItems.compactMap(\.groupID)).count == 1)
    #expect(report.totalReclaimableBytes > 0)
    #expect(report.safeReclaimableBytes > 0)
  }

  /// 验证深度清理配置保存、忽略路径跨引擎持久化生效以及宿主机配置零污染还原。
  @Test("Cleanup config persistence and ignored paths round-trip across engine instances safely")
  func cleanupConfigAndIgnoredPathPersistenceLoop() async throws {
    let configGuard = HostCleanupConfigGuard.capture()
    defer { configGuard.restore() }

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-e2e-config-\(UUID().uuidString)", isDirectory: true)
    let docsDir = sandbox.appendingPathComponent("Documents", isDirectory: true)
    let downloadsDir = sandbox.appendingPathComponent("Downloads", isDirectory: true)
    try FileManager.default.createDirectory(at: docsDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: downloadsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let dupPayload = Data(repeating: 0x6B, count: Self.syntheticPayloadBytes)
    let ignoredDuplicate = downloadsDir.appendingPathComponent("manual (1).pdf")
    try dupPayload.write(to: docsDir.appendingPathComponent("manual.pdf"))
    try dupPayload.write(to: ignoredDuplicate)
    try Data(repeating: 0x71, count: Self.syntheticPayloadBytes).write(
      to: downloadsDir.appendingPathComponent("OrbStack-1.6.0.dmg")
    )
    try Data(repeating: 0x72, count: Self.syntheticPayloadBytes).write(
      to: downloadsDir.appendingPathComponent("OrbStack-1.8.0.dmg")
    )

    let writerEngine = RustOhMyMacEngine()
    let customConfig = CleanupConfig(
      staleProjectDays: 45,
      projectRoots: [],
      autoDetectProjectRoots: false,
      scanDirectories: [docsDir.path, downloadsDir.path],
      duplicateMinBytes: Self.duplicateMinThresholdBytes,
      enabledCategories: [.duplicateFiles, .oldInstallers],
      ignoredPaths: []
    )
    let savedConfig = try writerEngine.saveCleanupConfig(customConfig)
    #expect(savedConfig.staleProjectDays == 45)

    let afterIgnore = try writerEngine.addCleanupIgnoredPath(ignoredDuplicate.path)
    #expect(afterIgnore.ignoredPaths.contains(ignoredDuplicate.path))
    let idempotentIgnore = try writerEngine.addCleanupIgnoredPath(ignoredDuplicate.path)
    #expect(idempotentIgnore.ignoredPaths.count == afterIgnore.ignoredPaths.count)

    let reloadedEngine = RustOhMyMacEngine()
    let loadedConfig = reloadedEngine.cleanupConfig()
    #expect(loadedConfig.staleProjectDays == 45)
    #expect(loadedConfig.ignoredPaths.contains(ignoredDuplicate.path))

    let report = try await reloadedEngine.scanDeepCleanup(config: nil, onProgress: nil)
    #expect(report.items.filter { $0.category == .duplicateFiles }.isEmpty)
    #expect(report.items.filter { $0.category == .oldInstallers }.count == 2)
  }

  /// 验证环境快照清单导出、磁盘读写反序列化、脚本渲染与跨场景恢复差异计划闭环。
  @Test(
    "ManifestService completes JSON round-trip, Brewfile export, and full restore diff planning")
  func manifestExportBrewfileAndRestoreDiffWorkflow() async throws {
    let engine = RustOhMyMacEngine()
    let liveSample = try await engine.scanSoftware(onProgress: nil).prefix(5)
    let fixtureItems = Self.makeManifestFixtureItems()
    let combinedItems = Array(liveSample) + fixtureItems
    let updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
      "e2e:indep:raycast": .upToDate(
        latestVersion: "1.95.0",
        channel: .caskCatalog,
        adoptableCaskToken: "raycast"
      ),
      "e2e:indep:custom": .updateAvailable(
        latestVersion: "2.1.0",
        channel: .sparkle,
        actionURL: URL(string: "https://example.test/custom/download")
      ),
    ]
    let rules = [
      UserUpdateRule(
        targetKey: "brew:formula:fd",
        appName: "fd",
        kind: .ignoreVersion("10.2.0")
      )
    ]

    let manifest = ManifestService.exportManifest(
      from: combinedItems,
      updateStatuses: updateStatuses,
      updateRules: rules
    )

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-e2e-manifest-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let manifestFile = sandbox.appendingPathComponent("snapshot.ohmymac.json")
    let encodedJSON = try ManifestService.encodeJSON(manifest)
    try encodedJSON.write(to: manifestFile, options: .atomic)
    let decoded = try ManifestService.decodeJSON(try Data(contentsOf: manifestFile))

    #expect(decoded.schemaVersion == 1)
    #expect(decoded.taps.contains("oven-sh/bun"))
    #expect(decoded.formulae.contains { $0.token == "ripgrep" && $0.isPinned })
    #expect(!decoded.formulae.contains { $0.token == "e2e-transitive-dep" })
    #expect(decoded.casks.contains { $0.token == "ghostty" && $0.appdir == "/Applications/Dev" })
    #expect(decoded.masApps.contains { $0.appID == 497_799_835 })
    #expect(decoded.updateRules.count == 1)

    let brewfile = ManifestService.renderBrewfile(decoded)
    #expect(brewfile.contains("tap \"oven-sh/bun\""))
    #expect(brewfile.contains("brew \"ripgrep\""))
    #expect(!brewfile.contains("brew \"e2e-transitive-dep\""))
    #expect(brewfile.contains("cask \"ghostty\""))
    #expect(brewfile.contains("cask \"raycast\""))
    #expect(brewfile.contains("mas \"Xcode\", id: 497799835"))

    let fixtureOnlyManifest = ManifestService.exportManifest(
      from: fixtureItems,
      updateStatuses: updateStatuses,
      updateRules: rules
    )
    let partialInstalled = [fixtureItems[0], fixtureItems[2]]
    let fullToolPlan = ManifestService.planRestore(
      manifest: fixtureOnlyManifest,
      installedItems: partialInstalled,
      hasHomebrew: true,
      hasMas: true
    )
    #expect(fullToolPlan.alreadyInstalled.count == 2)
    #expect(fullToolPlan.installableMissing.count == 2)
    #expect(fullToolPlan.manualOnly.map(\.name) == ["CustomStudio"])
    #expect(
      fullToolPlan.installableMissing.contains {
        $0.action == .installCask(token: "raycast", appdir: nil)
      }
    )
    #expect(
      fullToolPlan.installableMissing.contains {
        $0.action == .installMas(appID: 497_799_835)
      }
    )

    let cleanHostPlan = ManifestService.planRestore(
      manifest: fixtureOnlyManifest,
      installedItems: [],
      hasHomebrew: false,
      hasMas: false
    )
    #expect(cleanHostPlan.alreadyInstalled.isEmpty)
    #expect(cleanHostPlan.installableMissing.isEmpty)
    #expect(cleanHostPlan.manualOnly.count == 5)
  }

  /// 验证 Swift 经由 UniFFI 调用隔离 Rust SQLite 存储完成历史记录、忽略规则与养护偏好全链路闭环。
  @Test(
    "UniFFI persistence round-trip: activities, global ignore rules, and Smart Care preferences")
  func uniffiPersistenceRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let event = try engine.recordActivity(
      NewActivityEvent(
        module: .cleanup,
        action: "deep_cleanup",
        title: "E2E 清理验证",
        detail: "释放 2 MB",
        reclaimedBytes: 2_097_152,
        itemCount: 3,
        status: .succeeded
      )
    )
    #expect(event.module == .cleanup)
    #expect(event.reclaimedBytes == 2_097_152)

    let listed = try engine.listActivities(limit: 10, module: .cleanup)
    #expect(listed.count == 1)
    #expect(listed.first?.id == event.id)

    let summary = try engine.activitySummary()
    #expect(summary.totalEvents == 1)
    #expect(summary.totalReclaimedBytes == 2_097_152)
    #expect(summary.totalItemsProcessed == 3)

    let rule = try engine.addIgnoreRule(
      NewIgnoreRule(
        scope: .global,
        matchKind: .pathPrefix,
        target: "/Users/e2e/ProtectedRepo/",
        note: "E2E 保留目录"
      )
    )
    #expect(rule.target == "/Users/e2e/ProtectedRepo")
    #expect(try engine.listIgnoreRules(scope: .global).count == 1)
    #expect(try engine.removeIgnoreRule(id: rule.id))
    #expect(try engine.listIgnoreRules(scope: nil).isEmpty)

    let customPrefs = SmartCarePreferences(
      includeCleanup: true,
      includeProtection: false,
      includePerformance: true,
      includeUpdates: true,
      includeClutter: false,
      deepScanEnabled: true
    )
    let savedPrefs = try engine.saveSmartCarePreferences(customPrefs)
    #expect(savedPrefs == customPrefs)
    #expect(try engine.smartCarePreferences() == customPrefs)
    #expect(try engine.clearActivities() == 1)

    let score = try engine.macHealthScore()
    #expect(score.score <= 100)
    #expect(score.factors.count == 5)

    let progressEvents = Mutex<[ScanProgressEvent]>([])
    let fastPrefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: true,
      includePerformance: true,
      includeUpdates: false,
      includeClutter: false,
      deepScanEnabled: false
    )
    let report = try await engine.runSmartCareScan(
      operationID: "e2e-sc-scan",
      preferences: fastPrefs
    ) { event in
      progressEvents.withLock { $0.append(event) }
    }
    #expect(report.cards.count == 5)
    #expect(report.cards[1].status == .plannedSlot)
    #expect(report.cards[2].status != .plannedSlot)
    #expect(report.cards[1].targetSection == "protection")
    #expect(report.cards[2].targetSection == "performance")
    #expect(!progressEvents.withLock { $0 }.isEmpty)
    #expect(try engine.lastSmartCareReport() == report)

    let maintOverview = await engine.maintenanceOverview()
    #expect(maintOverview.tasks.count == 8)
    #expect(maintOverview.recommendedTaskCount == 4)
    #expect(!maintOverview.volumes.isEmpty)

    let maintLogs = Mutex<[MaintenanceLogEvent]>([])
    let maintReport = try await engine.runMaintenanceTasks(
      MaintenanceRunRequest(
        taskIDs: [.reindexSpotlight],
        targetVolume: "/System/Volumes/VM",
        operationID: "e2e-maint-sec"
      )
    ) { evt in
      maintLogs.withLock { $0.append(evt) }
    }
    #expect(maintReport.blockedCount == 1)
    #expect(maintReport.results.first?.status == .blocked)
    #expect(!maintLogs.withLock { $0 }.isEmpty)
  }

  /// 验证 UniFFI 跨语言异步签名公证采集与重置活动记录持久化完整闭环。
  @Test("UniFFI security metadata enrichment resolves real app signatures without slowing scan")
  func uniffiSecurityMetadataEnrichmentRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let scanned = try await engine.scanSoftware(onProgress: nil)
    #expect(!scanned.isEmpty)

    let targetApp = try #require(
      scanned.first(where: { $0.installPath == "/System/Applications/Calculator.app" })
        ?? scanned.first(where: { $0.isAppBundleCandidate })
    )
    let enriched = try await engine.enrichSoftwareSecurityMetadata(
      appIDs: [targetApp.id],
      operationID: "e2e-security-enrich"
    )
    let resolved = try #require(enriched.first(where: { $0.id == targetApp.id }))
    #expect(resolved.codeSignStatus != .unknown)
    #expect(resolved.notarizationStatus != .unknown)
    if resolved.installPath == "/System/Applications/Calculator.app" {
      #expect(resolved.codeSignStatus == .signedValid)
      #expect(resolved.notarizationStatus == .systemBuiltIn)
      #expect(!resolved.isLegacy32Bit)
    }
  }

  /// 构造覆盖全软件安装来源与边界条件的端到端清单测试条目。
  private static func makeManifestFixtureItems() -> [SoftwareItem] {
    [
      SoftwareItem(
        id: "e2e:formula:ripgrep",
        name: "ripgrep",
        version: "14.1.1",
        source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/ripgrep",
        brewToken: "ripgrep",
        brewTap: "oven-sh/bun",
        installedOnRequest: true,
        isPinned: true
      ),
      SoftwareItem(
        id: "e2e:formula:dep",
        name: "e2e-transitive-dep",
        version: "1.0.0",
        source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/e2e-transitive-dep",
        brewToken: "e2e-transitive-dep",
        installedOnRequest: false
      ),
      SoftwareItem(
        id: "e2e:cask:ghostty",
        name: "Ghostty",
        bundleID: "com.mitchellh.ghostty",
        version: "1.1.0",
        source: .homebrewCask,
        installPath: "/Applications/Dev/Ghostty.app",
        brewToken: "ghostty",
        brewTap: "homebrew/cask"
      ),
      SoftwareItem(
        id: "e2e:mas:xcode",
        name: "Xcode",
        bundleID: "com.apple.dt.Xcode",
        version: "16.3",
        source: .appStore,
        installPath: "/Applications/Xcode.app",
        masAppID: 497_799_835
      ),
      SoftwareItem(
        id: "e2e:indep:raycast",
        name: "Raycast",
        bundleID: "com.raycast.macos",
        version: "1.95.0",
        source: .appBundle,
        installPath: "/Applications/Raycast.app"
      ),
      SoftwareItem(
        id: "e2e:indep:custom",
        name: "CustomStudio",
        bundleID: "com.example.customstudio",
        version: "2.0.0",
        source: .appBundle,
        installPath: "/Applications/CustomStudio.app"
      ),
      SoftwareItem(
        id: "e2e:system:safari",
        name: "Safari",
        bundleID: "com.apple.Safari",
        version: "18.3",
        source: .system,
        installPath: "/System/Applications/Safari.app",
        isProtected: true
      ),
    ]
  }
}
