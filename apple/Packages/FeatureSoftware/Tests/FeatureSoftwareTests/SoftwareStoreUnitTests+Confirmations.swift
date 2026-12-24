// 软件管理状态容器高危二次确认门控与废纸篓系统路径保护单元测试。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Testing

extension SoftwareStoreUnitTests {
  /// 验证各类高危操作二次确认门控请求的风险等级、命令预览与边界阻断逻辑。
  @Test("High-risk confirmation gates generate accurate risk levels, previews, and guards")
  func highRiskConfirmationGateGeneration() throws {
    let brewFormula = SoftwareItem(
      id: "brew:formula:ripgrep", name: "ripgrep", version: "14.1.0", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep", installedOnRequest: true)
    let adoptApp = SoftwareItem(
      id: "app:docker", name: "Docker", bundleID: "com.docker.docker", version: "4.39.0",
      source: .appBundle, installPath: "/Users/test/Applications/Docker.app",
      requiresAdminUpgrade: true)
    let sparkleApp = SoftwareItem(
      id: "app:sparkle", name: "SparkleTool", bundleID: "com.sparkle.tool", version: "1.0.0",
      source: .appBundle, installPath: "/Applications/SparkleTool.app")
    let masApp = SoftwareItem(
      id: "app:pages", name: "Pages", bundleID: "com.apple.iWork.Pages", version: "14.1",
      source: .appStore, installPath: "/Applications/Pages.app", masAppID: 409_201_541)
    let externalApp = SoftwareItem(
      id: "app:ext", name: "ManualApp", source: .appBundle,
      installPath: "/Applications/ManualApp.app")

    let sparkleURL = try #require(URL(string: "https://example.test/SparkleTool-2.0.zip"))
    let options = StoreFixtureOptions(updateStatuses: [
      brewFormula.id: .updateAvailable(
        latestVersion: "14.2.0", channel: .homebrewFormula,
        execution: .brewUpgrade(token: "ripgrep", isCask: false)),
      adoptApp.id: .updateAvailable(
        latestVersion: "4.41.0", channel: .caskCatalog,
        execution: .brewCaskAdopt(token: "docker", requiresAdmin: true, forceOverwrite: true)),
      sparkleApp.id: .updateAvailable(
        latestVersion: "2.0.0", channel: .sparkle,
        execution: .sparkleDirect(
          downloadURL: sparkleURL, edSignature: nil, expectedLength: nil,
          minimumSystemVersion: nil, releaseNotesURL: nil)),
      masApp.id: .updateAvailable(
        latestVersion: "14.2", channel: .appStore, execution: .masUpgrade(appID: 409_201_541)),
      externalApp.id: .updateAvailable(
        latestVersion: "2.0", channel: .caskCatalog, execution: .openExternal),
    ])
    let store = makeTestStore(
      items: [brewFormula, adoptApp, sparkleApp, masApp, externalApp],
      options: options
    )

    store.requestUpgradeConfirmation(for: [brewFormula])
    #expect(store.pendingHighRiskAction?.riskLevel == .elevated)
    #expect(store.pendingHighRiskAction?.copyableCommand == "brew upgrade ripgrep")

    store.requestUpgradeConfirmation(for: [adoptApp])
    #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
    #expect(store.pendingHighRiskAction?.copyableCommand?.contains("--force") == true)

    store.requestUpgradeConfirmation(for: [sparkleApp])
    #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
    #expect(store.pendingHighRiskAction?.copyableCommand == sparkleURL.absoluteString)

    store.requestUpgradeConfirmation(for: [brewFormula, masApp, externalApp])
    #expect(store.pendingHighRiskAction?.targets.count == 2)
    #expect(store.pendingHighRiskAction?.copyableCommand == nil)

    store.requestAdoptUpToDateCask(for: adoptApp, token: "docker")
    #expect(store.pendingHighRiskAction?.riskLevel == .elevated)
    #expect(store.pendingHighRiskAction?.copyableCommand?.contains("--adopt") == true)
    #expect(
      store.pendingHighRiskAction?.copyableCommand?.contains(
        "--appdir=/Users/test/Applications") == true)

    store.requestOpenUpgradeInTerminal(for: brewFormula)
    #expect(store.pendingHighRiskAction?.copyableCommand?.contains("ripgrep") == true)
    store.cancelPendingHighRiskAction()

    store.requestOpenUpgradeInTerminal(for: adoptApp)
    #expect(store.pendingHighRiskAction?.copyableCommand?.contains("--force") == true)
    store.cancelPendingHighRiskAction()

    store.requestOpenUpgradeInTerminal(for: externalApp)
    #expect(store.pendingHighRiskAction == nil)

    Self.assertGovernanceConfirmations(store: store, app: adoptApp)
    Self.assertRestoreAndCancelConfirmations(store: store, app: adoptApp)
  }

  /// 验证废纸篓确认请求对系统保护应用、受保护文件及受保护路径的逐层拦截。
  @Test("Trash confirmation and execution block protected system apps, artifacts, and paths")
  func trashConfirmationAndProtectedPathInterception() async throws {
    let protectedApp = SoftwareItem(
      id: "sys:safari", name: "Safari", bundleID: "com.apple.Safari", source: .system,
      installPath: "/System/Applications/Safari.app", isProtected: true)
    let normalApp = SoftwareItem(
      id: "app:demo", name: "Demo", bundleID: "com.example.demo", source: .appBundle,
      installPath: "/Applications/Demo.app")
    let lockedOnlyApp = SoftwareItem(
      id: "app:locked", name: "LockedOnly", bundleID: "com.example.locked", source: .appBundle,
      installPath: "/Applications/LockedOnly.app")

    let removableArtifact = AssociatedArtifact(
      id: "art-safe", path: "/tmp/demo-cache", displayName: "Demo Cache", sizeBytes: 4_096,
      confidence: .exact, category: .cache, reason: "cache", safeToClean: true)
    let protectedArtifact = AssociatedArtifact(
      id: "art-protected", path: "/System/Library/DemoCore", displayName: "Protected",
      sizeBytes: 8_192, confidence: .exact, category: .appBinary, reason: "system",
      isProtected: true)
    let adminArtifact = AssociatedArtifact(
      id: "art-admin", path: "/Library/PrivilegedHelperTools/com.example.demo",
      displayName: "Helper", sizeBytes: 2_048, confidence: .exact, category: .privilegedHelper,
      reason: "admin", requiresAdmin: true)
    let heuristicArtifact = AssociatedArtifact(
      id: "art-heur", path: "/tmp/demo-guess", displayName: "Guess", sizeBytes: 1_024,
      confidence: .heuristic, category: .cache, reason: "heuristic", safeToClean: true)

    let engine = UnitTestEngine(
      items: [protectedApp, normalApp, lockedOnlyApp],
      breakdowns: [
        normalApp.id: AppStorageBreakdown(
          appID: normalApp.id, binaryBytes: 0, cacheBytes: 4_096, userDataBytes: 0, otherBytes: 0,
          artifacts: [removableArtifact, protectedArtifact, adminArtifact, heuristicArtifact]),
        lockedOnlyApp.id: AppStorageBreakdown(
          appID: lockedOnlyApp.id, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0,
          artifacts: [protectedArtifact, adminArtifact]),
      ]
    )
    let store = makeTestStore(items: [protectedApp, normalApp, lockedOnlyApp], engine: engine)

    store.batchSelectedAppIDs = [protectedApp.id]
    await store.requestBatchUninstallSelectedApps()
    #expect(store.pendingTrashRequest == nil)

    store.batchSelectedAppIDs = [lockedOnlyApp.id]
    await store.requestBatchUninstallSelectedApps()
    #expect(store.pendingTrashRequest == nil)
    #expect(store.lastError != nil)
    store.dismissError()

    store.batchSelectedAppIDs = [protectedApp.id, normalApp.id]
    await store.requestBatchUninstallSelectedApps()
    await waitUntil { store.pendingTrashRequest != nil }
    let request = try #require(store.pendingTrashRequest)
    #expect(request.relatedApps.map(\.id) == [normalApp.id])
    #expect(request.artifacts.map(\.id) == [removableArtifact.id])
    #expect(request.isDestructiveAction)

    let busyStore = makeTestStore(
      items: [normalApp],
      options: StoreFixtureOptions(isUpgrading: true)
    )
    busyStore.requestTrash(
      artifacts: [removableArtifact], title: "Clean", subtitle: "Cache",
      isDestructiveUninstall: false, relatedApps: [normalApp])
    #expect(busyStore.pendingTrashRequest == nil)
    #expect(busyStore.lastError != nil)

    try await Self.assertProtectedPathExecutionAndSpaceSelection(store: store, engine: engine)
  }

  /// 验证后台启动项、隐私权限与工具安装二次确认门控。
  private static func assertGovernanceConfirmations(
    store: SoftwareStore,
    app: SoftwareItem
  ) {
    let daemon = LaunchItemRecord(
      id: "daemon-1", label: "com.docker.vmnetd",
      plistPath: "/Library/LaunchDaemons/com.docker.vmnetd.plist",
      scope: .globalDaemon, isLoaded: true, requiresAdmin: true)
    store.requestToggleLaunchItem(app: app, record: daemon, enabled: false)
    #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
    #expect(
      store.pendingHighRiskAction?.copyableCommand?.hasPrefix("sudo launchctl bootout") == true)

    let agent = LaunchItemRecord(
      id: "agent-1", label: "com.docker.helper",
      plistPath: "/Users/test/Library/LaunchAgents/com.docker.helper.plist",
      scope: .userAgent, isLoaded: false, requiresAdmin: false)
    store.requestToggleLaunchItem(app: app, record: agent, enabled: true)
    #expect(store.pendingHighRiskAction?.riskLevel == .elevated)
    #expect(store.pendingHighRiskAction?.copyableCommand?.contains("gui/") == true)

    let tcc = TccPermissionRecord(
      service: "kTCCServiceScreenCapture", tccutilServiceName: "ScreenCapture",
      displayName: "屏幕录制", symbolName: "rectangle", allowed: true, scope: .system,
      settingsURL: nil)
    store.requestResetTccPermission(app: app, permission: tcc)
    #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
    #expect(
      store.pendingHighRiskAction?.copyableCommand
        == "/usr/bin/tccutil reset ScreenCapture com.docker.docker")
    store.cancelPendingHighRiskAction()

    let unsupportedTcc = TccPermissionRecord(
      service: "kTCCServiceUnknown", tccutilServiceName: nil,
      displayName: "未知权限", symbolName: "questionmark", allowed: false, scope: .user,
      settingsURL: nil)
    store.requestResetTccPermission(app: app, permission: unsupportedTcc)
    #expect(store.pendingHighRiskAction == nil)

    store.requestInstallMasCLI()
    #expect(store.pendingHighRiskAction?.copyableCommand == "brew install mas")
    store.cancelPendingHighRiskAction()

    let noBrewStore = makeTestStore(
      items: [app],
      engine: UnitTestEngine(items: [app], homebrewInstalled: false)
    )
    noBrewStore.requestInstallMasCLI()
    #expect(noBrewStore.pendingHighRiskAction == nil)
  }

  /// 验证环境快照恢复与升级不同阶段的取消确认门控。
  private static func assertRestoreAndCancelConfirmations(
    store: SoftwareStore,
    app: SoftwareItem
  ) {
    let restoreItems = [
      ManifestRestoreItem(
        id: "r1",
        name: "ripgrep",
        detail: "brew install ripgrep",
        action: .installFormula(token: "ripgrep"),
        status: .missingInstallable
      ),
      ManifestRestoreItem(
        id: "r2",
        name: "Raycast",
        detail: "brew install --cask raycast",
        action: .installCask(token: "raycast", appdir: nil),
        status: .missingInstallable
      ),
      ManifestRestoreItem(
        id: "r3",
        name: "Pages",
        detail: "mas install 409201541",
        action: .installMas(appID: 409_201_541),
        status: .missingInstallable
      ),
      ManifestRestoreItem(
        id: "r4",
        name: "Manual",
        detail: "https://example.test",
        action: .manualLink(url: URL(string: "https://example.test")),
        status: .manualDownloadOnly
      ),
    ]
    store.requestManifestRestore(items: restoreItems)
    #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
    #expect(store.pendingHighRiskAction?.targets.count == 4)
    store.cancelPendingHighRiskAction()

    let busyStore = makeTestStore(
      items: [app],
      options: StoreFixtureOptions(
        isUpgrading: true,
        upgradeItemStates: [
          app.id: .running(stage: L10n.tr("store.stage.installing"), progress: 0.75)
        ],
        activeUpgradeItemID: app.id
      )
    )
    busyStore.requestCancelActiveUpgrade()
    #expect(busyStore.pendingHighRiskAction?.riskLevel == .destructive)
    busyStore.cancelPendingHighRiskAction()
    busyStore.requestUpgradeConfirmation(for: [app])
    #expect(busyStore.lastError != nil)
    #expect(busyStore.pendingHighRiskAction == nil)

    let downloadingStore = makeTestStore(
      items: [app],
      options: StoreFixtureOptions(
        isUpgrading: true,
        upgradeItemStates: [
          app.id: .running(stage: L10n.tr("store.stage.downloading"), progress: 0.25)
        ],
        activeUpgradeItemID: app.id
      )
    )
    downloadingStore.requestCancelActiveUpgrade()
    #expect(downloadingStore.pendingHighRiskAction == nil)
  }

  /// 验证废纸篓执行阶段拦截系统受保护路径及全局空间安全勾选规则。
  private static func assertProtectedPathExecutionAndSpaceSelection(
    store: SoftwareStore,
    engine: UnitTestEngine
  ) async throws {
    let tempRepo = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-git-guard-\(UUID().uuidString)", isDirectory: true)
    let gitDir = tempRepo.appendingPathComponent(".git", isDirectory: true)
    try FileManager.default.createDirectory(at: gitDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRepo) }

    let systemPathArtifact = AssociatedArtifact(
      id: "sys-lib", path: "/System/Library", displayName: "System Library", sizeBytes: 1_024,
      confidence: .exact, category: .cache, reason: "test", safeToClean: true)
    let gitArtifact = AssociatedArtifact(
      id: "git-dir", path: gitDir.path, displayName: ".git", sizeBytes: 512,
      confidence: .exact, category: .userData, reason: "test", safeToClean: true)

    await store.executeTrash(artifacts: [systemPathArtifact, gitArtifact], quitRunningApps: [])
    let receipt = try #require(store.lastTrashReceipt)
    #expect(receipt.movedCount == 0)
    #expect(receipt.movedPaths.isEmpty)
    #expect(receipt.failures.count == 2)
    #expect(engine.validatedPaths.contains("/System/Library"))
    #expect(engine.validatedPaths.contains(gitDir.path))
    #expect(FileManager.default.fileExists(atPath: gitDir.path))
    store.dismissTrashReceipt()
    #expect(store.lastTrashReceipt == nil)

    let report = GlobalSpaceReport(
      totalCacheBytes: 4_096,
      totalOrphanBytes: 2_048,
      totalQuickCleanBytes: 1_024,
      appCacheSummaries: [
        AppCacheSummary(
          appID: "sys:safari", appName: "Safari", source: .system,
          installPath: "/System/Applications/Safari.app", isProtected: true, cacheBytes: 2_048,
          artifactCount: 2, categoriesSummary: "缓存",
          artifacts: [
            AssociatedArtifact(
              id: "sys-cache-safe", path: "/tmp/safari-cache", displayName: "Cache",
              sizeBytes: 1_024, confidence: .exact, category: .cache, reason: "cache",
              safeToClean: true),
            AssociatedArtifact(
              id: "sys-cache-locked", path: "/System/Library/Caches/Safari",
              displayName: "Locked", sizeBytes: 1_024, confidence: .exact, category: .cache,
              reason: "locked", isProtected: true, safeToClean: true),
          ])
      ],
      orphanGroups: [
        OrphanLeftoverGroup(
          id: "orph-heur", inferredName: "Guess", bundleID: nil, confidence: .heuristic,
          totalBytes: 2_048,
          artifacts: [
            AssociatedArtifact(
              id: "heur-art", path: "/tmp/guess", displayName: "Guess", sizeBytes: 2_048,
              confidence: .heuristic, category: .cache, reason: "heur", safeToClean: true)
          ])
      ],
      quickCleanItems: [
        AssociatedArtifact(
          id: "quick-safe", path: "/tmp/quick", displayName: "Quick", sizeBytes: 1_024,
          confidence: .exact, category: .logs, reason: "logs", safeToClean: true)
      ]
    )
    #expect(
      SoftwareStore.defaultSafeSpaceSelection(from: report, includeSystem: false) == ["quick-safe"])
    #expect(
      SoftwareStore.defaultSafeSpaceSelection(from: report, includeSystem: true)
        == ["quick-safe", "sys-cache-safe"])
  }
}
