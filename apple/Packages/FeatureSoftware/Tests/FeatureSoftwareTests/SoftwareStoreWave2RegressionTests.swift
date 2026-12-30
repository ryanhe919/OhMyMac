// 覆盖 Wave 2-C 软件管理跨模块同步、忽略规则桥接、活动广播、废纸篓对账、孤立 AI 结论与单一真源谓词回归测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSoftware

/// 覆盖 Wave 2-C 软件管理全部修复项的回归测试套件。
@MainActor
@Suite("Unit: FeatureSoftware Wave 2-C Regressions")
struct SoftwareStoreWave2RegressionTests {
  /// 验证忽略全部更新与恢复忽略会双向镜像 SQLite 应用规则并广播变更事件。
  @Test("ignoreAllUpdates and restoreIgnoredRule mirror SQLite IgnoreScope.applications and bus")
  func ignoreAllAndRestoreMirrorSQLiteAndPublishEvents() async throws {
    let cask = SoftwareItem(
      id: "brew:cask:raycast", name: "Raycast", bundleID: "com.raycast.macos", version: "1.80.0",
      source: .homebrewCask, installPath: "/Applications/Raycast.app", brewToken: "raycast",
      installedOnRequest: true
    )
    let engine = Wave2SoftwareEngine(
      items: [cask],
      outdated: [
        BrewOutdatedEntry(
          token: "raycast", isCask: true, installedVersions: ["1.80.0"], currentVersion: "1.90.0")
      ]
    )
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-ign-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [cask], engine: engine, bus: bus, rulesURL: rulesURL
    )
    await store.checkUpdates()
    #expect(store.updateStatus(for: cask).isUpdateAvailable)

    await store.ignoreAllUpdates(for: cask)
    #expect(store.updateStatus(for: cask).isMutedOrPinned)
    #expect(
      (try engine.listIgnoreRules(scope: .applications)).map(\.target) == ["brew:cask:raycast"])
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 1)
      )
    )
    #expect(
      events.contains(
        .ignoreRulesUpdated(
          source: .software, scope: .applications,
          addedTargets: ["brew:cask:raycast"], removedTargets: []
        )
      )
    )

    events.removeAll()
    await store.restoreIgnoredRule(for: cask)
    #expect(store.updateStatus(for: cask).isUpdateAvailable)
    #expect((try engine.listIgnoreRules(scope: .applications)).isEmpty)
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 0)
      )
    )
    #expect(
      events.contains(
        .ignoreRulesUpdated(
          source: .software, scope: .applications,
          addedTargets: [], removedTargets: ["brew:cask:raycast"]
        )
      )
    )
  }

  /// 验证单版本忽略、版本固定广播以及外部设置页添加和删除全局/应用忽略规则后的实时联动。
  @Test("ignoreCurrentUpdateVersion, toggleBrewPin, and external Settings ignore rules sync")
  func ignoreVersionPinAndExternalSettingsIgnoreRulesSync() async throws {
    let cask = SoftwareItem(
      id: "brew:cask:raycast", name: "Raycast", bundleID: "com.raycast.macos", version: "1.80.0",
      source: .homebrewCask, installPath: "/Applications/Raycast.app", brewToken: "raycast",
      installedOnRequest: true
    )
    let formula = SoftwareItem(
      id: "brew:formula:fd", name: "fd", version: "9.0.0", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/fd", brewToken: "fd", installedOnRequest: true
    )
    let engine = Wave2SoftwareEngine(
      items: [cask, formula],
      outdated: [
        BrewOutdatedEntry(
          token: "raycast", isCask: true, installedVersions: ["1.80.0"], currentVersion: "1.90.0"),
        BrewOutdatedEntry(
          token: "fd", isCask: false, installedVersions: ["9.0.0"], currentVersion: "10.0.0"),
      ]
    )
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-pin-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [cask, formula], engine: engine, bus: bus, rulesURL: rulesURL
    )
    await store.checkUpdates()

    await store.ignoreCurrentUpdateVersion(for: cask)
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 1)
      )
    )

    events.removeAll()
    await store.toggleBrewPin(for: formula)
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 1)
      )
    )

    await store.restoreIgnoredRule(for: cask)
    #expect(store.updateStatus(for: cask).isUpdateAvailable)

    let added = try engine.addIgnoreRule(
      NewIgnoreRule(
        scope: .global, matchKind: .pathPrefix, target: "/Applications/Raycast.app",
        note: "Settings ignore"
      )
    )
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings, scope: .global,
        addedTargets: ["/Applications/Raycast.app"], removedTargets: []
      )
    )
    await waitUntil { store.updateStatus(for: cask).isMutedOrPinned }
    #expect(store.updateStatus(for: cask).isMutedOrPinned)
    #expect(!store.selectedUpdateAppIDs.contains(cask.id))

    _ = try engine.removeIgnoreRule(id: added.id)
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings, scope: .global,
        addedTargets: [], removedTargets: ["/Applications/Raycast.app"]
      )
    )
    await waitUntil { store.updateStatus(for: cask).isUpdateAvailable }
    #expect(store.updateStatus(for: cask).isUpdateAvailable)
  }

  /// 验证二进制移入废纸篓失败时绝不误报 softwareChanged，且真正卸载应用与启动项时会清空关联缓存并保证先写活动再对账。
  @Test("executeTrash checks actual moved paths, emits launchItemsChanged, and invalidates caches")
  func executeTrashActualRemovalAndCacheInvalidation() async throws {
    let fm = FileManager.default
    let tag = UUID().uuidString
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-w2c-trash-\(tag)", isDirectory: true)
    let fakeApp = sandbox.appendingPathComponent("DemoTrash.app", isDirectory: true)
    let cacheFile = sandbox.appendingPathComponent("omm-w2c-cache-\(tag).bin")
    let launchPlist = sandbox.appendingPathComponent("com.example.w2c.\(tag).plist")
    try fm.createDirectory(at: fakeApp, withIntermediateDirectories: true)
    try Data(repeating: 0x11, count: 256).write(to: cacheFile)
    try Data("<plist/>".utf8).write(to: launchPlist)
    defer { cleanupTrashSandbox(sandbox: sandbox, tag: tag) }

    let app = SoftwareItem(
      id: "app:\(fakeApp.path)", name: "DemoTrash", bundleID: "com.example.demotrash",
      version: "1.0", source: .appBundle, installPath: fakeApp.path
    )
    let engine = Wave2SoftwareEngine(items: [app])
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let store = makeIsolatedSoftwareStore(
      items: [app], engine: engine, bus: bus,
      rulesURL: sandbox.appendingPathComponent("rules.json"),
      extensionInventory: ExtensionInventory.rebuilt(items: [
        ExtensionItem(
          id: "ext:demo", name: "DemoExt", identifier: "com.example.demotrash.ext",
          category: .appExtensionAndWidget, scope: .system,
          path: "\(fakeApp.path)/Contents/PlugIns/DemoExt.appex"
        )
      ])
    )
    store.launchItemsByAppID[app.id] = [
      LaunchItemRecord(
        id: "l1", label: "com.example.w2c", plistPath: launchPlist.path, scope: .userAgent
      )
    ]
    store.tccResultsByAppID[app.id] = TccInspectionResult(
      permissions: [], systemDBRestricted: false, userDBRestricted: false
    )

    let failedBin = AssociatedArtifact(
      id: "bad-bin", path: "/System/Applications/Fail.app", displayName: "Fail.app",
      sizeBytes: 1_000, confidence: .exact, category: .appBinary, reason: "binary"
    )
    let goodCache = AssociatedArtifact(
      id: "good-cache", path: cacheFile.path, displayName: cacheFile.lastPathComponent,
      sizeBytes: 256, confidence: .exact, category: .cache, reason: "cache", safeToClean: true
    )
    await store.executeTrash(artifacts: [failedBin, goodCache], quitRunningApps: [])
    #expect(
      !events.contains {
        if case .softwareChanged = $0 { return true }
        return false
      })
    #expect(store.extensionInventory != nil)

    events.removeAll()
    let realBin = AssociatedArtifact(
      id: "real-bin", path: fakeApp.path, displayName: "DemoTrash.app",
      sizeBytes: 512, confidence: .exact, category: .appBinary, reason: "binary"
    )
    let realLaunch = AssociatedArtifact(
      id: "real-launch", path: launchPlist.path, displayName: launchPlist.lastPathComponent,
      sizeBytes: 128, confidence: .exact, category: .launchAgent, reason: "launch"
    )
    engine.setItems([])
    store.pendingTrashRequest = TrashConfirmationRequest(
      title: "Uninstall", subtitle: "Uninstall", isDestructiveUninstall: true,
      artifacts: [realBin, realLaunch], relatedApps: [app], runningApps: []
    )
    await store.executeTrash(artifacts: [realBin, realLaunch], quitRunningApps: [])

    #expect(
      events.contains {
        if case .softwareChanged(let ids, _, _) = $0 { return ids == ["com.example.demotrash"] }
        return false
      })
    #expect(
      events.contains {
        if case .launchItemsChanged(let src, let paths) = $0 {
          return src == .software && WorkspacePathMatcher.matches(launchPlist.path, against: paths)
        }
        return false
      })
    #expect(events.contains(.activityRecorded(source: .software)))
    #expect(store.extensionInventory == nil)
    #expect(store.launchItemsByAppID.isEmpty)
    #expect(store.tccResultsByAppID.isEmpty)

    let actIdx = engine.operationOrder.lastIndex { $0.hasPrefix("recordActivity:") }
    let recIdx = engine.operationOrder.lastIndex { $0 == "reconcileRemovedPaths" }
    #expect(actIdx != nil && recIdx != nil && (actIdx ?? 1) < (recIdx ?? 0))
  }

  /// 验证外部删除应用与启动项、进程终止事件以及选择收敛能同步清理全部过期内部缓存。
  @Test(
    "External filesRemoved, processTerminated, and reconcileSelection prune stale software state")
  func externalSyncAndReconcileSelectionPruneStaleState() {
    let appA = SoftwareItem(
      id: "app-a", name: "AppA", bundleID: "com.example.appa", source: .appBundle,
      installPath: "/Applications/AppA.app"
    )
    let appB = SoftwareItem(
      id: "app-b", name: "AppB", bundleID: "com.example.appb", source: .appBundle,
      installPath: "/Applications/AppB.app"
    )
    let engine = Wave2SoftwareEngine(items: [appA, appB])
    let bus = WorkspaceMutationBus()
    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-sync-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [appA, appB], engine: engine, bus: bus, rulesURL: rulesURL
    )
    store.updateStatuses = [
      appA.id: .updateAvailable(latestVersion: "2.0", channel: .sparkle),
      appB.id: .updateAvailable(latestVersion: "3.0", channel: .sparkle),
    ]
    store.selectedUpdateAppIDs = [appA.id, appB.id]
    store.focusedUpdateAppID = appA.id
    store.launchItemsByAppID[appB.id] = [
      LaunchItemRecord(
        id: "lb1", label: "com.example.appb.agent",
        plistPath: "/Users/demo/Library/LaunchAgents/com.example.appb.agent.plist",
        scope: .userAgent
      )
    ]
    store.runningBundleIDs = ["com.example.fake.terminated"]
    store.runningPaths = ["/Applications/FakeTerminated.app"]

    bus.publish(
      .filesRemoved(
        source: .spaceLens, itemIDs: [],
        paths: [
          "/Applications/AppA.app",
          "/Users/demo/Library/LaunchAgents/com.example.appb.agent.plist",
        ],
        movedToTrash: true
      )
    )
    #expect(store.items.map(\.id) == [appB.id])
    #expect(store.updateStatuses[appA.id] == nil)
    #expect(store.updateStatuses[appB.id] != nil)
    #expect(store.selectedUpdateAppIDs == [appB.id])
    #expect(store.focusedUpdateAppID == appB.id)
    #expect(store.launchItemsByAppID[appB.id]?.isEmpty == true)

    bus.publish(
      .processTerminated(
        source: .performance, pid: 4242,
        bundleID: "com.example.fake.terminated", processName: "FakeTerminated"
      )
    )
    #expect(!store.runningBundleIDs.contains("com.example.fake.terminated"))
    #expect(!store.runningPaths.contains("/Applications/FakeTerminated.app"))
  }

  /// 验证升级队列自动清理 Brew 缓存、广播文件移除、失效关联缓存并重新采集升级应用安全元数据。
  @Test(
    "upgradeItems cleans Brew cache, invalidates caches, re-enriches security, and publishes sync")
  func upgradeQueueCleansCacheInvalidatesAndReEnriches() async {
    let cask = SoftwareItem(
      id: "brew:cask:iterm2", name: "iTerm", bundleID: "com.googlecode.iterm2", version: "3.5.0",
      source: .homebrewCask, installPath: "/Applications/iTerm.app", brewToken: "iterm2",
      installedOnRequest: true
    )
    let engine = Wave2SoftwareEngine(
      items: [cask],
      outdated: [
        BrewOutdatedEntry(
          token: "iterm2", isCask: true, installedVersions: ["3.5.0"], currentVersion: "3.6.0")
      ]
    )
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-upg-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [cask], engine: engine, bus: bus, rulesURL: rulesURL,
      extensionInventory: ExtensionInventory.rebuilt(items: [])
    )
    store.autoCleanBrewCacheAfterUpgrade = true
    store.breakdowns[cask.id] = AppStorageBreakdown(
      appID: cask.id, binaryBytes: 1, cacheBytes: 1, userDataBytes: 0, otherBytes: 0, artifacts: [])
    store.launchItemsByAppID[cask.id] = []
    store.tccResultsByAppID[cask.id] = TccInspectionResult(
      permissions: [], systemDBRestricted: false, userDBRestricted: false)
    await store.checkUpdates()

    await store.upgradeItems([cask])
    await waitUntil { !engine.enrichAppIDsCalls.isEmpty }
    #expect(engine.brewCleanupCalls == [["iterm2"]])
    #expect(store.breakdowns[cask.id] == nil)
    #expect(store.launchItemsByAppID[cask.id] == nil)
    #expect(store.tccResultsByAppID[cask.id] == nil)
    #expect(store.extensionInventory == nil)
    #expect(engine.enrichAppIDsCalls.contains { $0 == [cask.id] })
    #expect(
      events.contains {
        if case .filesRemoved(let src, _, let paths, _) = $0 {
          return src == .software && !paths.isEmpty
        }
        return false
      })
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 1)
      )
    )
  }

  /// 验证纳管、安装 mas、快照恢复广播 softwareChanged，且扩展启停、启动项启停与 TCC 重置均广播活动记录。
  @Test("Adopt, installMas, manifestRestore, extensions, launchctl, and TCC reset publish events")
  func governanceAndExtensionBroadcasts() async throws {
    let cask = SoftwareItem(
      id: "brew:cask:iterm2", name: "iTerm", bundleID: "com.googlecode.iterm2", version: "3.5.0",
      source: .homebrewCask, installPath: "/Applications/iTerm.app", brewToken: "iterm2",
      installedOnRequest: true
    )
    let engine = Wave2SoftwareEngine(items: [cask])
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-gov-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [cask], engine: engine, bus: bus, rulesURL: rulesURL
    )

    await store.executeAdoptUpToDateCask(item: cask, token: "iterm2")
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 0)
      )
    )

    events.removeAll()
    await store.executeInstallMasCLI()
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 0)
      )
    )

    events.removeAll()
    await store.executeManifestRestore(items: [
      ManifestRestoreItem(
        id: "r1", name: "jq", detail: "brew install jq",
        action: .installFormula(token: "jq"), status: .missingInstallable
      )
    ])
    #expect(
      events.contains(
        .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 0)
      )
    )

    events.removeAll()
    let ext = ExtensionItem(
      id: "ext-1", name: "Ext1", identifier: "com.example.ext1",
      category: .appExtensionAndWidget, scope: .user, path: "/Users/demo/Ext1.appex",
      isEnabled: true, canToggle: true
    )
    await store.toggleExtension(ext, enabled: false)
    #expect(events.contains(.activityRecorded(source: .software)))

    events.removeAll()
    let launchRec = LaunchItemRecord(
      id: "l-1", label: "com.googlecode.iterm2.agent",
      plistPath: "/Users/demo/Library/LaunchAgents/com.googlecode.iterm2.agent.plist",
      scope: .userAgent
    )
    await store.executeToggleLaunchItem(app: cask, record: launchRec, enabled: false)
    #expect(events.contains(.activityRecorded(source: .software)))

    events.removeAll()
    let tccPerm = TccPermissionRecord(
      service: "kTCCServiceCamera", tccutilServiceName: "Camera", displayName: "相机",
      symbolName: "camera", allowed: true, scope: .user, settingsURL: nil
    )
    await store.executeResetTccPermission(app: cask, permission: tccPerm)
    #expect(events.contains(.tccPermissionsChanged(source: .software, bundleID: cask.bundleID)))
    #expect(events.contains(.activityRecorded(source: .software)))
    let tccActivity = try #require(
      engine.recordedActivities.last { $0.action == "revoke_tcc_permission" }
    )
    #expect(tccActivity.module == .protection)
    #expect(tccActivity.status == .succeeded)
  }

  /// 验证孤立残留 AI 结论按 groupID 回退解析、活跃操作扩展标记以及单一真源重置与空间选择谓词。
  @Test(
    "Orphan AI verdict fallback, hasActiveOperations, and canonical predicates work consistently")
  func orphanAIVerdictLookupActiveOperationsAndCanonicalPredicates() async throws {
    let orphanArt = AssociatedArtifact(
      id: "orphan-child-1", path: "/Users/demo/Library/Application Support/OldApp",
      displayName: "OldApp", sizeBytes: 4_096, confidence: .heuristic, category: .userData,
      reason: "orphan"
    )
    let brewCache = AssociatedArtifact(
      id: "brew-cache-1", path: "/Users/demo/Library/Caches/Homebrew",
      displayName: "Homebrew Cache", sizeBytes: 8_192, confidence: .exact,
      category: .homebrewCache, reason: "brew", safeToClean: true
    )
    let orphanGroup = OrphanLeftoverGroup(
      id: "grp-oldapp", inferredName: "OldApp", bundleID: "com.old.app",
      confidence: .heuristic, totalBytes: 4_096, artifacts: [orphanArt]
    )
    let report = GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 4_096, totalQuickCleanBytes: 8_192,
      appCacheSummaries: [], orphanGroups: [orphanGroup], quickCleanItems: [brewCache]
    )
    let engine = Wave2SoftwareEngine(items: [])
    let bus = WorkspaceMutationBus()
    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-pred-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [], engine: engine, bus: bus, rulesURL: rulesURL, spaceReport: report
    )
    store.selectedSpaceArtifactIDs = [orphanArt.id, brewCache.id]
    #expect(store.selectedSpaceArtifacts(matching: "OldApp").map(\.id) == [orphanArt.id])
    store.isUpgrading = true
    #expect(store.selectedSpaceArtifacts().map(\.id) == [orphanArt.id])
    store.isUpgrading = false

    store.requestTrash(
      artifacts: [orphanArt], title: "Clean", subtitle: "Orphan",
      isDestructiveUninstall: false, relatedApps: []
    )
    await waitUntil { store.pendingTrashRequest != nil }
    let request = try #require(store.pendingTrashRequest)
    #expect(request.aiLookupKey(for: orphanArt.id) == orphanGroup.id)

    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-w2c-123456", updatedAtEpochSecs: 1)
    ])
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: OrphanLookupAIReviewService(verdictsByID: [orphanGroup.id: .suspicious]),
      mutationBus: bus
    )
    _ = await coordinator.review(
      domain: .softwareLeftovers,
      items: [SoftwareAIReviewSupport.makeOrphanGroupInput(from: orphanGroup)]
    )
    let resolved = SoftwareAIReviewSupport.resolveTrashVerdict(
      for: orphanArt.id, request: request, coordinator: coordinator
    )
    #expect(resolved?.verdict == .suspicious)

    #expect(!store.hasActiveOperations)
    store.isScanning = true
    #expect(store.hasActiveOperations)
    store.isScanning = false
    store.isCheckingUpdates = true
    #expect(store.hasActiveOperations)
    store.isCheckingUpdates = false
    store.isScanningSpace = true
    #expect(store.hasActiveOperations)
    store.isScanningSpace = false
    store.isScanningExtensions = true
    #expect(store.hasActiveOperations)
    store.isScanningExtensions = false
    store.togglingExtensionIDs.insert("ext-1")
    #expect(store.hasActiveOperations)
    store.togglingExtensionIDs.removeAll()
    #expect(!store.hasActiveOperations)

    let normalApp = SoftwareItem(
      id: "a1", name: "App", source: .appBundle, installPath: "/Applications/App.app")
    let protectedApp = SoftwareItem(
      id: "a2", name: "Prot", source: .appBundle, installPath: "/Applications/Prot.app",
      isProtected: true)
    let systemApp = SoftwareItem(
      id: "a3", name: "Sys", source: .system, installPath: "/System/Applications/Sys.app")
    let formula = SoftwareItem(
      id: "a4", name: "jq", source: .homebrewFormula, installPath: "/opt/homebrew/Cellar/jq")
    #expect(normalApp.canResetAppData && SoftwareStore.canResetApp(normalApp))
    #expect(!protectedApp.canResetAppData && !SoftwareStore.canResetApp(protectedApp))
    #expect(!systemApp.canResetAppData && !SoftwareStore.canResetApp(systemApp))
    #expect(!formula.canResetAppData && !SoftwareStore.canResetApp(formula))
  }

  /// 清理沙盒目录与废纸篓中带指定测试标签的临时文件。
  private func cleanupTrashSandbox(sandbox: URL, tag: String) {
    let fm = FileManager.default
    try? fm.removeItem(at: sandbox)
    let trashURL = fm.homeDirectoryForCurrentUser.appendingPathComponent(
      ".Trash", isDirectory: true)
    if let entries = try? fm.contentsOfDirectory(at: trashURL, includingPropertiesForKeys: nil) {
      for entry in entries where entry.lastPathComponent.contains(tag) {
        try? fm.removeItem(at: entry)
      }
    }
  }
}
