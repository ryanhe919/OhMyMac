// 覆盖跨模块总线同步裁剪、治理执行异常与回退、并发刷新防抖合并、环境快照与忽略规则边界测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureSoftware

extension SoftwareStoreUnitTests {
  /// 验证外部总线文件移除精确裁剪软件列表、空间报告、扩展清单与明细，并阻断自源事件重入。
  @Test("External filesRemoved prunes space, extensions, breakdowns and blocks self-source")
  func workspaceBusExternalPruningAndSelfSourceGuards() {
    let fixture = Self.makeExternalPruningFixture()
    let (store, _, bus) = makeCoverageStore(
      items: [fixture.appA, fixture.appB],
      spaceReport: fixture.spaceReport,
      extensionInventory: fixture.extensionInventory
    )
    store.breakdowns[fixture.appB.id] = AppStorageBreakdown(
      appID: fixture.appB.id, binaryBytes: 0, cacheBytes: 2_000, userDataBytes: 0, otherBytes: 0,
      artifacts: [fixture.droppedCache]
    )
    store.selectedSpaceArtifactIDs = fixture.allSpaceIDs

    bus.publish(
      .filesRemoved(
        source: .software,
        itemIDs: [],
        paths: [fixture.appA.installPath, fixture.droppedCache.path],
        movedToTrash: true
      )
    )
    #expect(store.items.count == 2)
    #expect(store.spaceReport?.totalCacheBytes == 3_500)

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: fixture.removedPaths,
        movedToTrash: true
      )
    )

    #expect(store.items.map(\.id) == [fixture.appB.id])
    #expect(store.spaceReport?.appCacheSummaries.count == 1)
    #expect(store.spaceReport?.appCacheSummaries.first?.cacheBytes == 1_000)
    #expect(store.spaceReport?.appCacheSummaries.first?.artifactCount == 1)
    #expect(store.spaceReport?.quickCleanItems.map(\.id) == ["q-keep"])
    #expect(store.spaceReport?.orphanGroups.count == 1)
    #expect(store.spaceReport?.orphanGroups.first?.totalBytes == 400)
    #expect(store.spaceReport?.totalCacheBytes == 1_000)
    #expect(store.spaceReport?.totalOrphanBytes == 400)
    #expect(store.spaceReport?.totalQuickCleanBytes == 300)
    #expect(store.selectedSpaceArtifactIDs == ["c-keep", "q-keep", "o-keep"])
    #expect(store.extensionInventory?.items.map(\.id) == ["ext-keep"])
    #expect(store.breakdowns[fixture.appB.id] == nil)
  }

  /// 构造跨模块外部删除裁剪测试所需的空间报告、扩展清单与待删路径夹具。
  private static func makeExternalPruningFixture() -> (
    appA: SoftwareItem,
    appB: SoftwareItem,
    droppedCache: AssociatedArtifact,
    spaceReport: GlobalSpaceReport,
    extensionInventory: ExtensionInventory,
    allSpaceIDs: Set<String>,
    removedPaths: Set<String>
  ) {
    let appA = SoftwareItem(
      id: "app:a", name: "AppA", bundleID: "com.example.appa", source: .appBundle,
      installPath: "/Applications/AppA.app", resolvedPath: "/Users/tester/RealApps/AppA.app"
    )
    let appB = SoftwareItem(
      id: "app:b", name: "AppB", bundleID: "com.example.appb", source: .appBundle,
      installPath: "/Applications/AppB.app"
    )
    let cacheKeep = AssociatedArtifact(
      id: "c-keep", path: "/Users/tester/Library/Caches/AppB/keep", displayName: "keep",
      sizeBytes: 1_000, confidence: .exact, category: .cache, reason: "cache", safeToClean: true
    )
    let cacheDrop = AssociatedArtifact(
      id: "c-drop", path: "/Users/tester/Library/Caches/AppB/drop", displayName: "drop",
      sizeBytes: 2_000, confidence: .exact, category: .cache, reason: "cache", safeToClean: true
    )
    let cacheOnlyDrop = AssociatedArtifact(
      id: "c-only", path: "/Users/tester/Library/Caches/OnlyDrop", displayName: "only",
      sizeBytes: 500, confidence: .exact, category: .cache, reason: "cache", safeToClean: true
    )
    let quickKeep = AssociatedArtifact(
      id: "q-keep", path: "/Users/tester/Library/Logs/keep.log", displayName: "keep.log",
      sizeBytes: 300, confidence: .exact, category: .logs, reason: "logs", safeToClean: true
    )
    let quickDrop = AssociatedArtifact(
      id: "q-drop", path: "/Users/tester/Library/Logs/drop.log", displayName: "drop.log",
      sizeBytes: 700, confidence: .exact, category: .logs, reason: "logs", safeToClean: true
    )
    let orphanKeep = AssociatedArtifact(
      id: "o-keep", path: "/Users/tester/Library/Application Support/OldA/keep",
      displayName: "keep", sizeBytes: 400, confidence: .exact, category: .userData,
      reason: "orphan", safeToClean: true
    )
    let orphanDrop = AssociatedArtifact(
      id: "o-drop", path: "/Users/tester/Library/Application Support/OldA/drop",
      displayName: "drop", sizeBytes: 600, confidence: .exact, category: .userData,
      reason: "orphan", safeToClean: true
    )
    let orphanAllDrop = AssociatedArtifact(
      id: "o-all-drop", path: "/Users/tester/Library/Application Support/OldB",
      displayName: "OldB", sizeBytes: 800, confidence: .exact, category: .userData,
      reason: "orphan", safeToClean: true
    )
    let spaceReport = GlobalSpaceReport(
      totalCacheBytes: 3_500, totalOrphanBytes: 1_800, totalQuickCleanBytes: 1_000,
      appCacheSummaries: [
        AppCacheSummary(
          appID: appB.id, appName: appB.name, source: .appBundle, installPath: appB.installPath,
          isProtected: false, cacheBytes: 3_000, artifactCount: 2, categoriesSummary: "缓存",
          artifacts: [cacheKeep, cacheDrop]
        ),
        AppCacheSummary(
          appID: "app:gone", appName: "Gone", source: .appBundle,
          installPath: "/Applications/Gone.app", isProtected: false, cacheBytes: 500,
          artifactCount: 1, categoriesSummary: "缓存", artifacts: [cacheOnlyDrop]
        ),
      ],
      orphanGroups: [
        OrphanLeftoverGroup(
          id: "grp-a", inferredName: "OldA", bundleID: "com.old.a", confidence: .exact,
          totalBytes: 1_000, artifacts: [orphanKeep, orphanDrop]
        ),
        OrphanLeftoverGroup(
          id: "grp-b", inferredName: "OldB", bundleID: "com.old.b", confidence: .exact,
          totalBytes: 800, artifacts: [orphanAllDrop]
        ),
      ],
      quickCleanItems: [quickKeep, quickDrop]
    )
    let extKeep = ExtensionItem(
      id: "ext-keep", name: "KeepExt", identifier: "com.ext.keep", category: .quickLookPlugin,
      scope: .user, path: "/Users/tester/Library/QuickLook/Keep.qlgenerator"
    )
    let extDrop = ExtensionItem(
      id: "ext-drop", name: "DropExt", identifier: "com.ext.drop", category: .quickLookPlugin,
      scope: .user, path: "/Users/tester/Library/QuickLook/Drop.qlgenerator"
    )
    let allIDs: Set<String> = [
      cacheKeep.id, cacheDrop.id, cacheOnlyDrop.id, quickKeep.id, quickDrop.id,
      orphanKeep.id, orphanDrop.id, orphanAllDrop.id,
    ]
    let removedPaths: Set<String> = [
      "/Users/tester/RealApps/AppA.app", cacheDrop.path, cacheOnlyDrop.path,
      quickDrop.path, orphanDrop.path, orphanAllDrop.path, extDrop.path,
    ]
    return (
      appA, appB, cacheDrop, spaceReport, ExtensionInventory.rebuilt(items: [extKeep, extDrop]),
      allIDs, removedPaths
    )
  }

  /// 验证外部 TCC 权限、启动项与忽略规则总线事件精准失效缓存并忽略自源与无关作用域事件。
  @Test(
    "WorkspaceMutationBus TCC, launch items, and ignoreRulesChanged events respect source and scope"
  )
  func workspaceBusTccLaunchAndIgnoreMutationSync() async {
    let appA = SoftwareItem(
      id: "brew:cask:appa", name: "AppA", bundleID: "com.example.AppA", version: "1.0",
      source: .homebrewCask, installPath: "/Applications/AppA.app", brewToken: "appa"
    )
    let appB = SoftwareItem(
      id: "brew:cask:appb", name: "AppB", bundleID: "com.example.AppB", version: "1.0",
      source: .homebrewCask, installPath: "/Applications/AppB.app", brewToken: "appb"
    )
    let (store, engine, bus) = makeCoverageStore(items: [appA, appB])
    let emptyTcc = TccInspectionResult(
      permissions: [], systemDBRestricted: false, userDBRestricted: false
    )
    store.tccResultsByAppID = [appA.id: emptyTcc, appB.id: emptyTcc]
    store.launchItemsByAppID = [
      appA.id: [
        LaunchItemRecord(
          id: "l1", label: "com.example.appa", plistPath: "/Users/t/a.plist", scope: .userAgent
        )
      ]
    ]

    bus.publish(.tccPermissionsChanged(source: .software, bundleID: "com.example.appa"))
    #expect(store.tccResultsByAppID.count == 2)

    bus.publish(.tccPermissionsChanged(source: .protection, bundleID: "COM.EXAMPLE.APPA"))
    #expect(store.tccResultsByAppID[appA.id] == nil)
    #expect(store.tccResultsByAppID[appB.id] != nil)

    bus.publish(.tccPermissionsChanged(source: .protection, bundleID: nil))
    #expect(store.tccResultsByAppID.isEmpty)

    bus.publish(.launchItemsChanged(source: .software, plistPaths: []))
    #expect(!store.launchItemsByAppID.isEmpty)

    bus.publish(.launchItemsChanged(source: .performance, plistPaths: []))
    #expect(store.launchItemsByAppID.isEmpty)

    let beforeChecks = engine.snapshot().checkOutdatedCalls
    bus.publish(
      .ignoreRulesUpdated(
        source: .software, scope: .applications, addedTargets: [], removedTargets: [])
    )
    bus.publish(
      .ignoreRulesUpdated(
        source: .deepCleanup, scope: .cleanup, addedTargets: [], removedTargets: [])
    )
    try? await Task.sleep(for: .milliseconds(20))
    #expect(engine.snapshot().checkOutdatedCalls == beforeChecks)

    bus.publish(.ignoreRulesChanged(addedTargets: []))
    await waitUntil { engine.snapshot().checkOutdatedCalls > beforeChecks }
    #expect(engine.snapshot().checkOutdatedCalls > beforeChecks)
  }

  /// 验证无损纳管与安装 mas 的提权回调、失败返回与抛错边界处理。
  @Test("Governance adopt and installMas handle sudo callbacks, false returns, and thrown errors")
  func governanceAdoptAndInstallMasFailurePaths() async {
    let app = SoftwareItem(
      id: "app:custom", name: "CustomApp", bundleID: "com.example.custom", version: "1.0.0",
      source: .appBundle, installPath: "/Users/tester/Applications/CustomApp.app"
    )
    let (store, engine, bus) = makeCoverageStore(items: [app])
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }
    store.sudoPasswordValidator = { _ in .valid }

    engine.configure { s in
      s.brewAdoptHandler = { opID, _, _, _, onLog, onSudo in
        onLog?(OperationLogEvent(operationID: opID, stream: "stdout", line: "==> Installing cask"))
        _ = await runBlockingOnBackgroundThread {
          onSudo?(SudoPromptRequest(operationID: opID, prompt: "Password:", attempt: 1))
        }
        return false
      }
    }
    let adoptTask = Task { @MainActor in
      await store.executeAdoptUpToDateCask(item: app, token: "custom-app")
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    #expect(await store.submitSudoPassword("secret", rememberForQueue: false) == .valid)
    await adoptTask.value
    #expect(
      store.upgradeItemStates[app.id] == .failed(message: L10n.tr("store.status.adoptFailed")))

    engine.configure { s in
      s.brewAdoptHandler = { _, _, _, _, _, _ in
        throw OhMyMacEngineError.operationFailed("adopt failed hard")
      }
    }
    await store.executeAdoptUpToDateCask(item: app, token: "custom-app")
    #expect(
      store.operationLogs.contains {
        $0.stream == "stderr" && $0.line.contains("adopt failed hard")
      })

    engine.configure { s in
      s.brewInstallHandler = { opID, _, _, _, onLog, _ in
        onLog?(OperationLogEvent(operationID: opID, stream: "stdout", line: "installing mas"))
        return false
      }
    }
    events.removeAll()
    await store.executeInstallMasCLI()
    #expect(store.lastError == L10n.tr("store.error.masInstallFailed"))
    #expect(
      !events.contains {
        if case .softwareChanged = $0 { return true }
        return false
      }
    )
    store.dismissError()
  }

  /// 验证环境快照批量恢复覆盖 Cask 提权、MAS 安装、手动链接、抛错及恢复计划重算。
  @Test("Governance manifestRestore covers cask sudo, MAS, manual link, throw, and plan refresh")
  func governanceManifestRestoreAllActions() async throws {
    let app = SoftwareItem(
      id: "app:custom", name: "CustomApp", bundleID: "com.example.custom", version: "1.0.0",
      source: .appBundle, installPath: "/Users/tester/Applications/CustomApp.app"
    )
    let (store, engine, _) = makeCoverageStore(items: [app])
    store.sudoPasswordValidator = { _ in .valid }

    let manifest = store.buildCurrentManifest()
    let data = try ManifestService.encodeJSON(manifest)
    try store.loadManifestForRestore(from: data)
    #expect(store.importedManifestPlan != nil)

    engine.configure { s in
      s.brewInstallHandler = { opID, token, _, _, onLog, onSudo in
        onLog?(OperationLogEvent(operationID: opID, stream: "stdout", line: "installing \(token)"))
        if token == "cask-sudo" {
          let pwd = await runBlockingOnBackgroundThread {
            onSudo?(SudoPromptRequest(operationID: opID, prompt: "Password:", attempt: 1))
          }
          return pwd == "secret"
        }
        throw OhMyMacEngineError.operationFailed("formula boom")
      }
      s.masInstallHandler = { _, _, _ in true }
    }
    let restoreItems: [ManifestRestoreItem] = [
      ManifestRestoreItem(
        id: "r-cask", name: "CaskSudo", detail: "brew install --cask cask-sudo",
        action: .installCask(token: "cask-sudo", appdir: nil), status: .missingInstallable
      ),
      ManifestRestoreItem(
        id: "r-mas", name: "Pages", detail: "mas install 409201541",
        action: .installMas(appID: 409_201_541), status: .missingInstallable
      ),
      ManifestRestoreItem(
        id: "r-manual", name: "Manual", detail: "https://example.test",
        action: .manualLink(url: URL(string: "https://example.test")), status: .manualDownloadOnly
      ),
      ManifestRestoreItem(
        id: "r-err", name: "BadFormula", detail: "brew install bad",
        action: .installFormula(token: "bad"), status: .missingInstallable
      ),
    ]
    let restoreTask = Task { @MainActor in
      await store.executeManifestRestore(items: restoreItems)
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    #expect(await store.submitSudoPassword("secret", rememberForQueue: true) == .valid)
    await restoreTask.value
    #expect(store.upgradeCompletedCount == 2)
    #expect(engine.snapshot().masInstallCalls == [409_201_541])
    #expect(
      store.operationLogs.contains { $0.stream == "stderr" && $0.line.contains("formula boom") })
  }

  /// 验证启动项启停与 TCC 权限重置的失败、文件已不存在、异常抛出、提权回调及非法输入守卫。
  @Test("Governance launch item toggle and TCC reset cover failure, ENOENT, throw, and guards")
  func governanceLaunchToggleAndTccResetNegativePaths() async {
    let app = SoftwareItem(
      id: "app:gov",
      name: "GovApp",
      bundleID: "com.example.gov",
      source: .appBundle,
      installPath: "/Applications/GovApp.app"
    )
    let noBidApp = SoftwareItem(
      id: "app:nobid",
      name: "NoBid",
      source: .appBundle,
      installPath: "/Applications/NoBid.app"
    )
    let record = LaunchItemRecord(
      id: "l-gov",
      label: "com.example.gov.daemon",
      plistPath: "/Library/LaunchDaemons/com.example.gov.daemon.plist",
      scope: .globalDaemon,
      requiresAdmin: true
    )
    let perm = TccPermissionRecord(
      service: "kTCCServiceMicrophone",
      tccutilServiceName: "Microphone",
      displayName: "麦克风",
      symbolName: "mic",
      allowed: true,
      scope: .user,
      settingsURL: nil
    )

    let (store, engine, bus) = makeCoverageStore(items: [app, noBidApp])
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }
    store.sudoPasswordValidator = { _ in .valid }

    engine.configure { s in
      s.launchToggleHandler = { req, onLog, onSudo in
        onLog?(OperationLogEvent(operationID: req.operationID, stream: "stdout", line: "launchctl"))
        _ = await runBlockingOnBackgroundThread {
          onSudo?(SudoPromptRequest(operationID: req.operationID, prompt: "Password:", attempt: 1))
        }
        return false
      }
    }
    let toggleTask = Task { @MainActor in
      await store.executeToggleLaunchItem(app: app, record: record, enabled: true)
    }
    await waitUntil { store.pendingSudoPrompt != nil }
    #expect(await store.submitSudoPassword("secret", rememberForQueue: false) == .valid)
    await toggleTask.value
    #expect(store.lastError != nil)
    #expect(events.contains(.activityRecorded(source: .software)))
    store.dismissError()

    events.removeAll()
    engine.configure { s in
      s.launchToggleHandler = { _, _, _ in
        throw NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
      }
    }
    await store.executeToggleLaunchItem(app: app, record: record, enabled: false)
    #expect(store.lastError == nil)
    #expect(
      events.contains {
        if case .launchItemsChanged(let src, _) = $0 { return src == .software }
        return false
      }
    )

    engine.configure { s in
      s.launchToggleHandler = { _, _, _ in
        throw OhMyMacEngineError.operationFailed("launchctl denied")
      }
    }
    await store.executeToggleLaunchItem(app: app, record: record, enabled: false)
    #expect(store.lastError == "launchctl denied")
    store.dismissError()

    await store.executeResetTccPermission(app: noBidApp, permission: perm)
    #expect(engine.snapshot().tccResetCalls.isEmpty)

    engine.configure { s in
      s.tccResetResult = false
      s.tccResetError = nil
    }
    await store.executeResetTccPermission(app: app, permission: perm)
    #expect(store.lastError != nil)
    #expect(engine.snapshot().recordedActivities.last?.status == .failed)
    store.dismissError()

    engine.configure { s in
      s.tccResetError = "tccutil crashed"
    }
    await store.executeResetTccPermission(app: app, permission: perm)
    #expect(store.lastError == "tccutil crashed")
    #expect(engine.snapshot().recordedActivities.last?.status == .failed)
  }

  /// 验证并发空间扫描与更新检查防抖补刷、选中应用联动、失败清理、固定异常与快照导入报错。
  @Test("Coalesced follow-up scans, selected refresh, pin errors, and manifest import errors work")
  func coalescedFollowUpScansAndManifestErrors() async throws {
    let masApp = SoftwareItem(
      id: "mas:777", name: "MasApp", bundleID: "com.example.masapp", version: "1.0",
      source: .appStore, installPath: "/Applications/MasApp.app", masAppID: 777
    )
    let formula = SoftwareItem(
      id: "brew:formula:fd", name: "fd", version: "9.0", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/fd", brewToken: "fd", installedOnRequest: true
    )

    let (store, engine, _) = makeCoverageStore(items: [masApp, formula])
    store.selectedItemID = masApp.id
    engine.configure { s in
      s.spaceScanDelayMs = 40
      s.outdatedCheckDelayMs = 40
      s.enrichError = "codesign unavailable"
      s.pinError = "brew pin crashed"
    }

    await store.refresh(triggerBackgroundEnrichment: false)
    await waitUntil {
      !engine.snapshot().inspectStorageCalls.isEmpty
        && !engine.snapshot().inspectLaunchCalls.isEmpty
    }
    #expect(engine.snapshot().inspectStorageCalls.contains(masApp.id))
    #expect(engine.snapshot().inspectLaunchCalls.contains(masApp.id))

    await store.enrichSecurityMetadata()
    #expect(!store.isEnrichingSecurityMetadata)

    let spaceA = Task { @MainActor in await store.loadGlobalSpace(force: true) }
    try await Task.sleep(for: .milliseconds(10))
    await store.loadGlobalSpace(force: true)
    await spaceA.value
    #expect(engine.snapshot().spaceScanCalls == 2)

    store.upgradeItemStates[formula.id] = .failed(message: "stale failure")
    let checkA = Task { @MainActor in await store.checkUpdates() }
    try await Task.sleep(for: .milliseconds(10))
    await store.checkUpdates()
    await checkA.value
    #expect(engine.snapshot().checkOutdatedCalls == 2)
    #expect(store.upgradeItemStates[formula.id] == nil)

    await store.toggleBrewPin(for: formula)
    #expect(store.lastError == "brew pin crashed")
    store.dismissError()

    store.openManifestSheet(tab: .restore)
    #expect(store.isManifestSheetPresented)
    #expect(store.manifestInitialTab == .restore)
    #expect(throws: (any Error).self) {
      try store.loadManifestForRestore(from: Data("not-json".utf8))
    }
  }

  /// 验证 App Store 规范忽略键、波浪号路径展开、符号链接解析路径匹配及根路径/相对路径防御。
  @Test(
    "IgnoreRules cover MAS keys, tilde expansion, resolvedPath, and root/relative path rejection")
  func ignoreRulesMasKeysTildeAndResolvedPathEdgeCases() {
    let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
    let masApp = SoftwareItem(
      id: "mas:777", name: "MasApp", bundleID: "com.example.masapp", version: "1.0",
      source: .appStore, installPath: "\(homeDir)/Applications/MasApp.app",
      resolvedPath: "/Volumes/Ext/MasApp.app", masAppID: 777
    )

    #expect(SoftwareStore.canonicalApplicationIgnoreTarget(for: masApp) == "mas:777")
    let candidateKeys = SoftwareStore.applicationIgnoreCandidateKeys(for: masApp)
    #expect(candidateKeys.contains("mas:777"))
    #expect(candidateKeys.contains("777"))

    let tildeRule = IgnoreRule(
      id: "r1", scope: .applications, matchKind: .pathPrefix,
      target: "~/Applications/MasApp.app", note: nil, createdAtEpochSecs: 1
    )
    let homeOnlyRule = IgnoreRule(
      id: "r2", scope: .global, matchKind: .pathPrefix,
      target: "~", note: nil, createdAtEpochSecs: 1
    )
    let resolvedRule = IgnoreRule(
      id: "r3", scope: .global, matchKind: .pathPrefix,
      target: "/Volumes/Ext", note: nil, createdAtEpochSecs: 1
    )
    let rootRule = IgnoreRule(
      id: "r4", scope: .global, matchKind: .pathPrefix,
      target: "/", note: nil, createdAtEpochSecs: 1
    )
    let relativeRule = IgnoreRule(
      id: "r5", scope: .global, matchKind: .pathPrefix,
      target: "relative/path", note: nil, createdAtEpochSecs: 1
    )
    #expect(SoftwareStore.matchesSQLiteIgnoreRule(tildeRule, for: masApp))
    #expect(SoftwareStore.matchesSQLiteIgnoreRule(homeOnlyRule, for: masApp))
    #expect(SoftwareStore.matchesSQLiteIgnoreRule(resolvedRule, for: masApp))
    #expect(!SoftwareStore.matchesSQLiteIgnoreRule(rootRule, for: masApp))
    #expect(!SoftwareStore.matchesSQLiteIgnoreRule(relativeRule, for: masApp))

    #expect(SoftwareStore.targetMatchesSoftwareItem("mas:777", item: masApp))
    #expect(SoftwareStore.targetMatchesSoftwareItem("/Volumes/Ext", item: masApp))
    #expect(!SoftwareStore.targetMatchesSoftwareItem("   ", item: masApp))
    #expect(!SoftwareStore.targetMatchesSoftwareItem("relative-only", item: masApp))
  }
}
