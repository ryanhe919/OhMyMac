// 覆盖清理守卫与活跃 Brew 保护、扩展负例与失踪对账、空间选择、筛选、AI 辅助及枚举元数据的单元测试。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureSoftware

extension SoftwareStoreUnitTests {
  /// 验证一键重置守卫、活跃 Brew 缓存拦截、拒退运行中应用文件阻断与废纸篓后置刷新分支。
  @Test("Cleanup guards, active Brew protection, refused app blocking, and post-trash refresh work")
  func cleanupGuardsActiveBrewProtectionAndRefusedQuitBlocking() async throws {
    let appA = SoftwareItem(
      id: "app:alpha",
      name: "Alpha",
      bundleID: "com.example.alpha",
      source: .appBundle,
      installPath: "/Applications/Alpha.app",
      diskBytes: 5_000
    )
    let appB = SoftwareItem(
      id: "app:beta",
      name: "Beta",
      bundleID: "com.example.beta",
      source: .appBundle,
      installPath: "/Applications/Beta.app"
    )
    let protectedApp = SoftwareItem(
      id: "sys:prot",
      name: "Prot",
      source: .system,
      installPath: "/System/Applications/Prot.app",
      isProtected: true
    )

    let (store, engine, _) = makeCoverageStore(items: [appA, appB, protectedApp])
    #expect(SoftwareStore.filterResettableArtifacts(for: protectedApp, from: []).isEmpty)
    #expect(SoftwareStore.pathOverlapsAppBundle("/Applications/Alpha.app/", item: appA))

    store.isUpgrading = true
    await store.requestResetApp(appA)
    #expect(store.lastError == L10n.tr("store.error.upgradeRunningBeforeTrash"))
    store.dismissError()
    store.isUpgrading = false

    engine.configure { $0.inspectStorageError = "storage failed" }
    await store.requestResetApp(appA)
    #expect(store.lastError == L10n.tr("store.error.noResettableFiles", appA.name))
    store.dismissError()

    engine.configure { s in
      s.inspectStorageError = nil
      s.breakdowns[appA.id] = AppStorageBreakdown(
        appID: appA.id, binaryBytes: 5_000, cacheBytes: 0, userDataBytes: 0, otherBytes: 0,
        artifacts: [
          AssociatedArtifact(
            id: "a-bin", path: appA.installPath, displayName: "Alpha.app", sizeBytes: 5_000,
            confidence: .exact, category: .appBinary, reason: "bin"
          )
        ]
      )
    }
    await store.requestResetApp(appA)
    #expect(store.lastError == L10n.tr("store.error.noResettableFiles", appA.name))
    store.dismissError()

    let brewCacheArt = AssociatedArtifact(
      id: "brew-cache", path: "/Users/t/Library/Caches/Homebrew/a.tar.gz",
      displayName: "Homebrew Cache", sizeBytes: 4_096, confidence: .exact,
      category: .homebrewCache, reason: "brew", safeToClean: true
    )
    let safeArt = AssociatedArtifact(
      id: "safe-log", path: "/Users/t/Library/Logs/beta.log", displayName: "beta.log",
      sizeBytes: 512, confidence: .exact, category: .logs, reason: "logs", safeToClean: true
    )
    store.homebrewProcessRunningCheck = { true }
    store.requestTrash(
      artifacts: [brewCacheArt], title: "Clean", subtitle: "Brew",
      isDestructiveUninstall: false, relatedApps: []
    )
    await waitUntil { store.lastError != nil }
    #expect(store.lastError == L10n.tr("store.error.brewCacheSkipped"))
    #expect(store.pendingTrashRequest == nil)
    store.dismissError()

    store.requestTrash(
      artifacts: [brewCacheArt, safeArt], title: "Clean", subtitle: "Mixed",
      isDestructiveUninstall: false, relatedApps: []
    )
    await waitUntil { store.pendingTrashRequest != nil }
    #expect(store.pendingTrashRequest?.artifacts.map(\.id) == [safeArt.id])
    store.pendingTrashRequest = nil
  }

  /// 验证执行废纸篓时拒退应用阻止关联文件删除、活跃 Brew 失败记账及不同模式后置刷新。
  @Test(
    "executeTrash blocks refused app artifacts, logs failed/partial activity, and refreshes modes")
  func executeTrashRefusedAppsActiveBrewAndPostRefreshModes() async throws {
    let appA = SoftwareItem(
      id: "app:refuse",
      name: "RefuseApp",
      bundleID: "com.example.refuse",
      source: .appBundle,
      installPath: "/Applications/RefuseApp.app"
    )
    let appB = SoftwareItem(
      id: "app:ok",
      name: "OkApp",
      bundleID: "com.example.ok",
      source: .appBundle,
      installPath: "/Applications/OkApp.app"
    )
    let breakdownArt = AssociatedArtifact(
      id: "refuse-bd", path: "/tmp/refuse-bd", displayName: "bd", sizeBytes: 100,
      confidence: .exact, category: .cache, reason: "cache"
    )
    let spaceArt = AssociatedArtifact(
      id: "refuse-sp", path: "/tmp/refuse-sp", displayName: "sp", sizeBytes: 100,
      confidence: .exact, category: .cache, reason: "cache"
    )
    let bundleMatchArt = AssociatedArtifact(
      id: "refuse-bid", path: "/tmp/com.example.refuse.plist", displayName: "plist",
      sizeBytes: 100, confidence: .exact, category: .preferences, reason: "prefs"
    )
    let brewCacheArt = AssociatedArtifact(
      id: "brew-art", path: "/tmp/brew-cache", displayName: "brew", sizeBytes: 200,
      confidence: .exact, category: .homebrewCache, reason: "brew"
    )
    let okLaunchArt = AssociatedArtifact(
      id: "ok-launch", path: "/tmp/com.example.ok.plist", displayName: "ok.plist", sizeBytes: 150,
      confidence: .exact, category: .launchAgent, reason: "agent"
    )
    let okBinArt = AssociatedArtifact(
      id: "ok-bin", path: appB.installPath, displayName: "OkApp.app", sizeBytes: 500,
      confidence: .exact, category: .appBinary, reason: "bin"
    )
    let report = GlobalSpaceReport(
      totalCacheBytes: 100, totalOrphanBytes: 0, totalQuickCleanBytes: 0,
      appCacheSummaries: [
        AppCacheSummary(
          appID: appA.id, appName: appA.name, source: .appBundle, installPath: appA.installPath,
          isProtected: false, cacheBytes: 100, artifactCount: 1, categoriesSummary: "缓存",
          artifacts: [spaceArt]
        )
      ],
      orphanGroups: [], quickCleanItems: []
    )
    let (store, engine, _) = makeCoverageStore(items: [appA, appB], spaceReport: report)
    store.breakdowns[appA.id] = AppStorageBreakdown(
      appID: appA.id, binaryBytes: 0, cacheBytes: 100, userDataBytes: 0, otherBytes: 0,
      artifacts: [breakdownArt]
    )
    store.launchItemsByAppID[appB.id] = [
      LaunchItemRecord(
        id: "l-ok", label: "com.example.ok", plistPath: okLaunchArt.path, scope: .userAgent
      )
    ]
    store.selectedItemID = appB.id
    store.homebrewProcessRunningCheck = { true }
    store.applicationTerminator = { bid, _ in bid != appA.bundleID }
    store.artifactsTrashMover = { allowed, _ in
      TrashExecutionReport(
        movedCount: 0,
        freedBytes: 0,
        movedPaths: [],
        failures: allowed.map { TrashFailure(path: $0.path, reason: "mock denied") }
      )
    }

    await store.executeTrash(
      artifacts: [breakdownArt, spaceArt, bundleMatchArt, brewCacheArt],
      quitRunningApps: [appA, appB]
    )
    #expect(store.lastTrashReceipt?.movedCount == 0)
    #expect(store.lastTrashReceipt?.failures.count == 2)
    #expect(engine.snapshot().recordedActivities.last?.status == .failed)

    store.homebrewProcessRunningCheck = { false }
    store.artifactsTrashMover = { allowed, _ in
      TrashExecutionReport(
        movedCount: allowed.count,
        freedBytes: 150,
        movedPaths: allowed.map(\.path),
        failures: []
      )
    }
    await store.executeTrash(artifacts: [okLaunchArt], quitRunningApps: [appB])
    #expect(store.launchItemsByAppID[appB.id] == nil)
    #expect(engine.snapshot().inspectStorageCalls.contains(appB.id))

    store.mode = .extensions
    await store.executeTrash(artifacts: [okBinArt], quitRunningApps: [])
    #expect(engine.snapshot().scanExtensionCalls >= 1)
  }

  /// 验证扩展盘点失败及 PlugInKit 启停不可用、失败返回与抛错负例。
  @Test("Extensions handle scan errors and toggle unavailable, failure, and throw cases")
  func extensionsScanAndToggleNegativePaths() async {
    let userExt = Self.makeUserTestExtension()
    let nonToggleExt = ExtensionItem(
      id: "ext-notoggle", name: "NoToggle", identifier: "", category: .audioPlugin, scope: .user,
      path: "/Users/tester/Library/Audio/NoToggle.component", canToggle: false, canRemove: true,
      isProtected: false
    )
    let (store, engine, _) = makeCoverageStore(
      items: [],
      extensionInventory: ExtensionInventory.rebuilt(items: [userExt, nonToggleExt])
    )

    engine.configure { $0.scanExtensionsError = "scan ext boom" }
    await store.loadExtensions(force: true)
    #expect(store.lastError == "scan ext boom")
    store.dismissError()

    await store.toggleExtension(nonToggleExt, enabled: false)
    #expect(store.lastError == L10n.tr("ext.error.toggleUnavailable", nonToggleExt.name))
    store.dismissError()

    engine.configure {
      $0.toggleExtensionResult = ExtensionToggleResult(
        extensionID: userExt.id, identifier: "com.example.userplugin",
        enabled: false, succeeded: false, message: "pluginkit failed"
      )
    }
    await store.toggleExtension(userExt, enabled: false)
    #expect(store.lastError == "pluginkit failed")
    store.dismissError()

    engine.configure {
      $0.toggleExtensionResult = nil
      $0.toggleExtensionError = "pluginkit threw"
    }
    await store.toggleExtension(userExt, enabled: false)
    #expect(store.lastError == "pluginkit threw")
    store.dismissError()
  }

  /// 验证扩展移除流程的忙碌守卫、受保护纵深拦截、失踪文件同步与异常失败活动记账。
  @Test(
    "Extension removal handles busy/protected guards, ENOENT sync, and failure activity logging")
  func extensionsRemovalGuardsEnoentAndErrorPaths() async {
    let userExt = Self.makeUserTestExtension()
    let protectedExt = ExtensionItem(
      id: "ext-prot", name: "ProtExt", identifier: "com.apple.protext",
      category: .appExtensionAndWidget, scope: .appleBuiltIn,
      path: "/System/Library/ProtExt.appex", canToggle: false, canRemove: false, isProtected: true
    )
    let (store, engine, bus) = makeCoverageStore(
      items: [],
      extensionInventory: ExtensionInventory.rebuilt(items: [userExt])
    )
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    store.isUpgrading = true
    store.requestRemoveExtension(userExt)
    #expect(store.lastError == L10n.tr("ext.error.busy"))
    store.pendingExtensionRemoval = ExtensionRemovalRequest(item: userExt)
    await store.confirmRemovePendingExtension()
    #expect(store.lastError == L10n.tr("ext.error.busy"))
    store.isUpgrading = false
    store.cancelRemovePendingExtension()
    #expect(store.pendingExtensionRemoval == nil)
    store.dismissError()

    store.pendingExtensionRemoval = ExtensionRemovalRequest(item: protectedExt)
    await store.confirmRemovePendingExtension()
    #expect(store.lastError == L10n.tr("ext.error.protectedReadOnly", protectedExt.name))
    store.dismissError()

    store.pendingExtensionRemoval = ExtensionRemovalRequest(item: userExt)
    store.extensionTrashMover = { _, _ in
      throw OhMyMacEngineError.operationFailed("permission denied")
    }
    await store.confirmRemovePendingExtension()
    #expect(store.lastError == "permission denied")
    #expect(engine.snapshot().recordedActivities.last?.action == "remove_extension")
    #expect(engine.snapshot().recordedActivities.last?.status == .failed)
    store.dismissError()

    events.removeAll()
    store.pendingExtensionRemoval = ExtensionRemovalRequest(item: userExt)
    store.extensionTrashMover = { _, _ in
      throw NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    }
    await store.confirmRemovePendingExtension()
    #expect(store.lastError == nil)
    #expect(store.extensionStatusMessage == L10n.tr("sync.alreadyGone.only", Int64(1)))
    #expect(store.extensionInventory?.items.contains { $0.id == userExt.id } == false)
    #expect(
      events.contains {
        if case .filesRemoved(let src, _, _, let moved) = $0 {
          return src == .software && !moved
        }
        return false
      }
    )
    store.dismissExtensionStatusMessage()
    #expect(store.extensionStatusMessage == nil)
  }

  /// 构造可启停、可安全移入废纸篓的用户级扩展测试条目。
  private static func makeUserTestExtension() -> ExtensionItem {
    ExtensionItem(
      id: "ext-user", name: "UserPlugin", identifier: "com.example.userplugin",
      category: .quickLookPlugin, scope: .user,
      path: "/Users/tester/Library/QuickLook/UserPlugin.qlgenerator", sizeBytes: 2_048,
      isEnabled: true, canToggle: true, canRemove: true, isProtected: false
    )
  }

  /// 验证空间搜索与全选、深层文件清理切换、总字节索引统计与资源释放安全取消后台采集。
  @Test("Space selection queries, deep file cleaner, byte totals, and deinit cancel enrichment")
  func spaceSelectionFilteringDeepCleanerAndDeinitCancel() async {
    let app = SoftwareItem(
      id: "app:space",
      name: "SpaceApp",
      bundleID: "com.example.space",
      source: .appBundle,
      installPath: "/Applications/SpaceApp.app",
      diskBytes: 10_000,
      codeSignStatus: .unknown
    )
    let sysCache = AssociatedArtifact(
      id: "sys-c", path: "/Users/t/Library/Caches/Safari", displayName: "Safari Cache",
      sizeBytes: 2_000, confidence: .exact, category: .cache, reason: "cache", safeToClean: true
    )
    let userCache = AssociatedArtifact(
      id: "usr-c", path: "/Users/t/Library/Caches/SpaceApp", displayName: "SpaceApp Cache",
      sizeBytes: 3_000, confidence: .exact, category: .cache, reason: "cache", safeToClean: true
    )
    let quickArt = AssociatedArtifact(
      id: "qk-1", path: "/Users/t/Library/Logs/Xcode/build.log", displayName: "Xcode Logs",
      sizeBytes: 1_500, confidence: .exact, category: .logs, reason: "logs", safeToClean: true
    )
    let exactOrphanArt = AssociatedArtifact(
      id: "orph-exact", path: "/Users/t/Library/Application Support/OldExact",
      displayName: "OldExact", sizeBytes: 4_000, confidence: .exact, category: .userData,
      reason: "orphan", safeToClean: true
    )
    let report = GlobalSpaceReport(
      totalCacheBytes: 5_000,
      totalOrphanBytes: 4_000,
      totalQuickCleanBytes: 1_500,
      appCacheSummaries: [
        AppCacheSummary(
          appID: "sys:safari", appName: "Safari", source: .system,
          installPath: "/System/Applications/Safari.app", isProtected: true, cacheBytes: 2_000,
          artifactCount: 1, categoriesSummary: "浏览器缓存", artifacts: [sysCache]
        ),
        AppCacheSummary(
          appID: app.id, appName: app.name, source: .appBundle, installPath: app.installPath,
          isProtected: false, cacheBytes: 3_000, artifactCount: 1, categoriesSummary: "媒体缓存",
          artifacts: [userCache]
        ),
      ],
      orphanGroups: [
        OrphanLeftoverGroup(
          id: "grp-exact", inferredName: "OldExact", bundleID: "com.old.exact",
          confidence: .exact, totalBytes: 4_000, artifacts: [exactOrphanArt]
        )
      ],
      quickCleanItems: [quickArt]
    )

    let (store, engine, _) = makeCoverageStore(items: [app], spaceReport: nil)
    #expect(store.totalCleanableCacheBytes == 0)
    #expect(store.totalOrphanBytes == 0)
    store.selectAllSafeSpaceItems()
    #expect(store.selectedSpaceArtifactIDs.isEmpty)

    store.spaceReport = report
    #expect(store.totalCleanableCacheBytes == 6_500)
    #expect(store.totalOrphanBytes == 4_000)
    #expect(store.cacheBytesForApp(app.id) == 3_000)
    #expect(store.totalBytes(for: app) == 13_000)
    #expect(store.isHomebrewInstalled)
    #expect(store.isMasInstalled)
    #expect(!store.isHomebrewCacheProtected)

    store.includeSystemAppCaches = false
    store.selectAllSafeSpaceItems()
    #expect(store.selectedSpaceArtifactIDs == [userCache.id, quickArt.id, exactOrphanArt.id])
    #expect(store.filteredSpaceAppCaches(query: "媒体").map(\.appID) == [app.id])
    #expect(store.filteredSpaceAppCaches(query: "Safari").isEmpty)
    #expect(store.filteredSpaceQuickItems(query: "Xcode").map(\.id) == [quickArt.id])
    #expect(store.filteredSpaceQuickItems(query: "build.log").map(\.id) == [quickArt.id])
    #expect(store.filteredSpaceOrphans(query: "com.old.exact").map(\.id) == ["grp-exact"])

    store.openDeepFileCleaner(for: app, preset: .resetApp)
    #expect(store.inspectingFilesItem?.id == app.id)
    #expect(store.pendingInitialCleanerPreset == .resetApp)
    await waitUntil { store.breakdowns[app.id] != nil }
    #expect(store.cacheBytesForApp(app.id) == 0)

    store.items = []
    store.reconcileSelection()
    #expect(store.inspectingFilesForAppID == nil)
    store.closeDeepFileCleaner()
    #expect(store.pendingInitialCleanerPreset == .cachesOnly)

    engine.configure { $0.enrichDelayMs = 500 }
    var ephemeral: SoftwareStore? = makeCoverageStore(items: [app], engine: engine).store
    ephemeral?.startBackgroundSecurityEnrichment()
    ephemeral = nil
    #expect(!engine.snapshot().cancelledOperationIDs.isEmpty)
  }

  /// 验证 AI 审核语义色调、来源文案、五档计数聚合、保护扩展输入与枚举元数据契约。
  @Test("SoftwareAIReviewSupport helpers and SoftwareStoreTypes metadata invariants hold")
  func aiReviewSupportHelpersAndStoreTypesMetadataInvariants() {
    #expect(SoftwareAIReviewSupport.tone(for: .safeToProceed) == .safe)
    #expect(SoftwareAIReviewSupport.tone(for: .reviewCarefully) == .caution)
    #expect(SoftwareAIReviewSupport.tone(for: .recommendKeep) == .keep)
    #expect(SoftwareAIReviewSupport.tone(for: .suspicious) == .suspicious)
    #expect(SoftwareAIReviewSupport.tone(for: .uncertain) == .uncertain)

    let verdictKinds: [AIReviewVerdictKind] = [
      .safeToProceed, .reviewCarefully, .recommendKeep, .suspicious, .uncertain,
    ]
    let verdicts = verdictKinds.enumerated().map { idx, kind in
      AIReviewVerdict(
        itemID: "v-\(idx)",
        verdict: kind,
        confidence: 0.85,
        summary: "s",
        rationale: "r",
        suggestedAction: "a",
        provider: .openAIAPI,
        modelID: "gpt-4o-mini",
        reviewedAtEpochSecs: 1_770_000_000
      )
    }
    let counts = SoftwareAIReviewSupport.tally(verdicts)
    #expect(
      counts == SoftwareAIVerdictCounts(safe: 1, caution: 1, keep: 1, suspicious: 1, uncertain: 1))
    #expect(counts.total == 5)
    #expect(SoftwareAIReviewSupport.providerCaption(for: verdicts[0]).contains("gpt-4o-mini"))

    let coordinator = AIReviewCoordinator.makeMock(configured: true)
    #expect(!SoftwareAIReviewSupport.activeProviderCaption(for: coordinator).isEmpty)

    let browserExt = ExtensionItem(
      id: "ext-chrome",
      name: "AdBlocker",
      identifier: "abc123",
      category: .browserExtension,
      scope: .appleBuiltIn,
      path: "/Users/t/Chrome/ext",
      browserName: "Google Chrome",
      isEnabled: true,
      canToggle: false,
      canRemove: false,
      isProtected: true,
      protectionReason: "Browser managed"
    )
    let extInput = SoftwareAIReviewSupport.makeExtensionInput(from: browserExt)
    #expect(extInput.metadata["browser_name"] == "Google Chrome")
    #expect(extInput.metadata["protection_reason"] == "Browser managed")
    #expect(extInput.actionSummary == L10n.tr("ext.badge.readOnly"))

    let trashReq = TrashConfirmationRequest(
      title: "T", subtitle: "S", isDestructiveUninstall: false,
      artifacts: [], relatedApps: [], runningApps: []
    )
    #expect(
      SoftwareAIReviewSupport.resolveTrashVerdict(
        for: "missing-id", request: trashReq, coordinator: nil
      ) == nil
    )
    #expect(
      SoftwareAIReviewSupport.resolveTrashVerdict(
        for: "missing-id", request: trashReq, coordinator: coordinator
      ) == nil
    )

    #expect(Set(AppManagementMode.allCases.map(\.id)).count == AppManagementMode.allCases.count)
    #expect(AppManagementMode.allCases.allSatisfy { !$0.displayName.isEmpty })

    #expect(
      Set(ExtensionFilterGroup.allCases.map(\.id)).count == ExtensionFilterGroup.allCases.count)
    #expect(ExtensionFilterGroup.allCases.allSatisfy { !$0.displayName.isEmpty })

    #expect(Set(UnusedDaysThreshold.allCases.map(\.id)).count == UnusedDaysThreshold.allCases.count)
    #expect(UnusedDaysThreshold.allCases.allSatisfy { !$0.displayName.isEmpty })

    #expect(Set(SoftwareFilter.allCases.map(\.id)).count == SoftwareFilter.allCases.count)
    #expect(SoftwareFilter.managerFilters == SoftwareFilter.allCases)
    #expect(
      SoftwareFilter.allCases.allSatisfy { !$0.displayName.isEmpty && !$0.systemImage.isEmpty })

    #expect(Set(UpdateChannelFilter.allCases.map(\.id)).count == UpdateChannelFilter.allCases.count)
    #expect(UpdateChannelFilter.allCases.allSatisfy { !$0.displayName.isEmpty })

    #expect(Set(SoftwareSortOrder.allCases.map(\.id)).count == SoftwareSortOrder.allCases.count)
    #expect(SoftwareSortOrder.allCases.allSatisfy { !$0.displayName.isEmpty })
  }
}
