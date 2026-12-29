// 覆盖 FeatureMenuBar 废纸篓覆盖重置、RAM 释放广播、多卷部分清空、外置卷闭环、浏览器管家与残留作用域隔离的回归测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 覆盖 Wave 2 菜单栏总线同步、XPC/回退 RAM 释放、多卷部分清倒、外置卷闭环与 AI 隔离的回归测试套件。
@MainActor
@Suite("Regression: FeatureMenuBar Sync, Actions & AI Isolation")
struct MenuBarWave2RegressionTests {
  /// 构造带指定外置卷列表的测试用系统指标快照。
  private static func makeSnapshotWithVolumes(_ mountPaths: [String]) -> SystemMetricsSnapshot {
    let baseSnap = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    let devices = mountPaths.enumerated().map { idx, path in
      ExternalDeviceMetric(
        id: "ext:vol-\(idx)",
        name: (path as NSString).lastPathComponent,
        kind: ExternalDeviceMetric.externalDiskKind,
        mountPath: path
      )
    }
    return SystemMetricsSnapshot(
      mode: .activePopover,
      disk: baseSnap.disk,
      memory: baseSnap.memory,
      cpu: baseSnap.cpu,
      network: baseSnap.network,
      battery: baseSnap.battery,
      trashTotalBytes: baseSnap.trashTotalBytes,
      externalDevices: devices
    )
  }

  /// 验证移入废纸篓事件立即清除 16 秒归零覆盖，且部分清空废纸篓仅广播成功卷路径并先完成对账。
  @Test("movedToTrash clears empty override and partial trash empty broadcasts only succeeded volumes")
  func trashOverrideResetAndPartialSucceededVolumeBroadcast() async {
    let engine = MenuBarWave2Engine()
    let staleSnapshot = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    engine.setSnapshot(staleSnapshot)
    engine.setCleanupOutcome(
      CleanupActionOutcome(itemID: "a", succeeded: true, reclaimedBytes: 500_000, message: "ok"),
      forPath: "/Users/test/.Trash"
    )
    engine.setCleanupOutcome(
      CleanupActionOutcome(itemID: "b", succeeded: false, reclaimedBytes: 0, message: "busy"),
      forPath: "/Volumes/WorkSSD/.Trashes/501"
    )

    let bus = WorkspaceMutationBus()
    let recorder = MenuBarBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await metrics.refreshNow()

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      mutationBus: bus,
      trashTargetsResolver: { _ in
        [
          MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/test/.Trash"),
          MenuBarTrashTarget(volumeLabel: "WorkSSD", path: "/Volumes/WorkSSD/.Trashes/501"),
        ]
      }
    )

    store.requestEmptyTrashConfirmation()
    let partialOK = await store.confirmAndEmptyTrash()
    #expect(!partialOK)
    #expect(
      recorder.snapshot.contains(
        .trashEmptied(source: .menuBar, volumePaths: ["/Users/test/.Trash"])
      )
    )
    #expect(recorder.snapshot.contains(.activityRecorded(source: .menuBar)))
    #expect(engine.recordedReconciledBatches.count == 1)
    #expect(engine.recordedReconciledBatches[0].paths == ["/Users/test/.Trash"])

    store.markTrashEmptiedNow()
    #expect(store.displayedTrashTotalBytes == 0)
    bus.publish(
      .filesRemoved(
        source: .shredder,
        itemIDs: [],
        paths: ["/Users/test/Desktop/shredded.bin"],
        movedToTrash: false
      )
    )
    #expect(store.displayedTrashTotalBytes == 0)

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: ["/Users/test/Desktop/trashed.bin"],
        movedToTrash: true
      )
    )
    #expect(store.displayedTrashTotalBytes == staleSnapshot.trashTotalBytes)
  }

  /// 验证 freeUpRam 在 XPC 快速路径落盘活动并发布双事件，而在回退路径按 blocked/cancelled/failed/succeeded 精准广播。
  @Test("freeUpRam XPC path records activity and fallback path gates bus broadcasts by status")
  func freeUpRamXpcAndFallbackBroadcastRules() async {
    let engine = MenuBarWave2Engine()
    let bus = WorkspaceMutationBus()
    let recorder = MenuBarBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let xpcRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubXPCTransport(
        output: PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "purged")
      )
    )
    let xpcStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      mutationBus: bus,
      privilegedRouter: xpcRouter
    )

    await xpcStore.freeUpRam()
    #expect(
      engine.recordedActivities.contains {
        $0.module == .performance && $0.action == "free_up_ram"
      }
    )
    #expect(recorder.snapshot.contains(.maintenanceCompleted(source: .menuBar)))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .menuBar)))

    let fallbackStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      mutationBus: bus
    )

    recorder.clear()
    engine.setMaintenanceReport(
      MaintenanceRunReport(results: [
        MaintenanceTaskResult(
          taskID: .freeUpRam, status: .blocked, summary: "Need admin", detail: ""
        )
      ])
    )
    await fallbackStore.freeUpRam()
    #expect(recorder.snapshot.isEmpty)

    recorder.clear()
    engine.setMaintenanceReport(
      MaintenanceRunReport(results: [
        MaintenanceTaskResult(
          taskID: .freeUpRam, status: .cancelled, summary: "Cancelled", detail: ""
        )
      ])
    )
    await fallbackStore.freeUpRam()
    #expect(recorder.snapshot.isEmpty)

    recorder.clear()
    engine.setMaintenanceReport(
      MaintenanceRunReport(results: [
        MaintenanceTaskResult(
          taskID: .freeUpRam, status: .failed, summary: "Failed", detail: ""
        )
      ])
    )
    await fallbackStore.freeUpRam()
    #expect(!recorder.snapshot.contains(.maintenanceCompleted(source: .menuBar)))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .menuBar)))

    recorder.clear()
    engine.setMaintenanceReport(
      MaintenanceRunReport(results: [
        MaintenanceTaskResult(
          taskID: .freeUpRam, status: .succeeded, summary: "Purged", detail: ""
        )
      ])
    )
    await fallbackStore.freeUpRam()
    #expect(recorder.snapshot.contains(.maintenanceCompleted(source: .menuBar)))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .menuBar)))
  }

  /// 验证外置卷隐藏文件清理闭合活动记录、引擎对账、filesRemoved/activityRecorded 总线事件与废纸篓覆盖重置。
  @Test("External volume clean closes activity, reconciliation, trash override, and bus loop")
  func externalVolumeCleanClosesFullSyncLoop() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-mb-w2-vol-\(UUID().uuidString)", isDirectory: true)
    let volumesDir = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskDir = volumesDir.appendingPathComponent("EditSSD", isDirectory: true)
    try FileManager.default.createDirectory(at: diskDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let dsStore = diskDir.appendingPathComponent(".DS_Store")
    try Data(repeating: 0x11, count: 256).write(to: dsStore)

    let engine = MenuBarWave2Engine()
    let mountedSnap = Self.makeSnapshotWithVolumes([diskDir.path])
    engine.setSnapshot(mountedSnap)

    let bus = WorkspaceMutationBus()
    let recorder = MenuBarBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await metrics.refreshNow()

    let extService = ExternalVolumeUtilityService(
      engine: engine,
      volumeController: MenuBarStubVolumeController(),
      allowedVolumesRoot: volumesDir.path,
      trashItemHandler: { url in
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      externalVolumeService: extService,
      mutationBus: bus
    )

    store.markTrashEmptiedNow()
    await store.previewHiddenFiles(forVolumePath: diskDir.path)
    let cleaned = await store.cleanHiddenFiles(forVolumePath: diskDir.path)

    #expect(cleaned)
    #expect(store.displayedTrashTotalBytes == mountedSnap.trashTotalBytes)
    #expect(
      engine.recordedActivities.contains {
        $0.module == .cleanup && $0.action == "clean_external_volume_hidden_files"
      }
    )
    #expect(!engine.recordedReconciledBatches.isEmpty)
    let expectedDsPath = WorkspacePathMatcher.normalize(dsStore.path)
    #expect(
      recorder.snapshot.contains(
        .filesRemoved(
          source: .menuBar,
          itemIDs: [],
          paths: [expectedDsPath],
          movedToTrash: true
        )
      )
    )
    #expect(recorder.snapshot.contains(.activityRecorded(source: .menuBar)))
  }

  /// 验证安全弹出外置卷发布 volumeEjected 事件，且外置卷从系统快照消失后自动剪枝预检缓存。
  @Test("safeEjectVolume publishes volumeEjected and disappeared snapshot volumes prune previews")
  func safeEjectBroadcastAndDisappearedVolumePreviewPruning() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-mb-w2-eject-\(UUID().uuidString)", isDirectory: true)
    let volumesDir = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskDir = volumesDir.appendingPathComponent("BackupSSD", isDirectory: true)
    try FileManager.default.createDirectory(at: diskDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let engine = MenuBarWave2Engine()
    engine.setSnapshot(Self.makeSnapshotWithVolumes([diskDir.path]))

    let bus = WorkspaceMutationBus()
    let recorder = MenuBarBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await metrics.refreshNow()

    let extService = ExternalVolumeUtilityService(
      engine: engine,
      volumeController: MenuBarStubVolumeController(),
      allowedVolumesRoot: volumesDir.path
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      externalVolumeService: extService,
      mutationBus: bus
    )

    let ejected = await store.safeEjectVolume(at: diskDir.path, displayName: "BackupSSD")
    #expect(ejected)
    #expect(
      recorder.snapshot.contains(
        .volumeEjected(
          source: .menuBar,
          mountPaths: WorkspacePathMatcher.normalizeSet([diskDir.path])
        )
      )
    )

    store.setExternalVolumePreview(
      ExternalVolumeCleanupPreview(
        volumePath: diskDir.path, candidates: [], totalBytes: 0, skippedSymlinks: 0
      ),
      for: diskDir.path
    )
    engine.setSnapshot(Self.makeSnapshotWithVolumes([]))
    _ = await metrics.refreshNow()
    for _ in 0..<20 where store.externalVolumePreviews[diskDir.path] != nil {
      await Task.yield()
    }
    #expect(store.externalVolumePreviews[diskDir.path] == nil)
  }

  /// 验证 BrowserCare 部分成功广播双事件并刷新指标与进程、面板关闭期脏刷新、trashEmptied 去重采样及真实威胁库状态。
  @Test("BrowserCare partial broadcasts & dirty refresh, trashEmptied metrics dedup, and real malware status")
  func browserCareTrashDedupAndRealMalwareStatus() async {
    let engine = MenuBarWave2Engine()
    let bus = WorkspaceMutationBus()
    let recorder = MenuBarBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await metrics.refreshNow()

    let store = MenuBarStore(engine: engine, metricsCoordinator: metrics, mutationBus: bus)

    engine.setBrowserCareResult(
      BrowserCareActionResult(
        succeeded: false,
        action: .closeDuplicates,
        affectedTabs: 2,
        summary: "Closed 2 in Chrome; Arc timed out",
        error: "Arc timed out"
      )
    )
    let metricsBefore = engine.metricsSampleCount
    let procsBefore = engine.processSampleCount
    let ok = await store.closeDuplicateBrowserTabsFromMenuBar()
    #expect(!ok)
    #expect(recorder.snapshot.contains(.browserCareChanged(source: .menuBar)))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .menuBar)))
    #expect(engine.metricsSampleCount == metricsBefore + 1)
    #expect(engine.processSampleCount == procsBefore + 1)

    let bcFetchesBefore = engine.browserCareFetchCount
    bus.publish(.browserCareChanged(source: .performance))
    #expect(store.browserCareNeedsRefresh)
    await store.loadBrowserCareIfNeeded()
    #expect(!store.browserCareNeedsRefresh)
    #expect(engine.browserCareFetchCount == bcFetchesBefore + 1)

    let samplesBeforeExternalTrash = engine.metricsSampleCount
    bus.publish(.trashEmptied(source: .deepCleanup, volumePaths: ["/Users/test/.Trash"]))
    for _ in 0..<15 {
      await Task.yield()
    }
    #expect(engine.metricsSampleCount == samplesBeforeExternalTrash)

    engine.setMalwareStatus(
      MalwareStatusOverview(
        ruleDb: MalwareRuleDbInfo(version: 2026_0501, ruleCount: 12, hashCount: 5),
        lastThreatCount: 3
      )
    )
    await store.loadProtectionSummaryNow()
    #expect(store.protectionSummary.isThreatDatabaseConfigured)
    #expect(store.protectionSummary.malwareThreatCount == 3)
    #expect(store.protectionSummary.malwareRuleDbVersion == 2026_0501)
    #expect(store.protectionSummary.hasAttentionItems)

    engine.setMalwareStatus(
      MalwareStatusOverview(
        ruleDb: MalwareRuleDbInfo(version: 0, ruleCount: 0, hashCount: 0),
        lastThreatCount: 0
      )
    )
    await store.loadProtectionSummaryNow()
    #expect(!store.protectionSummary.isThreatDatabaseConfigured)
    #expect(store.protectionSummary.malwareThreatCount == 0)
  }

  /// 验证残留 AI 支持排除 appBinary 并通过 menuBar.leftovers 子作用域与软件工作区隔离。
  @Test("Leftover AI support excludes appBinary and isolates verdicts under menuBar.leftovers scopeKey")
  func leftoverAppBinaryGuardAndScopeKeyIsolation() async {
    let appBinary = AssociatedArtifact(
      id: "art-binary",
      path: "/Applications/Demo.app",
      displayName: "Demo.app",
      sizeBytes: 50_000_000,
      confidence: .exact,
      category: .appBinary,
      reason: "Main app bundle"
    )
    let cacheArtifact = AssociatedArtifact(
      id: "art-cache",
      path: "/Users/dev/Library/Caches/com.demo.app",
      displayName: "com.demo.app",
      sizeBytes: 4_000_000,
      confidence: .exact,
      category: .cache,
      reason: "Cache folder"
    )
    let offer = TrashAppLeftoverOffer(
      id: "offer-sync-1",
      appName: "Demo",
      bundleID: "com.demo.app",
      trashedAppPath: "/Users/dev/.Trash/Demo.app",
      leftoverPaths: [appBinary, cacheArtifact],
      totalLeftoverBytes: 4_000_000,
      detectedAtEpochSecs: 1_775_000_000
    )

    let selectableInputs = MenuBarAIReviewSupport.makeInputs(from: offer, selectableOnly: true)
    #expect(selectableInputs.map(\.id) == [cacheArtifact.id])
    #expect(
      MenuBarAIReviewSupport.safeSelectableArtifactIDs(
        from: offer,
        aiSafeIDs: [appBinary.id, cacheArtifact.id]
      ) == [cacheArtifact.id]
    )

    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-test-mb-scope-123456",
        updatedAtEpochSecs: 1_775_000_000
      )
    ])
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: AlwaysSafeMenuBarAIService(),
      mutationBus: WorkspaceMutationBus()
    )
    let softwareInput = AIReviewItemInput(
      id: "sw-leftover-1",
      title: "OtherApp Cache",
      subtitle: "OtherApp",
      path: "/Users/dev/Library/Caches/com.other.app",
      sizeBytes: 1_024,
      categoryLabel: "Cache",
      riskOrConfidenceLabel: "Exact",
      actionSummary: "Move to Trash"
    )
    _ = await coordinator.review(domain: .softwareLeftovers, items: [softwareInput])
    _ = await coordinator.review(
      domain: .softwareLeftovers,
      items: selectableInputs,
      contextHint: offer.appName,
      scopeKey: MenuBarAIReviewSupport.leftoversScopeKey
    )

    coordinator.clearVerdicts(
      in: .softwareLeftovers,
      scopeKey: MenuBarAIReviewSupport.leftoversScopeKey
    )
    #expect(
      coordinator.verdict(
        for: cacheArtifact.id,
        in: .softwareLeftovers,
        scopeKey: MenuBarAIReviewSupport.leftoversScopeKey
      ) == nil
    )
    #expect(coordinator.verdict(for: softwareInput.id, in: .softwareLeftovers) != nil)
  }

  /// 验证已打开的废纸篓应用残留确认弹窗实时同步守护提议列表的更新与忽略关闭。
  @Test("Open leftover sheet syncs live daemon offer updates and closes when dismissed")
  func leftoverSheetSyncsLiveDaemonOffers() async {
    let cacheArtifact = AssociatedArtifact(
      id: "art-cache",
      path: "/Users/dev/Library/Caches/com.demo.app",
      displayName: "com.demo.app",
      sizeBytes: 4_000_000,
      confidence: .exact,
      category: .cache,
      reason: "Cache folder"
    )
    let logsArtifact = AssociatedArtifact(
      id: "art-logs",
      path: "/Users/dev/Library/Logs/Demo",
      displayName: "Demo Logs",
      sizeBytes: 1_000_000,
      confidence: .exact,
      category: .logs,
      reason: "Logs folder"
    )
    let offer = TrashAppLeftoverOffer(
      id: "offer-live-1",
      appName: "Demo",
      bundleID: "com.demo.app",
      trashedAppPath: "/Users/dev/.Trash/Demo.app",
      leftoverPaths: [cacheArtifact, logsArtifact],
      totalLeftoverBytes: 5_000_000,
      detectedAtEpochSecs: 1_775_000_000
    )

    let mockEngine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    mockEngine.daemonMock.configure(offers: [offer])
    let daemon = BackgroundDaemonCoordinator(
      engine: mockEngine,
      notificationPoster: InMemoryUserNotificationPoster(),
      mutationBus: WorkspaceMutationBus()
    )
    await daemon.refreshState()
    let store = MenuBarStore(
      engine: mockEngine,
      metricsCoordinator: SystemMetricsCoordinator(engine: mockEngine),
      daemonCoordinator: daemon,
      mutationBus: WorkspaceMutationBus()
    )

    store.openLeftoverConfirmSheet(for: offer)
    #expect(store.pendingLeftoverOfferForSheet?.leftoverPaths.count == 2)

    let updatedOffer = TrashAppLeftoverOffer(
      id: offer.id,
      appName: offer.appName,
      bundleID: offer.bundleID,
      trashedAppPath: offer.trashedAppPath,
      leftoverPaths: [cacheArtifact],
      totalLeftoverBytes: 4_000_000,
      detectedAtEpochSecs: 1_775_000_010
    )
    mockEngine.daemonMock.configure(offers: [updatedOffer])
    await daemon.refreshState()
    for _ in 0..<20 where store.pendingLeftoverOfferForSheet?.leftoverPaths.count != 1 {
      await Task.yield()
    }
    #expect(store.pendingLeftoverOfferForSheet?.leftoverPaths.count == 1)

    await daemon.dismissTrashAppLeftoverOffer(id: offer.id)
    for _ in 0..<20 where store.pendingLeftoverOfferForSheet != nil {
      await Task.yield()
    }
    #expect(store.pendingLeftoverOfferForSheet == nil)
  }
}
