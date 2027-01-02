// 覆盖 Wave 3 应用与外壳层修复（Issues #73, #75, #82, #87）的端到端回归单元测试套件。

import FeatureCleanup
import FeatureCloudEmail
import FeatureClutter
import FeaturePerformance
import FeatureProtection
import FeatureSmartCare
import FeatureSoftware
import FeatureSpaceLens
import Foundation
import OhMyMacCore
import Testing

@testable import OhMyMacShell

/// 验证忽略清单双向同步、主窗口活跃操作门禁、选区保护与去重、FDA 多观察者全量刷新、时区与错误隔离的回归测试套件。
@Suite("Wave3AppShellRegressionTests", .serialized)
@MainActor
struct Wave3AppShellRegressionTests {
  /// 验证 SettingsIgnoreListModel 发出带作用域与来源的忽略规则更新事件、防止清理规则复活并响应外部变更（Issue #73）。
  @Test("SettingsIgnoreListModel bidirectional sync and scope-accurate mutation events (#73)")
  func settingsIgnoreListBidirectionalSyncAndScopeAccuracy() async throws {
    let bus = WorkspaceMutationBus()
    let engine = Wave3SyncRecordingEngine()
    var recordedEvents: [WorkspaceMutationEvent] = []
    let tokenOwner = NSObject()
    bus.subscribe(owner: tokenOwner) { event in
      recordedEvents.append(event)
    }

    let model = SettingsIgnoreListModel(engine: engine, mutationBus: bus)
    let cleanup = CleanupStore(engine: engine, mutationBus: bus)
    let targetPath = "/Users/tester/Library/Caches/Wave3Demo"

    let listCallsBeforeAdd = engine.listIgnoreRulesCalls
    let added = model.addRule(
      scope: .cleanup,
      matchKind: .pathPrefix,
      target: "  \(targetPath)  ",
      note: "keep"
    )
    #expect(added)
    #expect(model.rules.contains { $0.target == targetPath && $0.scope == .cleanup })
    #expect(engine.listIgnoreRulesCalls == listCallsBeforeAdd + 1)
    #expect(
      recordedEvents.last
        == .ignoreRulesUpdated(
          source: .settings,
          scope: .cleanup,
          addedTargets: [targetPath],
          removedTargets: []
        )
    )
    #expect(cleanup.config.ignoredPaths.contains(targetPath))

    let createdRule = try #require(model.rules.first { $0.target == targetPath })
    let listCallsBeforeRemove = engine.listIgnoreRulesCalls
    let removed = model.removeRule(createdRule)
    #expect(removed)
    #expect(!model.rules.contains { $0.target == targetPath })
    #expect(engine.listIgnoreRulesCalls == listCallsBeforeRemove + 1)
    #expect(
      recordedEvents.last
        == .ignoreRulesUpdated(
          source: .settings,
          scope: .cleanup,
          addedTargets: [],
          removedTargets: [targetPath]
        )
    )
    #expect(!cleanup.config.ignoredPaths.contains(targetPath))

    let externalItem = CleanupItem(
      id: "ext-cache-1",
      category: .systemAndAppCaches,
      subcategory: "Caches",
      title: "ExternalCache",
      targetPath: "/Users/tester/Library/Caches/FromCleanupStore",
      resourceID: "/Users/tester/Library/Caches/FromCleanupStore",
      sizeBytes: 4_096,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "test"
    )
    cleanup.ignoreItem(externalItem)
    #expect(model.rules.contains { $0.target == externalItem.targetPath })

    _ = try engine.addIgnoreRule(
      NewIgnoreRule(
        scope: .global,
        matchKind: .pathPrefix,
        target: "/Users/tester/Downloads/LegacyBus",
        note: nil
      )
    )
    bus.publish(.ignoreRulesChanged(addedTargets: ["/Users/tester/Downloads/LegacyBus"]))
    #expect(model.rules.contains { $0.target == "/Users/tester/Downloads/LegacyBus" })
  }

  /// 验证 RootSplitView.hasActiveOperations 完整覆盖清理扫描、性能治理、软件管理、AI 拉取模型与特权助手忙碌态（Issue #82）。
  @Test(
    "RootSplitView.hasActiveOperations covers cleanup, performance, software, AI fetch, and helper (#82)"
  )
  func rootSplitViewHasActiveOperationsCoverage() async {
    let bus = WorkspaceMutationBus()
    let engine = Wave3SyncRecordingEngine()
    let cleanupStore = CleanupStore(engine: engine, mutationBus: bus)
    let performanceStore = PerformanceStore(engine: engine, mutationBus: bus)
    let softwareStore = SoftwareStore(engine: engine, autoRefreshOnAppear: false, mutationBus: bus)
    let aiService = SuspendingModelFetchAIService()
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-wave3-test-12345678",
        updatedAtEpochSecs: 1_766_550_000
      )
    ])
    let aiCoordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: aiService,
      mutationBus: bus
    )
    let gatedProbe = GatedSigningProbe()
    let helperManager = PrivilegedHelperManager(
      codeSigningProbe: gatedProbe,
      daemonController: StaticPrivilegedDaemonController(status: .enabled),
      observeAppActivation: false
    )

    let root = RootSplitView(
      engine: engine,
      softwareStore: softwareStore,
      cleanupStore: cleanupStore,
      performanceStore: performanceStore,
      aiReviewCoordinator: aiCoordinator,
      privilegedHelperManager: helperManager
    )
    #expect(!root.hasActiveOperations)

    performanceStore.isLoadingOverview = true
    #expect(root.hasActiveOperations)
    performanceStore.isLoadingOverview = false
    performanceStore.togglingStartupItemIDs.insert("startup-1")
    #expect(root.hasActiveOperations)
    performanceStore.togglingStartupItemIDs.removeAll()
    performanceStore.isSamplingProcesses = true
    #expect(root.hasActiveOperations)
    performanceStore.isSamplingProcesses = false
    performanceStore.isLoadingBrowserCare = true
    #expect(root.hasActiveOperations)
    performanceStore.isLoadingBrowserCare = false

    let scanningCleanup = CleanupStore(
      engine: engine,
      initialIsScanning: true,
      mutationBus: bus
    )
    let scanningRoot = RootSplitView(
      engine: engine,
      softwareStore: softwareStore,
      cleanupStore: scanningCleanup,
      performanceStore: performanceStore,
      aiReviewCoordinator: aiCoordinator,
      privilegedHelperManager: helperManager
    )
    #expect(scanningRoot.hasActiveOperations)

    let fetchTask = Task { _ = await aiCoordinator.fetchModels(for: .openAIAPI) }
    await aiService.waitUntilStarted()
    #expect(aiCoordinator.isFetchingModels)
    #expect(root.hasActiveOperations)
    aiService.release()
    await fetchTask.value
    #expect(!root.hasActiveOperations)

    gatedProbe.armBlockingNextProbe()
    let helperTask = Task { await helperManager.refreshStatusAsync() }
    await Task.detached { gatedProbe.waitForProbeEntry() }.value
    #expect(helperManager.isBusy)
    #expect(root.hasActiveOperations)
    gatedProbe.releaseProbe()
    await helperTask.value
    #expect(!root.hasActiveOperations)
  }

  /// 验证深度清理自定义勾选保护、挂起后台扫描横幅不被绕过及切页重载零重复（Issues #75 & #87）。
  @Test(
    "RootSplitView protects custom Cleanup selection and deduplicates deep_cleanup reload (#75, #87)"
  )
  func rootSplitViewSelectionProtectionAndNavigationDedup() {
    let bus = WorkspaceMutationBus()
    let engine = Wave3SyncRecordingEngine()
    let itemA = CleanupItem(
      id: "item-a",
      category: .systemAndAppCaches,
      subcategory: "Caches",
      title: "Cache A",
      targetPath: "/Users/tester/Library/Caches/AppA",
      resourceID: "/Users/tester/Library/Caches/AppA",
      sizeBytes: 1_024,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "test"
    )
    let itemB = CleanupItem(
      id: "item-b",
      category: .systemAndAppCaches,
      subcategory: "Caches",
      title: "Cache B",
      targetPath: "/Users/tester/Library/Caches/AppB",
      resourceID: "/Users/tester/Library/Caches/AppB",
      sizeBytes: 2_048,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "test"
    )
    let report1 = CleanupScanReport(
      items: [itemA, itemB],
      categorySummaries: [],
      totalReclaimableBytes: 3_072,
      safeReclaimableBytes: 3_072
    )
    let report2 = CleanupScanReport(
      items: [itemA, itemB],
      categorySummaries: [],
      totalReclaimableBytes: 3_072,
      safeReclaimableBytes: 3_072,
      durationMs: 42
    )
    engine.setCachedCleanupOverride(report1)
    let cleanupStore = CleanupStore(engine: engine, initialReport: report1, mutationBus: bus)
    cleanupStore.toggleSelection(for: itemB)
    #expect(cleanupStore.selectedIDs == ["item-a"])

    let rootFromSmartCare = RootSplitView(
      engine: engine,
      initialSection: .smartCare,
      cleanupStore: cleanupStore
    )

    engine.setCachedCleanupOverride(report2)
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(cleanupStore.hasPendingBackgroundScan)

    rootFromSmartCare.syncCleanupCachedReportIfAllowed()
    #expect(cleanupStore.hasPendingBackgroundScan)
    #expect(cleanupStore.report == report1)
    #expect(cleanupStore.selectedIDs == ["item-a"])

    cleanupStore.dismissPendingBackgroundScan()
    rootFromSmartCare.syncCleanupCachedReportIfAllowed()
    #expect(cleanupStore.report == report2)
    #expect(cleanupStore.selectedIDs == ["item-a"])

    engine.resetCounts()
    rootFromSmartCare.navigate(toTargetSection: "deep_cleanup")
    #expect(engine.cachedCleanupReportCalls == 0)

    let rootAlreadyOnCleanup = RootSplitView(
      engine: engine,
      initialSection: .deepCleanup,
      cleanupStore: cleanupStore
    )
    engine.resetCounts()
    rootAlreadyOnCleanup.navigate(toTargetSection: "deep_cleanup")
    #expect(engine.cachedCleanupReportCalls == 1)
  }

  /// 验证无主窗口场景下的 PendingMainWindowActions 登记与一次性消费语义（Issue #82）。
  @Test("PendingMainWindowActions supports consume-once check-for-updates and AI quick setup (#82)")
  func pendingMainWindowActionsConsumeOnce() {
    let queue = PendingMainWindowActions()
    #expect(!queue.consumePendingCheckForUpdates())
    #expect(!queue.consumePendingAIQuickSetup())

    queue.markPendingCheckForUpdates()
    queue.markPendingAIQuickSetup()
    #expect(queue.consumePendingCheckForUpdates())
    #expect(!queue.consumePendingCheckForUpdates())
    #expect(queue.consumePendingAIQuickSetup())
    #expect(!queue.consumePendingAIQuickSetup())
  }

  /// 验证 FullDiskAccessCoachController 多观察者与通知中心广播互不覆盖（Issue #82）。
  @Test("FullDiskAccessCoachController supports multiple observers without overwrite (#82)")
  func fdaCoachMultiObserverRegistryAndNotification() {
    let controller = FullDiskAccessCoachController()
    let granted = Self.makeFDAStatus(granted: true)

    var observerAHits = 0
    var observerBHits = 0
    let notificationHits = FDACallCounter()
    let idA = controller.addStatusObserver { status in
      if status.isGranted { observerAHits += 1 }
    }
    let idB = controller.addStatusObserver { status in
      if status.isGranted { observerBHits += 1 }
    }
    let notifToken = NotificationCenter.default.addObserver(
      forName: FullDiskAccessCoachController.statusDidChangeNotification,
      object: controller,
      queue: nil
    ) { notification in
      if let status = notification.userInfo?[FullDiskAccessCoachController.statusUserInfoKey]
        as? FullDiskAccessStatus,
        status.isGranted
      {
        notificationHits.increment()
      }
    }
    defer {
      controller.removeStatusObserver(idA)
      controller.removeStatusObserver(idB)
      NotificationCenter.default.removeObserver(notifToken)
    }

    controller.notifyStatusObservers(granted)
    #expect(observerAHits == 1)
    #expect(observerBHits == 1)
    #expect(notificationHits.count == 1)

    controller.removeStatusObserver(idA)
    controller.stop()
    controller.notifyStatusObservers(granted)
    #expect(observerAHits == 1)
    #expect(observerBHits == 2)
    #expect(notificationHits.count == 2)
  }

  /// 验证首次授予完全磁盘访问权限后刷新全部已加载 FDA 依赖工作区，并防止对扫描中工作区发起重叠扫描（Issue #82）。
  @Test("RootSplitView.handleFDAStatusUpdate refreshes all loaded FDA stores without overlap (#82)")
  func fdaGrantRefreshesAllLoadedStoresWithoutOverlap() async {
    let bus = WorkspaceMutationBus()
    let engine = Wave3SyncRecordingEngine()
    let denied = Self.makeFDAStatus(granted: false)
    let granted = Self.makeFDAStatus(granted: true)
    let tccCounter = FDACallCounter()
    let root = makeLoadedFDARootView(
      engine: engine,
      bus: bus,
      initialFDAStatus: denied,
      tccCounter: tccCounter
    )

    engine.resetCounts()
    root.handleFDAStatusUpdate(granted)

    let deadline = ContinuousClock.now + .seconds(5)
    var attempts = 0
    while attempts < 200 && (attempts < 20 || ContinuousClock.now < deadline) {
      let allTriggered =
        engine.scanGlobalSpaceCalls >= 1
        && engine.scanExtensionsCalls >= 1
        && engine.smartCareScanCalls >= 1
        && engine.cleanupScanCalls >= 1
        && engine.clutterScanCalls >= 1
        && engine.similarImagesScanCalls >= 1
        && engine.spaceLensScanCalls >= 1
        && engine.cloudScanCalls >= 1
        && tccCounter.count >= 1
        && engine.privacyScanCalls >= 1
        && engine.malwareScanCalls >= 1
        && engine.startupScanCalls >= 1
        && engine.browserCareReadCalls >= 1
      if allTriggered { break }
      attempts += 1
      try? await Task.sleep(for: .milliseconds(25))
    }

    #expect(engine.scanGlobalSpaceCalls == 1)
    #expect(engine.scanExtensionsCalls == 1)
    #expect(engine.smartCareScanCalls == 1)
    #expect(engine.cleanupScanCalls == 1)
    #expect(engine.clutterScanCalls == 1)
    #expect(engine.similarImagesScanCalls == 1)
    #expect(engine.spaceLensScanCalls == 1)
    #expect(engine.cloudScanCalls == 1)
    #expect(tccCounter.count == 1)
    #expect(engine.privacyScanCalls == 1)
    #expect(engine.malwareScanCalls == 1)
    #expect(engine.startupScanCalls == 1)
    #expect(engine.browserCareReadCalls == 1)

    let busyCleanup = CleanupStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleCleanupReport,
      initialIsScanning: true,
      mutationBus: bus
    )
    let busyRoot = RootSplitView(
      engine: engine,
      cleanupStore: busyCleanup,
      initialFDAStatus: denied
    )
    engine.resetCounts()
    busyRoot.handleFDAStatusUpdate(granted)
    try? await Task.sleep(for: .milliseconds(80))
    #expect(engine.cleanupScanCalls == 0)
  }

  /// 构造用于 FDA 刷新测试的全量已加载工作区主容器视图。
  private func makeLoadedFDARootView(
    engine: Wave3SyncRecordingEngine,
    bus: WorkspaceMutationBus,
    initialFDAStatus: FullDiskAccessStatus,
    tccCounter: FDACallCounter
  ) -> RootSplitView {
    let smartCare = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      autoLoadPersisted: false,
      mutationBus: bus
    )
    let software = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialSpaceReport: GlobalSpaceReport(
        totalCacheBytes: 0,
        totalOrphanBytes: 0,
        totalQuickCleanBytes: 0,
        appCacheSummaries: [],
        orphanGroups: [],
        quickCleanItems: []
      ),
      initialExtensionInventory: ExtensionInventory(),
      mutationBus: bus
    )
    let cleanup = CleanupStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleCleanupReport,
      mutationBus: bus
    )
    let clutter = ClutterStore(
      engine: engine,
      initialReport: ClutterScanReport(),
      initialSimilarReport: SimilarImagesReport(),
      mutationBus: bus
    )
    let spaceLens = SpaceLensStore(
      engine: engine,
      initialSummary: SpaceLensSessionSummary(
        sessionID: "s1",
        rootPath: "/Users/tester",
        totalScannedBytes: 1_024,
        totalFiles: 1,
        totalDirectories: 1,
        restrictedDirCount: 1,
        durationMs: 1
      ),
      mutationBus: bus
    )
    let cloud = CloudCleanupStore(
      engine: engine,
      initialReport: CloudScanReport(),
      autoScanOnAppear: false,
      mutationBus: bus
    )
    let performance = PerformanceStore(
      engine: engine,
      initialStartupInventory: GlobalStartupInventory(),
      initialBrowserCareOverview: BrowserCareOverview(),
      mutationBus: bus
    )
    let protection = ProtectionStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.makeSampleGlobalAuditReport(),
      privacyStore: PrivacyStore(
        engine: engine,
        initialReport: PrivacyScanReport(),
        autoScanOnAppear: false,
        mutationBus: bus
      ),
      malwareStore: MalwareStore(
        engine: engine,
        initialReport: MockOhMyMacEngine.makeSampleMalwareReport(mode: .quick, clean: true),
        autoLoadOnAppear: false,
        mutationBus: bus
      ),
      autoScanOnAppear: false,
      mutationBus: bus,
      auditProvider: {
        tccCounter.increment()
        return MockOhMyMacEngine.makeSampleGlobalAuditReport()
      }
    )
    return RootSplitView(
      engine: engine,
      smartCareStore: smartCare,
      softwareStore: software,
      cleanupStore: cleanup,
      clutterStore: clutter,
      spaceLensStore: spaceLens,
      cloudStore: cloud,
      performanceStore: performance,
      protectionStore: protection,
      initialFDAStatus: initialFDAStatus
    )
  }

  /// 构造指定授权状态的完全磁盘访问权限测试快照。
  private static func makeFDAStatus(granted: Bool) -> FullDiskAccessStatus {
    FullDiskAccessStatus(
      isGranted: granted,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )
  }

  /// 验证 SettingsPrivilegedHelperSection 仅展示四项已接线生产特权能力且保留核心枚举完整性（Issue #82）。
  @Test("SettingsPrivilegedHelperSection advertises only the 4 wired capabilities (#82)")
  func privilegedHelperAdvertisesOnlyWiredCapabilities() {
    #expect(
      SettingsPrivilegedHelperSection.advertisedCapabilities
        == [.flushDNS, .purgeRAM, .thinSnapshots, .launchctlDaemon]
    )
    #expect(
      !SettingsPrivilegedHelperSection.advertisedCapabilities.contains(.trashRootOwnedPath)
    )
    #expect(PrivilegedCapability.allCases.contains(.trashRootOwnedPath))
  }

  /// 验证 SettingsRealtimeProtectionSection 与 ShellDateFormatting 均按本地/指定时区而非硬编码 UTC 格式化（Issues #82 & #87）。
  @Test(
    "SettingsRealtimeProtectionSection and ShellDateFormatting format in local timezone (#82, #87)"
  )
  func settingsRealtimeProtectionUsesLocalTimezone() throws {
    let epoch: Int64 = 1_766_548_800
    let utcTZ = try #require(TimeZone(secondsFromGMT: 0))
    let shanghaiTZ = try #require(TimeZone(secondsFromGMT: 8 * 3_600))
    #expect(ShellDateFormatting.formatLocalTimestamp(epoch, timeZone: utcTZ) == "2025-12-24 04:00")
    #expect(
      ShellDateFormatting.formatLocalTimestamp(epoch, timeZone: shanghaiTZ) == "2025-12-24 12:00"
    )

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let status = RealtimeProtectionStatus(
      isRunning: true,
      backendName: "macOS FSEvents",
      lastIncrementalScanEpochSecs: epoch,
      lastIncrementalSkippedUnmodified: 12
    )
    let coordinator = RealtimeProtectionCoordinator(
      engine: engine,
      initialStatus: status,
      sleep: { _ in throw CancellationError() }
    )

    let shanghaiSection = SettingsRealtimeProtectionSection(
      coordinator: coordinator,
      timeZone: shanghaiTZ
    )
    #expect(shanghaiSection.lastIncrementalSummary.contains("2025-12-24 12:00"))
    #expect(!shanghaiSection.lastIncrementalSummary.contains("2025-12-24 04:00"))

    let defaultSection = SettingsRealtimeProtectionSection(coordinator: coordinator)
    let expectedLocal = ShellDateFormatting.formatLocalTimestamp(epoch, timeZone: .current)
    #expect(defaultSection.lastIncrementalSummary.contains(expectedLocal))
  }

  /// 验证 SettingsHealthAlertsSection 与 SettingsScheduledTasksSection 绑定各自独立错误属性，杜绝跨分区错误泄漏（Issue #82）。
  @Test("SettingsHealthAlertsSection and SettingsScheduledTasksSection isolate errors (#82)")
  func daemonSettingsSectionsIsolateErrors() async {
    let engine = Wave3SyncRecordingEngine()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      initialConfig: HealthAlertConfig(),
      initialRules: MockOhMyMacEngine.makeSampleScheduledTaskRules(),
      sleep: { _ in throw CancellationError() }
    )
    let healthSection = SettingsHealthAlertsSection(coordinator: coordinator)
    let scheduleSection = SettingsScheduledTasksSection(coordinator: coordinator)

    engine.setForcedDaemonErrors(healthConfig: "health-config-write-error", scheduledRule: nil)
    await coordinator.updateHealthAlertConfig(HealthAlertConfig(enabled: false))
    #expect(healthSection.displayedErrorMessage?.contains("health-config-write-error") == true)
    #expect(scheduleSection.displayedErrorMessage == nil)

    engine.setForcedDaemonErrors(healthConfig: nil, scheduledRule: nil)
    await coordinator.updateHealthAlertConfig(HealthAlertConfig(enabled: true))
    #expect(healthSection.displayedErrorMessage == nil)
    #expect(scheduleSection.displayedErrorMessage == nil)

    engine.setForcedDaemonErrors(healthConfig: nil, scheduledRule: "schedule-rule-write-error")
    if let firstRule = coordinator.scheduledTaskRules.first {
      await coordinator.updateScheduledTaskRule(firstRule)
    }
    #expect(scheduleSection.displayedErrorMessage?.contains("schedule-rule-write-error") == true)
    #expect(healthSection.displayedErrorMessage == nil)
  }
}
