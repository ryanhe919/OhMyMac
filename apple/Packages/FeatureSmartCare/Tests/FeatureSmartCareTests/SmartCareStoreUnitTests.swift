// 验证智能养护状态管理器的五维卡片状态、安全一键执行护栏、通知中心与活动筛选逻辑。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Synchronization
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护核心状态流转与安全执行不变量的单元测试套件。
@MainActor
@Suite("Unit: FeatureSmartCare Store")
struct SmartCareStoreUnitTests {
  /// 验证未扫描占位态、五维扫描生命周期、卡片状态及健康评分同步。
  @Test("Five-card state, scan lifecycle, health score sync, and reentry guard")
  func fiveCardStateAndScanLifecycle() async {
    let engine = MockOhMyMacEngine(
      scenario: .populated,
      simulatedDelayMs: 0
    )
    let store = SmartCareStore(
      engine: engine,
      initialReport: nil,
      autoLoadPersisted: false, mutationBus: WorkspaceMutationBus()
    )

    #expect(store.report == nil)
    #expect(store.displayCards.count == 5)
    #expect(store.displayCards[1].status == .clean)
    #expect(store.displayCards[2].status == .clean)
    #expect(store.displayCards[2].targetSection == "performance")
    #expect(store.safeExecutableItems.isEmpty)

    await store.runScan()
    #expect(!store.isScanning)
    #expect(store.lastError == nil)
    #expect(store.report != nil)
    #expect(store.displayCards.count == 5)
    #expect(store.displayCards.map(\.dimension) == SmartCareDimension.allCases)
    #expect(store.healthScore == MockOhMyMacEngine.sampleHealthScore)
    #expect(!store.recommendations.isEmpty)
    #expect(store.unreadNotificationCount >= 1)

    let failingEngine = MockOhMyMacEngine(
      scenario: .error("Smart Care probe failed"),
      simulatedDelayMs: 0
    )
    let failingStore = SmartCareStore(
      engine: failingEngine,
      initialReport: nil,
      autoLoadPersisted: false, mutationBus: WorkspaceMutationBus()
    )
    await failingStore.runScan()
    #expect(failingStore.lastError == "Smart Care probe failed")
    #expect(!failingStore.isScanning)
  }

  /// 验证一键安全执行护栏绝不触碰不可逆动作、需复核、受保护或主副本条目。
  @Test(
    "Safe-only execution guard never touches destructive, irreversible, review, or protected items")
  func safeOnlyExecutionGuardBlocksUnsafeItemsEvenWhenListedInReport() async {
    let allItems = buildAdversarialMixedItems()
    let safeTrash = allItems[0]
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: allItems,
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    let adversarialReport = SmartCareReport(
      cards: MockOhMyMacEngine.sampleSmartCareReport.cards,
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: 54_000_000,
      safeReclaimableBytes: safeTrash.sizeBytes,
      totalIssueCount: UInt32(allItems.count),
      safeActionableItemIDs: allItems.map(\.id),
      cleanupReport: cleanupReport,
      recommendations: []
    )

    let trashedPaths = Mutex<[String]>([])
    let engine = MockOhMyMacEngine(
      scenario: .populated,
      simulatedDelayMs: 0
    )
    let store = SmartCareStore(
      engine: engine,
      initialReport: adversarialReport,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path, _ in
        trashedPaths.withLock { $0.append(path) }
        return URL(fileURLWithPath: path)
      }
    )

    #expect(store.safeExecutableItems.map(\.id) == [safeTrash.id])
    #expect(store.safeExecutableBytes == safeTrash.sizeBytes)

    let summary = await store.executeSafeCleanup()
    let executedPaths = trashedPaths.withLock { $0 }

    #expect(executedPaths == [safeTrash.targetPath])
    #expect(summary.succeededCount == 1)
    #expect(summary.failedCount == 0)
    #expect(summary.skippedUnsafeCount == 14)
    #expect(summary.freedBytes == safeTrash.sizeBytes)
    #expect(store.safeExecutableItems.isEmpty)
    #expect(
      store.activities.contains {
        $0.module == .smartCare && $0.reclaimedBytes == safeTrash.sizeBytes
      }
    )
  }

  /// 验证安全一键清理后引擎报告裁剪、健康评分与智能建议在商店和引擎两端原子同步。
  @Test("Safe cleanup syncs pruned report, health score, and recommendations with engine")
  func safeCleanupSyncsPrunedStateAcrossEngineAndStore() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = SmartCareStore(
      engine: engine,
      initialReport: nil,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(), trashExecutor: { path, _ in URL(fileURLWithPath: path) }
    )
    await store.runScan()
    let before = try #require(store.report)
    let initialSafeCount = store.safeExecutableItems.count
    #expect(initialSafeCount > 0)

    let summary = await store.executeSafeCleanup()
    #expect(summary.succeededCount == initialSafeCount)
    #expect(summary.failedCount == 0)
    #expect(store.safeExecutableItems.isEmpty)

    let afterStore = try #require(store.report)
    let afterEngine = try #require(try engine.lastSmartCareReport())
    #expect(afterStore == afterEngine)
    #expect(afterStore.safeActionableItemIDs.isEmpty)
    #expect(afterStore.totalReclaimableBytes < before.totalReclaimableBytes)
    #expect(store.healthScore == afterEngine.healthScore)
    #expect(store.healthScore == (try engine.macHealthScore()))
  }

  /// 验证全失败与全跳过场景返回准确的警告状态并投递告警通知而非绿色成功通知。
  @Test(
    "All-failed and all-skipped executions emit warning summaries and healthAlert notifications")
  func allFailedAndAllSkippedEmitWarningNotifications() async {
    let safeItem = makeCleanupItem(
      id: "safe:fail",
      category: .systemAndAppCaches,
      path: "/private/tmp/fail-cache",
      risk: .safe,
      action: .moveToTrash
    )
    let protectedItem = makeCleanupItem(
      id: "unsafe:protected",
      category: .systemAndAppCaches,
      path: "/System/Applications/Safari.app",
      risk: .safe,
      action: .moveToTrash
    )
    let failReport = SmartCareReport(
      cards: MockOhMyMacEngine.sampleSmartCareReport.cards,
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: safeItem.sizeBytes,
      safeReclaimableBytes: safeItem.sizeBytes,
      totalIssueCount: 1,
      safeActionableItemIDs: [safeItem.id],
      cleanupReport: MockOhMyMacEngine.makeReport(
        items: [safeItem],
        dockerRuntime: nil,
        dockerAvailable: false
      ),
      recommendations: []
    )
    let failStore = SmartCareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: failReport,
      initialNotifications: [],
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { _, _ in throw OhMyMacEngineError.operationFailed("permission denied") }
    )
    let failSummary = await failStore.executeSafeCleanup()
    #expect(failSummary.succeededCount == 0)
    #expect(failSummary.failedCount == 1)
    #expect(failStore.notifications.first?.category == SmartCareNotificationCategory.healthAlert)

    let skipReport = SmartCareReport(
      cards: MockOhMyMacEngine.sampleSmartCareReport.cards,
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: protectedItem.sizeBytes,
      safeReclaimableBytes: 0,
      totalIssueCount: 1,
      safeActionableItemIDs: [protectedItem.id],
      cleanupReport: MockOhMyMacEngine.makeReport(
        items: [protectedItem],
        dockerRuntime: nil,
        dockerAvailable: false
      ),
      recommendations: []
    )
    let skipStore = SmartCareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: skipReport,
      initialNotifications: [],
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(), trashExecutor: { path, _ in URL(fileURLWithPath: path) }
    )
    #expect(skipStore.safeExecutableItems.isEmpty)
    let skipSummary = await skipStore.executeSafeCleanup()
    #expect(skipSummary.succeededCount == 0)
    #expect(skipSummary.skippedUnsafeCount == 1)
    #expect(skipStore.notifications.first?.category == SmartCareNotificationCategory.healthAlert)
  }

  /// 验证用户主动取消扫描时正确复位扫描态且不展示失败错误横幅，并过滤禁用维度安全项。
  @Test("User-cancelled scan clears state without error and mock filters disabled dimensions")
  func userCancelledScanAndMockDimensionFiltering() async throws {
    let slowEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 120)
    let store = SmartCareStore(
      engine: slowEngine,
      initialReport: nil,
      autoLoadPersisted: false, mutationBus: WorkspaceMutationBus()
    )
    let task = Task {
      await store.runScan()
    }
    try await Task.sleep(for: .milliseconds(25))
    store.cancelScan()
    task.cancel()
    await task.value
    #expect(!store.isScanning)
    #expect(store.activeScanOperationID == nil)
    #expect(store.lastError == nil)

    let fastEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let prefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: true,
      includePerformance: true,
      includeUpdates: true,
      includeClutter: true,
      deepScanEnabled: false
    )
    let report = try await fastEngine.runSmartCareScan(
      operationID: nil,
      preferences: prefs,
      onProgress: nil
    )
    let cleanupItemsByID = Dictionary(
      uniqueKeysWithValues: (report.cleanupReport?.items ?? []).map { ($0.id, $0) }
    )
    for id in report.safeActionableItemIDs {
      let item = try #require(cleanupItemsByID[id])
      #expect(item.category.isDeclutterCategory)
    }
  }

  /// 验证通知中心未读计数、单条已读、全部已读与清空操作及活动模块筛选和趋势聚合。
  @Test("Notifications read/clear lifecycle and My Activity filtering and chart aggregation")
  func notificationsAndActivityFiltering() {
    let baseDay: Int64 = 1_766_400_000
    let events = [
      ActivityEvent(
        id: "act:1",
        module: .smartCare,
        action: "smart_care_safe_clean",
        title: "Smart Care 1",
        reclaimedBytes: 1_500_000_000,
        itemCount: 4,
        status: .succeeded,
        createdAtEpochSecs: baseDay
      ),
      ActivityEvent(
        id: "act:2",
        module: .cleanup,
        action: "deep_cleanup",
        title: "Cleanup 1",
        reclaimedBytes: 500_000_000,
        itemCount: 2,
        status: .partial,
        createdAtEpochSecs: baseDay + 1_200
      ),
      ActivityEvent(
        id: "act:3",
        module: .applications,
        action: "app_upgrade",
        title: "App Upgrade",
        reclaimedBytes: 300_000_000,
        itemCount: 1,
        status: .succeeded,
        createdAtEpochSecs: baseDay + 86_400
      ),
    ]
    let notifs = [
      SmartCareNotification(
        id: "n1",
        title: "Scan done",
        detail: "Detail 1",
        category: .scanCompleted,
        isRead: false
      ),
      SmartCareNotification(
        id: "n2",
        title: "Updates found",
        detail: "Detail 2",
        category: .updatesFound,
        isRead: false
      ),
    ]

    let store = SmartCareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: MockOhMyMacEngine.emptySmartCareReport,
      initialActivities: events,
      initialNotifications: notifs,
      autoLoadPersisted: false, mutationBus: WorkspaceMutationBus()
    )

    #expect(store.unreadNotificationCount == 2)
    store.markNotificationRead(id: "n1")
    #expect(store.unreadNotificationCount == 1)
    store.markAllNotificationsRead()
    #expect(store.unreadNotificationCount == 0)
    store.clearNotifications()
    #expect(store.notifications.isEmpty)

    #expect(store.filteredActivities.count == 3)
    store.selectedActivityFilter = .module(.smartCare)
    #expect(store.filteredActivities.map(\.id) == ["act:1"])
    store.selectedActivityFilter = .module(.applications)
    #expect(store.filteredActivities.map(\.id) == ["act:3"])
    store.selectedActivityFilter = .all
    #expect(store.filteredActivities.count == 3)

    let points = store.activityTrendPoints
    #expect(points.count == 2)
    #expect(points[0].reclaimedBytes == 2_000_000_000)
    #expect(points[0].eventCount == 2)
    #expect(points[1].reclaimedBytes == 300_000_000)
    #expect(points[1].eventCount == 1)
  }

  /// 验证全部健康评级、养护维度、状态与活动枚举对应的视觉格式化辅助函数。
  @Test("Formatting helpers cover all dimensions, statuses, grades, and priorities")
  func formattingHelpersCoverAllEnums() {
    for grade in HealthGrade.allCases {
      #expect(!grade.displayName.isEmpty)
      _ = SmartCareFormatting.gradeTint(grade)
    }
    for dim in SmartCareDimension.allCases {
      #expect(!dim.displayName.isEmpty)
      #expect(!dim.systemImage.isEmpty)
      _ = SmartCareFormatting.dimensionTint(dim)
    }
    for status in SmartCareDimensionStatus.allCases {
      #expect(!status.displayName.isEmpty)
      _ = SmartCareFormatting.statusTint(status)
    }
    for prio in RecommendationPriority.allCases {
      #expect(!prio.displayName.isEmpty)
      _ = SmartCareFormatting.priorityTint(prio)
    }
    for mod in ActivityModule.allCases {
      #expect(!SmartCareFormatting.activityModuleSymbol(mod).isEmpty)
    }
    #expect(!SmartCareFormatting.formatBytes(1_048_576).isEmpty)
    #expect(SmartCareFormatting.formatTimestamp(0) == "—")
    #expect(SmartCareFormatting.formatChartAxisBytes(0) == "0 B")
    #expect(SmartCareFormatting.formatChartAxisBytes(512_000) == "512 KB")
    #expect(SmartCareFormatting.formatChartAxisBytes(1_500_000) == "1.5 MB")
    #expect(SmartCareFormatting.formatChartAxisBytes(2_500_000_000) == "2.5 GB")
  }

  /// 构建包含 1 项安全废纸篓项与 14 项非法路径、受保护路径、非安全或不可逆条目的对抗集合。
  private func buildAdversarialMixedItems() -> [CleanupItem] {
    [
      makeCleanupItem(
        id: "safe:cache",
        category: .systemAndAppCaches,
        path: "/private/tmp/safe-cache-1",
        risk: .safe,
        action: .moveToTrash
      )
    ] + buildUnsafePathAdversarialItems() + [
      makeCleanupItem(
        id: "review:large",
        category: .largeOldFiles,
        path: "/private/tmp/review-file",
        risk: .reviewRequired,
        action: .moveToTrash
      ),
      makeCleanupItem(
        id: "protected:venv",
        category: .staleProjectArtifacts,
        path: "/private/tmp/protected-venv",
        risk: .protected,
        action: .moveToTrash
      ),
      makeCleanupItem(
        id: "dup:primary",
        category: .duplicateFiles,
        path: "/private/tmp/primary-doc.pdf",
        risk: .safe,
        action: .moveToTrash,
        isGroupPrimary: true
      ),
      makeCleanupItem(
        id: "irrev:empty-trash",
        category: .systemAndAppCaches,
        path: "/Users/demo/.Trash",
        risk: .safe,
        action: .emptyTrashVolume
      ),
      makeCleanupItem(
        id: "irrev:tm",
        category: .systemAndAppCaches,
        path: "tm://local/2026",
        risk: .safe,
        action: .timeMachineThinSnapshots
      ),
      makeCleanupItem(
        id: "irrev:docker",
        category: .dockerSlimming,
        path: "docker://image/abc",
        risk: .safe,
        action: .dockerImageRemove
      ),
      makeCleanupItem(
        id: "irrev:simctl",
        category: .xcodeAppleDev,
        path: "simctl://unavailable",
        risk: .safe,
        action: .xcodeUnavailableSimulatorsPrune
      ),
      makeCleanupItem(
        id: "advisory:note",
        category: .systemAndAppCaches,
        path: "/",
        risk: .safe,
        action: .advisoryOnly
      ),
    ]
  }

  /// 构建空路径、相对路径、目录穿越路径与系统或 Git 受保护路径对抗集合。
  private func buildUnsafePathAdversarialItems() -> [CleanupItem] {
    let cases: [(id: String, path: String)] = [
      ("unsafe:empty-path", "   "),
      ("unsafe:relative-path", "relative/cache"),
      ("unsafe:parent-traversal", "/private/tmp/../System/Library"),
      ("unsafe:dot-segment", "/private/tmp/./cache"),
      ("unsafe:system-app", "/System/Applications/Safari.app"),
      ("unsafe:git-dir", "/Users/demo/repo/.git/HEAD"),
    ]
    return cases.map { item in
      makeCleanupItem(
        id: item.id,
        category: .systemAndAppCaches,
        path: item.path,
        risk: .safe,
        action: .moveToTrash
      )
    }
  }

  /// 构造用于安全执行护栏验证的清理候选测试条目。
  private func makeCleanupItem(
    id: String,
    category: CleanupCategory,
    path: String,
    risk: CleanupRiskLevel,
    action: CleanupActionKind,
    isGroupPrimary: Bool = false
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: 2_000_000,
      risk: risk,
      action: action,
      recommendedSelected: true,
      reason: "Test fixture",
      isGroupPrimary: isGroupPrimary
    )
  }
}
