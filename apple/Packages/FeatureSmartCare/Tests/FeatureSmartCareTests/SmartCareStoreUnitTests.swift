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
      autoLoadPersisted: false
    )

    #expect(store.report == nil)
    #expect(store.displayCards.count == 5)
    #expect(store.displayCards[1].status == .plannedSlot)
    #expect(store.displayCards[2].status == .plannedSlot)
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
      autoLoadPersisted: false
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
    #expect(summary.skippedUnsafeCount == 8)
    #expect(summary.freedBytes == safeTrash.sizeBytes)
    #expect(store.safeExecutableItems.isEmpty)
    #expect(
      store.activities.contains {
        $0.module == .smartCare && $0.reclaimedBytes == safeTrash.sizeBytes
      }
    )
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
      autoLoadPersisted: false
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
  }

  /// 构建包含 1 项安全废纸篓项与 8 项非安全或不可逆条目的对抗测试集合。
  private func buildAdversarialMixedItems() -> [CleanupItem] {
    [
      makeCleanupItem(
        id: "safe:cache",
        category: .systemAndAppCaches,
        path: "/private/tmp/safe-cache-1",
        risk: .safe,
        action: .moveToTrash
      ),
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
