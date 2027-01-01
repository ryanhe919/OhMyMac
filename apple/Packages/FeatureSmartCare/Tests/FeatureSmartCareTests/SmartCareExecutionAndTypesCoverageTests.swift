// 补充覆盖智能养护一键清理异常/部分失败/已消失边界、离线重复组补位、通知上限与类型格式化测试。

import AppKit
import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护执行边界、离线裁剪主副本补位、通知中心上限及类型枚举完整性的测试套件。
@MainActor
@Suite("Unit: FeatureSmartCare Execution, Notifications & Types Coverage")
struct SmartCareExecutionAndTypesCoverageTests {
  /// 构造单条常规路径清理测试条目。
  private func makeItem(
    id: String,
    category: CleanupCategory,
    path: String,
    sizeBytes: UInt64,
    risk: CleanupRiskLevel = .safe
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: sizeBytes,
      risk: risk,
      action: .moveToTrash,
      recommendedSelected: risk == .safe,
      reason: "Test reason"
    )
  }

  /// 构造属于指定重复或旧安装包分组的测试条目。
  private func makeGroupItem(
    id: String,
    category: CleanupCategory,
    path: String,
    sizeBytes: UInt64,
    groupID: String,
    isGroupPrimary: Bool
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Group",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: sizeBytes,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: !isGroupPrimary,
      reason: "Group test",
      groupID: groupID,
      isGroupPrimary: isGroupPrimary
    )
  }

  /// 构造包含多副本重复组、双副本安装包组与大体积建议的离线回退裁剪报告。
  private func makeFallbackPromotionFixture() -> SmartCareReport {
    let dupPrimary = makeGroupItem(
      id: "dup:1", category: .duplicateFiles, path: "/private/tmp/dup-1.bin",
      sizeBytes: 100_000_000, groupID: "g1", isGroupPrimary: true
    )
    let dupCopyA = makeGroupItem(
      id: "dup:2", category: .duplicateFiles, path: "/private/tmp/dup-2.bin",
      sizeBytes: 100_000_000, groupID: "g1", isGroupPrimary: false
    )
    let dupCopyB = makeGroupItem(
      id: "dup:3", category: .duplicateFiles, path: "/private/tmp/dup-3.bin",
      sizeBytes: 100_000_000, groupID: "g1", isGroupPrimary: false
    )
    let pairPrimary = makeGroupItem(
      id: "inst:1", category: .oldInstallers, path: "/private/tmp/app-2.dmg",
      sizeBytes: 50_000_000, groupID: "g2", isGroupPrimary: true
    )
    let pairOld = makeGroupItem(
      id: "inst:2", category: .oldInstallers, path: "/private/tmp/app-1.dmg",
      sizeBytes: 50_000_000, groupID: "g2", isGroupPrimary: false
    )
    let bigReview = makeItem(
      id: "clean:big-review", category: .largeOldFiles, path: "/private/tmp/huge.iso",
      sizeBytes: 600_000_000, risk: .reviewRequired
    )
    let safeClean = makeItem(
      id: "clean:safe", category: .systemAndAppCaches, path: "/private/tmp/small-safe",
      sizeBytes: 50_000_000
    )
    return SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .actionable,
          headline: "650 MB",
          detail: "2 items",
          reclaimableBytes: 650_000_000,
          safeReclaimableBytes: 50_000_000,
          issueCount: 2,
          safeItemCount: 1,
          targetSection: "deep_cleanup"
        ),
        SmartCareCard(
          dimension: .declutter,
          status: .actionable,
          headline: "250 MB",
          detail: "3 items",
          reclaimableBytes: 250_000_000,
          safeReclaimableBytes: 250_000_000,
          issueCount: 3,
          safeItemCount: 3,
          targetSection: "clutter"
        ),
      ],
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: 900_000_000,
      safeReclaimableBytes: 300_000_000,
      totalIssueCount: 5,
      safeActionableItemIDs: [safeClean.id, dupCopyA.id, dupCopyB.id, pairOld.id],
      cleanupReport: MockOhMyMacEngine.makeReport(
        items: [dupPrimary, dupCopyA, dupCopyB, pairPrimary, pairOld, bigReview, safeClean],
        dockerRuntime: nil,
        dockerAvailable: false
      ),
      recommendations: [
        SmartCareRecommendation(
          id: "rec:safe_cleanup", priority: .high, title: "Safe", detail: "Safe",
          targetSection: "smart_care"
        ),
        SmartCareRecommendation(
          id: "rec:review_cleanup", priority: .medium, title: "Review", detail: "Review",
          targetSection: "deep_cleanup"
        ),
        SmartCareRecommendation(
          id: "rec:declutter_files", priority: .medium, title: "Declutter", detail: "Declutter",
          targetSection: "clutter"
        ),
      ]
    )
  }

  /// 验证扫描中或无报告时调用 executeSafeCleanup 被安全拦截并返回零摘要且支持横幅关闭。
  @Test("executeSafeCleanup guards against nil report and busy scanning state")
  func executeSafeCleanupGuardsAndDismissSummary() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let emptyStore = SmartCareStore(
      engine: engine,
      initialReport: nil,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )
    let nilSummary = await emptyStore.executeSafeCleanup()
    #expect(nilSummary.succeededCount == 0)
    #expect(nilSummary.failedCount == 0)
    #expect(nilSummary.outcomes.isEmpty)

    let scanningStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialIsScanning: true,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )
    let busySummary = await scanningStore.executeSafeCleanup()
    #expect(busySummary.succeededCount == 0)
    #expect(busySummary.outcomes.isEmpty)

    emptyStore.lastExecutionSummary = nilSummary
    emptyStore.dismissExecutionSummary()
    #expect(emptyStore.lastExecutionSummary == nil)
  }

  /// 验证待清理文件已被外部移除时走 alreadyGone 分支，不写入空活动流水并投递 info 级别同步通知。
  @Test(
    "executeSafeCleanup handles alreadyGone files without bogus activity and emits info notification"
  )
  func executeSafeCleanupAlreadyGoneBranch() async {
    let goneItem = makeItem(
      id: "safe:gone",
      category: .systemAndAppCaches,
      path: "/private/tmp/already-gone-cache",
      sizeBytes: 12_000_000
    )
    let report = SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .actionable,
          headline: "12 MB",
          detail: "1 item",
          reclaimableBytes: 12_000_000,
          safeReclaimableBytes: 12_000_000,
          issueCount: 1,
          safeItemCount: 1,
          targetSection: "deep_cleanup"
        )
      ],
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: 12_000_000,
      safeReclaimableBytes: 12_000_000,
      totalIssueCount: 1,
      safeActionableItemIDs: [goneItem.id],
      cleanupReport: MockOhMyMacEngine.makeReport(
        items: [goneItem],
        dockerRuntime: nil,
        dockerAvailable: false
      ),
      recommendations: []
    )

    let store = SmartCareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: report,
      initialNotifications: [],
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { _, _ in
        throw NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
      }
    )

    let summary = await store.executeSafeCleanup()
    #expect(summary.succeededCount == 0)
    #expect(summary.failedCount == 0)
    #expect(summary.alreadyGoneCount == 1)
    #expect(summary.freedBytes == 0)
    #expect(store.activities.isEmpty)
    #expect(store.notifications.first?.category == .info)
    #expect(store.notifications.first?.targetSection == "smart_care")
  }

  /// 验证一键清理部分成功部分失败时记录 partial 活动事件并投递部分完成告警通知。
  @Test(
    "executeSafeCleanup records partial activity and healthAlert notification on mixed outcomes"
  )
  func executeSafeCleanupPartialSuccessAndFailure() async {
    let okItem = makeItem(
      id: "safe:ok",
      category: .systemAndAppCaches,
      path: "/private/tmp/ok-cache",
      sizeBytes: 8_000_000
    )
    let failItem = makeItem(
      id: "safe:fail",
      category: .systemAndAppCaches,
      path: "/private/tmp/fail-cache",
      sizeBytes: 4_000_000
    )
    let report = SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .actionable,
          headline: "12 MB",
          detail: "2 items",
          reclaimableBytes: 12_000_000,
          safeReclaimableBytes: 12_000_000,
          issueCount: 2,
          safeItemCount: 2,
          targetSection: "deep_cleanup"
        )
      ],
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: 12_000_000,
      safeReclaimableBytes: 12_000_000,
      totalIssueCount: 2,
      safeActionableItemIDs: [okItem.id, failItem.id],
      cleanupReport: MockOhMyMacEngine.makeReport(
        items: [okItem, failItem],
        dockerRuntime: nil,
        dockerAvailable: false
      ),
      recommendations: []
    )

    let store = SmartCareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: report,
      initialNotifications: [],
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path, _ in
        if path == failItem.targetPath {
          throw OhMyMacEngineError.operationFailed("file locked")
        }
        return URL(fileURLWithPath: path)
      }
    )

    let summary = await store.executeSafeCleanup()
    #expect(summary.succeededCount == 1)
    #expect(summary.failedCount == 1)
    #expect(summary.freedBytes == okItem.sizeBytes)
    #expect(store.activities.contains { $0.module == .smartCare && $0.status == .partial })
    #expect(store.notifications.first?.category == .healthAlert)
    #expect(store.notifications.first?.targetSection == "my_activity")
  }

  /// 验证离线回退裁剪对重复组主副本消失自动补位、单副本分组剔除、剩余非安全文案与大体积建议保留逻辑。
  @Test(
    "applyLocalFallbackPrune promotes duplicate primary, drops singleton, and updates review_cleanup rec"
  )
  func fallbackPruneDuplicatePrimaryPromotionAndReviewCleanupRec() throws {
    let report = makeFallbackPromotionFixture()
    let store = SmartCareStore(
      engine: SpySmartCareEngine(),
      initialReport: report,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )

    store.applyLocalFallbackPrune(
      current: report,
      succeededIDs: ["dup:1", "inst:2", "clean:safe"],
      updatedScore: MockOhMyMacEngine.sampleHealthScore
    )

    let updated = try #require(store.report)
    let remainingItems = updated.cleanupReport?.items ?? []
    #expect(!remainingItems.contains { $0.id == "inst:1" })
    let promoted = try #require(remainingItems.first { $0.id == "dup:2" })
    #expect(promoted.isGroupPrimary)
    #expect(!promoted.recommendedSelected)
    #expect(remainingItems.contains { $0.id == "dup:3" && !$0.isGroupPrimary })

    let cleanCard = try #require(updated.cards.first { $0.dimension == .clean })
    #expect(cleanCard.issueCount == 1)
    #expect(cleanCard.safeItemCount == 0)
    #expect(cleanCard.detail == L10n.tr("smartCare.card.issuesCount", 1))

    #expect(updated.recommendations.contains { $0.id == "rec:review_cleanup" })
    #expect(updated.recommendations.contains { $0.id == "rec:declutter_files" })
  }

  /// 验证通知中心超上限 50 条截断、未知 ID 忽略已读、初始扫描报告派生告警通知及全部类型格式化分支。
  @Test(
    "Notifications cap at 50, buildInitialNotifications handles alerts, and SmartCareTypes cover all cases"
  )
  func notificationsCapInitialDerivationAndAllTypes() {
    let reportWithUpdatesAndAlert = SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .update,
          status: .actionable,
          headline: "2 updates",
          detail: "2 updates",
          issueCount: 2,
          targetSection: "software"
        )
      ],
      healthScore: MacHealthScore(score: 45, grade: .needsAttention),
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0,
      totalIssueCount: 2,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: [],
      scannedAtEpochSecs: 0
    )

    let store = SmartCareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: reportWithUpdatesAndAlert,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(store.notifications.count == 2)
    #expect(store.notifications[0].category == .healthAlert)
    #expect(store.notifications[1].category == .updatesFound)

    store.markNotificationRead(id: "nonexistent-id")
    #expect(store.unreadNotificationCount == 2)

    for index in 0..<55 {
      store.appendNotification(
        SmartCareNotification(
          id: "cap:\(index)",
          title: "Notice \(index)",
          detail: "Detail \(index)",
          category: .info
        )
      )
    }
    #expect(store.notifications.count == SmartCareStore.maxNotificationCount)
    #expect(store.notifications.first?.id == "cap:54")

    for category in SmartCareNotificationCategory.allCases {
      #expect(!category.systemImage.isEmpty)
      #expect(NSImage(systemSymbolName: category.systemImage, accessibilityDescription: nil) != nil)
      _ = category.tint
    }

    for status in [ActivityStatus.succeeded, .partial, .failed, .cancelled] {
      _ = SmartCareFormatting.activityStatusTint(status)
    }

    let filterIDs = ActivityModuleFilter.allCases.map(\.id)
    #expect(filterIDs.first == "all")
    #expect(Set(filterIDs).count == ActivityModuleFilter.allCases.count)

    let trendPoint = ActivityTrendPoint(
      id: "tp:1",
      dayDate: Date(timeIntervalSince1970: 1_766_400_000),
      label: "12/22",
      reclaimedBytes: 2_500_000,
      eventCount: 3
    )
    #expect(abs(trendPoint.reclaimedMegabytes - 2.5) < 0.0001)

    let formattedTs = SmartCareFormatting.formatTimestamp(1_766_400_000)
    #expect(formattedTs != "—")
    #expect(formattedTs.contains(":"))
    #expect(SmartCareFormatting.formatTimestamp(-5) == "—")
    #expect(SmartCareFormatting.formatChartAxisBytes(-10) == "0 B")
    #expect(SmartCareFormatting.formatChartAxisBytes(420) == "420 B")
    #expect(SmartCareFormatting.formatChartAxisBytes(25_000_000) == "25 MB")
  }
}
