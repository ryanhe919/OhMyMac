// 验证智能养护状态管理器在高容量历史活动与大型扫描报告下的筛选、聚合与安全过滤性能。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSmartCare

/// 覆盖高容量活动历史与大报告吞吐性能的压力测试套件。
@MainActor
@Suite("Stress: FeatureSmartCare High-Volume")
struct SmartCareStoreStressTests {
  private static let syntheticEventCount = 2_000  // 压测合成历史活动条目总数
  private static let syntheticItemCount = 1_500  // 压测合成清理候选项总数
  private static let timeBudgetSeconds: Double = 2.0  // 压测流水线允许的最大总耗时（秒）

  /// 验证 2,000 条历史活动与 1,500 条扫描报告项的加载、趋势聚合、筛选与安全过滤在 2 秒内完成。
  @Test("2,000 activity events and 1,500 report items aggregate and filter within 2s")
  func highVolumeActivityAndReportPerformance() {
    let clock = ContinuousClock()
    let start = clock.now

    let events = buildSyntheticActivities(count: Self.syntheticEventCount)
    let report = buildSyntheticSmartCareReport(itemCount: Self.syntheticItemCount)
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let store = SmartCareStore(
      engine: engine,
      initialReport: report,
      initialActivities: events,
      autoLoadPersisted: false, mutationBus: WorkspaceMutationBus()
    )

    let points = store.activityTrendPoints
    #expect(points.count == 60)
    let totalTrendBytes = points.reduce(UInt64(0)) { $0 &+ $1.reclaimedBytes }
    let expectedEventBytes = events.reduce(UInt64(0)) { $0 &+ $1.reclaimedBytes }
    #expect(totalTrendBytes == expectedEventBytes)

    var filteredSum = 0
    for mod in [ActivityModule.smartCare, .cleanup, .applications, .clutter] {
      store.selectedActivityFilter = .module(mod)
      filteredSum += store.filteredActivities.count
    }
    #expect(filteredSum == Self.syntheticEventCount)

    store.selectedActivityFilter = .all
    #expect(store.filteredActivities.count == Self.syntheticEventCount)

    let safeItems = store.safeExecutableItems
    #expect(safeItems.count == Self.syntheticItemCount / 3)
    #expect(safeItems.allSatisfy { SmartCareStore.isSafeForOneClickExecution($0) })

    let elapsed = start.duration(to: clock.now)
    let elapsedSeconds = durationToSeconds(elapsed)
    #expect(elapsedSeconds < Self.timeBudgetSeconds)
  }

  /// 生成跨 60 天与多模块分布的高容量合成历史活动列表。
  private func buildSyntheticActivities(count: Int) -> [ActivityEvent] {
    let modules: [ActivityModule] = [.smartCare, .cleanup, .applications, .clutter]
    let anchor: Int64 = 1_766_500_000
    return (0..<count).map { idx in
      let dayOffset = Int64(idx % 60) * 86_400
      return ActivityEvent(
        id: "stress:act:\(idx)",
        module: modules[idx % modules.count],
        action: "stress_clean",
        title: "Synthetic Activity #\(idx)",
        detail: "Processed items",
        reclaimedBytes: UInt64((idx % 25) + 1) * 10_000_000,
        itemCount: UInt32((idx % 12) + 1),
        status: idx % 10 == 0 ? .partial : .succeeded,
        createdAtEpochSecs: anchor - dayOffset
      )
    }
  }

  /// 生成混合安全项、需复核项与不可逆项的高容量合成智能养护扫描报告。
  private func buildSyntheticSmartCareReport(itemCount: Int) -> SmartCareReport {
    let items: [CleanupItem] = (0..<itemCount).map { idx in
      let bucket = idx % 3
      let risk: CleanupRiskLevel = bucket == 1 ? .reviewRequired : .safe
      let action: CleanupActionKind = bucket == 2 ? .dockerImageRemove : .moveToTrash
      return CleanupItem(
        id: "stress:item:\(idx)",
        category: bucket == 2 ? .dockerSlimming : .systemAndAppCaches,
        subcategory: "Stress",
        title: "Stress Item #\(idx)",
        targetPath: "/private/tmp/stress-item-\(idx)",
        resourceID: "/private/tmp/stress-item-\(idx)",
        sizeBytes: 1_048_576,
        risk: risk,
        action: action,
        recommendedSelected: true,
        reason: "Stress test fixture"
      )
    }
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: items,
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    return SmartCareReport(
      cards: MockOhMyMacEngine.sampleSmartCareReport.cards,
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: cleanupReport.totalReclaimableBytes,
      safeReclaimableBytes: cleanupReport.safeReclaimableBytes,
      totalIssueCount: UInt32(itemCount),
      safeActionableItemIDs: items.map(\.id),
      cleanupReport: cleanupReport,
      recommendations: MockOhMyMacEngine.sampleSmartCareRecommendations
    )
  }

  /// 将高精度持续时间转换为秒用于性能预算断言。
  private func durationToSeconds(_ duration: Duration) -> Double {
    let components = duration.components
    return Double(components.seconds) + Double(components.attoseconds) / 1e18
  }
}
