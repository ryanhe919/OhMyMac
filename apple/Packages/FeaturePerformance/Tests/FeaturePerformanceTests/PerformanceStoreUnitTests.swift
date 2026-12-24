// 验证性能维护状态容器的任务目录加载、安全预选策略、Mail 运行阻断、流式日志与取消语义。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

/// 覆盖性能维护核心状态流转、安全预选与错误回执的单元测试套件。
@MainActor
@Suite("Unit: FeaturePerformance Store")
struct PerformanceStoreUnitTests {
  /// 验证加载 8 项维护例程时仅自动预选低风险安全任务，绝不默认勾选管理员或快照瘦身任务。
  @Test("Overview loads 8 tasks and pre-selects only safe recommended routines")
  func catalogLoadsAndPreselectsOnlySafeTasks() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine)

    #expect(store.overview.tasks.count == 8)
    #expect(store.overview.volumes.count == 2)
    #expect(store.selectedVolumePath == "/")
    #expect(store.recommendedSafeCount == 4)
    #expect(store.orderedSelectedTaskIDs.count == 4)

    for taskID in store.selectedTaskIDs {
      let descriptor = store.overview.tasks.first { $0.id == taskID }
      #expect(descriptor?.risk == .safe)
      #expect(descriptor?.requiresAdmin == false)
      #expect(descriptor?.recommendedSelected == true)
    }
    #expect(!store.selectedTaskIDs.contains(.freeUpRam))
    #expect(!store.selectedTaskIDs.contains(.flushDnsCache))
    #expect(!store.selectedTaskIDs.contains(.reindexSpotlight))
    #expect(!store.selectedTaskIDs.contains(.freeUpPurgeableSpace))
  }

  /// 验证切换任务勾选、清空后拒绝空运行及恢复默认安全预选的行为。
  @Test("Selection toggling, empty selection guard, and select-safe reset work cleanly")
  func selectionManagementAndEmptyGuard() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine)

    store.clearSelection()
    #expect(!store.hasSelectedTasks)
    await store.runSelectedTasks()
    #expect(store.lastError != nil)
    #expect(store.lastReport == nil)

    store.selectSafeRecommendedTasks()
    #expect(store.lastError == nil)
    #expect(store.orderedSelectedTaskIDs.count == 4)

    store.toggleTaskSelection(.reindexSpotlight)
    #expect(store.selectedTaskIDs.contains(.reindexSpotlight))
    store.toggleTaskSelection(.reindexSpotlight)
    #expect(!store.selectedTaskIDs.contains(.reindexSpotlight))
  }

  /// 验证 Apple Mail 处于运行态时加速任务被安全阻断并保留中文退出引导且零释放。
  @Test("Mail-running guard surfaces Blocked status with Chinese exit guidance")
  func mailRunningProducesBlockedReceipt() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    engine.setMockMailRunning(true)
    let store = PerformanceStore(engine: engine)

    store.clearSelection()
    store.toggleTaskSelection(.speedUpMail)
    await store.runSelectedTasks()

    let report = try #require(store.lastReport)
    #expect(report.blockedCount == 1)
    #expect(report.succeededCount == 0)
    let mailResult = try #require(store.taskResultsByID[.speedUpMail])
    #expect(mailResult.status == .blocked)
    #expect(mailResult.detail.contains("请先退出 Apple Mail 再优化索引"))
    #expect(mailResult.reclaimedBytes == 0)
  }

  /// 验证执行安全维护例程时汇聚实时流式日志、记录前后指标对比回执并支持日志格式化与清空。
  @Test("Running routines accumulates streaming logs, receipts, and supports clear/copy")
  func streamingLogsAndBeforeAfterReceipts() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine)

    await store.runSelectedTasks()

    let report = try #require(store.lastReport)
    #expect(report.succeededCount == 4)
    #expect(report.failedCount == 0)
    #expect(report.totalReclaimedBytes > 0)
    #expect(store.isLogDrawerExpanded)
    #expect(!store.logEvents.isEmpty)
    #expect(store.formattedLogsText().contains("speed_up_mail"))

    let mailReceipt = try #require(store.taskResultsByID[.speedUpMail])
    #expect(mailReceipt.beforeMetric != nil)
    #expect(mailReceipt.afterMetric != nil)
    #expect(mailReceipt.reclaimedBytes > 0)

    store.clearLogs()
    #expect(store.logEvents.isEmpty)
    #expect(store.totalReceivedLogCount == 0)
  }

  /// 验证长耗时任务被用户主动取消后正确复位运行态且不残留失败错误横幅，异常场景正常报错。
  @Test("Cancellation resets running state cleanly and engine errors surface in lastError")
  func cancellationAndErrorHandling() async throws {
    let slowEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 120)
    let store = PerformanceStore(engine: slowEngine)

    let runTask = Task {
      await store.runSelectedTasks()
    }
    try await Task.sleep(for: .milliseconds(30))
    store.cancelRunningTasks()
    runTask.cancel()
    await runTask.value

    #expect(!store.isRunning)
    #expect(store.activeOperationID == nil)
    #expect(store.lastError == nil)

    let failingEngine = MockOhMyMacEngine(
      scenario: .error("Maintenance execution failed"),
      simulatedDelayMs: 0
    )
    let failingStore = PerformanceStore(engine: failingEngine)
    await failingStore.runSelectedTasks()
    #expect(failingStore.lastError == "Maintenance execution failed")
    #expect(!failingStore.isRunning)
  }

  /// 验证全部维护枚举、风险分级、任务终态与格式化辅助函数均覆盖有效文案与配色。
  @Test("Formatting helpers cover all maintenance enums and metric units")
  func formattingHelpersCoverAllEnums() {
    for taskID in MaintenanceTaskID.allCases {
      #expect(!taskID.displayName.isEmpty)
      #expect(!taskID.systemImage.isEmpty)
    }
    for risk in MaintenanceRiskLevel.allCases {
      #expect(!risk.displayName.isEmpty)
      _ = PerformanceFormatting.riskTint(risk)
    }
    for status in MaintenanceTaskStatus.allCases {
      #expect(!status.displayName.isEmpty)
      #expect(!PerformanceFormatting.statusSymbol(status).isEmpty)
      _ = PerformanceFormatting.statusTint(status)
    }
    _ = PerformanceFormatting.streamTint("stdout")
    _ = PerformanceFormatting.streamTint("stderr")
    _ = PerformanceFormatting.streamTint("status")
    #expect(PerformanceFormatting.formatDurationMs(420) == "420 ms")
    #expect(PerformanceFormatting.formatDurationMs(1_500) == "1.50s")
    #expect(!PerformanceFormatting.formatTimestamp(nil).isEmpty)
    #expect(!PerformanceFormatting.formatTimestamp(1_766_550_000).isEmpty)
  }
}
