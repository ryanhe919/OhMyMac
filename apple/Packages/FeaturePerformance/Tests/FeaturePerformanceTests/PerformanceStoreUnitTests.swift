// 验证性能维护状态容器的异步懒加载、安全预选、Mail 阻断、日志过滤与托管取消语义。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

/// 为日志操作编号过滤与取消回执验证提供定制流式回调的测试引擎包装器。
private struct FilteredStreamTestEngine: OhMyMacEngineProtocol {
  private let base: MockOhMyMacEngine
  private let returnCancelledReport: Bool

  /// 初始化用于验证日志隔离与取消回执行为的测试引擎。
  init(returnCancelledReport: Bool = false) {
    self.base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    self.returnCancelledReport = returnCancelledReport
  }

  /// 转发健康状态查询至基础模拟引擎。
  func health() -> CoreHealthInfo { base.health() }

  /// 转发缓存软件清单查询至基础模拟引擎。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }

  /// 转发软件扫描至基础模拟引擎。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }

  /// 转发可移除路径校验至基础模拟引擎。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }

  /// 转发应用存储明细分析至基础模拟引擎。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }

  /// 转发全局空间扫描至基础模拟引擎。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }

  /// 转发 Homebrew 过期检查至基础模拟引擎。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }

  /// 转发 Homebrew 升级至基础模拟引擎。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await base.runBrewUpgrade(
      operationID: operationID,
      tokens: tokens,
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发取消操作至基础模拟引擎。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }

  /// 返回基础模拟引擎的性能维护概览。
  func maintenanceOverview() async -> MaintenanceOverview {
    await base.maintenanceOverview()
  }

  /// 同时推送匹配与不匹配操作编号的流式日志，并按配置返回成功或取消回执报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    let opID = request.operationID ?? "missing-op"
    onLog?(
      MaintenanceLogEvent(
        id: "valid-1",
        operationID: opID,
        taskID: .speedUpMail,
        stream: "status",
        line: "valid line 1",
        timestampEpochSecs: 1_766_550_001
      )
    )
    onLog?(
      MaintenanceLogEvent(
        id: "foreign-1",
        operationID: "other-unrelated-op",
        taskID: .speedUpMail,
        stream: "stderr",
        line: "must be filtered out",
        timestampEpochSecs: 1_766_550_002
      )
    )
    onLog?(
      MaintenanceLogEvent(
        id: "valid-2",
        operationID: opID,
        taskID: .speedUpMail,
        stream: "stdout",
        line: "valid line 2",
        timestampEpochSecs: 1_766_550_003
      )
    )
    if returnCancelledReport {
      return MaintenanceRunReport(
        results: request.taskIDs.map { taskID in
          MaintenanceTaskResult(
            taskID: taskID,
            status: .cancelled,
            summary: "维护任务已被用户取消",
            detail: "已安全中止"
          )
        },
        succeededCount: 0,
        failedCount: 0,
        blockedCount: 0,
        totalReclaimedBytes: 0,
        durationMs: 12,
        completedAtEpochSecs: 1_766_550_005
      )
    }
    return try await base.runMaintenanceTasks(request, onLog: nil)
  }
}

/// 覆盖性能维护核心状态流转、异步懒加载、日志过滤与取消回执的单元测试套件。
@MainActor
@Suite("Unit: FeaturePerformance Store")
struct PerformanceStoreUnitTests {
  /// 验证初始化阶段绝不同步阻塞加载概览，异步加载 8 项例程后仅自动预选 4 项安全推荐任务。
  @Test("Overview loads lazily via async API and pre-selects only safe recommended routines")
  func catalogLoadsLazilyAndPreselectsOnlySafeTasks() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine)

    #expect(!store.hasLoadedOverview)
    #expect(store.overview.tasks.isEmpty)
    #expect(store.orderedSelectedTaskIDs.isEmpty)

    await store.loadOverviewIfNeeded()

    #expect(store.hasLoadedOverview)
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

    store.toggleTaskSelection(.reindexSpotlight)
    await store.refreshOverview()
    #expect(store.selectedTaskIDs.contains(.reindexSpotlight))
  }

  /// 验证切换任务勾选、清空后拒绝空运行及恢复默认安全预选的行为。
  @Test("Selection toggling, empty selection guard, and select-safe reset work cleanly")
  func selectionManagementAndEmptyGuard() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine)
    await store.loadOverviewIfNeeded()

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
    await store.loadOverviewIfNeeded()

    store.clearSelection()
    store.toggleTaskSelection(.speedUpMail)
    await store.runSelectedTasks()

    let report = try #require(store.lastReport)
    #expect(report.blockedCount == 1)
    #expect(report.succeededCount == 0)
    #expect(store.lastReportCancelledCount == 0)
    let mailResult = try #require(store.taskResultsByID[.speedUpMail])
    #expect(mailResult.status == .blocked)
    #expect(mailResult.detail.contains("请先退出 Apple Mail 再优化索引"))
    #expect(mailResult.reclaimedBytes == 0)
  }

  /// 验证 FIFO 日志通道严格过滤异源操作编号且在清空日志后不会残留幽灵条目复活。
  @Test("Streaming log guard drops foreign operation IDs and clearLogs stays empty")
  func streamingLogsFilterForeignOperationIDsAndClearCleanly() async throws {
    let engine = FilteredStreamTestEngine()
    let store = PerformanceStore(engine: engine)
    await store.loadOverviewIfNeeded()

    await store.runSelectedTasks()

    let report = try #require(store.lastReport)
    #expect(report.succeededCount == 4)
    #expect(report.failedCount == 0)
    #expect(report.totalReclaimedBytes > 0)
    #expect(store.isLogDrawerExpanded)
    #expect(store.logEvents.map(\.id) == ["valid-1", "valid-2"])
    #expect(store.totalReceivedLogCount == 2)
    #expect(store.formattedLogsText().contains("valid line 1"))
    #expect(!store.formattedLogsText().contains("must be filtered out"))

    let mailReceipt = try #require(store.taskResultsByID[.speedUpMail])
    #expect(mailReceipt.beforeMetric != nil)
    #expect(mailReceipt.afterMetric != nil)
    #expect(mailReceipt.reclaimedBytes > 0)

    store.clearLogs()
    await Task.yield()
    #expect(store.logEvents.isEmpty)
    #expect(store.totalReceivedLogCount == 0)
  }

  /// 验证托管任务启动后可通过取消操作中止外层任务与引擎调用，且取消计数独立于拦截计数。
  @Test("Managed task start/cancel resets state cleanly and separates cancelled from blocked")
  func managedTaskCancellationAndErrorHandling() async throws {
    let slowEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 120)
    let store = PerformanceStore(engine: slowEngine)
    await store.loadOverviewIfNeeded()

    store.startRunSelectedTasks()
    try await Task.sleep(for: .milliseconds(30))
    store.cancelRunningTasks()
    await store.awaitActiveTask()

    #expect(!store.isRunning)
    #expect(store.activeOperationID == nil)
    #expect(store.lastError == nil)

    let cancelledEngine = FilteredStreamTestEngine(returnCancelledReport: true)
    let cancelledStore = PerformanceStore(engine: cancelledEngine)
    await cancelledStore.loadOverviewIfNeeded()
    await cancelledStore.runSelectedTasks()
    let cancelledReport = try #require(cancelledStore.lastReport)
    #expect(cancelledReport.blockedCount == 0)
    #expect(cancelledStore.lastReportCancelledCount == 4)

    let failingEngine = MockOhMyMacEngine(
      scenario: .error("Maintenance execution failed"),
      simulatedDelayMs: 0
    )
    let failingStore = PerformanceStore(engine: failingEngine)
    await failingStore.loadOverviewIfNeeded()
    await failingStore.runSelectedTasks()
    #expect(failingStore.lastError == "Maintenance execution failed")
    #expect(!failingStore.isRunning)
  }

  /// 验证全部维护枚举、风险分级、任务终态与缓存时间格式化辅助函数均覆盖有效文案与配色。
  @Test("Formatting helpers cover all maintenance enums and cached timestamp formatter")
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
    let ts1 = PerformanceFormatting.formatTimestamp(1_766_550_000)
    let ts2 = PerformanceFormatting.formatTimestamp(1_766_550_000)
    #expect(!ts1.isEmpty)
    #expect(ts1 == ts2)
  }
}
