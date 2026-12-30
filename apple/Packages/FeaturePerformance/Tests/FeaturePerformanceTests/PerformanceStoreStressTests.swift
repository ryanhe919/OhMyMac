// 验证性能维护状态容器在真实高频流式日志管道冲击下的严格 FIFO 顺序、有界内存与响应延迟。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

/// 从后台线程高频推送万级真实流式日志事件的压测专用引擎包装器。
private struct HighFrequencyLogStreamEngine: OhMyMacEngineProtocol {
  private let base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
  private let eventCount: Int

  /// 初始化高频流式日志压力测试引擎。
  init(eventCount: Int) {
    self.eventCount = eventCount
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

  /// 在后台并发任务中连续通过真实 onLog 回调推送高频流式日志并返回维护完成报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    let opID = request.operationID ?? "stress-op"
    let total = eventCount
    await Task.detached(priority: .userInitiated) {
      let allTasks = MaintenanceTaskID.allCases
      for index in 0..<total {
        let task = allTasks[index % allTasks.count]
        let stream =
          index.isMultiple(of: 11) ? "stderr" : (index.isMultiple(of: 5) ? "status" : "stdout")
        onLog?(
          MaintenanceLogEvent(
            id: "stress-\(index)",
            operationID: opID,
            taskID: task,
            stream: stream,
            line: "Line #\(index): checking volume segment & index health",
            timestampEpochSecs: 1_766_550_000 + Int64(index)
          )
        )
      }
    }.value

    return MaintenanceRunReport(
      results: request.taskIDs.map { taskID in
        MaintenanceTaskResult(
          taskID: taskID,
          status: .succeeded,
          summary: "ok",
          detail: "ok"
        )
      },
      succeededCount: UInt32(request.taskIDs.count),
      failedCount: 0,
      blockedCount: 0,
      totalReclaimedBytes: 0,
      durationMs: 15,
      completedAtEpochSecs: 1_766_550_100
    )
  }
}

/// 覆盖真实异步流式日志管道在高吞吐冲击下顺序性与窗口裁切性能的压力测试套件。
@MainActor
@Suite("Stress: FeaturePerformance Log Stream")
struct PerformanceStoreStressTests {
  private static let totalStressLogEvents = 10_000  // 压力测试通过真实回调注入的流式日志总数
  private static let maxAllowedDurationSeconds = 2.0  // 高频日志流完整消费允许的最大耗时秒数

  /// 验证万级日志经真实 runSelectedTasks 与 AsyncStream 管道流入后保持 FIFO、有界且低延迟。
  @Test("High-frequency 10,000 log stream via real AsyncStream stays ordered, bounded, and fast")
  func highFrequencyRealLogStreamStaysOrderedBoundedAndFast() async {
    let engine = HighFrequencyLogStreamEngine(eventCount: Self.totalStressLogEvents)
    let store = PerformanceStore(engine: engine, mutationBus: WorkspaceMutationBus())
    await store.loadOverviewIfNeeded()

    let start = ContinuousClock.now
    await store.runSelectedTasks()
    let elapsed = ContinuousClock.now - start
    let elapsedSeconds =
      Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18

    #expect(store.totalReceivedLogCount == Self.totalStressLogEvents)
    #expect(store.logEvents.count == PerformanceStore.maxRetainedLogLines)

    let firstExpectedIndex = Self.totalStressLogEvents - PerformanceStore.maxRetainedLogLines
    #expect(store.logEvents.first?.id == "stress-\(firstExpectedIndex)")
    #expect(store.logEvents.last?.id == "stress-\(Self.totalStressLogEvents - 1)")
    for (offset, event) in store.logEvents.enumerated() {
      #expect(event.id == "stress-\(firstExpectedIndex + offset)")
    }
    #expect(elapsedSeconds < Self.maxAllowedDurationSeconds)

    store.clearLogs()
    await Task.yield()
    #expect(store.logEvents.isEmpty)
    #expect(store.totalReceivedLogCount == 0)
  }
}
