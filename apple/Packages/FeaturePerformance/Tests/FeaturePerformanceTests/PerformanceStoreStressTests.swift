// 验证性能维护状态容器在高频大批量流式日志冲击下的有界内存保留与响应性能。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

/// 覆盖高频流式日志写入与窗口裁切性能边界的压力测试套件。
@MainActor
@Suite("Stress: FeaturePerformance Log Stream")
struct PerformanceStoreStressTests {
  private static let totalStressLogEvents = 10_000  // 压力测试注入的流式日志事件总数
  private static let batchSize = 100  // 每批次推送的日志事件条数
  private static let maxAllowedDurationSeconds = 2.0  // 高频日志写入允许的最大耗时秒数

  /// 验证连续注入万级流式日志时内存窗口严格受限于上限且总耗时保持在低延迟区间内。
  @Test("High-frequency 10,000 log stream ingestion stays bounded and fast without lag")
  func highFrequencyLogStreamStaysBoundedAndFast() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine)
    let allTasks = MaintenanceTaskID.allCases

    let start = ContinuousClock.now
    var batch: [MaintenanceLogEvent] = []
    batch.reserveCapacity(Self.batchSize)

    for index in 0..<Self.totalStressLogEvents {
      let task = allTasks[index % allTasks.count]
      let stream =
        index.isMultiple(of: 11) ? "stderr" : (index.isMultiple(of: 5) ? "status" : "stdout")
      batch.append(
        MaintenanceLogEvent(
          id: "stress-\(index)",
          operationID: "stress-op",
          taskID: task,
          stream: stream,
          line: "Line #\(index): checking volume segment & index health",
          timestampEpochSecs: 1_766_550_000 + Int64(index)
        )
      )
      if batch.count == Self.batchSize {
        store.appendLogBatch(batch)
        batch.removeAll(keepingCapacity: true)
      }
    }
    if !batch.isEmpty {
      store.appendLogBatch(batch)
    }

    let elapsed = ContinuousClock.now - start
    let elapsedSeconds =
      Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18

    #expect(store.totalReceivedLogCount == Self.totalStressLogEvents)
    #expect(store.logEvents.count == PerformanceStore.maxRetainedLogLines)
    #expect(store.logEvents.last?.id == "stress-\(Self.totalStressLogEvents - 1)")
    #expect(elapsedSeconds < Self.maxAllowedDurationSeconds)
  }
}
