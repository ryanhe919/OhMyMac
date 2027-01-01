// 覆盖 RealtimeProtectionCoordinator 与 SystemMetricsCoordinator 的循环、总线同步、并发合并与错误恢复测试。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

extension CoreCovCoordinatorsTests {
  /// 验证 RealtimeProtectionCoordinator 启动开启、后台轮询、总线联动、时钟倒退与故障恢复路径。
  @Test("RealtimeProtectionCoordinator covers enabled start, loops, bus sync, and error handling")
  @MainActor
  func realtimeProtectionCoordinatorLoopsBusAndErrors() async {
    for freq in PeriodicScanFrequency.allCases {
      #expect(freq.id == freq.rawValue)
    }
    for src in RealtimeAlertSource.allCases {
      #expect(src.id == src.rawValue && !src.displayName.isEmpty)
    }

    let engine = FaultInjectableCoordinatorEngine()
    let bus = WorkspaceMutationBus()
    let schedTicks = Mutex(0)
    let alertTicks = Mutex(0)
    let schedDone = Mutex<CheckedContinuation<Void, Never>?>(nil)
    let alertDone = Mutex<CheckedContinuation<Void, Never>?>(nil)
    engine.base.realtimeProtectionMock.configure(
      config: RealtimeProtectionConfig(enabled: true, periodicFrequency: .daily, autoNotify: true),
      alerts: []
    )

    let rt = RealtimeProtectionCoordinator(
      engine: engine,
      sleep: { _ in
        let c = schedTicks.withLock { v -> Int in
          v += 1
          return v
        }
        if c >= 2 {
          schedDone.withLock { $0.take() }?.resume()
          throw CancellationError()
        }
      },
      alertSyncSleep: { _ in
        let c = alertTicks.withLock { v -> Int in
          v += 1
          return v
        }
        if c >= 2 {
          alertDone.withLock { $0.take() }?.resume()
          throw CancellationError()
        }
      },
      clock: { 100 },
      mutationBus: bus
    )
    await rt.startIfEnabled()
    await withCheckedContinuation { cont in
      if schedTicks.withLock({ $0 >= 2 }) {
        cont.resume()
      } else {
        schedDone.withLock { $0 = cont }
      }
    }
    await withCheckedContinuation { cont in
      if alertTicks.withLock({ $0 >= 2 }) {
        cont.resume()
      } else {
        alertDone.withLock { $0 = cont }
      }
    }
    _ = await rt.evaluatePeriodicTickIfDue()
    #expect(rt.status.isRunning)
    #expect(!rt.isPeriodicScanDue(nowEpochSecs: 50))

    let sampleAlerts = MockOhMyMacEngine.makeSampleRealtimeAlerts()
    engine.base.realtimeProtectionMock.configure(alerts: [sampleAlerts[0]])
    await waitForRealtimeAlertCount(coordinator: rt, bus: bus, expectedCount: 1)
    #expect(rt.activeAlerts.count == 1)

    engine.setAuxiliaryFaults(realtime: true)
    await rt.startIfEnabled()
    await rt.setRealtimeEnabled(false)
    await rt.setPeriodicFrequency(.weekly)
    await rt.setAutoNotify(false)
    await rt.refreshState()
    await rt.pollAlertsOnce()
    #expect(await rt.runIncrementalScanNow() == nil)
    #expect(rt.lastError != nil)

    engine.setAuxiliaryFaults(incrementalCancel: true)
    #expect(await rt.runIncrementalScanNow() == nil)

    engine.setAuxiliaryFaults(realtime: false)
    rt.stopForTermination()
    #expect(!rt.status.isRunning)
  }

  /// 验证 SystemMetricsCoordinator 并发刷新合并、时间窗缓存复用、清空历史与测速非取消错误状态。
  @Test(
    "SystemMetricsCoordinator covers coalesced refresh, stale cache hit, clearHistory, and speed error"
  )
  @MainActor
  func systemMetricsCoordinatorCoalescingAndSpeedError() async {
    let engine = FaultInjectableCoordinatorEngine()
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: DummyOverlayCollector(),
      sleep: { _ in throw CancellationError() }
    )
    metrics.start()
    metrics.start()
    metrics.setSamplingMode(.background)

    async let r1 = metrics.refreshNow()
    async let r2 = metrics.refreshNow()
    let (s1, s2) = await (r1, r2)
    #expect(s1.sampledAtEpochSecs == s2.sampledAtEpochSecs)

    let cached = await metrics.refreshIfStale(within: .seconds(60))
    #expect(cached.sampledAtEpochSecs == s1.sampledAtEpochSecs)
    let refreshed = await metrics.refreshIfStale(within: .zero)
    #expect(refreshed.mode == .background)

    metrics.clearHistory()
    #expect(metrics.cpuHistory.count == 0 && metrics.networkHistory.count == 0)

    engine.setAuxiliaryFaults(speedTest: true)
    let failedSpeed = await metrics.runSpeedTest()
    #expect(failedSpeed == nil)
    #expect(metrics.lastSpeedTestError?.contains("network unreachable") == true)
    metrics.stop()
  }

  /// 发布总线文件移除与恶意状态变更事件并确定性等待实时防护协调器同步目标活跃告警数量。
  @MainActor
  private func waitForRealtimeAlertCount(
    coordinator: RealtimeProtectionCoordinator,
    bus: WorkspaceMutationBus,
    expectedCount: Int
  ) async {
    bus.publish(
      .filesRemoved(source: .shredder, itemIDs: [], paths: ["/tmp/x"], movedToTrash: false))
    bus.publish(.malwareStateChanged(source: .protection, removedPaths: []))
    for _ in 0..<50 {
      if coordinator.activeAlerts.count == expectedCount { return }
      try? await Task.sleep(for: .milliseconds(10))
    }
  }
}
