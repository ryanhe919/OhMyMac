// 验证实时恶意软件监控模型、生命周期协调器定时判断及 Rust UniFFI 增量查杀与一键隔离闭环（零 Task.sleep）。

import Foundation
import OhMyMacCore
import Testing

/// 线程安全的单测模拟时钟容器，用于零休眠验证定期增量扫描到期逻辑。
private final class LockedTestClock: @unchecked Sendable {
  private let lock = NSLock()
  private var epochSecs: Int64

  /// 使用指定起始时间戳初始化单测模拟时钟。
  init(initialEpochSecs: Int64) {
    self.epochSecs = initialEpochSecs
  }

  /// 读取当前模拟时间戳。
  func now() -> Int64 {
    lock.withLock { epochSecs }
  }

  /// 将模拟时钟推进至指定时间戳。
  func set(_ next: Int64) {
    lock.withLock { epochSecs = next }
  }
}

/// 实时恶意软件监控与后台定期增量查杀核心单元测试套件。
@Suite("Unit: Real-Time Protection Models, Coordinator & UniFFI Roundtrip")
struct RealtimeProtectionUnitTests {
  private static let eicarParts: [String] = [  // 标准 EICAR 68 字节测试样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
  ]

  /// 解码分段十六进制测试样本为原始字节数据。
  private static func decodeEicarData() throws -> Data {
    let hex = eicarParts.joined()
    var bytes: [UInt8] = []
    bytes.reserveCapacity(hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
      let next = hex.index(index, offsetBy: 2)
      let slice = String(hex[index..<next])
      guard let value = UInt8(slice, radix: 16) else {
        throw OhMyMacEngineError.invalidArgument("invalid hex test fixture")
      }
      bytes.append(value)
      index = next
    }
    return Data(bytes)
  }

  /// 验证定期增量扫描频率间隔秒数计算及中英双语展示文案一致性。
  @Test("Periodic scan frequency intervals and bilingual display names")
  @MainActor
  func periodicFrequencyIntervalsAndLocalization() {
    #expect(PeriodicScanFrequency.off.intervalSecs == nil)
    #expect(PeriodicScanFrequency.every6Hours.intervalSecs == 21_600)
    #expect(PeriodicScanFrequency.daily.intervalSecs == 86_400)
    #expect(PeriodicScanFrequency.weekly.intervalSecs == 604_800)

    let enDaily = LocalizationStore.shared.withTemporaryLanguage(.english) {
      PeriodicScanFrequency.daily.displayName
    }
    let zhDaily = LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
      PeriodicScanFrequency.daily.displayName
    }
    #expect(enDaily == "Daily")
    #expect(zhDaily == "每日")
  }

  /// 验证实时防护协调器未开启时不自动启动，开启后按周期到期精准触发增量扫描且支持一键停止。
  @Test(
    "Coordinator respects disabled state, switches monitor, and triggers periodic scan when due")
  @MainActor
  func coordinatorLifecycleAndPeriodicScheduling() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let clock = LockedTestClock(initialEpochSecs: 1_770_000_000)
    let coordinator = RealtimeProtectionCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() },
      clock: { clock.now() },
      mutationBus: WorkspaceMutationBus()
    )

    await coordinator.startIfEnabled()
    #expect(!coordinator.status.isRunning)
    #expect(coordinator.config.periodicFrequency == .off)
    #expect(engine.realtimeProtectionMock.recordedLifecycleCalls().starts == 0)
    #expect(!coordinator.isPeriodicScanDue())

    await coordinator.setRealtimeEnabled(true)
    #expect(coordinator.config.enabled)
    #expect(coordinator.status.isRunning)
    #expect(engine.realtimeProtectionMock.recordedLifecycleCalls().starts == 1)

    await coordinator.setPeriodicFrequency(.every6Hours)
    #expect(coordinator.config.periodicFrequency == .every6Hours)
    #expect(coordinator.isPeriodicScanDue())

    let firstReport = await coordinator.evaluatePeriodicTickIfDue()
    #expect(firstReport != nil)
    #expect(engine.realtimeProtectionMock.recordedIncrementalScanCalls() == 1)

    clock.set((coordinator.status.lastIncrementalScanEpochSecs ?? clock.now()) + 1_800)
    #expect(!coordinator.isPeriodicScanDue())
    let skippedTick = await coordinator.evaluatePeriodicTickIfDue()
    #expect(skippedTick == nil)
    #expect(engine.realtimeProtectionMock.recordedIncrementalScanCalls() == 1)

    clock.set((coordinator.status.lastIncrementalScanEpochSecs ?? clock.now()) + 21_600)
    #expect(coordinator.isPeriodicScanDue())
    let secondReport = await coordinator.evaluatePeriodicTickIfDue()
    #expect(secondReport != nil)
    #expect(engine.realtimeProtectionMock.recordedIncrementalScanCalls() == 2)

    await coordinator.stop()
    #expect(!coordinator.status.isRunning)
    #expect(engine.realtimeProtectionMock.recordedLifecycleCalls().stops >= 1)
  }

  /// 验证实时告警同步能即时更新活跃告警集合，且自动通知钩子严格受 `autoNotify` 配置控制。
  @Test("Coordinator live alert sync surfaces new alerts and honors autoNotify toggle")
  @MainActor
  func coordinatorLiveAlertSyncAndAutoNotifyHook() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    var notifiedBatches: [[RealtimeMalwareAlert]] = []
    let coordinator = RealtimeProtectionCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() },
      onAutoNotifyAlerts: { batch in
        notifiedBatches.append(batch)
      },
      mutationBus: WorkspaceMutationBus()
    )

    await coordinator.setRealtimeEnabled(true)
    #expect(coordinator.config.autoNotify)
    #expect(coordinator.activeAlerts.isEmpty)

    let sampleAlerts = MockOhMyMacEngine.makeSampleRealtimeAlerts()
    engine.realtimeProtectionMock.configure(alerts: [sampleAlerts[0]])
    await coordinator.pollAlertsOnce()
    #expect(coordinator.activeAlerts.count == 1)
    #expect(notifiedBatches.count == 1)
    #expect(notifiedBatches[0].first?.id == sampleAlerts[0].id)

    await coordinator.setAutoNotify(false)
    #expect(!coordinator.config.autoNotify)

    engine.realtimeProtectionMock.configure(alerts: sampleAlerts)
    await coordinator.pollAlertsOnce()
    #expect(coordinator.activeAlerts.count == 2)
    #expect(notifiedBatches.count == 1)

    await coordinator.stop()
  }

  /// 验证真实 Rust 内存引擎经由 UniFFI 完成配置持久化、隔离沙盒增量扫描未改跳过与实时告警一键隔离。
  @Test("Rust UniFFI in-memory engine runs sandbox incremental scan and alert quarantine roundtrip")
  func rustFfiSandboxIncrementalAndAlertQuarantine() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-swift-rt-unit-\(UUID().uuidString)",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let cleanURL = tempDir.appendingPathComponent("notes.txt")
    let eicarURL = tempDir.appendingPathComponent("eicar_swift.com")
    try Data("safe local document".utf8).write(to: cleanURL)
    try Self.decodeEicarData().write(to: eicarURL)

    let defaultCfg = try engine.realtimeProtectionConfig()
    #expect(!defaultCfg.enabled)
    let saved = try engine.saveRealtimeProtectionConfig(
      RealtimeProtectionConfig(
        enabled: true,
        periodicFrequency: .every6Hours,
        watchPaths: [tempDir.path],
        excludedDirNames: ["scratch_out"],
        debounceMs: 250,
        maxFilesPerSec: 30,
        autoNotify: true
      )
    )
    #expect(saved.enabled)
    #expect(saved.periodicFrequency == .every6Hours)

    let started = try engine.startRealtimeProtection()
    #expect(started.isRunning)
    let stopped = try engine.stopRealtimeProtection()
    #expect(!stopped.isRunning)

    let req = IncrementalScanRequest(customPaths: [tempDir.path], includeDefaultTargets: false)
    let pass1 = try await engine.scanMalwareIncremental(req, operationID: "swift-inc-1")
    #expect(pass1.scanReport.scannedFileCount == 2)
    #expect(pass1.skippedUnmodifiedCount == 0)
    #expect(pass1.newAlerts.count == 1)

    let pass2 = try await engine.scanMalwareIncremental(req, operationID: "swift-inc-2")
    #expect(pass2.skippedUnmodifiedCount == 1)
    #expect(pass2.scanReport.scannedFileCount == 1)

    let activeAlerts = try engine.listRealtimeAlerts(limit: 20, activeOnly: true)
    #expect(activeAlerts.count == 1)
    let isolated = try engine.quarantineRealtimeAlert(alertID: activeAlerts[0].id)
    #expect(!FileManager.default.fileExists(atPath: eicarURL.path))
    #expect(isolated.fileName == "eicar_swift.com")
    #expect(try engine.listRealtimeAlerts(limit: 20, activeOnly: true).isEmpty)

    let cleared = try engine.clearIncrementalScanCache()
    #expect(cleared == 1)
  }
}
