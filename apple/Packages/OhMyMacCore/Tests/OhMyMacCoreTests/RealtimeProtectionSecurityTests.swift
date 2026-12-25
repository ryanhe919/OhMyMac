// 验证实时恶意软件监控安全边界：路径穿越与非法配置拦截、速率钳位、受保护系统路径不可隔离与测试零宿主机扫描。

import Foundation
import OhMyMacCore
import Testing

/// 实时恶意软件监控与后台增量查杀安全对抗测试套件。
@Suite("Security: Real-Time Protection Input Validation, Clamping & Protected Path Guard")
struct RealtimeProtectionSecurityTests {
  /// 验证 Rust UniFFI 引擎严格拒绝目录穿越、相对路径、空字节与非法排除目录名，并将极端限流参数钳位至安全区间。
  @Test("Rust FFI rejects traversal/relative watch paths and clamps extreme debounce & rate limits")
  func rustFfiRejectsUnsafeConfigAndClampsExtremes() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let traversal = RealtimeProtectionConfig(watchPaths: ["/Users/demo/../etc"])
    #expect(throws: Error.self) {
      _ = try engine.saveRealtimeProtectionConfig(traversal)
    }

    let relative = RealtimeProtectionConfig(watchPaths: ["Downloads/sandbox"])
    #expect(throws: Error.self) {
      _ = try engine.saveRealtimeProtectionConfig(relative)
    }

    let badExcluded = RealtimeProtectionConfig(excludedDirNames: ["foo/bar"])
    #expect(throws: Error.self) {
      _ = try engine.saveRealtimeProtectionConfig(badExcluded)
    }

    let extremeLow = try engine.saveRealtimeProtectionConfig(
      RealtimeProtectionConfig(
        enabled: false,
        periodicFrequency: .off,
        watchPaths: [],
        excludedDirNames: [],
        debounceMs: 0,
        maxFilesPerSec: 0,
        autoNotify: true
      )
    )
    #expect(extremeLow.debounceMs == 50)
    #expect(extremeLow.maxFilesPerSec == 1)

    let extremeHigh = try engine.saveRealtimeProtectionConfig(
      RealtimeProtectionConfig(
        enabled: false,
        periodicFrequency: .daily,
        watchPaths: [],
        excludedDirNames: [],
        debounceMs: 999_999,
        maxFilesPerSec: 99_999,
        autoNotify: false
      )
    )
    #expect(extremeHigh.debounceMs == 10_000)
    #expect(extremeHigh.maxFilesPerSec == 500)
  }

  /// 验证不存在或空告警编号及受系统保护路径均无法绕过安全守卫被隔离。
  @Test("Quarantine refuses empty/unknown alert IDs and protected /System paths")
  func quarantineRefusesUnknownAndProtectedAlerts() throws {
    let rustEngine = try RustOhMyMacEngine(inMemory: true)
    #expect(throws: Error.self) {
      _ = try rustEngine.quarantineRealtimeAlert(alertID: "")
    }
    #expect(throws: Error.self) {
      _ = try rustEngine.quarantineRealtimeAlert(alertID: "rta-nonexistent")
    }

    let mockEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let protectedAlert = RealtimeMalwareAlert(
      id: "rta-protected-sys",
      threat: MalwareThreat(
        id: "thr-sys-1",
        ruleID: "SEC_TEST",
        ruleName: "Protected System Test",
        family: "Test",
        severity: .critical,
        layer: .yaraRule,
        filePath: "/System/Library/CoreServices/Finder.app",
        sha256Hex: String(repeating: "c", count: 64),
        description: "Protected system path",
        canQuarantine: false,
        protectionReason: "SIP protected path"
      ),
      source: .fsEventsRealtime,
      detectedAtEpochSecs: 1_766_550_000
    )
    mockEngine.realtimeProtectionMock.configure(alerts: [protectedAlert])
    #expect(throws: OhMyMacEngineError.self) {
      _ = try mockEngine.quarantineRealtimeAlert(alertID: protectedAlert.id)
    }
  }

  /// 验证默认初始化的协调器在未显式启用前绝不自动启动监听或触发宿主机后台扫描。
  @Test("Coordinator never auto-scans or auto-starts watcher when initialized disabled")
  @MainActor
  func coordinatorNeverAutoScansWhenDisabled() {
    let mockEngine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let coordinator = RealtimeProtectionCoordinator(
      engine: mockEngine,
      sleep: { _ in throw CancellationError() }
    )
    #expect(!coordinator.status.isRunning)
    #expect(mockEngine.realtimeProtectionMock.recordedLifecycleCalls().starts == 0)
    #expect(mockEngine.realtimeProtectionMock.recordedIncrementalScanCalls() == 0)
  }
}
