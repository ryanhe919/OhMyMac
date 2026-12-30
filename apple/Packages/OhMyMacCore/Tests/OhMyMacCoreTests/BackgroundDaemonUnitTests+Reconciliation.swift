// 验证后台健康告警自动消解、已退出无响应应用强退清理、内核存活过滤与外部已删废纸篓残留提议对账行为（零 Task.sleep）。

import Foundation
import Observation
import Testing

@testable import OhMyMacCore

/// 供对账测试动态切换无响应应用列表的可变探测桩。
private final class MutableHungAppDetector: HungApplicationDetecting, @unchecked Sendable {
  private let lock = NSLock()
  private var apps: [HungAppCandidate]

  /// 使用初始无响应应用列表初始化可变探测桩。
  init(apps: [HungAppCandidate]) {
    self.apps = apps
  }

  /// 更新当前模拟检测到的无响应应用列表。
  func setApps(_ next: [HungAppCandidate]) {
    lock.withLock { apps = next }
  }

  /// 返回当前模拟的无响应应用候选列表。
  @MainActor func detectHungApplications() -> [HungAppCandidate] {
    lock.withLock { apps }
  }
}

extension BackgroundDaemonUnitTests {
  /// 验证目标无响应进程已退出或 PID 已被其他进程复用时，点击强制退出会自动清除过期告警而非报错卡死。
  @MainActor
  @Test("Force quit clears hung alert when target process already exited or PID was reused")
  func forceQuitClearsAlertWhenProcessAlreadyExitedOrReplaced() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.setMockProcessSnapshot(
      ProcessSnapshot(
        processes: [
          ProcessSample(
            pid: 54952,
            ppid: 1,
            uid: 501,
            name: "Python",
            executablePath: "/usr/bin/python3",
            bundleID: nil,
            userName: "demo",
            cpuPercentTenths: 5,
            memoryBytes: 32_000_000,
            cpuTimeSecs: 2,
            isSystemProtected: false,
            isSelfProcess: false,
            isGuiApp: false
          )
        ],
        heavyCPUCount: 0,
        heavyMemoryCount: 0,
        totalProcessCount: 1,
        sampledAtEpochSecs: 1_798_242_501
      )
    )
    let exitedAlert = HealthAlertEvent(
      id: "halert:hung:exited",
      kind: .hungApplication,
      severity: .warning,
      title: "Xcode Is Not Responding",
      detail: "Process PID 38059 appears unresponsive.",
      subjectKey: "hung:38059:Xcode",
      actionLabel: "Force Quit",
      targetSection: "performance",
      createdAtEpochSecs: 1_798_242_501
    )
    let reusedAlert = HealthAlertEvent(
      id: "halert:hung:reused",
      kind: .hungApplication,
      severity: .warning,
      title: "Preview Is Not Responding",
      detail: "Process PID 54952 appears unresponsive.",
      subjectKey: "hung:54952:Preview",
      actionLabel: "Force Quit",
      targetSection: "performance",
      createdAtEpochSecs: 1_798_242_501
    )
    engine.daemonMock.configure(alerts: [exitedAlert, reusedAlert], offers: [])

    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(), mutationBus: WorkspaceMutationBus()
    )
    await coordinator.refreshState()
    #expect(coordinator.activeHealthAlerts.count == 2)

    let exitedCleared = await coordinator.forceQuitHungApp(alert: exitedAlert)
    #expect(exitedCleared)
    #expect(!coordinator.activeHealthAlerts.contains { $0.id == exitedAlert.id })

    let reusedCleared = await coordinator.forceQuitHungApp(alert: reusedAlert)
    #expect(reusedCleared)
    #expect(coordinator.activeHealthAlerts.isEmpty)
  }

  /// 验证废纸篓应用残留文件已被外部清理后，执行清理操作不会因 ENOENT 报错卡死并会自动移除过期提议。
  @MainActor
  @Test("Cleaning trash leftovers dismisses stale offer when files were already removed externally")
  func cleaningTrashLeftoversDismissesOfferWhenAlreadyGone() async throws {
    let missingDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-already-gone-\(UUID().uuidString)", isDirectory: true)
    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:gone-1",
      appName: "GoneApp",
      bundleID: "com.test.gone",
      trashedAppPath: "/Users/demo/.Trash/GoneApp.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:gone",
          path: missingDir.path,
          displayName: "com.test.gone",
          sizeBytes: 4096,
          confidence: .exact,
          category: .cache,
          reason: "exact cache",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        )
      ],
      totalLeftoverBytes: 4096,
      detectedAtEpochSecs: 1_798_242_501
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(alerts: [], offers: [offer])
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { _ in nil }, mutationBus: WorkspaceMutationBus()
    )
    await coordinator.refreshState()
    #expect(coordinator.trashLeftoverOffers.count == 1)

    let outcome = await coordinator.cleanTrashAppLeftovers(
      offer: offer,
      selectedArtifactIDs: ["art:gone"]
    )
    #expect(outcome.skippedOrFailedCount == 0)
    #expect(coordinator.trashLeftoverOffers.isEmpty)
  }

  /// 验证在真实 Rust 内存引擎下，当低磁盘、废纸篓超限、卡死应用与恶意威胁全部恢复后评估会自动清空活跃告警。
  @MainActor
  @Test("Rust FFI coordinator evaluation auto-resolves alerts once conditions recover")
  func rustFfiEvaluationAutoResolvesRecoveredAlerts() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let detector = MutableHungAppDetector(apps: [
      HungAppCandidate(pid: 38059, name: "Xcode", bundleID: "com.apple.dt.Xcode")
    ])
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      hungAppDetector: detector,
      clock: { 1_798_242_501 }, mutationBus: WorkspaceMutationBus()
    )

    let strained = SystemMetricsSnapshot(
      mode: .background,
      sampledAtEpochSecs: 1_798_242_501,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 488_000_000_000,
        availableBytes: 12_000_000_000
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 16_000_000_000,
        usedBytes: 8_000_000_000,
        wiredBytes: 2_000_000_000,
        pressure: .normal
      ),
      trashTotalBytes: 7_000_000_000
    )

    _ = await coordinator.evaluateNow(
      metricsSnapshot: strained,
      activeMalwareAlertCount: 1,
      nowEpochSecs: 1_798_242_501
    )
    #expect(coordinator.activeHealthAlerts.count == 4)

    detector.setApps([])
    let healthy = SystemMetricsSnapshot(
      mode: .background,
      sampledAtEpochSecs: 1_798_242_561,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 300_000_000_000,
        availableBytes: 200_000_000_000
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 16_000_000_000,
        usedBytes: 6_000_000_000,
        wiredBytes: 2_000_000_000,
        pressure: .normal
      ),
      trashTotalBytes: 0
    )

    _ = await coordinator.evaluateNow(
      metricsSnapshot: healthy,
      activeMalwareAlertCount: 0,
      nowEpochSecs: 1_798_242_561
    )
    #expect(coordinator.activeHealthAlerts.isEmpty)
    #expect(coordinator.totalActiveAttentionCount == 0)
  }

  /// 验证内核进程存活与路径核验能过滤已退出 PID 与 PID 复用场景，避免自动终止幽灵应用触发无响应误报。
  @MainActor
  @Test("Kernel process liveness check filters dead ghost PIDs and executable mismatches")
  func kernelLivenessCheckFiltersDeadGhostPidsAndMismatches() {
    let selfPID = ProcessInfo.processInfo.processIdentifier
    let selfExecutable =
      Bundle.main.executableURL
      ?? ProcessInfo.processInfo.arguments.first.map { URL(fileURLWithPath: $0) }
    #expect(
      MacOSHostServices.isLiveKernelProcess(
        pid: selfPID,
        expectedExecutableURL: selfExecutable
      )
    )
    #expect(
      !MacOSHostServices.isLiveKernelProcess(
        pid: selfPID,
        expectedExecutableURL: URL(
          fileURLWithPath: "/System/Applications/Preview.app/Contents/MacOS/Preview"
        )
      )
    )
    #expect(!MacOSHostServices.isLiveKernelProcess(pid: 999_999, expectedExecutableURL: nil))
    #expect(!MacOSHostServices.isLiveKernelProcess(pid: 0, expectedExecutableURL: nil))

    let filteredOverlays = MacOSHostServices.runningApplicationProcessOverlays(
      isLiveProcess: { _, _ in false }
    )
    #expect(filteredOverlays.isEmpty)
  }

  /// 验证实时恶意软件告警清零广播会立即驱动守护协调器消解对应的实时恶意威胁待处置告警。
  @MainActor
  @Test("Realtime malware active count drop immediately clears daemon malware health alert")
  func realtimeMalwareCountDropClearsDaemonAlert() async {
    let isolatedCenter = NotificationCenter()
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(
      config: HealthAlertConfig(enabled: true, trashAppWatcherEnabled: false),
      alerts: [],
      offers: []
    )
    let detector = MutableHungAppDetector(apps: [])
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      hungAppDetector: detector,
      clock: { 1_798_243_000 },
      notificationCenter: isolatedCenter,
      mutationBus: WorkspaceMutationBus()
    )
    await coordinator.start()

    _ = await coordinator.evaluateNow(
      metricsSnapshot: nil,
      activeMalwareAlertCount: 1,
      nowEpochSecs: 1_798_243_000,
      runScheduledTasks: false
    )
    #expect(coordinator.activeHealthAlerts.contains { $0.kind == .realtimeMalwareThreat })

    await withCheckedContinuation { continuation in
      withObservationTracking {
        _ = coordinator.activeHealthAlerts
      } onChange: {
        continuation.resume()
      }
      isolatedCenter.post(
        name: RealtimeProtectionCoordinator.didUpdateActiveAlertsNotification,
        object: nil,
        userInfo: ["activeCount": 0]
      )
    }
    await Task.yield()
    #expect(!coordinator.activeHealthAlerts.contains { $0.kind == .realtimeMalwareThreat })
    await coordinator.stop()
  }
}
