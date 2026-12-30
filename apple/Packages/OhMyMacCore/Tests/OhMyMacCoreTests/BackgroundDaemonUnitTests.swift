// 验证 BackgroundDaemonCoordinator 的告警评估、通知派发、废纸篓残留清理、强退与只读定时调度逻辑（零 Task.sleep）。

import Foundation
import Testing

@testable import OhMyMacCore

/// 供单元测试注入确定性无响应应用列表的探测桩实现。
private struct StubHungAppDetector: HungApplicationDetecting {
  let apps: [HungAppCandidate]

  /// 返回预设的无响应应用候选列表。
  @MainActor func detectHungApplications() -> [HungAppCandidate] { apps }
}

/// 以线程安全方式收集移入废纸篓路径的测试记录容器。
private final class TrashPathRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private var paths: [String] = []

  /// 记录单次废纸篓移动目标路径。
  func record(_ path: String) {
    lock.withLock { paths.append(path) }
  }

  /// 返回已记录的全部目标路径快照。
  func snapshot() -> [String] {
    lock.withLock { paths }
  }
}

/// 后台守护协调器单元测试套件，全量使用内存通知双体与确定性时钟且零休眠。
@Suite("BackgroundDaemonUnitTests")
struct BackgroundDaemonUnitTests {
  /// 验证评估低磁盘、废纸篓超限、无响应应用与冷却抑制，以及通知双体准确接收派发记录。
  @MainActor
  @Test("Coordinator evaluates alerts, enforces cooldown, and posts notifications")
  func evaluatesAlertsWithCooldownAndPostsNotifications() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(
      config: HealthAlertConfig(
        enabled: true,
        lowDiskFreePercentThreshold: 10,
        lowDiskFreeGBThreshold: 15,
        trashOverflowGBThreshold: 5,
        memoryPressurePercentThreshold: 85,
        memoryPressureSustainedSamples: 2,
        hungAppAlertsEnabled: true,
        malwareAlertsEnabled: true,
        trashAppWatcherEnabled: false,
        cooldownMinutes: 60
      ),
      alerts: [],
      offers: [],
      trashWatcherRunning: false
    )

    let poster = InMemoryUserNotificationPoster()
    let hung = StubHungAppDetector(apps: [
      HungAppCandidate(pid: 8080, name: "RenderNode", bundleID: "com.test.render")
    ])
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: poster,
      hungAppDetector: hung,
      clock: { 1_770_500_000 }, mutationBus: WorkspaceMutationBus()
    )

    let strainedSnapshot = SystemMetricsSnapshot(
      mode: .background,
      sampledAtEpochSecs: 1_770_500_000,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 488_000_000_000,
        availableBytes: 12_000_000_000
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 16_000_000_000,
        usedBytes: 14_400_000_000,
        wiredBytes: 4_000_000_000,
        pressure: .critical
      ),
      trashTotalBytes: 6_500_000_000
    )

    let first = await coordinator.evaluateNow(
      metricsSnapshot: strainedSnapshot,
      activeMalwareAlertCount: 1,
      nowEpochSecs: 1_770_500_000
    )
    #expect(first?.triggeredAlerts.count == 4)
    #expect(first?.consecutiveMemoryPressureSamples == 1)
    #expect(poster.postedNotifications().count == 4)
    #expect(coordinator.activeHealthAlerts.count == 4)

    let second = await coordinator.evaluateNow(
      metricsSnapshot: strainedSnapshot,
      activeMalwareAlertCount: 1,
      nowEpochSecs: 1_770_500_060
    )
    #expect(second?.suppressedByCooldownCount == 4)
    #expect(second?.consecutiveMemoryPressureSamples == 2)
    #expect(second?.triggeredAlerts.count == 1)
    #expect(second?.triggeredAlerts.first?.kind == HealthAlertKind.sustainedMemoryPressure)
    #expect(poster.postedNotifications().count == 5)

    if let firstAlert = coordinator.activeHealthAlerts.first {
      await coordinator.acknowledgeHealthAlert(id: firstAlert.id)
      #expect(!coordinator.activeHealthAlerts.contains { $0.id == firstAlert.id })
    }
  }

  /// 验证废纸篓应用卸载残留一键清理仅移入选中非受保护常规文件、记录活动历史并关闭提议。
  @MainActor
  @Test("Cleaning trashed app leftovers moves selected files to Trash and records activity")
  func cleansSelectedLeftoversAndRecordsActivity() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-daemon-clean-\(UUID().uuidString)", isDirectory: true)
    let cacheDir = tempRoot.appendingPathComponent("com.test.cleanup", isDirectory: true)
    let prefFile = tempRoot.appendingPathComponent("com.test.cleanup.plist")
    try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
    try Data(repeating: 0x22, count: 1024).write(to: cacheDir.appendingPathComponent("data.bin"))
    try Data(repeating: 0x33, count: 512).write(to: prefFile)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:test-1",
      appName: "TestApp",
      bundleID: "com.test.cleanup",
      trashedAppPath: "/Users/demo/.Trash/TestApp.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:cache",
          path: cacheDir.path,
          displayName: "com.test.cleanup",
          sizeBytes: 1024,
          confidence: .exact,
          category: .cache,
          reason: "Exact cache match",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
        AssociatedArtifact(
          id: "art:pref",
          path: prefFile.path,
          displayName: "com.test.cleanup.plist",
          sizeBytes: 512,
          confidence: .exact,
          category: .preferences,
          reason: "Exact plist match",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: false
        ),
      ],
      totalLeftoverBytes: 1536,
      detectedAtEpochSecs: 1_770_500_100,
      dismissed: false
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(offers: [offer])

    let recorder = TrashPathRecorder()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { url in
        recorder.record(url.path)
        try FileManager.default.removeItem(at: url)
        return nil
      }, mutationBus: WorkspaceMutationBus()
    )

    let result = await coordinator.cleanTrashAppLeftovers(
      offer: offer,
      selectedArtifactIDs: ["art:cache"]
    )
    #expect(result.removedCount == 1)
    #expect(result.reclaimedBytes == 1024)
    #expect(result.skippedOrFailedCount == 0)
    #expect(recorder.snapshot() == [cacheDir.path])
    #expect(!FileManager.default.fileExists(atPath: cacheDir.path))
    #expect(FileManager.default.fileExists(atPath: prefFile.path))
    #expect(coordinator.trashLeftoverOffers.isEmpty)

    let activities = try engine.listActivities(limit: 10, module: .applications)
    #expect(activities.contains { $0.action == "clean_trashed_app_leftovers" })
  }

  /// 验证默认未传选择集时仅清理 `.exact` 残留并保留 `.heuristic` 项，全部失败时不自动关闭提议。
  @MainActor
  @Test("Default cleanup targets exact leftovers only and keeps offer on total failure")
  func defaultCleanupTargetsExactOnlyAndPreservesOfferOnFailure() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-daemon-exact-\(UUID().uuidString)", isDirectory: true)
    let exactDir = tempRoot.appendingPathComponent("com.test.exact", isDirectory: true)
    let heuristicDir = tempRoot.appendingPathComponent("HeuristicGuess", isDirectory: true)
    try FileManager.default.createDirectory(at: exactDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: heuristicDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:exact-1",
      appName: "ExactOnlyApp",
      bundleID: "com.test.exact",
      trashedAppPath: "/Users/demo/.Trash/ExactOnlyApp.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:exact",
          path: exactDir.path,
          displayName: "com.test.exact",
          sizeBytes: 512,
          confidence: .exact,
          category: .cache,
          reason: "exact",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
        AssociatedArtifact(
          id: "art:heuristic",
          path: heuristicDir.path,
          displayName: "HeuristicGuess",
          sizeBytes: 512,
          confidence: .heuristic,
          category: .logs,
          reason: "heuristic",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
      ],
      totalLeftoverBytes: 1024,
      detectedAtEpochSecs: 1_770_500_200
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(offers: [offer])
    let failingCoordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { _ in
        throw NSError(domain: "TestTrash", code: 1, userInfo: [NSLocalizedDescriptionKey: "denied"])
      }, mutationBus: WorkspaceMutationBus()
    )
    await failingCoordinator.refreshState()
    let failOutcome = await failingCoordinator.cleanTrashAppLeftovers(offer: offer)
    #expect(failOutcome.removedCount == 0)
    #expect(failOutcome.skippedOrFailedCount == 1)
    #expect(failingCoordinator.trashLeftoverOffers.count == 1)

    let recorder = TrashPathRecorder()
    let okCoordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { url in
        recorder.record(url.path)
        try FileManager.default.removeItem(at: url)
        return nil
      }, mutationBus: WorkspaceMutationBus()
    )
    await okCoordinator.refreshState()
    let okOutcome = await okCoordinator.cleanTrashAppLeftovers(offer: offer)
    #expect(okOutcome.removedCount == 1)
    #expect(recorder.snapshot() == [exactDir.path])
    #expect(FileManager.default.fileExists(atPath: heuristicDir.path))
    #expect(okCoordinator.trashLeftoverOffers.isEmpty)
  }

  /// 验证定时计划任务配置保存、立即只读执行与更新健康告警配置同步启停废纸篓监听。
  @MainActor
  @Test("Scheduled task runs in read-only mode and config toggle syncs Trash watcher")
  func scheduledTaskRunAndConfigSync() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      sleep: { _ in throw CancellationError() },
      clock: { 1_770_600_000 }, mutationBus: WorkspaceMutationBus()
    )

    await coordinator.updateHealthAlertConfig(
      HealthAlertConfig(enabled: true, trashAppWatcherEnabled: true)
    )
    #expect(coordinator.trashWatcherStatus.isRunning)
    #expect(engine.daemonMock.recordedTrashWatcherLifecycle().starts == 1)

    await coordinator.updateHealthAlertConfig(
      HealthAlertConfig(enabled: true, trashAppWatcherEnabled: false)
    )
    #expect(!coordinator.trashWatcherStatus.isRunning)
    #expect(engine.daemonMock.recordedTrashWatcherLifecycle().stops == 1)

    let run = await coordinator.runScheduledTaskNow(kind: .smartCareSilentScan)
    #expect(run != nil)
    #expect(run?.filesDeletedCount == 0)
    #expect(run?.status == "succeeded")

    engine.setMockProcessSnapshot(MockOhMyMacEngine.sampleProcessSnapshot)
    let hungAlert = HealthAlertEvent(
      id: "halert:hung:9308",
      kind: .hungApplication,
      severity: .warning,
      title: "Legacy Design Studio",
      detail: "PID 9308",
      subjectKey: "hung:9308:Legacy Design Studio",
      actionLabel: "Force Quit",
      targetSection: "performance",
      createdAtEpochSecs: 1_770_600_000
    )
    engine.daemonMock.configure(alerts: [hungAlert])
    await coordinator.refreshState()
    let quitOk = await coordinator.forceQuitHungApp(alert: hungAlert)
    #expect(quitOk)
    #expect(coordinator.activeHealthAlerts.isEmpty)
  }

  /// 验证系统通知四大交互动作路由（打开确认弹窗、强退卡死应用、打开工作区含 applications、忽略）与独立通知分类标识。
  @MainActor
  @Test("Notification response router handles CLEAN_LEFTOVERS, FORCE_QUIT, OPEN_WORKSPACE, DISMISS")
  func routesAllInteractiveNotificationActions() async {
    #expect(
      SystemUserNotificationPoster.categoryIdentifier(for: .lowDiskSpace)
        == SystemUserNotificationPoster.lowDiskCategoryID
    )
    #expect(
      SystemUserNotificationPoster.categoryIdentifier(for: .trashOverflow)
        == SystemUserNotificationPoster.trashOverflowCategoryID
    )
    #expect(
      SystemUserNotificationPoster.categoryIdentifier(for: .realtimeMalwareThreat)
        == SystemUserNotificationPoster.malwareThreatCategoryID
    )
    #expect(
      SystemUserNotificationPoster.categoryIdentifier(for: .hungApplication)
        == SystemUserNotificationPoster.hungAppCategoryID
    )
    #expect(
      SystemUserNotificationPoster.categoryIdentifier(for: .trashAppLeftovers)
        == SystemUserNotificationPoster.trashLeftoversCategoryID
    )

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    engine.setMockProcessSnapshot(MockOhMyMacEngine.sampleProcessSnapshot)
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(), mutationBus: WorkspaceMutationBus()
    )
    await coordinator.refreshState()

    var openedOfferID: String?
    var openedTarget: AppNavigationTarget?
    coordinator.onOpenLeftoverOffer = { offer in openedOfferID = offer.id }
    coordinator.onOpenWorkspaceTarget = { target in openedTarget = target }

    let sampleOffer = MockOhMyMacEngine.makeSampleTrashLeftoverOffers()[0]
    let cleanHandled = await coordinator.handleNotificationResponse(
      actionIdentifier: SystemUserNotificationPoster.cleanLeftoversActionID,
      userInfo: ["offerID": sampleOffer.id]
    )
    #expect(cleanHandled)
    #expect(openedOfferID == sampleOffer.id)
    #expect(coordinator.trashLeftoverOffers.count == 1)

    let hungAlert = MockOhMyMacEngine.makeSampleHealthAlerts()[1]
    let forceQuitHandled = await coordinator.handleNotificationResponse(
      actionIdentifier: SystemUserNotificationPoster.forceQuitActionID,
      userInfo: ["alertID": hungAlert.id, "subjectKey": hungAlert.subjectKey]
    )
    #expect(forceQuitHandled)
    #expect(!coordinator.activeHealthAlerts.contains { $0.id == hungAlert.id })

    let openHandled = await coordinator.handleNotificationResponse(
      actionIdentifier: SystemUserNotificationPoster.openWorkspaceActionID,
      userInfo: ["targetSection": "applications"]
    )
    #expect(openHandled)
    #expect(openedTarget == .applications)

    let dismissHandled = await coordinator.handleNotificationResponse(
      actionIdentifier: SystemUserNotificationPoster.dismissActionID,
      userInfo: ["offerID": sampleOffer.id]
    )
    #expect(dismissHandled)
    #expect(coordinator.trashLeftoverOffers.isEmpty)
  }

  /// 验证真实无响应探测器过滤规则、无指标快照时仍评估卡死/恶意告警、实时通知即时升级及并发刷新不锁死 isMutating。
  @MainActor
  @Test(
    "Hung detector filters overlays, nil snapshot still evaluates alerts, and isMutating never locks"
  )
  func hungDetectorNilSnapshotAndConcurrentMutationSafety() async {
    let detector = DefaultHungApplicationDetector(
      isRunningUnderTests: false,
      selfPID: 100,
      overlayProvider: {
        [
          100: RunningAppProcessOverlay(
            pid: 100, localizedName: "SelfApp", bundleID: "com.self",
            isRegularGuiApp: true, isUnresponsive: true),
          200: RunningAppProcessOverlay(
            pid: 200, localizedName: "BgAgent", bundleID: "com.bg",
            isRegularGuiApp: false, isUnresponsive: true),
          300: RunningAppProcessOverlay(
            pid: 300, localizedName: "HealthyApp", bundleID: "com.ok",
            isRegularGuiApp: true, isUnresponsive: false),
          400: RunningAppProcessOverlay(
            pid: 400, localizedName: "HungEditor", bundleID: "com.hung",
            isRegularGuiApp: true, isUnresponsive: true),
        ]
      }
    )
    let detected = detector.detectHungApplications()
    #expect(detected == [HungAppCandidate(pid: 400, name: "HungEditor", bundleID: "com.hung")])

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(
      config: HealthAlertConfig(enabled: true, trashAppWatcherEnabled: false),
      alerts: [],
      offers: []
    )
    let poster = InMemoryUserNotificationPoster()
    let isolatedCenter = NotificationCenter()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: poster,
      hungAppDetector: detector,
      clock: { 1_770_900_000 },
      notificationCenter: isolatedCenter, mutationBus: WorkspaceMutationBus()
    )

    let outcome = await coordinator.evaluateNow(
      metricsSnapshot: nil,
      activeMalwareAlertCount: 2,
      nowEpochSecs: 1_770_900_000
    )
    #expect(outcome?.triggeredAlerts.count == 2)
    let hasHung = outcome?.triggeredAlerts.contains { $0.kind == .hungApplication } ?? false
    let hasMalware =
      outcome?.triggeredAlerts.contains { $0.kind == .realtimeMalwareThreat } ?? false
    #expect(hasHung)
    #expect(hasMalware)

    async let mutationTask: Void = coordinator.updateHealthAlertConfig(
      HealthAlertConfig(enabled: true, trashAppWatcherEnabled: false, cooldownMinutes: 30)
    )
    async let refreshTask: Void = coordinator.refreshState()
    _ = await (mutationTask, refreshTask)
    #expect(!coordinator.isMutating)
  }

  /// 验证订阅实时恶意软件告警通知后可在收到广播时立即升级推送而无需等待 60 秒轮询周期（零 Task.sleep）。
  @MainActor
  @Test("Realtime malware broadcast escalates immediately via daemon observer")
  func realtimeMalwareBroadcastEscalatesImmediately() async {
    let isolatedCenter = NotificationCenter()
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(
      config: HealthAlertConfig(enabled: true, trashAppWatcherEnabled: false),
      alerts: [],
      offers: []
    )

    let waiter = NotificationArrivalWaiter()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: waiter,
      clock: { 1_770_950_000 },
      notificationCenter: isolatedCenter,
      mutationBus: WorkspaceMutationBus()
    )
    await coordinator.start()

    let posted: PostedDaemonNotification = await withCheckedContinuation { continuation in
      waiter.arm(continuation: continuation)
      isolatedCenter.post(
        name: RealtimeProtectionCoordinator.didDetectAutoNotifyAlertsNotification,
        object: nil
      )
    }
    #expect(posted.categoryIdentifier == SystemUserNotificationPoster.malwareThreatCategoryID)
    await coordinator.stop()
  }
}

/// 供确定性异步测试无休眠等待首条守护通知到达的线程安全通知捕获器。
private final class NotificationArrivalWaiter: UserNotificationPosting, @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<PostedDaemonNotification, Never>?
  private var pending: PostedDaemonNotification?

  /// 登记等待首条派发通知的续体；若通知已先到则立即唤醒。
  func arm(continuation next: CheckedContinuation<PostedDaemonNotification, Never>) {
    let ready = lock.withLock { () -> PostedDaemonNotification? in
      if let already = pending {
        pending = nil
        return already
      }
      continuation = next
      return nil
    }
    if let ready {
      next.resume(returning: ready)
    }
  }

  /// 空实现分类注册。
  func registerCategories() {}

  /// 空实现通知权限请求。
  func requestAuthorizationIfNeeded() async {}

  /// 捕获健康告警并立即唤醒等待续体。
  func postHealthAlert(_ alert: HealthAlertEvent) async {
    let item = PostedDaemonNotification(
      identifier: alert.id,
      categoryIdentifier: SystemUserNotificationPoster.categoryIdentifier(for: alert.kind),
      title: alert.localizedTitle,
      body: alert.localizedDetail,
      subjectKey: alert.subjectKey
    )
    let waiting = lock.withLock { () -> CheckedContinuation<PostedDaemonNotification, Never>? in
      if let cont = continuation {
        continuation = nil
        return cont
      }
      pending = item
      return nil
    }
    waiting?.resume(returning: item)
  }

  /// 空实现废纸篓残留提议派发。
  func postTrashLeftoverOffer(_ offer: TrashAppLeftoverOffer) async {}
}
