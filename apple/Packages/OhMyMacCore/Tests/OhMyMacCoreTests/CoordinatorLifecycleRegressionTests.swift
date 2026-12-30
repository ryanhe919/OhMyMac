// 覆盖 RealtimeProtection、SystemMetrics 与 BackgroundDaemon 并发状态、总线联动、排序与错误隔离回归测试。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 记录活动写入、路径对账、采样与评估输入的定制核心引擎测试替身。
private final class SpyCoordinatorEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let base = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
  private let lock = NSLock()
  private var events: [String] = []
  private var reconciledPaths: [[String]] = []
  private var evaluatedMalwareCounts: [UInt32] = []
  private var metricsSampleCount = 0
  private var failSaveHealthConfig = false
  private var failSaveScheduledRule = false

  /// 配置是否模拟保存健康告警配置失败或保存计划任务规则失败。
  func configureFailures(healthConfig: Bool = false, scheduledRule: Bool = false) {
    lock.withLock {
      failSaveHealthConfig = healthConfig
      failSaveScheduledRule = scheduledRule
    }
  }

  /// 返回记录到的关键事件顺序快照（用于验证先写活动再对账顺序）。
  func recordedEvents() -> [String] {
    lock.withLock { events }
  }

  /// 返回传给 `reconcileRemovedPaths` 的每次路径集合快照。
  func recordedReconciledPaths() -> [[String]] {
    lock.withLock { reconciledPaths }
  }

  /// 返回传给 `evaluateHealthAlerts` 的恶意告警计数历史。
  func recordedMalwareCounts() -> [UInt32] {
    lock.withLock { evaluatedMalwareCounts }
  }

  /// 返回系统指标采样调用总次数。
  func sampleCount() -> Int {
    lock.withLock { metricsSampleCount }
  }

  /// 访问底层模拟守护状态夹具以便测试预置告警与提议。
  var daemonMock: MockDaemonState {
    base.daemonMock
  }

  /// 访问底层模拟实时防护状态夹具以便测试预置活跃告警。
  var realtimeMock: MockRealtimeProtectionState {
    base.realtimeProtectionMock
  }

  /// 返回模拟健康元数据。
  func health() -> CoreHealthInfo { base.health() }

  /// 返回空软件列表。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空软件扫描结果。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }

  /// 默认放行非系统临时路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }

  /// 转发应用存储分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }

  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }

  /// 转发 Homebrew 过期检查。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 转发 Homebrew 升级调用。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 转发操作取消请求。
  func cancelOperation(operationID: String) -> Bool { true }

  /// 记录活动写入事件顺序并转发至基础模拟引擎。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    lock.withLock { events.append("recordActivity") }
    return try base.recordActivity(event)
  }

  /// 记录对账调用顺序与精确路径清单并转发至基础模拟引擎。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    lock.withLock {
      events.append("reconcileRemovedPaths")
      reconciledPaths.append(removedPaths)
    }
    return try base.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }

  /// 统计系统指标采样次数并返回模拟快照。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    lock.withLock { metricsSampleCount += 1 }
    return await base.sampleSystemMetrics(mode: mode)
  }

  /// 转发健康告警配置读取。
  func healthAlertConfig() throws -> HealthAlertConfig {
    try base.healthAlertConfig()
  }

  /// 按配置抛出失败或保存健康告警配置。
  func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig {
    let shouldFail = lock.withLock { failSaveHealthConfig }
    if shouldFail {
      throw OhMyMacEngineError.operationFailed("health config write error")
    }
    return try base.saveHealthAlertConfig(config)
  }

  /// 记录评估传入的恶意软件告警数并转发健康告警评估。
  func evaluateHealthAlerts(_ input: HealthAlertEvaluationInput) throws
    -> HealthAlertEvaluationOutcome
  {
    lock.withLock { evaluatedMalwareCounts.append(input.activeMalwareAlertCount) }
    return try base.evaluateHealthAlerts(input)
  }

  /// 转发活跃健康告警查询。
  func listHealthAlerts(limit: UInt32, activeOnly: Bool) throws -> [HealthAlertEvent] {
    try base.listHealthAlerts(limit: limit, activeOnly: activeOnly)
  }

  /// 转发健康告警确认。
  func acknowledgeHealthAlert(alertID: String) throws -> Bool {
    try base.acknowledgeHealthAlert(alertID: alertID)
  }

  /// 转发废纸篓监听器状态读取。
  func trashAppWatcherStatus() throws -> TrashAppWatcherStatus {
    try base.trashAppWatcherStatus()
  }

  /// 转发废纸篓监听器停止。
  func stopTrashAppWatcher() throws -> TrashAppWatcherStatus {
    try base.stopTrashAppWatcher()
  }

  /// 转发废纸篓残留提议查询。
  func listTrashAppLeftoverOffers(activeOnly: Bool) throws -> [TrashAppLeftoverOffer] {
    try base.listTrashAppLeftoverOffers(activeOnly: activeOnly)
  }

  /// 转发废纸篓残留提议忽略。
  func dismissTrashAppLeftoverOffer(offerID: String) throws -> Bool {
    try base.dismissTrashAppLeftoverOffer(offerID: offerID)
  }

  /// 转发计划任务规则列表读取。
  func listScheduledTaskRules() throws -> [ScheduledTaskRule] {
    try base.listScheduledTaskRules()
  }

  /// 按配置抛出失败或保存计划任务规则。
  func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule {
    let shouldFail = lock.withLock { failSaveScheduledRule }
    if shouldFail {
      throw OhMyMacEngineError.operationFailed("scheduled rule write error")
    }
    return try base.saveScheduledTaskRule(rule)
  }

  /// 转发计划任务历史记录读取。
  func listScheduledTaskRuns(limit: UInt32) throws -> [ScheduledTaskRunResult] {
    try base.listScheduledTaskRuns(limit: limit)
  }

  /// 转发实时防护配置查询。
  func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    try base.realtimeProtectionConfig()
  }

  /// 转发实时防护配置保存。
  func saveRealtimeProtectionConfig(_ config: RealtimeProtectionConfig) throws
    -> RealtimeProtectionConfig
  {
    try base.saveRealtimeProtectionConfig(config)
  }

  /// 转发实时防护状态查询。
  func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    try base.realtimeProtectionStatus()
  }

  /// 转发实时防护启动。
  func startRealtimeProtection() throws -> RealtimeProtectionStatus {
    try base.startRealtimeProtection()
  }

  /// 转发实时防护停止。
  func stopRealtimeProtection() throws -> RealtimeProtectionStatus {
    try base.stopRealtimeProtection()
  }

  /// 转发实时告警列表查询。
  func listRealtimeAlerts(limit: UInt32, activeOnly: Bool) throws -> [RealtimeMalwareAlert] {
    try base.listRealtimeAlerts(limit: limit, activeOnly: activeOnly)
  }

  /// 转发实时增量恶意软件扫描。
  func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    try await base.scanMalwareIncremental(request, operationID: operationID)
  }
}

/// 覆盖 RealtimeProtection、SystemMetrics 与 BackgroundDaemon 生命周期与同步回归的测试套件。
@Suite("CoordinatorLifecycleRegressionTests", .serialized)
@MainActor
struct CoordinatorLifecycleRegressionTests {
  /// 验证 RealtimeProtectionCoordinator 并发写回不锁死 isMutating、暂停时仍响应总线且广播无反馈循环。
  @Test("RealtimeProtectionCoordinator never wedges isMutating and syncs bus without feedback loop")
  func realtimeCoordinatorConcurrentMutationAndBusSync() async {
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let sampleAlerts = MockOhMyMacEngine.makeSampleRealtimeAlerts()
    var malwareBusBroadcasts = 0
    let observerOwner = NSObject()
    bus.subscribe(owner: observerOwner) { event in
      if case .malwareStateChanged = event {
        malwareBusBroadcasts += 1
      }
    }

    let coordinator = RealtimeProtectionCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() },
      onAutoNotifyAlerts: { _ in },
      mutationBus: bus
    )

    async let toggleTask: Void = coordinator.setRealtimeEnabled(true)
    async let refreshTask: Void = coordinator.refreshState()
    async let stopTask: Void = coordinator.stop()
    _ = await (toggleTask, refreshTask, stopTask)
    #expect(!coordinator.isMutating)

    await coordinator.stop()
    #expect(!coordinator.status.isRunning)

    engine.realtimeProtectionMock.configure(alerts: [sampleAlerts[0]])
    bus.publish(.malwareStateChanged(source: .malware, removedPaths: []))
    let deadline = ContinuousClock.now + .seconds(5)
    while coordinator.activeAlerts.isEmpty && ContinuousClock.now < deadline {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(coordinator.activeAlerts.count == 1)
    #expect(malwareBusBroadcasts == 1)

    engine.realtimeProtectionMock.configure(alerts: sampleAlerts)
    await coordinator.pollAlertsOnce()
    #expect(coordinator.activeAlerts.count == 2)
    #expect(malwareBusBroadcasts == 2)

    engine.realtimeProtectionMock.configure(alerts: [])
    bus.publish(
      .filesRemoved(
        source: .shredder,
        itemIDs: [],
        paths: [sampleAlerts[0].threat.filePath],
        movedToTrash: false
      )
    )
    let clearDeadline = ContinuousClock.now + .seconds(5)
    while !coordinator.activeAlerts.isEmpty && ContinuousClock.now < clearDeadline {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(coordinator.activeAlerts.isEmpty)
    #expect(malwareBusBroadcasts == 3)
  }

  /// 验证 SystemMetricsCoordinator 在 stop 时清空 latestSnapshot，且 refreshIfStale 复用新近采样结果。
  @Test("SystemMetricsCoordinator clears latestSnapshot on stop and coalesces stale refreshes")
  func metricsCoordinatorStopClearsSnapshotAndRefreshIfStaleCoalesces() async {
    let engine = SpyCoordinatorEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() }
    )

    _ = await coordinator.refreshNow()
    #expect(coordinator.latestSnapshot != nil)
    #expect(engine.sampleCount() == 1)

    _ = await coordinator.refreshIfStale(within: .seconds(60))
    #expect(engine.sampleCount() == 1)

    coordinator.stop()
    #expect(!coordinator.isRunning)
    #expect(coordinator.latestSnapshot == nil)
  }

  /// 验证 BackgroundDaemonCoordinator 废纸篓残留清理仅上报成功与已缺失路径且严格遵循先写活动再对账顺序。
  @Test("BackgroundDaemonCoordinator enforces §6.1 activity-before-reconcile order and exact paths")
  func daemonLeftoverOrderingAndExactPaths() async throws {
    let sandbox = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-daemon-reg-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let removable = sandbox.appendingPathComponent("ok.cache")
    let failing = sandbox.appendingPathComponent("locked.cache")
    let missing = sandbox.appendingPathComponent("gone.cache")
    try Data("ok".utf8).write(to: removable)
    try Data("locked".utf8).write(to: failing)

    let offer = TrashAppLeftoverOffer(
      id: "offer:reg-1",
      appName: "RegApp",
      bundleID: "com.test.regapp",
      trashedAppPath: "/Users/demo/.Trash/RegApp.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:ok", path: removable.path, displayName: "ok.cache", sizeBytes: 10,
          confidence: .exact, category: .cache, reason: "exact"
        ),
        AssociatedArtifact(
          id: "art:fail", path: failing.path, displayName: "locked.cache", sizeBytes: 20,
          confidence: .exact, category: .cache, reason: "exact"
        ),
        AssociatedArtifact(
          id: "art:gone", path: missing.path, displayName: "gone.cache", sizeBytes: 30,
          confidence: .exact, category: .cache, reason: "exact"
        ),
      ],
      totalLeftoverBytes: 60,
      detectedAtEpochSecs: 1_771_000_000
    )

    let bus = WorkspaceMutationBus()
    let engine = SpyCoordinatorEngine()
    engine.daemonMock.configure(offers: [offer])
    var publishedPaths: Set<String> = []
    let busOwner = NSObject()
    bus.subscribe(owner: busOwner) { event in
      if case .filesRemoved(_, _, let paths, _) = event {
        publishedPaths.formUnion(paths)
      }
    }

    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { url in
        if url.path == failing.path {
          throw NSError(domain: "Test", code: 13, userInfo: [NSLocalizedDescriptionKey: "EACCES"])
        }
        try FileManager.default.removeItem(at: url)
        return nil
      },
      clock: { 1_771_000_000 },
      notificationCenter: NotificationCenter(),
      mutationBus: bus
    )
    await coordinator.start()

    let outcome = await coordinator.cleanTrashAppLeftovers(
      offer: offer,
      selectedArtifactIDs: ["art:ok", "art:fail", "art:gone"]
    )
    #expect(outcome.removedCount == 1)
    #expect(outcome.alreadyMissingCount == 1)
    #expect(outcome.skippedOrFailedCount == 1)
    #expect(outcome.removedPaths == [removable.path])
    #expect(outcome.alreadyMissingPaths == [missing.path])

    let expectedNormalized = WorkspacePathMatcher.normalizeSet([removable.path, missing.path])
    #expect(publishedPaths == expectedNormalized)
    #expect(!publishedPaths.contains(WorkspacePathMatcher.normalize(failing.path)))
    #expect(engine.recordedReconciledPaths().first == [removable.path, missing.path])
    #expect(engine.recordedEvents() == ["recordActivity", "reconcileRemovedPaths"])
    await coordinator.stop()
  }

  /// 验证 BackgroundDaemonCoordinator 正确读取 userInfo 告警数、隔离健康与计划任务错误并忽略已停用指标快照。
  @Test(
    "BackgroundDaemonCoordinator reads userInfo alert counts, splits errors, and ignores stopped metrics"
  )
  func daemonUserInfoAlertsSplitErrorsAndStoppedMetricsGuard() async {
    let bus = WorkspaceMutationBus()
    let center = NotificationCenter()
    let engine = SpyCoordinatorEngine()
    engine.daemonMock.configure(
      config: HealthAlertConfig(enabled: true, trashAppWatcherEnabled: false),
      alerts: [],
      offers: []
    )
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() }
    )
    _ = await metrics.refreshNow()
    #expect(!metrics.isRunning)
    #expect(metrics.latestSnapshot != nil)

    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      metricsCoordinator: metrics,
      notificationPoster: InMemoryUserNotificationPoster(),
      clock: { 1_771_000_000 },
      notificationCenter: center,
      mutationBus: bus
    )
    await coordinator.start()

    _ = await coordinator.evaluateNow(runScheduledTasks: false)
    #expect(coordinator.activeHealthAlerts.isEmpty)

    let sampleAlerts = MockOhMyMacEngine.makeSampleRealtimeAlerts()
    center.post(
      name: RealtimeProtectionCoordinator.didDetectAutoNotifyAlertsNotification,
      object: nil,
      userInfo: ["alerts": sampleAlerts]
    )
    let evalDeadline = ContinuousClock.now + .seconds(5)
    while (!engine.recordedMalwareCounts().contains(UInt32(sampleAlerts.count))
      || !coordinator.activeHealthAlerts.contains { $0.kind == .realtimeMalwareThreat })
      && ContinuousClock.now < evalDeadline
    {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.recordedMalwareCounts().contains(UInt32(sampleAlerts.count)))
    #expect(coordinator.activeHealthAlerts.contains { $0.kind == .realtimeMalwareThreat })

    engine.configureFailures(healthConfig: true, scheduledRule: false)
    await coordinator.updateHealthAlertConfig(HealthAlertConfig(enabled: false))
    #expect(coordinator.healthAlertsError != nil)
    #expect(coordinator.scheduledTasksError == nil)
    #expect(coordinator.lastError == coordinator.healthAlertsError)

    engine.configureFailures(healthConfig: false, scheduledRule: true)
    await coordinator.updateHealthAlertConfig(HealthAlertConfig(enabled: true))
    #expect(coordinator.healthAlertsError == nil)
    await coordinator.updateScheduledTaskRule(
      ScheduledTaskRule(id: "sched:1", kind: .malwareRuleDbCheck, enabled: true)
    )
    #expect(coordinator.scheduledTasksError != nil)
    #expect(coordinator.healthAlertsError == nil)
    #expect(coordinator.lastError == coordinator.scheduledTasksError)

    await coordinator.stop()
  }

  /// 验证 BackgroundDaemonCoordinator 在 trashEmptied 时复用刚刷新的指标快照而不触发重复采样，并响应软件与恶意事件。
  @Test(
    "BackgroundDaemonCoordinator avoids duplicate metrics refresh on trashEmptied and syncs events")
  func daemonTrashEmptiedCoalescingAndBusSubscriptions() async {
    let bus = WorkspaceMutationBus()
    let engine = SpyCoordinatorEngine()
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() }
    )
    metrics.start()
    _ = await metrics.refreshNow()
    let samplesBefore = engine.sampleCount()

    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      metricsCoordinator: metrics,
      notificationPoster: InMemoryUserNotificationPoster(),
      clock: { 1_771_100_000 },
      notificationCenter: NotificationCenter(),
      mutationBus: bus
    )
    await coordinator.start()

    bus.publish(.trashEmptied(source: .menuBar, volumePaths: ["/"]))
    let deadline = ContinuousClock.now + .seconds(5)
    while engine.recordedMalwareCounts().isEmpty && ContinuousClock.now < deadline {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.sampleCount() == samplesBefore)

    let evalCountBefore = engine.recordedMalwareCounts().count
    bus.publish(.malwareStateChanged(source: .malware, removedPaths: []))
    let malwareDeadline = ContinuousClock.now + .seconds(5)
    while engine.recordedMalwareCounts().count == evalCountBefore
      && ContinuousClock.now < malwareDeadline
    {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.recordedMalwareCounts().count > evalCountBefore)

    metrics.stop()
    await coordinator.stop()
  }
}
