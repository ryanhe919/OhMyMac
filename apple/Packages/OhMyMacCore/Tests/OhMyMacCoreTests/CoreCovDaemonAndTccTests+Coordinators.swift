// 覆盖 BackgroundDaemonCoordinator、RealtimeProtectionCoordinator 与 SystemMetricsCoordinator 的错误、循环与并发边界。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 可按标志位注入守护、实时防护、进程终止与测速异常的可控引擎替身。
final class FaultInjectableCoordinatorEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  /// 模拟底层引擎故障的结构化测试错误。
  struct EngineFault: LocalizedError {
    let message: String
    var errorDescription: String? { message }
  }

  let base = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
  private let lock = NSLock()
  private var failDaemonRead = false
  private var failDaemonWrite = false
  private var failScheduledTask = false
  private var failEvaluate = false
  private var failAcknowledge = false
  private var failDismiss = false
  private var failRealtime = false
  private var failIncrementalWithCancel = false
  private var failSpeedTest = false
  private var processTerminateMode: String = "failResult"
  private var allowRemovableResult: Bool = true
  private var throwOnValidateRemovable = false

  /// 批量配置引擎各子系统故障注入开关。
  func setFaults(
    daemonRead: Bool = false,
    daemonWrite: Bool = false,
    scheduledTask: Bool = false,
    evaluate: Bool = false,
    acknowledge: Bool = false,
    dismiss: Bool = false
  ) {
    lock.withLock {
      failDaemonRead = daemonRead
      failDaemonWrite = daemonWrite
      failScheduledTask = scheduledTask
      failEvaluate = evaluate
      failAcknowledge = acknowledge
      failDismiss = dismiss
    }
  }

  /// 配置实时防护、测速、进程终止与路径校验故障行为。
  func setAuxiliaryFaults(
    realtime: Bool = false,
    incrementalCancel: Bool = false,
    speedTest: Bool = false,
    processMode: String = "failResult",
    allowRemovable: Bool = true,
    throwRemovable: Bool = false
  ) {
    lock.withLock {
      failRealtime = realtime
      failIncrementalWithCancel = incrementalCancel
      failSpeedTest = speedTest
      processTerminateMode = processMode
      allowRemovableResult = allowRemovable
      throwOnValidateRemovable = throwRemovable
    }
  }

  /// 返回基础健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回空缓存软件。
  func cachedSoftware() -> [SoftwareItem] { [] }
  /// 返回空扫描软件。
  func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws
    -> [SoftwareItem]
  { [] }
  /// 委托基础模拟引擎分析应用存储。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础模拟引擎扫描全局空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport { try await base.scanGlobalSpace() }
  /// 返回空过期更新列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
  /// 返回模拟升级结果。
  func runBrewUpgrade(
    operationID: String, tokens: [String], isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 转发取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }

  /// 按故障配置返回路径校验允许、拒绝或抛出错误。
  func validateRemovablePath(_ path: String) throws -> Bool {
    let (shouldThrow, allowed) = lock.withLock { (throwOnValidateRemovable, allowRemovableResult) }
    if shouldThrow { throw EngineFault(message: "guard threw for \(path)") }
    return allowed
  }

  /// 按故障配置返回告警配置或抛出读取错误。
  func healthAlertConfig() throws -> HealthAlertConfig {
    if lock.withLock({ failDaemonRead }) { throw EngineFault(message: "cfg read failed") }
    return try base.healthAlertConfig()
  }

  /// 按故障配置保存告警配置或抛出写入错误。
  func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig {
    if lock.withLock({ failDaemonWrite }) { throw EngineFault(message: "cfg write failed") }
    return try base.saveHealthAlertConfig(config)
  }

  /// 按故障配置执行健康评估或抛出错误。
  func evaluateHealthAlerts(_ input: HealthAlertEvaluationInput) throws
    -> HealthAlertEvaluationOutcome
  {
    if lock.withLock({ failEvaluate }) { throw EngineFault(message: "eval failed") }
    return try base.evaluateHealthAlerts(input)
  }

  /// 转发活跃健康告警列表查询。
  func listHealthAlerts(limit: UInt32, activeOnly: Bool) throws -> [HealthAlertEvent] {
    try base.listHealthAlerts(limit: limit, activeOnly: activeOnly)
  }
  /// 按故障配置确认健康告警或抛出错误。
  func acknowledgeHealthAlert(alertID: String) throws -> Bool {
    if lock.withLock({ failAcknowledge }) { throw EngineFault(message: "ack failed") }
    return try base.acknowledgeHealthAlert(alertID: alertID)
  }
  /// 转发废纸篓监听状态查询。
  func trashAppWatcherStatus() throws -> TrashAppWatcherStatus { try base.trashAppWatcherStatus() }
  /// 转发启动废纸篓监听。
  func startTrashAppWatcher(customTrashDir: String?, customHomeDir: String?) throws
    -> TrashAppWatcherStatus
  {
    try base.startTrashAppWatcher(customTrashDir: customTrashDir, customHomeDir: customHomeDir)
  }
  /// 转发停止废纸篓监听。
  func stopTrashAppWatcher() throws -> TrashAppWatcherStatus { try base.stopTrashAppWatcher() }
  /// 转发废纸篓残留提议查询。
  func listTrashAppLeftoverOffers(activeOnly: Bool) throws -> [TrashAppLeftoverOffer] {
    try base.listTrashAppLeftoverOffers(activeOnly: activeOnly)
  }
  /// 按故障配置关闭废纸篓提议或抛出错误。
  func dismissTrashAppLeftoverOffer(offerID: String) throws -> Bool {
    if lock.withLock({ failDismiss }) { throw EngineFault(message: "dismiss failed") }
    return try base.dismissTrashAppLeftoverOffer(offerID: offerID)
  }
  /// 转发定时规则查询。
  func listScheduledTaskRules() throws -> [ScheduledTaskRule] { try base.listScheduledTaskRules() }
  /// 按故障配置保存定时规则或抛出错误。
  func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule {
    if lock.withLock({ failDaemonWrite }) { throw EngineFault(message: "rule write failed") }
    return try base.saveScheduledTaskRule(rule)
  }
  /// 按故障配置执行定时任务或抛出错误。
  func executeScheduledTask(kind: ScheduledTaskKind, nowEpochSecs: Int64) async throws
    -> ScheduledTaskRunResult
  {
    if lock.withLock({ failScheduledTask }) { throw EngineFault(message: "task exec failed") }
    return try await base.executeScheduledTask(kind: kind, nowEpochSecs: nowEpochSecs)
  }
  /// 转发到期定时任务批量执行。
  func runDueScheduledTasks(nowEpochSecs: Int64) async throws -> [ScheduledTaskRunResult] {
    try await base.runDueScheduledTasks(nowEpochSecs: nowEpochSecs)
  }
  /// 转发定时运行历史查询。
  func listScheduledTaskRuns(limit: UInt32) throws -> [ScheduledTaskRunResult] {
    try base.listScheduledTaskRuns(limit: limit)
  }

  /// 按故障配置模拟进程终止失败返回或抛错。
  func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult {
    switch lock.withLock({ processTerminateMode }) {
    case "throwOther":
      throw EngineFault(message: "EPERM kill denied")
    default:
      return ProcessActionResult(
        pid: pid, processName: expectedName ?? "Proc", succeeded: false,
        message: "process refused kill"
      )
    }
  }

  /// 按故障配置返回实时防护配置或抛出错误。
  func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    if lock.withLock({ failRealtime }) { throw EngineFault(message: "rt cfg failed") }
    return try base.realtimeProtectionConfig()
  }
  /// 按故障配置保存实时防护配置。
  func saveRealtimeProtectionConfig(_ config: RealtimeProtectionConfig) throws
    -> RealtimeProtectionConfig
  {
    if lock.withLock({ failRealtime }) { throw EngineFault(message: "rt save failed") }
    return try base.saveRealtimeProtectionConfig(config)
  }
  /// 按故障配置返回实时防护状态。
  func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    if lock.withLock({ failRealtime }) { throw EngineFault(message: "rt status failed") }
    return try base.realtimeProtectionStatus()
  }
  /// 按故障配置启动实时防护。
  func startRealtimeProtection() throws -> RealtimeProtectionStatus {
    if lock.withLock({ failRealtime }) { throw EngineFault(message: "rt start failed") }
    return try base.startRealtimeProtection()
  }
  /// 转发停止实时防护。
  func stopRealtimeProtection() throws -> RealtimeProtectionStatus {
    try base.stopRealtimeProtection()
  }
  /// 转发实时告警列表。
  func listRealtimeAlerts(limit: UInt32, activeOnly: Bool) throws -> [RealtimeMalwareAlert] {
    try base.listRealtimeAlerts(limit: limit, activeOnly: activeOnly)
  }
  /// 按故障配置执行增量扫描、取消或抛出错误。
  func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    if lock.withLock({ failIncrementalWithCancel }) { throw CancellationError() }
    if lock.withLock({ failRealtime }) { throw EngineFault(message: "inc scan failed") }
    return try await base.scanMalwareIncremental(request, operationID: operationID)
  }
  /// 转发系统指标采样。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    await base.sampleSystemMetrics(mode: mode)
  }
  /// 按故障配置执行网络测速或抛出非取消错误。
  func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    if lock.withLock({ failSpeedTest }) { throw EngineFault(message: "network unreachable") }
    return try await base.runNetworkSpeedTest(operationID: operationID)
  }
}

/// 覆盖后台守护、实时防护与指标协调器错误恢复、后台循环、总线同步与边界分支的测试套件。
@Suite("CoreCov: Daemon, Realtime & Metrics Coordinators")
struct CoreCovCoordinatorsTests {
  /// 验证 BackgroundDaemonCoordinator 周期循环、提议同步、显示去重、总线联动与退出停机路径。
  @Test("BackgroundDaemonCoordinator handles periodic/offer loops, dedup, bus events, and stop")
  @MainActor
  func backgroundDaemonLoopsDedupAndBusEvents() async {
    let engine = FaultInjectableCoordinatorEngine()
    let bus = WorkspaceMutationBus()
    let center = NotificationCenter()
    let poster = InMemoryUserNotificationPoster()
    let periodicTicks = Mutex(0)
    let offerTicks = Mutex(0)
    let periodicDone = Mutex<CheckedContinuation<Void, Never>?>(nil)
    let offerDone = Mutex<CheckedContinuation<Void, Never>?>(nil)

    let pairedOffer = TrashAppLeftoverOffer(
      id: "offer-paired", appName: "PairedApp", bundleID: "com.paired",
      trashedAppPath: "/Users/demo/.Trash/PairedApp.app", leftoverPaths: [],
      totalLeftoverBytes: 0, detectedAtEpochSecs: 100
    )
    let pairedAlert = HealthAlertEvent(
      id: "ha-paired", kind: .trashAppLeftovers, severity: .info, title: "", detail: "",
      subjectKey: "trash_app:/Users/demo/.Trash/PairedApp.app", actionLabel: "",
      targetSection: "applications", createdAtEpochSecs: 100
    )
    let unpairedAlert = HealthAlertEvent(
      id: "ha-unpaired", kind: .trashAppLeftovers, severity: .info, title: "", detail: "",
      subjectKey: "trash_app:/Users/demo/.Trash/Other.app", actionLabel: "",
      targetSection: "applications", createdAtEpochSecs: 100
    )
    engine.base.daemonMock.configure(
      config: HealthAlertConfig(enabled: true, trashAppWatcherEnabled: true),
      alerts: [pairedAlert, unpairedAlert], offers: [pairedOffer]
    )

    let metricsCoord = SystemMetricsCoordinator(
      engine: engine, hardwareCollector: DummyOverlayCollector(),
      sleep: { _ in throw CancellationError() }
    )
    metricsCoord.start()

    let coordinator = BackgroundDaemonCoordinator(
      engine: engine, metricsCoordinator: metricsCoord, notificationPoster: poster,
      sleep: { _ in
        let c = periodicTicks.withLock { v -> Int in
          v += 1
          return v
        }
        if c >= 2 {
          periodicDone.withLock { $0.take() }?.resume()
          throw CancellationError()
        }
      },
      offerSyncSleep: { _ in
        let c = offerTicks.withLock { v -> Int in
          v += 1
          return v
        }
        if c >= 2 {
          offerDone.withLock { $0.take() }?.resume()
          throw CancellationError()
        }
      },
      clock: { 1_780_000_000 }, notificationCenter: center, mutationBus: bus
    )

    await coordinator.start()
    await withCheckedContinuation { cont in
      if periodicTicks.withLock({ $0 >= 2 }) {
        cont.resume()
      } else {
        periodicDone.withLock { $0 = cont }
      }
    }
    await withCheckedContinuation { cont in
      if offerTicks.withLock({ $0 >= 2 }) {
        cont.resume()
      } else {
        offerDone.withLock { $0 = cont }
      }
    }
    #expect(coordinator.displayedHealthAlerts.map(\.id) == ["ha-unpaired"])
    #expect(!coordinator.hasElevatedWarning && coordinator.totalActiveAttentionCount == 2)

    center.post(
      name: BackgroundDaemonCoordinator.didCompleteHostRemediationNotification, object: nil)
    bus.publish(
      .filesRemoved(source: .deepCleanup, itemIDs: [], paths: ["/tmp/x"], movedToTrash: true))
    bus.publish(.trashEmptied(source: .smartCare, volumePaths: ["/"]))
    bus.publish(.malwareStateChanged(source: .malware, removedPaths: []))
    bus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 0))

    let fullMemSnap = SystemMetricsSnapshot(
      memory: MemoryMetricsSnapshot(totalBytes: 1_000, usedBytes: 1_500)
    )
    _ = await coordinator.evaluateNow(metricsSnapshot: fullMemSnap, runScheduledTasks: false)
    coordinator.stopForTermination()
    metricsCoord.stop()
  }

  /// 验证 BackgroundDaemonCoordinator 各类引擎读写异常隔离与 DaemonObserverBox 令牌替换清理。
  @Test("BackgroundDaemonCoordinator surfaces engine read/write errors and clears observer box")
  @MainActor
  func backgroundDaemonEngineErrorsAndObserverBox() async {
    let engine = FaultInjectableCoordinatorEngine()
    let center = NotificationCenter()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine, notificationPoster: InMemoryUserNotificationPoster(),
      clock: { 1_780_000_000 }, notificationCenter: center, mutationBus: WorkspaceMutationBus()
    )
    engine.setFaults(
      daemonRead: true, daemonWrite: true, scheduledTask: true, evaluate: true, acknowledge: true,
      dismiss: true)
    await coordinator.refreshState()
    #expect(coordinator.healthAlertsError != nil && coordinator.scheduledTasksError != nil)
    await coordinator.updateHealthAlertConfig(HealthAlertConfig())
    await coordinator.updateScheduledTaskRule(
      ScheduledTaskRule(id: "new-r", kind: .malwareRuleDbCheck))
    #expect(await coordinator.runScheduledTaskNow(kind: .smartCareSilentScan) == nil)
    _ = await coordinator.evaluateNow(runScheduledTasks: false)
    await coordinator.acknowledgeHealthAlert(id: "ha-unpaired")
    await coordinator.dismissTrashAppLeftoverOffer(id: "offer-paired")
    #expect(coordinator.lastError != nil)

    let box = DaemonObserverBox()
    let t1 = center.addObserver(forName: .init("test.box"), object: nil, queue: nil) { _ in }
    let t2 = center.addObserver(forName: .init("test.box"), object: nil, queue: nil) { _ in }
    box.store(tokens: [t1], in: center)
    box.store(tokens: [t2], in: center)
    box.clear()
  }

  /// 验证 BackgroundDaemonCoordinator+Actions 的系统通知边缘路由与强退失败路径。
  @Test(
    "BackgroundDaemonCoordinator+Actions covers notification edge routing and force-quit errors")
  @MainActor
  func backgroundDaemonNotificationRoutingAndForceQuitErrors() async {
    let engine = FaultInjectableCoordinatorEngine()
    let offer = TrashAppLeftoverOffer(
      id: "offer-route", appName: "RouteApp", bundleID: "com.route",
      trashedAppPath: "/Users/demo/.Trash/RouteApp.app", leftoverPaths: [],
      totalLeftoverBytes: 0, detectedAtEpochSecs: 100
    )
    engine.base.daemonMock.configure(offers: [offer])
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine, notificationPoster: InMemoryUserNotificationPoster(),
      mutationBus: WorkspaceMutationBus()
    )

    #expect(
      !(await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.cleanLeftoversActionID, userInfo: [:]
      ))
    )
    var openedOffer: TrashAppLeftoverOffer?
    coordinator.onOpenLeftoverOffer = { openedOffer = $0 }
    #expect(
      await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.defaultTapActionID,
        userInfo: ["offerID": "offer-route"]
      )
    )
    #expect(openedOffer?.id == "offer-route")
    #expect(
      !(await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.cleanLeftoversActionID,
        userInfo: ["offerID": "missing-id"]
      ))
    )
    #expect(
      !(await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.dismissActionID, userInfo: [:]
      ))
    )
    #expect(
      await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.dismissActionID,
        userInfo: ["alertID": "nonexistent"]
      )
    )
    #expect(
      !(await coordinator.handleNotificationResponse(
        actionIdentifier: "UNKNOWN_ACTION", userInfo: [:]
      ))
    )
    #expect(
      !(await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.forceQuitActionID, userInfo: [:]
      ))
    )
    #expect(
      !(await coordinator.handleNotificationResponse(
        actionIdentifier: SystemUserNotificationPoster.forceQuitActionID,
        userInfo: ["alertID": "synth", "subjectKey": "hung:8888:FrozenApp"]
      ))
    )

    engine.setAuxiliaryFaults(processMode: "throwOther")
    let hungAlert = HealthAlertEvent(
      id: "ha-err", kind: .hungApplication, severity: .warning, title: "", detail: "",
      subjectKey: "hung:8888:FrozenApp", actionLabel: "", targetSection: "performance",
      createdAtEpochSecs: 0
    )
    #expect(!(await coordinator.forceQuitHungApp(alert: hungAlert)))
  }

  /// 验证废纸篓残留清理的空选集、部分成功、已消失文件保留提议与安全守卫拒收路径。
  @Test(
    "BackgroundDaemonCoordinator+Actions covers partial cleanup, vanished items, and guard rejections"
  )
  @MainActor
  func backgroundDaemonLeftoverCleanupPartialAndGuardRejections() async throws {
    let engine = FaultInjectableCoordinatorEngine()
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-act-edge-\(UUID().uuidString)", isDirectory: true)
    let okFile = tmpDir.appendingPathComponent("ok.cache")
    let failFile = tmpDir.appendingPathComponent("fail.cache")
    let vanishFile = tmpDir.appendingPathComponent("vanish.cache")
    let remainFile = tmpDir.appendingPathComponent("remain.cache")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    for f in [okFile, failFile, vanishFile, remainFile] {
      try Data("data".utf8).write(to: f)
    }
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let offer = TrashAppLeftoverOffer(
      id: "offer-edge", appName: "EdgeApp", bundleID: "com.edge",
      trashedAppPath: "/Users/demo/.Trash/EdgeApp.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "ok", path: okFile.path, displayName: "ok", sizeBytes: 100,
          confidence: .exact, category: .cache, reason: "exact"
        ),
        AssociatedArtifact(
          id: "fail", path: failFile.path, displayName: "fail", sizeBytes: 100,
          confidence: .exact, category: .cache, reason: "exact"
        ),
        AssociatedArtifact(
          id: "vanish", path: vanishFile.path, displayName: "vanish", sizeBytes: 100,
          confidence: .exact, category: .cache, reason: "exact"
        ),
        AssociatedArtifact(
          id: "remain", path: remainFile.path, displayName: "remain", sizeBytes: 100,
          confidence: .heuristic, category: .logs, reason: "heuristic"
        ),
      ],
      totalLeftoverBytes: 400, detectedAtEpochSecs: 100
    )
    engine.base.daemonMock.configure(offers: [offer])
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine, notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { url in
        if url.path == failFile.path {
          throw FaultInjectableCoordinatorEngine.EngineFault(message: "denied")
        }
        if url.path == vanishFile.path {
          throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
        }
        try FileManager.default.removeItem(at: url)
        return nil
      },
      mutationBus: WorkspaceMutationBus()
    )

    #expect(
      (await coordinator.cleanTrashAppLeftovers(offer: offer, selectedArtifactIDs: [])).removedCount
        == 0)
    #expect(
      (await coordinator.cleanTrashAppLeftovers(offer: offer, selectedArtifactIDs: ["vanish"]))
        .alreadyMissingCount == 1)
    let partial = await coordinator.cleanTrashAppLeftovers(
      offer: offer, selectedArtifactIDs: ["ok", "fail"])
    #expect(partial.removedCount == 1 && partial.skippedOrFailedCount == 1)

    engine.setAuxiliaryFaults(allowRemovable: false)
    let rejectedFalse = BackgroundDaemonCoordinator.executeValidatedLeftoverTrashing(
      offer: offer, targets: [offer.leftoverPaths[3]], engine: engine, trashHandler: { _ in nil }
    )
    #expect(rejectedFalse.skippedOrFailedCount == 1)

    engine.setAuxiliaryFaults(throwRemovable: true)
    let rejectedThrow = BackgroundDaemonCoordinator.executeValidatedLeftoverTrashing(
      offer: offer, targets: [offer.leftoverPaths[3]], engine: engine, trashHandler: { _ in nil }
    )
    #expect(rejectedThrow.skippedOrFailedCount == 1)
  }
}

/// 返回空增量硬件覆盖的轻量测试采集桩。
struct DummyOverlayCollector: HardwareMetricsOverlayCollecting {
  /// 返回空覆盖数据以避免真实硬件探测开销。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay {
    _ = mode
    return MacOSHardwareOverlay()
  }
}
