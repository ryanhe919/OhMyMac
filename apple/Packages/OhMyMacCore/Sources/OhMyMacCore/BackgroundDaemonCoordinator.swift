// 协调后台健康告警评估、废纸篓 `.app` 卸载残留监听与严格只读定时计划任务调度，全部阻塞 FFI 均在后台线程执行。

import Foundation
import Observation

/// 线程安全托管并自动注销守护进程相关通知观察者令牌，满足 Swift 6 非隔离 deinit 约束。
private final class DaemonObserverBox: @unchecked Sendable {
  private let lock = NSLock()
  private var tokens: [NSObjectProtocol] = []
  private weak var center: NotificationCenter?

  /// 初始化空的通知观察者容器。
  init() {}

  deinit {
    clear()
  }

  /// 替换当前持有的全部观察者令牌并安全注销旧令牌。
  func store(tokens next: [NSObjectProtocol], in nextCenter: NotificationCenter) {
    let previous = lock.withLock { () -> ([NSObjectProtocol], NotificationCenter?) in
      let old = (tokens, center)
      tokens = next
      center = nextCenter
      return old
    }
    if let oldCenter = previous.1 {
      for oldToken in previous.0 {
        oldCenter.removeObserver(oldToken)
      }
    }
  }

  /// 注销并清空当前持有的全部通知观察者令牌。
  func clear() {
    let previous = lock.withLock { () -> ([NSObjectProtocol], NotificationCenter?) in
      let old = (tokens, center)
      tokens = []
      center = nil
      return old
    }
    if let oldCenter = previous.1 {
      for oldToken in previous.0 {
        oldCenter.removeObserver(oldToken)
      }
    }
  }
}

/// 统一驱动后台健康告警评估、废纸篓 `.app` 残留一键清理与只读定时计划任务的共享主线程协调器。
@Observable
@MainActor
public final class BackgroundDaemonCoordinator {
  public static let defaultEvaluationInterval: Duration = .seconds(60)  // 后台健康告警与计划任务默认轮询间隔
  public static let defaultOfferSyncInterval: Duration = .seconds(3)  // 废纸篓残留提议轻量后台同步间隔
  public static let didCompleteHostRemediationNotification = Notification.Name(  // 处置完成后对账告警通知名
    "dev.ohmymac.daemon.didCompleteHostRemediation"
  )

  public internal(set) var healthAlertConfig: HealthAlertConfig
  public internal(set) var activeHealthAlerts: [HealthAlertEvent]
  public internal(set) var trashWatcherStatus: TrashAppWatcherStatus
  public internal(set) var trashLeftoverOffers: [TrashAppLeftoverOffer]
  public internal(set) var scheduledTaskRules: [ScheduledTaskRule]
  public internal(set) var scheduledTaskRuns: [ScheduledTaskRunResult]
  public internal(set) var runningTaskKind: ScheduledTaskKind?
  public internal(set) var cleaningOfferID: String?
  public internal(set) var lastError: String?
  public internal(set) var lastFeedbackMessage: String?

  public var onOpenLeftoverOffer: (@MainActor (TrashAppLeftoverOffer) -> Void)?
  public var onOpenWorkspaceTarget: (@MainActor (AppNavigationTarget?) -> Void)?

  let engine: any OhMyMacEngineProtocol
  let trashItemHandler: @Sendable (URL) throws -> URL?
  let metricsCoordinator: SystemMetricsCoordinator?
  private let realtimeCoordinator: RealtimeProtectionCoordinator?
  private let notificationPoster: any UserNotificationPosting
  private let hungAppDetector: any HungApplicationDetecting
  private let evaluationInterval: Duration
  private let offerSyncInterval: Duration
  private let sleepProvider: (@Sendable (Duration) async throws -> Void)?
  private let offerSyncSleepProvider: (@Sendable (Duration) async throws -> Void)?
  private let clockProvider: @Sendable () -> Int64
  private let notificationCenter: NotificationCenter
  private let isRunningUnderTests: Bool

  private var activeMutationCount = 0
  private var loopTask: Task<Void, Never>?
  private var loopGeneration: UInt64 = 0
  private var offerSyncTask: Task<Void, Never>?
  private var offerSyncGeneration: UInt64 = 0
  private var stateGeneration: UInt64 = 0
  private var notifiedOfferIDs: Set<String>
  private let malwareObserverBox = DaemonObserverBox()

  /// 使用轻量内存默认值与可注入依赖初始化共享后台守护协调器（绝不在构造期执行同步阻塞 FFI）。
  public init(
    engine: any OhMyMacEngineProtocol,
    metricsCoordinator: SystemMetricsCoordinator? = nil,
    realtimeCoordinator: RealtimeProtectionCoordinator? = nil,
    notificationPoster: (any UserNotificationPosting)? = nil,
    hungAppDetector: any HungApplicationDetecting = DefaultHungApplicationDetector(),
    trashItemHandler: (@Sendable (URL) throws -> URL?)? = nil,
    initialConfig: HealthAlertConfig? = nil,
    initialAlerts: [HealthAlertEvent]? = nil,
    initialOffers: [TrashAppLeftoverOffer]? = nil,
    initialRules: [ScheduledTaskRule]? = nil,
    initialRuns: [ScheduledTaskRunResult]? = nil,
    initialWatcherStatus: TrashAppWatcherStatus? = nil,
    evaluationInterval: Duration = BackgroundDaemonCoordinator.defaultEvaluationInterval,
    offerSyncInterval: Duration = BackgroundDaemonCoordinator.defaultOfferSyncInterval,
    sleep: (@Sendable (Duration) async throws -> Void)? = nil,
    offerSyncSleep: (@Sendable (Duration) async throws -> Void)? = nil,
    clock: (@Sendable () -> Int64)? = nil,
    notificationCenter: NotificationCenter = .default
  ) {
    let underTests = ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    self.engine = engine
    self.metricsCoordinator = metricsCoordinator
    self.realtimeCoordinator = realtimeCoordinator
    self.notificationPoster =
      notificationPoster
      ?? (underTests
        ? InMemoryUserNotificationPoster()
        : SystemUserNotificationPoster(isRunningUnderTests: false))
    self.hungAppDetector = hungAppDetector
    self.trashItemHandler =
      trashItemHandler ?? { url in
        var resultingURL: NSURL?
        try FileManager.default.trashItem(at: url, resultingItemURL: &resultingURL)
        return resultingURL as URL?
      }
    self.healthAlertConfig = initialConfig ?? HealthAlertConfig()
    self.activeHealthAlerts = initialAlerts ?? []
    let resolvedOffers = initialOffers ?? []
    self.trashLeftoverOffers = resolvedOffers
    self.notifiedOfferIDs = Set(resolvedOffers.map(\.id))
    self.scheduledTaskRules = initialRules ?? []
    self.scheduledTaskRuns = initialRuns ?? []
    self.trashWatcherStatus = initialWatcherStatus ?? TrashAppWatcherStatus()
    self.evaluationInterval = evaluationInterval
    self.offerSyncInterval = offerSyncInterval
    self.sleepProvider = sleep
    self.offerSyncSleepProvider = offerSyncSleep
    self.clockProvider = clock ?? { Int64(Date().timeIntervalSince1970) }
    self.notificationCenter = notificationCenter
    self.isRunningUnderTests = underTests
  }

  /// 指示当前是否存在任一在途守护配置或计划规则写回操作，避免并发刷新导致设置页永久锁死。
  public var isMutating: Bool {
    activeMutationCount > 0
  }

  /// 剔除已由废纸篓残留提议卡片直接呈现的配对 `.trashAppLeftovers` 告警，避免菜单栏双计数与重影行。
  public var displayedHealthAlerts: [HealthAlertEvent] {
    let offerSubjects = Set(trashLeftoverOffers.map { "trash_app:\($0.trashedAppPath)" })
    return activeHealthAlerts.filter { alert in
      guard alert.kind == .trashAppLeftovers else { return true }
      return !offerSubjects.contains(alert.subjectKey)
    }
  }

  /// 当前存在尚未处置的健康告警与废纸篓应用卸载残留提议去重总数。
  public var totalActiveAttentionCount: Int {
    displayedHealthAlerts.count + trashLeftoverOffers.count
  }

  /// 指示当前是否存在危急或告警级别的未确认健康告警。
  public var hasElevatedWarning: Bool {
    displayedHealthAlerts.contains { $0.severity == .critical || $0.severity == .warning }
  }

  /// 在后台线程加载持久化守护状态、订阅事件广播、同步废纸篓监听并在生产环境立即执行首轮对账。
  public func start() async {
    notificationPoster.registerCategories()
    await notificationPoster.requestAuthorizationIfNeeded()
    subscribeToRealtimeMalwareNotifications()
    await refreshState()
    await syncTrashWatcherWithConfig()
    if !isRunningUnderTests {
      await reconcileAlertsNow()
    }
    startPeriodicLoopIfAllowed()
  }

  /// 取消全部后台循环与通知订阅并在后台线程优雅停止废纸篓 FSEvents 监听流。
  public func stop() async {
    malwareObserverBox.clear()
    cancelLoop()
    cancelOfferSyncLoop()
    let engineRef = engine
    if let stopped = try? await Task.detached(
      priority: .userInitiated,
      operation: {
        try engineRef.stopTrashAppWatcher()
      }
    ).value {
      trashWatcherStatus = stopped
    }
  }

  /// 在应用即将退出回调中同步中止全部后台循环、注销订阅并停止底层废纸篓 FSEvents 监听流。
  public func stopForTermination() {
    malwareObserverBox.clear()
    cancelLoop()
    cancelOfferSyncLoop()
    if let stopped = try? engine.stopTrashAppWatcher() {
      trashWatcherStatus = stopped
    }
  }

  /// 在后台线程刷新全部持久化守护配置、活跃告警、废纸篓提议与只读定时规则。
  public func refreshState() async {
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    do {
      let snapshot = try await Task.detached(priority: .userInitiated) {
        let cfg = try engineRef.healthAlertConfig()
        let alerts = try engineRef.listHealthAlerts(limit: 50, activeOnly: true)
        let offers = try engineRef.listTrashAppLeftoverOffers(activeOnly: true)
        let rules = try engineRef.listScheduledTaskRules()
        let runs = try engineRef.listScheduledTaskRuns(limit: 20)
        let watcher = try engineRef.trashAppWatcherStatus()
        return (cfg, alerts, offers, rules, runs, watcher)
      }.value
      guard stateGeneration == expected else { return }
      healthAlertConfig = snapshot.0
      activeHealthAlerts = snapshot.1
      await applyIncomingOffers(snapshot.2)
      scheduledTaskRules = snapshot.3
      scheduledTaskRuns = snapshot.4
      trashWatcherStatus = snapshot.5
      lastError = nil
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 持久化更新后台健康告警配置并按最新开关同步启停废纸篓 `.app` FSEvents 监听器。
  public func updateHealthAlertConfig(_ updated: HealthAlertConfig) async {
    activeMutationCount += 1
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    defer {
      activeMutationCount = max(0, activeMutationCount - 1)
    }
    do {
      let saved = try await Task.detached(priority: .userInitiated) {
        try engineRef.saveHealthAlertConfig(updated)
      }.value
      guard stateGeneration == expected else { return }
      healthAlertConfig = saved
      lastError = nil
      await syncTrashWatcherWithConfig()
      if !activeHealthAlerts.isEmpty {
        await reconcileAlertsNow()
      }
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 强制保留只读标记并持久化更新单条定时计划任务规则。
  public func updateScheduledTaskRule(_ rule: ScheduledTaskRule) async {
    activeMutationCount += 1
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    let enforced = ScheduledTaskRule(
      id: rule.id,
      kind: rule.kind,
      enabled: rule.enabled,
      frequency: rule.frequency,
      preferredHour: rule.preferredHour,
      readOnlyEnforced: true,
      lastRunEpochSecs: rule.lastRunEpochSecs,
      lastRunStatus: rule.lastRunStatus,
      lastRunSummary: rule.lastRunSummary,
      nextRunEpochSecs: rule.nextRunEpochSecs
    )
    defer {
      activeMutationCount = max(0, activeMutationCount - 1)
    }
    do {
      let saved = try await Task.detached(priority: .userInitiated) {
        try engineRef.saveScheduledTaskRule(enforced)
      }.value
      guard stateGeneration == expected else { return }
      if let idx = scheduledTaskRules.firstIndex(where: { $0.kind == saved.kind }) {
        scheduledTaskRules[idx] = saved
      } else {
        scheduledTaskRules.append(saved)
      }
      lastError = nil
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 立即以严格只读模式运行单次指定的定时计划任务（零文件删除）并刷新规则与运行记录。
  @discardableResult
  public func runScheduledTaskNow(kind: ScheduledTaskKind) async -> ScheduledTaskRunResult? {
    guard runningTaskKind == nil else { return nil }
    runningTaskKind = kind
    lastError = nil
    defer { runningTaskKind = nil }
    let now = clockProvider()
    do {
      let result = try await engine.executeScheduledTask(kind: kind, nowEpochSecs: now)
      await refreshState()
      if kind == .smartCareSilentScan && result.status == "succeeded" {
        WorkspaceMutationBus.shared.publish(.backgroundSmartCareScanCompleted)
      }
      return result
    } catch {
      lastError = error.localizedDescription
      return nil
    }
  }

  /// 执行单轮健康评估（即使菜单栏伴侣关闭无指标快照，仍始终评估无响应应用与实时恶意威胁）、按需执行到期只读任务与提议同步。
  @discardableResult
  public func evaluateNow(
    metricsSnapshot: SystemMetricsSnapshot? = nil,
    activeMalwareAlertCount: UInt32? = nil,
    nowEpochSecs: Int64? = nil,
    runScheduledTasks: Bool = true
  ) async -> HealthAlertEvaluationOutcome? {
    let resolvedNow = nowEpochSecs ?? clockProvider()
    let resolvedSnapshot = await resolveEvaluationSnapshot(explicit: metricsSnapshot)
    if activeMalwareAlertCount == nil {
      await realtimeCoordinator?.pollAlertsOnce()
    }
    let malwareCount =
      activeMalwareAlertCount
      ?? UInt32(realtimeCoordinator?.activeAlerts.filter(\.isActive).count ?? 0)
    let hungApps = hungAppDetector.detectHungApplications()
    let engineRef = engine

    let input = HealthAlertEvaluationInput(
      startupDiskTotalBytes: resolvedSnapshot?.disk.totalBytes ?? 0,
      startupDiskFreeBytes: resolvedSnapshot?.disk.availableBytes ?? 0,
      trashTotalBytes: resolvedSnapshot?.trashTotalBytes ?? 0,
      memoryUsedPercent: Self.computeMemoryUsedPercent(resolvedSnapshot?.memory),
      hungApps: hungApps,
      activeMalwareAlertCount: malwareCount,
      nowEpochSecs: resolvedNow
    )

    var outcome: HealthAlertEvaluationOutcome?
    do {
      let evaluated = try await Task.detached(priority: .utility) {
        try engineRef.evaluateHealthAlerts(input)
      }.value
      outcome = evaluated
      for alert in evaluated.triggeredAlerts {
        await notificationPoster.postHealthAlert(alert)
      }
    } catch {
      lastError = error.localizedDescription
    }

    if runScheduledTasks {
      if let results = try? await engine.runDueScheduledTasks(nowEpochSecs: resolvedNow),
        results.contains(where: { $0.kind == .smartCareSilentScan && $0.status == "succeeded" })
      {
        WorkspaceMutationBus.shared.publish(.backgroundSmartCareScanCompleted)
      }
    }
    await refreshState()
    return outcome
  }

  /// 解析当前评估轮次可用的系统指标快照（在菜单栏关闭的生产环境下按需执行单次轻量后台采样）。
  private func resolveEvaluationSnapshot(
    explicit: SystemMetricsSnapshot?
  ) async -> SystemMetricsSnapshot? {
    if let explicit { return explicit }
    if let cached = metricsCoordinator?.latestSnapshot { return cached }
    guard !isRunningUnderTests else { return nil }
    return await engine.sampleSystemMetrics(mode: .background)
  }

  /// 订阅实时恶意软件告警变化及宿主机处置完成广播，保障新威胁及时升级且已处置待办立即消解。
  private func subscribeToRealtimeMalwareNotifications() {
    let detectToken = notificationCenter.addObserver(
      forName: RealtimeProtectionCoordinator.didDetectAutoNotifyAlertsNotification,
      object: nil,
      queue: .main
    ) { [weak self] notification in
      let pushed = (notification.object as? [RealtimeMalwareAlert])?.count ?? 0
      MainActor.assumeIsolated {
        guard let self else { return }
        let liveCount = self.realtimeCoordinator?.activeAlerts.filter(\.isActive).count ?? 0
        let count = UInt32(max(pushed, liveCount, 1))
        Task { @MainActor [weak self] in
          _ = await self?.evaluateNow(activeMalwareAlertCount: count, runScheduledTasks: false)
        }
      }
    }
    let updateToken = notificationCenter.addObserver(
      forName: RealtimeProtectionCoordinator.didUpdateActiveAlertsNotification,
      object: nil,
      queue: .main
    ) { [weak self] notification in
      let nextCount = notification.userInfo?["activeCount"] as? Int
      MainActor.assumeIsolated {
        guard let self else { return }
        let resolved = UInt32(
          max(0, nextCount ?? self.realtimeCoordinator?.activeAlerts.filter(\.isActive).count ?? 0)
        )
        Task { @MainActor [weak self] in
          _ = await self?.evaluateNow(activeMalwareAlertCount: resolved, runScheduledTasks: false)
        }
      }
    }
    let remediationToken = notificationCenter.addObserver(
      forName: Self.didCompleteHostRemediationNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      MainActor.assumeIsolated {
        guard let self else { return }
        Task { @MainActor [weak self] in
          await self?.reconcileAlertsNow()
        }
      }
    }
    malwareObserverBox.store(
      tokens: [detectToken, updateToken, remediationToken],
      in: notificationCenter
    )
    subscribeToWorkspaceMutations()
  }

  /// 依据当前配置启停废纸篓 `.app` 监听会话与轻量 3 秒提议同步循环。
  private func syncTrashWatcherWithConfig() async {
    let shouldWatch = healthAlertConfig.enabled && healthAlertConfig.trashAppWatcherEnabled
    if isRunningUnderTests && shouldWatch && sleepProvider == nil && offerSyncSleepProvider == nil {
      return
    }
    let engineRef = engine
    if shouldWatch && !trashWatcherStatus.isRunning {
      if let started = try? await Task.detached(
        priority: .utility,
        operation: {
          try engineRef.startTrashAppWatcher(customTrashDir: nil, customHomeDir: nil)
        }
      ).value {
        trashWatcherStatus = started
      }
    } else if !shouldWatch && trashWatcherStatus.isRunning {
      if let stopped = try? await Task.detached(
        priority: .utility,
        operation: {
          try engineRef.stopTrashAppWatcher()
        }
      ).value {
        trashWatcherStatus = stopped
      }
    }
    if trashWatcherStatus.isRunning {
      startOfferSyncLoopIfAllowed()
    } else {
      cancelOfferSyncLoop()
    }
  }

  /// 同步最新废纸篓提议集合并对首次出现的新提议派发交互通知。
  private func applyIncomingOffers(_ latest: [TrashAppLeftoverOffer]) async {
    let newlyDetected = latest.filter { !$0.dismissed && !notifiedOfferIDs.contains($0.id) }
    trashLeftoverOffers = latest
    notifiedOfferIDs.formUnion(latest.map(\.id))
    for offer in newlyDetected {
      await notificationPoster.postTrashLeftoverOffer(offer)
    }
  }

  /// 在非测试环境或测试显式注入休眠闭包时启动后台周期评估循环。
  private func startPeriodicLoopIfAllowed() {
    if isRunningUnderTests && sleepProvider == nil {
      return
    }
    cancelLoop()
    loopGeneration &+= 1
    let generation = loopGeneration
    let interval = evaluationInterval
    let sleeper =
      sleepProvider ?? { duration in
        try await Task.sleep(for: duration)
      }
    loopTask = Task { [weak self] in
      while !Task.isCancelled {
        do {
          try await sleeper(interval)
        } catch {
          return
        }
        guard !Task.isCancelled else { return }
        let keepGoing = await self?.runPeriodicTickIfCurrent(generation: generation) ?? false
        guard keepGoing else { return }
      }
    }
  }

  /// 在废纸篓监听器运行时启动轻量 3 秒提议同步循环，保障菜单栏与通知中心快速感知新拖入应用。
  private func startOfferSyncLoopIfAllowed() {
    if isRunningUnderTests && offerSyncSleepProvider == nil {
      return
    }
    cancelOfferSyncLoop()
    offerSyncGeneration &+= 1
    let generation = offerSyncGeneration
    let interval = offerSyncInterval
    let sleeper =
      offerSyncSleepProvider ?? { duration in
        try await Task.sleep(for: duration)
      }
    offerSyncTask = Task { [weak self] in
      while !Task.isCancelled {
        do {
          try await sleeper(interval)
        } catch {
          return
        }
        guard !Task.isCancelled else { return }
        let keepGoing = await self?.runOfferSyncTickIfCurrent(generation: generation) ?? false
        guard keepGoing else { return }
      }
    }
  }

  /// 在代际号匹配时执行单轮周期评估并返回循环是否继续。
  private func runPeriodicTickIfCurrent(generation: UInt64) async -> Bool {
    guard loopGeneration == generation, !Task.isCancelled else { return false }
    _ = await evaluateNow()
    return loopGeneration == generation
  }

  /// 在代际号匹配时仅拉取最新废纸篓提议以轻量同步菜单栏与系统通知。
  private func runOfferSyncTickIfCurrent(generation: UInt64) async -> Bool {
    guard offerSyncGeneration == generation, !Task.isCancelled else { return false }
    let engineRef = engine
    if let offers = try? await Task.detached(
      priority: .utility,
      operation: {
        try engineRef.listTrashAppLeftoverOffers(activeOnly: true)
      }
    ).value {
      guard offerSyncGeneration == generation, !Task.isCancelled else { return false }
      await applyIncomingOffers(offers)
    }
    return offerSyncGeneration == generation && trashWatcherStatus.isRunning
  }

  /// 取消当前后台周期评估任务并推进代际号。
  private func cancelLoop() {
    loopGeneration &+= 1
    loopTask?.cancel()
    loopTask = nil
  }

  /// 取消当前废纸篓提议轻量同步任务并推进代际号。
  private func cancelOfferSyncLoop() {
    offerSyncGeneration &+= 1
    offerSyncTask?.cancel()
    offerSyncTask = nil
  }

  /// 以防溢出方式计算内存占用百分比，避免极大字节数乘法溢出。
  private nonisolated static func computeMemoryUsedPercent(
    _ memory: MemoryMetricsSnapshot?
  ) -> UInt8 {
    guard let memory, memory.totalBytes > 0 else { return 0 }
    if memory.usedBytes >= memory.totalBytes { return 100 }
    let ratio = Double(memory.usedBytes) / Double(memory.totalBytes)
    return UInt8(min(100, max(0, Int((ratio * 100.0).rounded(.towardZero)))))
  }
}
