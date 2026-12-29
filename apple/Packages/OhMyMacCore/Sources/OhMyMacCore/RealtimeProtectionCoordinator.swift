// 协调实时恶意软件监控会话启停、活跃告警后台同步与定期增量查杀定时器，全部阻塞 FFI 均在后台线程执行。

import Foundation
import Observation

/// 统一管理实时恶意软件监控启停、后台活跃告警轮询同步与定期增量查杀调度的主线程共享协调器。
@Observable
@MainActor
public final class RealtimeProtectionCoordinator {
  public static let defaultCheckInterval: Duration = .seconds(300)  // 定期增量查杀检查间隔
  public static let defaultAlertSyncInterval: Duration = .seconds(3)  // 活跃告警后台轮询间隔
  public static let didDetectAutoNotifyAlertsNotification = Notification.Name(  // 实时告警本地通知名
    "dev.ohmymac.realtimeProtection.didDetectAutoNotifyAlerts"
  )
  public static let didUpdateActiveAlertsNotification = Notification.Name(  // 活跃实时告警计数变化通知名
    "dev.ohmymac.realtimeProtection.didUpdateActiveAlerts"
  )

  public private(set) var config: RealtimeProtectionConfig
  public private(set) var status: RealtimeProtectionStatus
  public private(set) var activeAlerts: [RealtimeMalwareAlert]
  public private(set) var isRunningIncrementalScan = false
  public private(set) var lastIncrementalReport: IncrementalScanReport?
  public private(set) var lastError: String?

  private let engine: any OhMyMacEngineProtocol
  private let mutationBus: WorkspaceMutationBus
  private let checkInterval: Duration
  private let alertSyncInterval: Duration
  private let sleepProvider: @Sendable (Duration) async throws -> Void
  private let alertSyncSleepProvider: (@Sendable (Duration) async throws -> Void)?
  private let clockProvider: @Sendable () -> Int64
  private let autoNotifyHandler: (@MainActor ([RealtimeMalwareAlert]) -> Void)?
  private let isRunningUnderTests: Bool
  private var activeMutationCount = 0
  private var isPublishingMalwareChange = false
  private var schedulerTask: Task<Void, Never>?
  private var schedulerGeneration: UInt64 = 0
  private var alertSyncTask: Task<Void, Never>?
  private var alertSyncGeneration: UInt64 = 0
  private var stateGeneration: UInt64 = 0
  private var knownAlertIDs: Set<String>

  /// 使用核心引擎、跨模块变更总线及可注入的调度休眠、告警同步与时钟闭包初始化共享实时防护生命周期协调器。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialConfig: RealtimeProtectionConfig? = nil,
    initialStatus: RealtimeProtectionStatus? = nil,
    initialAlerts: [RealtimeMalwareAlert]? = nil,
    checkInterval: Duration = RealtimeProtectionCoordinator.defaultCheckInterval,
    alertSyncInterval: Duration = RealtimeProtectionCoordinator.defaultAlertSyncInterval,
    sleep: (@Sendable (Duration) async throws -> Void)? = nil,
    alertSyncSleep: (@Sendable (Duration) async throws -> Void)? = nil,
    clock: (@Sendable () -> Int64)? = nil,
    onAutoNotifyAlerts: (@MainActor ([RealtimeMalwareAlert]) -> Void)? = nil,
    mutationBus: WorkspaceMutationBus = .shared
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    let resolvedConfig =
      initialConfig ?? (try? engine.realtimeProtectionConfig()) ?? RealtimeProtectionConfig()
    let resolvedStatus =
      initialStatus ?? (try? engine.realtimeProtectionStatus()) ?? RealtimeProtectionStatus()
    let resolvedAlerts =
      initialAlerts ?? (try? engine.listRealtimeAlerts(limit: 50, activeOnly: true)) ?? []
    self.config = resolvedConfig
    self.status = resolvedStatus
    self.activeAlerts = resolvedAlerts
    self.knownAlertIDs = Set(resolvedAlerts.map(\.id))
    self.checkInterval = checkInterval
    self.alertSyncInterval = alertSyncInterval
    self.sleepProvider =
      sleep ?? { duration in
        try await Task.sleep(for: duration)
      }
    self.alertSyncSleepProvider = alertSyncSleep
    self.clockProvider = clock ?? { Int64(Date().timeIntervalSince1970) }
    self.autoNotifyHandler = onAutoNotifyAlerts
    self.isRunningUnderTests =
      ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    subscribeToWorkspaceMutations()
  }

  /// 指示当前是否存在任一在途实时防护配置写回操作，避免并发刷新永久锁死界面交互。
  public var isMutating: Bool {
    activeMutationCount > 0
  }

  /// 按当前持久化配置在后台线程有条件启动实时监控、活跃告警同步及定期增量调度器。
  public func startIfEnabled() async {
    await refreshState()
    if config.enabled {
      let engineRef = engine
      stateGeneration &+= 1
      let expected = stateGeneration
      do {
        let started = try await Task.detached(priority: .userInitiated) {
          let st = try engineRef.startRealtimeProtection()
          let alerts = try engineRef.listRealtimeAlerts(limit: 50, activeOnly: true)
          return (st, alerts)
        }.value
        guard stateGeneration == expected else { return }
        status = started.0
        applyIncomingAlerts(started.1)
        lastError = nil
      } catch {
        guard stateGeneration == expected else { return }
        lastError = error.localizedDescription
      }
    }
    syncSchedulerLoop()
    syncAlertPollLoop()
  }

  /// 取消定期调度与告警轮询并在后台线程优雅停止底层实时监控后端。
  public func stop() async {
    cancelBackgroundLoops()
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    if let stopped = try? await Task.detached(
      priority: .userInitiated,
      operation: {
        try engineRef.stopRealtimeProtection()
      }
    ).value {
      if stateGeneration == expected {
        status = stopped
      }
    }
  }

  /// 在应用即将退出回调中同步中止后台任务并停止底层原生 FSEvents 监听流。
  public func stopForTermination() {
    cancelBackgroundLoops()
    if let stopped = try? engine.stopRealtimeProtection() {
      status = stopped
    }
  }

  /// 在后台线程原子更新开关字段并即时启停底层 FSEvents 监控会话，绝不覆盖其他并发配置项。
  public func setRealtimeEnabled(_ enabled: Bool) async {
    activeMutationCount += 1
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    defer {
      activeMutationCount = max(0, activeMutationCount - 1)
    }
    do {
      let result = try await Task.detached(priority: .userInitiated) {
        var current = try engineRef.realtimeProtectionConfig()
        current.enabled = enabled
        let saved = try engineRef.saveRealtimeProtectionConfig(current)
        let st =
          enabled
          ? try engineRef.startRealtimeProtection()
          : try engineRef.stopRealtimeProtection()
        let alerts = try engineRef.listRealtimeAlerts(limit: 50, activeOnly: true)
        return (saved, st, alerts)
      }.value
      guard stateGeneration == expected else { return }
      config = result.0
      status = result.1
      applyIncomingAlerts(result.2)
      lastError = nil
      syncAlertPollLoop()
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 在后台线程原子更新定期静默增量查杀频率并同步启停定期调度循环。
  public func setPeriodicFrequency(_ frequency: PeriodicScanFrequency) async {
    activeMutationCount += 1
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    defer {
      activeMutationCount = max(0, activeMutationCount - 1)
    }
    do {
      let result = try await Task.detached(priority: .userInitiated) {
        var current = try engineRef.realtimeProtectionConfig()
        current.periodicFrequency = frequency
        let saved = try engineRef.saveRealtimeProtectionConfig(current)
        let st = try engineRef.realtimeProtectionStatus()
        return (saved, st)
      }.value
      guard stateGeneration == expected else { return }
      config = result.0
      status = result.1
      lastError = nil
      syncSchedulerLoop()
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 在后台线程原子更新实时威胁自动横幅与通知开关并持久化保存。
  public func setAutoNotify(_ autoNotify: Bool) async {
    activeMutationCount += 1
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    defer {
      activeMutationCount = max(0, activeMutationCount - 1)
    }
    do {
      let saved = try await Task.detached(priority: .userInitiated) {
        var current = try engineRef.realtimeProtectionConfig()
        current.autoNotify = autoNotify
        return try engineRef.saveRealtimeProtectionConfig(current)
      }.value
      guard stateGeneration == expected else { return }
      config = saved
      lastError = nil
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 在后台线程刷新最新持久化配置、实时监控运行统计与活跃威胁告警列表并同步轮询状态。
  public func refreshState() async {
    stateGeneration &+= 1
    let expected = stateGeneration
    let engineRef = engine
    do {
      let snapshot = try await Task.detached(priority: .userInitiated) {
        let cfg = try engineRef.realtimeProtectionConfig()
        let st = try engineRef.realtimeProtectionStatus()
        let alerts = try engineRef.listRealtimeAlerts(limit: 50, activeOnly: true)
        return (cfg, st, alerts)
      }.value
      guard stateGeneration == expected else { return }
      config = snapshot.0
      status = snapshot.1
      applyIncomingAlerts(snapshot.2)
      lastError = nil
      syncAlertPollLoop()
    } catch {
      guard stateGeneration == expected else { return }
      lastError = error.localizedDescription
    }
  }

  /// 在后台线程轻量拉取最新监控状态与活跃告警列表，供定时同步循环与测试显式驱动。
  public func pollAlertsOnce() async {
    let expected = stateGeneration
    let engineRef = engine
    do {
      let snapshot = try await Task.detached(priority: .utility) {
        let st = try engineRef.realtimeProtectionStatus()
        let alerts = try engineRef.listRealtimeAlerts(limit: 50, activeOnly: true)
        return (st, alerts)
      }.value
      guard stateGeneration == expected else { return }
      status = snapshot.0
      applyIncomingAlerts(snapshot.1)
      if !status.isRunning {
        stopAlertPollLoop()
      }
    } catch {
      return
    }
  }

  /// 判断按当前配置频率与上次扫描时间戳是否已到期应执行一次后台增量扫描。
  public func isPeriodicScanDue(nowEpochSecs: Int64? = nil) -> Bool {
    guard let interval = config.periodicFrequency.intervalSecs else {
      return false
    }
    guard let lastEpoch = status.lastIncrementalScanEpochSecs else {
      return true
    }
    let now = nowEpochSecs ?? clockProvider()
    guard now >= lastEpoch else {
      return false
    }
    return UInt64(now - lastEpoch) >= interval
  }

  /// 立即执行一次静默增量恶意软件扫描并刷新运行状态与活跃告警列表。
  @discardableResult
  public func runIncrementalScanNow(
    request: IncrementalScanRequest = IncrementalScanRequest()
  ) async -> IncrementalScanReport? {
    guard !isRunningIncrementalScan else { return lastIncrementalReport }
    isRunningIncrementalScan = true
    lastError = nil
    defer { isRunningIncrementalScan = false }

    do {
      let report = try await engine.scanMalwareIncremental(request, operationID: nil)
      lastIncrementalReport = report
      await refreshState()
      return report
    } catch {
      if !(error is CancellationError) {
        lastError = error.localizedDescription
      }
      return nil
    }
  }

  /// 执行单轮后台定时检查，仅当周期已到期时触发增量扫描（供单元测试零休眠确定性调用）。
  @discardableResult
  public func evaluatePeriodicTickIfDue(
    request: IncrementalScanRequest = IncrementalScanRequest()
  ) async -> IncrementalScanReport? {
    guard isPeriodicScanDue() else { return nil }
    return await runIncrementalScanNow(request: request)
  }

  /// 取消定期扫描与活跃告警轮询两个后台循环任务。
  private func cancelBackgroundLoops() {
    schedulerGeneration &+= 1
    schedulerTask?.cancel()
    schedulerTask = nil
    stopAlertPollLoop()
  }

  /// 停止活跃告警后台同步轮询任务。
  private func stopAlertPollLoop() {
    alertSyncGeneration &+= 1
    alertSyncTask?.cancel()
    alertSyncTask = nil
  }

  /// 当底层监控运行中且允许后台轮询时启动轻量级活跃告警同步循环，停止时自动取消。
  private func syncAlertPollLoop() {
    guard status.isRunning else {
      stopAlertPollLoop()
      return
    }
    if isRunningUnderTests && alertSyncSleepProvider == nil {
      return
    }
    if alertSyncTask != nil {
      return
    }
    alertSyncGeneration &+= 1
    let generation = alertSyncGeneration
    let interval = alertSyncInterval
    let sleeper =
      alertSyncSleepProvider ?? { duration in
        try await Task.sleep(for: duration)
      }
    alertSyncTask = Task { [weak self] in
      while !Task.isCancelled {
        do {
          try await sleeper(interval)
        } catch {
          return
        }
        guard !Task.isCancelled else { return }
        let keepRunning = await self?.runAlertPollTickIfCurrent(generation: generation) ?? false
        guard keepRunning else { return }
      }
    }
  }

  /// 在代际号匹配且监控仍运行时执行单轮轻量告警拉取并返回循环是否继续。
  private func runAlertPollTickIfCurrent(generation: UInt64) async -> Bool {
    guard alertSyncGeneration == generation, status.isRunning, !Task.isCancelled else {
      return false
    }
    await pollAlertsOnce()
    return alertSyncGeneration == generation && status.isRunning
  }

  /// 按当前定期频率启停后台增量扫描调度循环，休眠期间弱引用自身防止延长生命周期。
  private func syncSchedulerLoop() {
    schedulerGeneration &+= 1
    schedulerTask?.cancel()
    schedulerTask = nil
    guard config.periodicFrequency != .off else { return }

    let generation = schedulerGeneration
    let interval = checkInterval
    let sleeper = sleepProvider
    schedulerTask = Task { [weak self] in
      while !Task.isCancelled {
        do {
          try await sleeper(interval)
        } catch {
          return
        }
        guard !Task.isCancelled else { return }
        let shouldContinue = await self?.runScheduledTickIfCurrent(generation: generation) ?? false
        guard shouldContinue else { return }
      }
    }
  }

  /// 在代际号匹配时执行单轮定期增量检查并返回调度循环是否继续。
  private func runScheduledTickIfCurrent(generation: UInt64) async -> Bool {
    guard schedulerGeneration == generation, config.periodicFrequency != .off, !Task.isCancelled
    else {
      return false
    }
    _ = await evaluatePeriodicTickIfDue()
    return schedulerGeneration == generation && config.periodicFrequency != .off
  }

  /// 订阅跨模块状态变更总线，即使实时监控处于暂停状态也在文件删除或恶意状态变更后同步活跃告警。
  private func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved:
        Task { @MainActor [weak self] in
          await self?.refreshAlertsAfterExternalMutation(publishBusChange: true)
        }
      case .malwareStateChanged:
        guard !self.isPublishingMalwareChange else { return }
        Task { @MainActor [weak self] in
          await self?.refreshAlertsAfterExternalMutation(publishBusChange: false)
        }
      default:
        break
      }
    }
  }

  /// 响应外部文件移除或恶意状态变更，无论监控是否运行均从引擎拉取最新状态与活跃告警。
  private func refreshAlertsAfterExternalMutation(publishBusChange: Bool) async {
    let expected = stateGeneration
    let engineRef = engine
    do {
      let snapshot = try await Task.detached(priority: .utility) {
        let st = try engineRef.realtimeProtectionStatus()
        let alerts = try engineRef.listRealtimeAlerts(limit: 50, activeOnly: true)
        return (st, alerts)
      }.value
      guard stateGeneration == expected else { return }
      status = snapshot.0
      applyIncomingAlerts(snapshot.1, publishBusChange: publishBusChange)
    } catch {
      return
    }
  }

  /// 防重入地向跨模块变更总线广播实时恶意软件活跃状态变化，避免自我回调形成反馈循环。
  private func publishMalwareStateChanged() {
    guard !isPublishingMalwareChange else { return }
    isPublishingMalwareChange = true
    defer { isPublishingMalwareChange = false }
    mutationBus.publish(.malwareStateChanged(source: .malware, removedPaths: []))
  }

  /// 应用最新活跃告警集合，在变化时同步通知守护协调器与变更总线，并在 `autoNotify` 开启时派发新威胁提醒。
  private func applyIncomingAlerts(
    _ latest: [RealtimeMalwareAlert],
    publishBusChange: Bool = true
  ) {
    let previousActiveIDs = Set(activeAlerts.filter(\.isActive).map(\.id))
    let previousActiveCount = previousActiveIDs.count
    let newlyDetected = latest.filter { $0.isActive && !knownAlertIDs.contains($0.id) }
    activeAlerts = latest
    knownAlertIDs = Set(latest.map(\.id))
    let nextActiveIDs = Set(latest.filter(\.isActive).map(\.id))
    let nextActiveCount = nextActiveIDs.count
    if previousActiveCount != nextActiveCount {
      NotificationCenter.default.post(
        name: Self.didUpdateActiveAlertsNotification,
        object: nil,
        userInfo: ["activeCount": nextActiveCount]
      )
    }
    if publishBusChange && previousActiveIDs != nextActiveIDs {
      publishMalwareStateChanged()
    }
    guard !newlyDetected.isEmpty, config.autoNotify else { return }
    if let autoNotifyHandler {
      autoNotifyHandler(newlyDetected)
    } else {
      NotificationCenter.default.post(
        name: Self.didDetectAutoNotifyAlertsNotification,
        object: nil,
        userInfo: ["alerts": newlyDetected]
      )
    }
  }
}
