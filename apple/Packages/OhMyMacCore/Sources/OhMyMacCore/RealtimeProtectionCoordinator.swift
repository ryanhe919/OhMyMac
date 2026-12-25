// 协调实时恶意软件监控会话启停与后台定期增量查杀定时器，严格避免在测试环境触发宿主机扫描。

import Foundation
import Observation

/// 统一管理实时恶意软件监控启停、后台定期增量扫描调度与活跃告警同步的主线程协调器。
@Observable
@MainActor
public final class RealtimeProtectionCoordinator {
  public static let defaultCheckInterval: Duration = .seconds(300)  // 后台定期增量查杀调度器默认检查间隔

  public private(set) var config: RealtimeProtectionConfig
  public private(set) var status: RealtimeProtectionStatus
  public private(set) var activeAlerts: [RealtimeMalwareAlert]
  public private(set) var isRunningIncrementalScan = false
  public private(set) var lastIncrementalReport: IncrementalScanReport?
  public private(set) var lastError: String?

  private let engine: any OhMyMacEngineProtocol
  private let checkInterval: Duration
  private let sleepProvider: @Sendable (Duration) async throws -> Void
  private let clockProvider: @Sendable () -> Int64
  private var schedulerTask: Task<Void, Never>?
  private var schedulerGeneration: UInt64 = 0

  /// 使用核心引擎及可注入的调度休眠与时钟闭包初始化实时防护生命周期协调器。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialConfig: RealtimeProtectionConfig? = nil,
    initialStatus: RealtimeProtectionStatus? = nil,
    initialAlerts: [RealtimeMalwareAlert]? = nil,
    checkInterval: Duration = RealtimeProtectionCoordinator.defaultCheckInterval,
    sleep: (@Sendable (Duration) async throws -> Void)? = nil,
    clock: (@Sendable () -> Int64)? = nil
  ) {
    self.engine = engine
    self.config =
      initialConfig ?? (try? engine.realtimeProtectionConfig()) ?? RealtimeProtectionConfig()
    self.status =
      initialStatus ?? (try? engine.realtimeProtectionStatus()) ?? RealtimeProtectionStatus()
    self.activeAlerts =
      initialAlerts ?? (try? engine.listRealtimeAlerts(limit: 50, activeOnly: true)) ?? []
    self.checkInterval = checkInterval
    self.sleepProvider =
      sleep ?? { duration in
        try await Task.sleep(for: duration)
      }
    self.clockProvider = clock ?? { Int64(Date().timeIntervalSince1970) }
  }

  /// 按当前持久化配置有条件地启动实时文件监控与定期增量查杀调度器（未开启时保持零后台扫描）。
  public func startIfEnabled() {
    refreshState()
    if config.enabled {
      do {
        status = try engine.startRealtimeProtection()
        lastError = nil
      } catch {
        lastError = error.localizedDescription
      }
    }
    syncSchedulerLoop()
  }

  /// 停止后台定期增量扫描调度循环并优雅停止底层实时监控后端。
  public func stop() {
    schedulerGeneration &+= 1
    schedulerTask?.cancel()
    schedulerTask = nil
    if let stopped = try? engine.stopRealtimeProtection() {
      status = stopped
    }
  }

  /// 切换实时恶意软件监听开关，持久化配置并即时启停底层 FSEvents 监控会话。
  public func setRealtimeEnabled(_ enabled: Bool) {
    var updated = config
    updated.enabled = enabled
    do {
      config = try engine.saveRealtimeProtectionConfig(updated)
      status =
        enabled
        ? try engine.startRealtimeProtection()
        : try engine.stopRealtimeProtection()
      lastError = nil
      refreshAlertsOnly()
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 更新后台定期静默增量扫描频率并同步启动或取消定期调度循环。
  public func setPeriodicFrequency(_ frequency: PeriodicScanFrequency) {
    var updated = config
    updated.periodicFrequency = frequency
    do {
      config = try engine.saveRealtimeProtectionConfig(updated)
      lastError = nil
      syncSchedulerLoop()
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 更新实时威胁自动通知横幅开关并持久化保存。
  public func setAutoNotify(_ autoNotify: Bool) {
    var updated = config
    updated.autoNotify = autoNotify
    do {
      config = try engine.saveRealtimeProtectionConfig(updated)
      lastError = nil
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 从底层引擎刷新最新持久化配置、实时监控运行统计与活跃威胁告警列表。
  public func refreshState() {
    if let latestConfig = try? engine.realtimeProtectionConfig() {
      config = latestConfig
    }
    if let latestStatus = try? engine.realtimeProtectionStatus() {
      status = latestStatus
    }
    refreshAlertsOnly()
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
      refreshState()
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

  /// 刷新当前未确认且未隔离的活跃实时恶意威胁告警列表。
  private func refreshAlertsOnly() {
    if let alerts = try? engine.listRealtimeAlerts(limit: 50, activeOnly: true) {
      activeAlerts = alerts
    }
  }
}
