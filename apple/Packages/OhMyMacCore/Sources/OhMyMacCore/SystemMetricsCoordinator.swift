// 管理自适应功耗采样节奏、防陈旧代际轮询、历史环形缓冲区与可取消网络测速的实时指标协调器。

import Foundation
import Observation

/// 统一驱动菜单栏与后台守护的实时硬件与系统指标自适应采样协调器。
@Observable
@MainActor
public final class SystemMetricsCoordinator {
  public static let defaultBackgroundInterval: Duration = .seconds(15)  // 后台省电模式默认采样间隔
  public static let defaultActivePopoverInterval: Duration = .milliseconds(1_500)  // 面板展开模式默认实时刷新间隔

  public private(set) var samplingMode: MetricsSamplingMode = .background
  public private(set) var latestSnapshot: SystemMetricsSnapshot?
  public private(set) var cpuHistory: CpuLoadHistoryBuffer
  public private(set) var networkHistory: NetworkRateHistoryBuffer
  public private(set) var isRunning: Bool = false
  public private(set) var isRunningSpeedTest: Bool = false
  public private(set) var lastSpeedTestResult: NetworkSpeedTestResult?
  public private(set) var lastSpeedTestError: String?

  private let engine: any OhMyMacEngineProtocol
  private let hardwareCollector: any HardwareMetricsOverlayCollecting
  private let backgroundInterval: Duration
  private let activePopoverInterval: Duration
  private let sleepProvider: @Sendable (Duration) async throws -> Void
  private var pollingTask: Task<Void, Never>?
  private var pollingGeneration: UInt64 = 0
  private var inFlightRefreshTask: Task<SystemMetricsSnapshot, Never>?
  private var lastRefreshInstant: ContinuousClock.Instant?
  private var speedTestTask: Task<NetworkSpeedTestResult?, Never>?
  private var activeSpeedTestOperationID: String?

  /// 使用核心引擎、原生硬件增量采集器与自适应节奏配置初始化实时指标协调器。
  public init(
    engine: any OhMyMacEngineProtocol,
    hardwareCollector: any HardwareMetricsOverlayCollecting = MacOSHardwareMetricsCollector(),
    historyCapacity: Int = CpuLoadHistoryBuffer.defaultCapacity,
    backgroundInterval: Duration = SystemMetricsCoordinator.defaultBackgroundInterval,
    activePopoverInterval: Duration = SystemMetricsCoordinator.defaultActivePopoverInterval,
    sleep: (@Sendable (Duration) async throws -> Void)? = nil
  ) {
    self.engine = engine
    self.hardwareCollector = hardwareCollector
    self.cpuHistory = CpuLoadHistoryBuffer(capacity: historyCapacity)
    self.networkHistory = NetworkRateHistoryBuffer(capacity: historyCapacity)
    self.backgroundInterval = backgroundInterval
    self.activePopoverInterval = activePopoverInterval
    self.sleepProvider =
      sleep ?? { duration in
        try await Task.sleep(for: duration)
      }
  }

  /// 当前生效采样模式对应的刷新间隔时长。
  public var currentInterval: Duration {
    samplingMode == .activePopover ? activePopoverInterval : backgroundInterval
  }

  /// 启动自适应周期指标采样循环（已在运行时保持幂等）。
  public func start() {
    guard !isRunning else { return }
    isRunning = true
    restartPollingLoop()
  }

  /// 停止后台周期采样循环、推进轮询代际号以丢弃在途旧结果并清除已停用协调器的陈旧快照。
  public func stop() {
    pollingGeneration &+= 1
    pollingTask?.cancel()
    pollingTask = nil
    inFlightRefreshTask = nil
    lastRefreshInstant = nil
    latestSnapshot = nil
    isRunning = false
  }

  /// 切换后台省电与面板展开实时采样模式，若循环运行中则立即推进代际并按新节奏刷新。
  public func setSamplingMode(_ mode: MetricsSamplingMode) {
    guard samplingMode != mode else { return }
    samplingMode = mode
    if isRunning {
      restartPollingLoop()
    }
  }

  /// 立即执行单次 Rust 核心与 Swift 原生传感器联合采样并合并并发刷新请求。
  @discardableResult
  public func refreshNow() async -> SystemMetricsSnapshot {
    if let existing = inFlightRefreshTask {
      return await existing.value
    }
    let mode = samplingMode
    let task = Task<SystemMetricsSnapshot, Never> { @MainActor [weak self] in
      guard let self else {
        return SystemMetricsSnapshot(mode: mode)
      }
      let merged = await self.fetchMergedSnapshot(for: mode)
      self.recordSnapshot(merged)
      return merged
    }
    inFlightRefreshTask = task
    let snapshot = await task.value
    if inFlightRefreshTask == task {
      inFlightRefreshTask = nil
    }
    return snapshot
  }

  /// 若近期刚完成过一次采样且快照仍在有效时间窗内则直接复用，否则执行单次合并刷新。
  @discardableResult
  public func refreshIfStale(within window: Duration = .seconds(1)) async -> SystemMetricsSnapshot {
    if let existing = latestSnapshot,
      let refreshedAt = lastRefreshInstant,
      refreshedAt.duration(to: .now) < window
    {
      return existing
    }
    return await refreshNow()
  }

  /// 清空已缓存的 CPU 与网络历史走势缓冲区。
  public func clearHistory() {
    cpuHistory.clear()
    networkHistory.clear()
  }

  /// 按需触发一次可取消的网络速度测试并通过操作编号隔离收尾写回状态。
  @discardableResult
  public func runSpeedTest() async -> NetworkSpeedTestResult? {
    if isRunningSpeedTest, let existing = speedTestTask {
      return await existing.value
    }
    let operationID = "metrics-speedtest-\(UUID().uuidString)"
    activeSpeedTestOperationID = operationID
    isRunningSpeedTest = true
    lastSpeedTestError = nil

    let engine = self.engine
    let task = Task<NetworkSpeedTestResult?, Never> { [weak self] in
      do {
        let result = try await engine.runNetworkSpeedTest(operationID: operationID)
        self?.finishSpeedTest(operationID: operationID, result: result, errorMessage: nil)
        return result
      } catch {
        let cancelled = Task.isCancelled || Self.isCancellationError(error)
        let message = cancelled ? nil : error.localizedDescription
        self?.finishSpeedTest(operationID: operationID, result: nil, errorMessage: message)
        return nil
      }
    }
    speedTestTask = task
    return await task.value
  }

  /// 主动取消当前正在进行的按需网络测速、失效旧操作编号并通知底层引擎终止子进程。
  public func cancelSpeedTest() {
    if let opID = activeSpeedTestOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    activeSpeedTestOperationID = nil
    speedTestTask?.cancel()
    speedTestTask = nil
    isRunningSpeedTest = false
  }

  /// 重建周期采样任务且在休眠挂起期间不强持有 self，防止长间隔休眠延长对象生命周期。
  private func restartPollingLoop() {
    pollingTask?.cancel()
    pollingGeneration &+= 1
    let generation = pollingGeneration
    let interval = currentInterval
    let sleeper = sleepProvider
    pollingTask = Task { [weak self] in
      while !Task.isCancelled {
        let shouldContinue = await self?.pollTickIfCurrent(generation: generation) ?? false
        guard shouldContinue else { return }
        do {
          try await sleeper(interval)
        } catch {
          return
        }
      }
    }
  }

  /// 执行单轮受代际号保护的轮询采样，若期间发生停止或模式切换则直接丢弃过期结果。
  private func pollTickIfCurrent(generation: UInt64) async -> Bool {
    guard isRunning, pollingGeneration == generation, !Task.isCancelled else {
      return false
    }
    let mode = samplingMode
    let merged = await fetchMergedSnapshot(for: mode)
    guard isRunning, pollingGeneration == generation, !Task.isCancelled else {
      return false
    }
    recordSnapshot(merged)
    return true
  }

  /// 并发拉取 Rust 核心快照与 Swift 原生硬件增量覆盖并合并返回。
  private func fetchMergedSnapshot(for mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    let engine = self.engine
    let collector = self.hardwareCollector

    async let rustSnapshot = engine.sampleSystemMetrics(mode: mode)
    async let overlay = Task.detached(priority: .utility) {
      collector.collect(mode: mode)
    }.value

    return MacOSHardwareMetricsCollector.merge(
      snapshot: await rustSnapshot,
      overlay: await overlay
    )
  }

  /// 仅当收尾操作编号仍为当前活跃测速任务时写回结果或错误信息，防止旧任务覆写新任务。
  private func finishSpeedTest(
    operationID: String,
    result: NetworkSpeedTestResult?,
    errorMessage: String?
  ) {
    guard activeSpeedTestOperationID == operationID else { return }
    isRunningSpeedTest = false
    activeSpeedTestOperationID = nil
    speedTestTask = nil
    if let result {
      lastSpeedTestResult = result
      lastSpeedTestError = nil
    } else if let errorMessage {
      lastSpeedTestError = errorMessage
    }
  }

  /// 判断底层引擎抛出的错误是否属于主动取消信号（含 Rust FFI 取消文案）。
  private static func isCancellationError(_ error: any Error) -> Bool {
    if error is CancellationError {
      return true
    }
    let text = error.localizedDescription.lowercased()
    return text.contains("cancelled") || text.contains("canceled")
  }

  /// 更新最新全机快照、记录刷新时间戳并向 CPU 与网络历史环形缓冲区追加记录。
  private func recordSnapshot(_ snapshot: SystemMetricsSnapshot) {
    latestSnapshot = snapshot
    lastRefreshInstant = .now
    cpuHistory.append(
      CpuLoadHistoryPoint(
        sampledAtEpochSecs: snapshot.sampledAtEpochSecs,
        totalUsagePercent: snapshot.cpu.totalUsagePercent,
        perCoreUsagePercent: snapshot.cpu.perCoreUsagePercent
      )
    )
    networkHistory.append(
      NetworkRateHistoryPoint(
        sampledAtEpochSecs: snapshot.sampledAtEpochSecs,
        uploadBytesPerSec: snapshot.network.uploadBytesPerSec,
        downloadBytesPerSec: snapshot.network.downloadBytesPerSec
      )
    )
  }
}
