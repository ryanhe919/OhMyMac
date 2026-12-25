// 管理自适应功耗采样节奏、历史环形缓冲区与按需网络测速的实时系统指标主线程协调器。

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

  /// 停止后台周期采样循环并取消未完成的定时任务。
  public func stop() {
    pollingTask?.cancel()
    pollingTask = nil
    isRunning = false
  }

  /// 切换后台省电与面板展开实时采样模式，若循环运行中则立即按新节奏唤醒刷新。
  public func setSamplingMode(_ mode: MetricsSamplingMode) {
    guard samplingMode != mode else { return }
    samplingMode = mode
    if isRunning {
      restartPollingLoop()
    }
  }

  /// 立即执行单次 Rust 核心与 Swift 原生传感器联合采样并写入历史环形缓冲区。
  @discardableResult
  public func refreshNow() async -> SystemMetricsSnapshot {
    let mode = samplingMode
    let engine = self.engine
    let collector = self.hardwareCollector

    async let rustSnapshot = engine.sampleSystemMetrics(mode: mode)
    async let overlay = Task.detached(priority: .utility) {
      collector.collect(mode: mode)
    }.value

    let merged = MacOSHardwareMetricsCollector.merge(
      snapshot: await rustSnapshot,
      overlay: await overlay
    )
    recordSnapshot(merged)
    return merged
  }

  /// 清空已缓存的 CPU 与网络历史走势缓冲区。
  public func clearHistory() {
    cpuHistory.clear()
    networkHistory.clear()
  }

  /// 按需触发一次可取消的网络速度测试并更新状态与最新结果。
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
        await MainActor.run {
          guard let self else { return }
          self.lastSpeedTestResult = result
          self.lastSpeedTestError = nil
          self.isRunningSpeedTest = false
          self.activeSpeedTestOperationID = nil
          self.speedTestTask = nil
        }
        return result
      } catch is CancellationError {
        await MainActor.run {
          guard let self else { return }
          self.isRunningSpeedTest = false
          self.activeSpeedTestOperationID = nil
          self.speedTestTask = nil
        }
        return nil
      } catch {
        await MainActor.run {
          guard let self else { return }
          self.lastSpeedTestError = error.localizedDescription
          self.isRunningSpeedTest = false
          self.activeSpeedTestOperationID = nil
          self.speedTestTask = nil
        }
        return nil
      }
    }
    speedTestTask = task
    return await task.value
  }

  /// 主动取消当前正在进行的按需网络测速并通知底层引擎终止子进程。
  public func cancelSpeedTest() {
    if let opID = activeSpeedTestOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    speedTestTask?.cancel()
    speedTestTask = nil
    activeSpeedTestOperationID = nil
    isRunningSpeedTest = false
  }

  /// 重建周期采样任务使新采样模式与新节奏立即生效。
  private func restartPollingLoop() {
    pollingTask?.cancel()
    let interval = currentInterval
    let sleeper = sleepProvider
    pollingTask = Task { [weak self] in
      while !Task.isCancelled {
        guard let self else { return }
        _ = await self.refreshNow()
        do {
          try await sleeper(interval)
        } catch {
          return
        }
      }
    }
  }

  /// 更新最新全机快照并向 CPU 与网络历史环形缓冲区追加记录。
  private func recordSnapshot(_ snapshot: SystemMetricsSnapshot) {
    latestSnapshot = snapshot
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
