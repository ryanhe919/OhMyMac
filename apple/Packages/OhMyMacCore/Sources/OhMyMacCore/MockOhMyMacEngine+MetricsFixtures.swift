// 为模拟引擎提供硬件与系统实时指标采集的确定性笔记本/台式机样本、测速桩及线程安全状态容器。

import Foundation

/// 维护模拟引擎硬件实时指标样本覆写、测速桩与采样历史记录的线程安全状态容器。
public final class MockMetricsState: @unchecked Sendable {
  private let lock = NSLock()
  private var customSnapshot: SystemMetricsSnapshot?
  private var customSpeedTestResult: NetworkSpeedTestResult?
  private var speedTestErrorMessage: String?
  private var recordedModes: [MetricsSamplingMode] = []
  private var sampleCounter: Int64 = 0

  /// 初始化默认模拟硬件指标状态容器。
  public init() {}

  /// 覆盖模拟引擎返回的系统指标快照。
  public func setSnapshot(_ snapshot: SystemMetricsSnapshot?) {
    lock.withLock { customSnapshot = snapshot }
  }

  /// 读取当前覆写的系统指标快照。
  public func currentCustomSnapshot() -> SystemMetricsSnapshot? {
    lock.withLock { customSnapshot }
  }

  /// 覆盖模拟引擎返回的网络测速结果。
  public func setSpeedTestResult(_ result: NetworkSpeedTestResult?) {
    lock.withLock { customSpeedTestResult = result }
  }

  /// 读取当前覆写的网络测速结果。
  public func currentSpeedTestResult() -> NetworkSpeedTestResult? {
    lock.withLock { customSpeedTestResult }
  }

  /// 配置模拟网络测速失败错误文案以测试异常处理路径。
  public func setSpeedTestError(_ message: String?) {
    lock.withLock { speedTestErrorMessage = message }
  }

  /// 读取当前配置的模拟测速错误文案。
  public func currentSpeedTestError() -> String? {
    lock.withLock { speedTestErrorMessage }
  }

  /// 记录一次实时指标采样调用并返回单调递增的采样序号。
  public func recordSample(mode: MetricsSamplingMode) -> Int64 {
    lock.withLock {
      recordedModes.append(mode)
      sampleCounter += 1
      return sampleCounter
    }
  }

  /// 返回累计记录的全部采样模式调用历史。
  public func capturedModes() -> [MetricsSamplingMode] {
    lock.withLock { recordedModes }
  }
}

extension MockOhMyMacEngine {
  public static let sampleDesktopBattery = BatteryMetricsSnapshot(  // 台式 Mac 无电池不可用状态样本
    isAvailable: false
  )

  public static let sampleLaptopBattery = BatteryMetricsSnapshot(  // Apple Silicon MacBook 电池健康样本
    isAvailable: true,
    chargePercent: 84,
    isCharging: false,
    isPluggedIn: true,
    maxCapacityPercent: 92.4,
    cycleCount: 168,
    powerWatts: 0.0,
    temperatureCelsius: 31.8,
    timeRemainingMins: nil,
    condition: "Normal"
  )

  public static let sampleSpeedTestResult = NetworkSpeedTestResult(  // 默认确定性网络测速结果样本
    downloadMbps: 486.4,
    uploadMbps: 112.8,
    responsivenessRpm: 920,
    interfaceName: "en0",
    durationMs: 4_850,
    measuredAtEpochSecs: 1_766_550_100
  )

  /// 按指定采样模式构造确定性全机实时指标快照样本。
  public static func makeSampleSystemMetricsSnapshot(
    mode: MetricsSamplingMode,
    battery: BatteryMetricsSnapshot = MockOhMyMacEngine.sampleLaptopBattery,
    sampledAtEpochSecs: Int64 = 1_766_550_000
  ) -> SystemMetricsSnapshot {
    let active = mode == .activePopover
    let topCpu =
      active
      ? [
        TopConsumerEntry(pid: 4102, name: "Xcode", cpuPercent: 42.6, memoryBytes: 3_221_225_472),
        TopConsumerEntry(
          pid: 1208, name: "WindowServer", cpuPercent: 18.4, memoryBytes: 1_073_741_824),
        TopConsumerEntry(pid: 5221, name: "Safari", cpuPercent: 9.2, memoryBytes: 1_610_612_736),
      ]
      : []
    let topMemory =
      active
      ? [
        TopConsumerEntry(pid: 4102, name: "Xcode", cpuPercent: 42.6, memoryBytes: 3_221_225_472),
        TopConsumerEntry(pid: 5221, name: "Safari", cpuPercent: 9.2, memoryBytes: 1_610_612_736),
        TopConsumerEntry(
          pid: 1208, name: "WindowServer", cpuPercent: 18.4, memoryBytes: 1_073_741_824),
      ]
      : []
    let devices =
      active
      ? [
        ExternalDeviceMetric(
          id: "disk:/Volumes/StudioSSD",
          name: "StudioSSD",
          kind: ExternalDeviceMetric.externalDiskKind,
          totalBytes: 2_000_000_000_000,
          availableBytes: 1_240_000_000_000,
          batteryPercent: nil,
          mountPath: "/Volumes/StudioSSD",
          isEjectable: true
        )
      ]
      : []

    return SystemMetricsSnapshot(
      mode: mode,
      sampledAtEpochSecs: sampledAtEpochSecs,
      disk: DiskMetricsSnapshot(
        volumePath: "/",
        volumeName: "Macintosh HD",
        totalBytes: 1_000_000_000_000,
        usedBytes: 620_000_000_000,
        availableBytes: 380_000_000_000,
        purgeableBytes: 42_000_000_000,
        smartStatus: .verified,
        temperatureCelsius: active ? 36.2 : nil
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 34_359_738_368,
        usedBytes: 19_327_352_832,
        activeBytes: 11_811_160_064,
        wiredBytes: 4_294_967_296,
        compressedBytes: 3_221_225_472,
        swapUsedBytes: 268_435_456,
        pressure: .normal,
        topProcesses: topMemory
      ),
      cpu: CpuMetricsSnapshot(
        totalUsagePercent: 24.5,
        perCoreUsagePercent: [31.0, 28.5, 22.0, 19.5, 18.0, 26.5, 29.0, 21.5],
        coreCount: 8,
        uptimeSecs: 172_800,
        temperatureCelsius: active ? 54.6 : nil,
        topProcesses: topCpu
      ),
      network: NetworkMetricsSnapshot(
        interfaceName: "en0",
        uploadBytesPerSec: 185_000,
        downloadBytesPerSec: 2_450_000,
        localIP: "192.168.1.42",
        publicIP: nil,
        wifiSsid: nil,
        wifiSsidHiddenNoLocationPermission: false,
        wifiRssiDbm: nil,
        linkUp: true
      ),
      battery: battery,
      trashTotalBytes: active ? 842_000_000 : 0,
      externalDevices: devices
    )
  }

  /// 模拟异步采集全机实时硬件与系统监控快照。
  public func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    let seq = metricsMock.recordSample(mode: mode)
    if let custom = metricsMock.currentCustomSnapshot() {
      return SystemMetricsSnapshot(
        mode: mode,
        sampledAtEpochSecs: custom.sampledAtEpochSecs + seq,
        disk: custom.disk,
        memory: custom.memory,
        cpu: custom.cpu,
        network: custom.network,
        battery: custom.battery,
        trashTotalBytes: custom.trashTotalBytes,
        externalDevices: custom.externalDevices
      )
    }
    return Self.makeSampleSystemMetricsSnapshot(
      mode: mode,
      sampledAtEpochSecs: 1_766_550_000 + seq
    )
  }

  /// 模拟异步执行按需网络测速并支持通过 cancelOperation 取消。
  public func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    if let errMsg = metricsMock.currentSpeedTestError() {
      throw OhMyMacEngineError.operationFailed(errMsg)
    }
    if let opID = operationID {
      let cancelled = stateLock.withLock { mockCancelledOperationIDs.contains(opID) }
      if cancelled {
        throw CancellationError()
      }
    }
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(smartCareSimulatedDelayMs))
    }
    try Task.checkCancellation()
    if let opID = operationID {
      let cancelled = stateLock.withLock { mockCancelledOperationIDs.contains(opID) }
      if cancelled {
        throw CancellationError()
      }
    }
    return metricsMock.currentSpeedTestResult() ?? Self.sampleSpeedTestResult
  }
}
