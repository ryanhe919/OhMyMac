// 通过 UniFFI 桥接硬件与系统实时指标采样及可取消按需网络测速核心接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步调用 Rust 核心引擎采集全机磁盘、内存、CPU、网络、电池与外置设备实时快照。
  public func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    let raw = await handle.sampleSystemMetrics(mode: Self.mapSamplingModeToFfi(mode))
    return Self.mapSystemMetricsSnapshot(raw)
  }

  /// 异步调用 Rust 核心引擎执行可取消的 macOS networkQuality 网络测速。
  public func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    do {
      let raw = try await handle.runNetworkSpeedTest(operationId: operationID)
      return Self.mapNetworkSpeedTestResult(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 采样模式映射为 UniFFI 枚举。
  static func mapSamplingModeToFfi(_ mode: MetricsSamplingMode) -> FfiMetricsSamplingMode {
    switch mode {
    case .background: .background
    case .activePopover: .activePopover
    }
  }

  /// 将 UniFFI 采样模式映射为 Swift 领域枚举。
  static func mapSamplingModeFromFfi(_ raw: FfiMetricsSamplingMode) -> MetricsSamplingMode {
    switch raw {
    case .background: .background
    case .activePopover: .activePopover
    }
  }

  /// 将 UniFFI 内存压力等级映射为 Swift 领域枚举。
  static func mapMemoryPressureLevel(_ raw: FfiMemoryPressureLevel) -> MemoryPressureLevel {
    switch raw {
    case .normal: .normal
    case .warning: .warning
    case .critical: .critical
    case .unknown: .unknown
    }
  }

  /// 将 UniFFI 磁盘 SMART 状态映射为 Swift 领域枚举。
  static func mapSmartHealthStatus(_ raw: FfiSmartHealthStatus) -> SmartHealthStatus {
    switch raw {
    case .verified: .verified
    case .failing: .failing
    case .unsupported: .unsupported
    case .unknown: .unknown
    }
  }

  /// 将 UniFFI Top 进程条目映射为 Swift 领域模型。
  static func mapTopConsumerEntry(_ raw: FfiTopConsumerEntry) -> TopConsumerEntry {
    TopConsumerEntry(
      pid: raw.pid,
      name: raw.name,
      cpuPercent: raw.cpuPercent,
      memoryBytes: raw.memoryBytes
    )
  }

  /// 将 UniFFI 磁盘指标快照映射为 Swift 领域模型。
  static func mapDiskMetricsSnapshot(_ raw: FfiDiskMetricsSnapshot) -> DiskMetricsSnapshot {
    DiskMetricsSnapshot(
      volumePath: raw.volumePath,
      volumeName: raw.volumeName,
      totalBytes: raw.totalBytes,
      usedBytes: raw.usedBytes,
      availableBytes: raw.availableBytes,
      purgeableBytes: raw.purgeableBytes,
      smartStatus: mapSmartHealthStatus(raw.smartStatus),
      temperatureCelsius: raw.temperatureCelsius
    )
  }

  /// 将 UniFFI 内存指标快照映射为 Swift 领域模型。
  static func mapMemoryMetricsSnapshot(_ raw: FfiMemoryMetricsSnapshot) -> MemoryMetricsSnapshot {
    MemoryMetricsSnapshot(
      totalBytes: raw.totalBytes,
      usedBytes: raw.usedBytes,
      activeBytes: raw.activeBytes,
      wiredBytes: raw.wiredBytes,
      compressedBytes: raw.compressedBytes,
      swapUsedBytes: raw.swapUsedBytes,
      pressure: mapMemoryPressureLevel(raw.pressure),
      topProcesses: raw.topProcesses.map(mapTopConsumerEntry)
    )
  }

  /// 将 UniFFI 处理器指标快照映射为 Swift 领域模型。
  static func mapCpuMetricsSnapshot(_ raw: FfiCpuMetricsSnapshot) -> CpuMetricsSnapshot {
    CpuMetricsSnapshot(
      totalUsagePercent: raw.totalUsagePercent,
      perCoreUsagePercent: raw.perCoreUsagePercent,
      coreCount: raw.coreCount,
      uptimeSecs: raw.uptimeSecs,
      temperatureCelsius: raw.temperatureCelsius,
      topProcesses: raw.topProcesses.map(mapTopConsumerEntry)
    )
  }

  /// 将 UniFFI 网络指标快照映射为 Swift 领域模型。
  static func mapNetworkMetricsSnapshot(_ raw: FfiNetworkMetricsSnapshot) -> NetworkMetricsSnapshot
  {
    NetworkMetricsSnapshot(
      interfaceName: raw.interfaceName,
      uploadBytesPerSec: raw.uploadBytesPerSec,
      downloadBytesPerSec: raw.downloadBytesPerSec,
      localIP: raw.localIp,
      publicIP: raw.publicIp,
      wifiSsid: raw.wifiSsid,
      wifiSsidHiddenNoLocationPermission: raw.wifiSsidHiddenNoLocationPermission,
      wifiRssiDbm: raw.wifiRssiDbm,
      linkUp: raw.linkUp
    )
  }

  /// 将 UniFFI 按需测速结果映射为 Swift 领域模型。
  static func mapNetworkSpeedTestResult(_ raw: FfiNetworkSpeedTestResult) -> NetworkSpeedTestResult
  {
    NetworkSpeedTestResult(
      downloadMbps: raw.downloadMbps,
      uploadMbps: raw.uploadMbps,
      responsivenessRpm: raw.responsivenessRpm,
      interfaceName: raw.interfaceName,
      durationMs: raw.durationMs,
      measuredAtEpochSecs: raw.measuredAtEpochSecs
    )
  }

  /// 将 UniFFI 电池指标快照映射为 Swift 领域模型。
  static func mapBatteryMetricsSnapshot(_ raw: FfiBatteryMetricsSnapshot) -> BatteryMetricsSnapshot
  {
    BatteryMetricsSnapshot(
      isAvailable: raw.isAvailable,
      chargePercent: raw.chargePercent,
      isCharging: raw.isCharging,
      isPluggedIn: raw.isPluggedIn,
      maxCapacityPercent: raw.maxCapacityPercent,
      cycleCount: raw.cycleCount,
      powerWatts: raw.powerWatts,
      temperatureCelsius: raw.temperatureCelsius,
      timeRemainingMins: raw.timeRemainingMins,
      condition: raw.condition
    )
  }

  /// 将 UniFFI 外置设备条目映射为 Swift 领域模型。
  static func mapExternalDeviceMetric(_ raw: FfiExternalDeviceMetric) -> ExternalDeviceMetric {
    ExternalDeviceMetric(
      id: raw.id,
      name: raw.name,
      kind: raw.kind,
      totalBytes: raw.totalBytes,
      availableBytes: raw.availableBytes,
      batteryPercent: raw.batteryPercent,
      mountPath: raw.mountPath,
      isEjectable: raw.isEjectable
    )
  }

  /// 将 UniFFI 全机实时硬件指标总快照映射为 Swift 领域模型。
  static func mapSystemMetricsSnapshot(_ raw: FfiSystemMetricsSnapshot) -> SystemMetricsSnapshot {
    SystemMetricsSnapshot(
      mode: mapSamplingModeFromFfi(raw.mode),
      sampledAtEpochSecs: raw.sampledAtEpochSecs,
      disk: mapDiskMetricsSnapshot(raw.disk),
      memory: mapMemoryMetricsSnapshot(raw.memory),
      cpu: mapCpuMetricsSnapshot(raw.cpu),
      network: mapNetworkMetricsSnapshot(raw.network),
      battery: mapBatteryMetricsSnapshot(raw.battery),
      trashTotalBytes: raw.trashTotalBytes,
      externalDevices: raw.externalDevices.map(mapExternalDeviceMetric)
    )
  }
}
