// 定义硬件与系统实时指标采集模型、网络测速结果及有界历史环形缓冲区。

import Foundation

/// 实时指标采集的功耗自适应采样模式。
public enum MetricsSamplingMode: String, Sendable, Equatable, Codable, CaseIterable {
  case background
  case activePopover
}

/// 宿主机当前物理内存压力等级。
public enum MemoryPressureLevel: String, Sendable, Equatable, Codable, CaseIterable {
  case normal
  case warning
  case critical
  case unknown
}

/// 启动卷固态硬盘 SMART 健康状态。
public enum SmartHealthStatus: String, Sendable, Equatable, Codable, CaseIterable {
  case verified
  case failing
  case unsupported
  case unknown
}

/// 单个高负载 CPU 或内存占用 Top 进程条目。
public struct TopConsumerEntry: Identifiable, Sendable, Equatable, Codable {
  public var id: UInt32 { pid }
  public let pid: UInt32
  public let name: String
  public let cpuPercent: Float
  public let memoryBytes: UInt64

  /// 初始化单个高负载进程占用条目。
  public init(pid: UInt32, name: String, cpuPercent: Float, memoryBytes: UInt64) {
    self.pid = pid
    self.name = name
    self.cpuPercent = cpuPercent
    self.memoryBytes = memoryBytes
  }
}

/// 启动卷容量、APFS 可清除空间、SMART 状态与温度指标快照。
public struct DiskMetricsSnapshot: Sendable, Equatable, Codable {
  public let volumePath: String
  public let volumeName: String
  public let totalBytes: UInt64
  public let usedBytes: UInt64
  public let availableBytes: UInt64
  public let purgeableBytes: UInt64
  public let smartStatus: SmartHealthStatus
  public let temperatureCelsius: Float?

  /// 初始化磁盘实时指标快照。
  public init(
    volumePath: String = "/",
    volumeName: String = "Macintosh HD",
    totalBytes: UInt64 = 0,
    usedBytes: UInt64 = 0,
    availableBytes: UInt64 = 0,
    purgeableBytes: UInt64 = 0,
    smartStatus: SmartHealthStatus = .unknown,
    temperatureCelsius: Float? = nil
  ) {
    self.volumePath = volumePath
    self.volumeName = volumeName
    self.totalBytes = totalBytes
    self.usedBytes = usedBytes
    self.availableBytes = availableBytes
    self.purgeableBytes = purgeableBytes
    self.smartStatus = smartStatus
    self.temperatureCelsius = temperatureCelsius
  }
}

/// 物理内存分布、交换空间占用、压力等级与 Top 内存进程快照。
public struct MemoryMetricsSnapshot: Sendable, Equatable, Codable {
  public let totalBytes: UInt64
  public let usedBytes: UInt64
  public let activeBytes: UInt64
  public let wiredBytes: UInt64
  public let compressedBytes: UInt64
  public let swapUsedBytes: UInt64
  public let pressure: MemoryPressureLevel
  public let topProcesses: [TopConsumerEntry]

  /// 初始化物理内存实时指标快照。
  public init(
    totalBytes: UInt64 = 0,
    usedBytes: UInt64 = 0,
    activeBytes: UInt64 = 0,
    wiredBytes: UInt64 = 0,
    compressedBytes: UInt64 = 0,
    swapUsedBytes: UInt64 = 0,
    pressure: MemoryPressureLevel = .unknown,
    topProcesses: [TopConsumerEntry] = []
  ) {
    self.totalBytes = totalBytes
    self.usedBytes = usedBytes
    self.activeBytes = activeBytes
    self.wiredBytes = wiredBytes
    self.compressedBytes = compressedBytes
    self.swapUsedBytes = swapUsedBytes
    self.pressure = pressure
    self.topProcesses = topProcesses
  }
}

/// 处理器总负载、各核负载、运行时长、芯片温度与 Top CPU 进程快照。
public struct CpuMetricsSnapshot: Sendable, Equatable, Codable {
  public let totalUsagePercent: Float
  public let perCoreUsagePercent: [Float]
  public let coreCount: UInt32
  public let uptimeSecs: UInt64
  public let temperatureCelsius: Float?
  public let topProcesses: [TopConsumerEntry]

  /// 初始化处理器实时指标快照。
  public init(
    totalUsagePercent: Float = 0,
    perCoreUsagePercent: [Float] = [],
    coreCount: UInt32 = 0,
    uptimeSecs: UInt64 = 0,
    temperatureCelsius: Float? = nil,
    topProcesses: [TopConsumerEntry] = []
  ) {
    self.totalUsagePercent = totalUsagePercent
    self.perCoreUsagePercent = perCoreUsagePercent
    self.coreCount = coreCount
    self.uptimeSecs = uptimeSecs
    self.temperatureCelsius = temperatureCelsius
    self.topProcesses = topProcesses
  }
}

/// 实时网络吞吐速率、内外网地址与 Wi-Fi 信号状态快照。
public struct NetworkMetricsSnapshot: Sendable, Equatable, Codable {
  public let interfaceName: String?
  public let uploadBytesPerSec: UInt64
  public let downloadBytesPerSec: UInt64
  public let localIP: String?
  public let publicIP: String?
  public let wifiSsid: String?
  public let wifiSsidHiddenNoLocationPermission: Bool
  public let wifiRssiDbm: Int32?
  public let linkUp: Bool

  /// 初始化网络与 Wi-Fi 实时指标快照。
  public init(
    interfaceName: String? = nil,
    uploadBytesPerSec: UInt64 = 0,
    downloadBytesPerSec: UInt64 = 0,
    localIP: String? = nil,
    publicIP: String? = nil,
    wifiSsid: String? = nil,
    wifiSsidHiddenNoLocationPermission: Bool = false,
    wifiRssiDbm: Int32? = nil,
    linkUp: Bool = false
  ) {
    self.interfaceName = interfaceName
    self.uploadBytesPerSec = uploadBytesPerSec
    self.downloadBytesPerSec = downloadBytesPerSec
    self.localIP = localIP
    self.publicIP = publicIP
    self.wifiSsid = wifiSsid
    self.wifiSsidHiddenNoLocationPermission = wifiSsidHiddenNoLocationPermission
    self.wifiRssiDbm = wifiRssiDbm
    self.linkUp = linkUp
  }
}

/// 按需调用 macOS networkQuality 测速返回的网络带宽与响应度结果。
public struct NetworkSpeedTestResult: Sendable, Equatable, Codable {
  public let downloadMbps: Double
  public let uploadMbps: Double
  public let responsivenessRpm: UInt32?
  public let interfaceName: String?
  public let durationMs: UInt64
  public let measuredAtEpochSecs: Int64

  /// 初始化按需网络测速结果。
  public init(
    downloadMbps: Double,
    uploadMbps: Double,
    responsivenessRpm: UInt32? = nil,
    interfaceName: String? = nil,
    durationMs: UInt64 = 0,
    measuredAtEpochSecs: Int64 = 0
  ) {
    self.downloadMbps = downloadMbps
    self.uploadMbps = uploadMbps
    self.responsivenessRpm = responsivenessRpm
    self.interfaceName = interfaceName
    self.durationMs = durationMs
    self.measuredAtEpochSecs = measuredAtEpochSecs
  }
}

/// 笔记本内置电池健康度、循环次数、充放电功率、温度与续航快照。
public struct BatteryMetricsSnapshot: Sendable, Equatable, Codable {
  public let isAvailable: Bool
  public let chargePercent: UInt8?
  public let isCharging: Bool
  public let isPluggedIn: Bool
  public let maxCapacityPercent: Float?
  public let cycleCount: UInt32?
  public let powerWatts: Float?
  public let temperatureCelsius: Float?
  public let timeRemainingMins: UInt32?
  public let condition: String?

  /// 初始化内置电池实时指标快照（台式机默认返回不可用状态）。
  public init(
    isAvailable: Bool = false,
    chargePercent: UInt8? = nil,
    isCharging: Bool = false,
    isPluggedIn: Bool = false,
    maxCapacityPercent: Float? = nil,
    cycleCount: UInt32? = nil,
    powerWatts: Float? = nil,
    temperatureCelsius: Float? = nil,
    timeRemainingMins: UInt32? = nil,
    condition: String? = nil
  ) {
    self.isAvailable = isAvailable
    self.chargePercent = chargePercent
    self.isCharging = isCharging
    self.isPluggedIn = isPluggedIn
    self.maxCapacityPercent = maxCapacityPercent
    self.cycleCount = cycleCount
    self.powerWatts = powerWatts
    self.temperatureCelsius = temperatureCelsius
    self.timeRemainingMins = timeRemainingMins
    self.condition = condition
  }
}

/// 已挂载外置存储卷或已连接蓝牙外设电量的统一指标条目。
public struct ExternalDeviceMetric: Identifiable, Sendable, Equatable, Codable {
  public static let externalDiskKind = "external_disk"  // 外置存储卷设备类别标识
  public static let bluetoothKind = "bluetooth"  // 蓝牙外设电量设备类别标识

  public let id: String
  public let name: String
  public let kind: String
  public let totalBytes: UInt64?
  public let availableBytes: UInt64?
  public let batteryPercent: UInt8?
  public let mountPath: String?
  public let isEjectable: Bool

  /// 初始化外置存储卷或蓝牙外设指标条目。
  public init(
    id: String,
    name: String,
    kind: String,
    totalBytes: UInt64? = nil,
    availableBytes: UInt64? = nil,
    batteryPercent: UInt8? = nil,
    mountPath: String? = nil,
    isEjectable: Bool = false
  ) {
    self.id = id
    self.name = name
    self.kind = kind
    self.totalBytes = totalBytes
    self.availableBytes = availableBytes
    self.batteryPercent = batteryPercent
    self.mountPath = mountPath
    self.isEjectable = isEjectable
  }
}

/// 聚合磁盘、内存、CPU、网络、电池、废纸篓与外置设备的全机实时指标总快照。
public struct SystemMetricsSnapshot: Sendable, Equatable, Codable {
  public let mode: MetricsSamplingMode
  public let sampledAtEpochSecs: Int64
  public let disk: DiskMetricsSnapshot
  public let memory: MemoryMetricsSnapshot
  public let cpu: CpuMetricsSnapshot
  public let network: NetworkMetricsSnapshot
  public let battery: BatteryMetricsSnapshot
  public let trashTotalBytes: UInt64
  public let externalDevices: [ExternalDeviceMetric]

  /// 初始化全机实时硬件与系统监控总快照。
  public init(
    mode: MetricsSamplingMode = .background,
    sampledAtEpochSecs: Int64 = 0,
    disk: DiskMetricsSnapshot = DiskMetricsSnapshot(),
    memory: MemoryMetricsSnapshot = MemoryMetricsSnapshot(),
    cpu: CpuMetricsSnapshot = CpuMetricsSnapshot(),
    network: NetworkMetricsSnapshot = NetworkMetricsSnapshot(),
    battery: BatteryMetricsSnapshot = BatteryMetricsSnapshot(),
    trashTotalBytes: UInt64 = 0,
    externalDevices: [ExternalDeviceMetric] = []
  ) {
    self.mode = mode
    self.sampledAtEpochSecs = sampledAtEpochSecs
    self.disk = disk
    self.memory = memory
    self.cpu = cpu
    self.network = network
    self.battery = battery
    self.trashTotalBytes = trashTotalBytes
    self.externalDevices = externalDevices
  }
}

/// 单次 CPU 总体与各逻辑核负载历史采样点。
public struct CpuLoadHistoryPoint: Sendable, Equatable, Codable {
  public let sampledAtEpochSecs: Int64
  public let totalUsagePercent: Float
  public let perCoreUsagePercent: [Float]

  /// 初始化 CPU 历史采样点。
  public init(
    sampledAtEpochSecs: Int64,
    totalUsagePercent: Float,
    perCoreUsagePercent: [Float]
  ) {
    self.sampledAtEpochSecs = sampledAtEpochSecs
    self.totalUsagePercent = totalUsagePercent
    self.perCoreUsagePercent = perCoreUsagePercent
  }
}

/// 有界定长 CPU 负载历史环形缓冲区（供菜单栏各核与总体走势图消费）。
public struct CpuLoadHistoryBuffer: Sendable, Equatable {
  public static let defaultCapacity = 60  // 默认保留的 CPU 历史采样点最大数量

  public let capacity: Int
  public private(set) var samples: [CpuLoadHistoryPoint]

  /// 按指定最大容量初始化 CPU 历史环形缓冲区。
  public init(capacity: Int = CpuLoadHistoryBuffer.defaultCapacity) {
    self.capacity = max(1, capacity)
    self.samples = []
  }

  /// 当前缓冲区内已保留的采样点数量。
  public var count: Int { samples.count }

  /// 追加一条新的 CPU 负载采样点并在超出容量上限时淘汰最早记录。
  public mutating func append(_ point: CpuLoadHistoryPoint) {
    if samples.count >= capacity {
      samples.removeFirst(samples.count - capacity + 1)
    }
    samples.append(point)
  }

  /// 清空全部已记录的 CPU 历史采样点。
  public mutating func clear() {
    samples.removeAll(keepingCapacity: true)
  }
}

/// 单次网络上下行实时吞吐速率历史采样点。
public struct NetworkRateHistoryPoint: Sendable, Equatable, Codable {
  public let sampledAtEpochSecs: Int64
  public let uploadBytesPerSec: UInt64
  public let downloadBytesPerSec: UInt64

  /// 初始化网络吞吐历史采样点。
  public init(
    sampledAtEpochSecs: Int64,
    uploadBytesPerSec: UInt64,
    downloadBytesPerSec: UInt64
  ) {
    self.sampledAtEpochSecs = sampledAtEpochSecs
    self.uploadBytesPerSec = uploadBytesPerSec
    self.downloadBytesPerSec = downloadBytesPerSec
  }
}

/// 有界定长网络速率历史环形缓冲区。
public struct NetworkRateHistoryBuffer: Sendable, Equatable {
  public static let defaultCapacity = 60  // 默认保留的网络吞吐历史采样点最大数量

  public let capacity: Int
  public private(set) var samples: [NetworkRateHistoryPoint]

  /// 按指定最大容量初始化网络吞吐历史环形缓冲区。
  public init(capacity: Int = NetworkRateHistoryBuffer.defaultCapacity) {
    self.capacity = max(1, capacity)
    self.samples = []
  }

  /// 当前缓冲区内已保留的采样点数量。
  public var count: Int { samples.count }

  /// 追加一条新的网络速率采样点并在超出容量上限时淘汰最早记录。
  public mutating func append(_ point: NetworkRateHistoryPoint) {
    if samples.count >= capacity {
      samples.removeFirst(samples.count - capacity + 1)
    }
    samples.append(point)
  }

  /// 清空全部已记录的网络速率历史采样点。
  public mutating func clear() {
    samples.removeAll(keepingCapacity: true)
  }
}
