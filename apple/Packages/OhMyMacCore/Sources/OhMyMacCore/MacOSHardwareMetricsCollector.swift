// 原生 macOS CoreWLAN、IOKit 蓝牙外设电量与 DiskArbitration 外置卷增量采集器（零隐私弹窗、零句柄泄漏）。

import CoreWLAN
import DiskArbitration
import Foundation
import IOKit

/// 封装由 CoreWLAN 采集的 Wi-Fi 信号强度、SSID 与无定位权限隐藏标记。
public struct WifiTelemetryOverlay: Sendable, Equatable {
  public let interfaceName: String?
  public let ssid: String?
  public let ssidHiddenNoLocationPermission: Bool
  public let rssiDbm: Int32?
  public let linkUp: Bool

  /// 初始化 Wi-Fi 增量遥测覆盖结果。
  public init(
    interfaceName: String? = nil,
    ssid: String? = nil,
    ssidHiddenNoLocationPermission: Bool = false,
    rssiDbm: Int32? = nil,
    linkUp: Bool = false
  ) {
    self.interfaceName = interfaceName
    self.ssid = ssid
    self.ssidHiddenNoLocationPermission = ssidHiddenNoLocationPermission
    self.rssiDbm = rssiDbm
    self.linkUp = linkUp
  }
}

/// 封装单次 Swift 原生框架采集的 Wi-Fi、外置磁盘与蓝牙外设电量增量覆盖数据。
public struct MacOSHardwareOverlay: Sendable, Equatable {
  public let wifi: WifiTelemetryOverlay?
  public let externalDisks: [ExternalDeviceMetric]
  public let bluetoothDevices: [ExternalDeviceMetric]
  public let hasAuthoritativeDiskList: Bool

  /// 初始化原生 macOS 硬件增量覆盖快照。
  public init(
    wifi: WifiTelemetryOverlay? = nil,
    externalDisks: [ExternalDeviceMetric] = [],
    bluetoothDevices: [ExternalDeviceMetric] = [],
    hasAuthoritativeDiskList: Bool = false
  ) {
    self.wifi = wifi
    self.externalDisks = externalDisks
    self.bluetoothDevices = bluetoothDevices
    self.hasAuthoritativeDiskList = hasAuthoritativeDiskList
  }
}

/// 抽象 Swift 侧原生硬件遥测增量采集协议以便单元测试注入确定性固件与权限场景。
public protocol HardwareMetricsOverlayCollecting: Sendable {
  /// 按采样模式采集 CoreWLAN、外置磁盘与蓝牙外设电量覆盖数据。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay
}

/// 封装单个已挂载卷的 URLResourceValues 摘要以支持原生硬件采集器单元测试。
struct MountedVolumeResourceSnapshot: Sendable {
  let volumeName: String?
  let isInternal: Bool?
  let isEjectable: Bool?
  let isRemovable: Bool?
  let isLocal: Bool?
  let isReadOnly: Bool?
  let totalCapacity: Int?
  let availableCapacity: Int?

  /// 初始化已挂载卷资源属性快照。
  init(
    volumeName: String? = nil,
    isInternal: Bool? = nil,
    isEjectable: Bool? = nil,
    isRemovable: Bool? = nil,
    isLocal: Bool? = nil,
    isReadOnly: Bool? = nil,
    totalCapacity: Int? = nil,
    availableCapacity: Int? = nil
  ) {
    self.volumeName = volumeName
    self.isInternal = isInternal
    self.isEjectable = isEjectable
    self.isRemovable = isRemovable
    self.isLocal = isLocal
    self.isReadOnly = isReadOnly
    self.totalCapacity = totalCapacity
    self.availableCapacity = availableCapacity
  }
}

/// 封装 DiskArbitration 返回的单卷描述属性以支持确定性过滤测试。
struct DiskArbitrationSnapshot: Sendable {
  let volumeName: String?
  let isEjectable: Bool?
  let isInternal: Bool?
  let isDiskImage: Bool

  /// 初始化 DiskArbitration 单卷描述快照。
  init(
    volumeName: String? = nil,
    isEjectable: Bool? = nil,
    isInternal: Bool? = nil,
    isDiskImage: Bool = false
  ) {
    self.volumeName = volumeName
    self.isEjectable = isEjectable
    self.isInternal = isInternal
    self.isDiskImage = isDiskImage
  }
}

/// 基于 CoreWLAN、IOKit HID 与 DiskArbitration 的原生 macOS 硬件指标增量采集器。
public struct MacOSHardwareMetricsCollector: HardwareMetricsOverlayCollecting, Sendable {
  private static let bluetoothServiceClasses = [  // IORegistry 中承载蓝牙 HID 外设电量属性的服务类名集合
    "AppleDeviceManagementHIDEventService",
    "IOBluetoothHIDDriver",
  ]
  private static let diskImageMarker = "disk image"  // 用于识别并过滤虚拟只读磁盘镜像的协议/型号关键字

  private let wifiReader: (@Sendable () -> WifiTelemetryOverlay?)?
  private let mountedVolumesProvider: (@Sendable () -> [URL]?)?
  private let resourceReader: (@Sendable (URL) -> MountedVolumeResourceSnapshot?)?
  private let diskArbitrationReader: (@Sendable (URL) -> DiskArbitrationSnapshot)?
  private let bluetoothReader: (@Sendable () -> [ExternalDeviceMetric])?

  /// 初始化原生 macOS 硬件增量采集器。
  public init() {
    self.wifiReader = nil
    self.mountedVolumesProvider = nil
    self.resourceReader = nil
    self.diskArbitrationReader = nil
    self.bluetoothReader = nil
  }

  /// 供内部测试注入确定性 Wi-Fi、外置卷、DiskArbitration 与蓝牙采集闭包的构造器。
  init(
    wifiReader: (@Sendable () -> WifiTelemetryOverlay?)? = nil,
    mountedVolumesProvider: (@Sendable () -> [URL]?)? = nil,
    resourceReader: (@Sendable (URL) -> MountedVolumeResourceSnapshot?)? = nil,
    diskArbitrationReader: (@Sendable (URL) -> DiskArbitrationSnapshot)? = nil,
    bluetoothReader: (@Sendable () -> [ExternalDeviceMetric])? = nil
  ) {
    self.wifiReader = wifiReader
    self.mountedVolumesProvider = mountedVolumesProvider
    self.resourceReader = resourceReader
    self.diskArbitrationReader = diskArbitrationReader
    self.bluetoothReader = bluetoothReader
  }

  /// 按采样模式采集当前 Wi-Fi 信号与 SSID 状态、可推出外置存储卷及蓝牙外设电量。
  public func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay {
    let wifi = wifiReader?() ?? collectWifiOverlay()
    guard mode == .activePopover else {
      return MacOSHardwareOverlay(
        wifi: wifi,
        externalDisks: [],
        bluetoothDevices: [],
        hasAuthoritativeDiskList: false
      )
    }
    let externalDisks = collectExternalDisks()
    let bluetoothDevices = bluetoothReader?() ?? collectBluetoothBatteryDevices()
    return MacOSHardwareOverlay(
      wifi: wifi,
      externalDisks: externalDisks,
      bluetoothDevices: bluetoothDevices,
      hasAuthoritativeDiskList: true
    )
  }

  /// 将 Rust 核心采样快照与 Swift 原生框架增量覆盖数据合并为统一全机指标快照。
  public static func merge(
    snapshot: SystemMetricsSnapshot,
    overlay: MacOSHardwareOverlay
  ) -> SystemMetricsSnapshot {
    let mergedNetwork = mergeNetwork(snapshot.network, wifi: overlay.wifi)
    let mergedDevices = mergeExternalDevices(
      base: snapshot.externalDevices,
      disks: overlay.externalDisks,
      bluetooth: overlay.bluetoothDevices,
      authoritativeDisks: overlay.hasAuthoritativeDiskList
    )
    return SystemMetricsSnapshot(
      mode: snapshot.mode,
      sampledAtEpochSecs: snapshot.sampledAtEpochSecs,
      disk: snapshot.disk,
      memory: snapshot.memory,
      cpu: snapshot.cpu,
      network: mergedNetwork,
      battery: snapshot.battery,
      trashTotalBytes: snapshot.trashTotalBytes,
      externalDevices: mergedDevices
    )
  }

  /// 依据接口电源态、RSSI、速率、信道与 SSID 精确识别 macOS 未授定位权限时的隐藏 SSID 场景。
  public static func resolveWifiTelemetry(
    interfaceName: String?,
    powerOn: Bool,
    rssiValue: Int,
    transmitRate: Double,
    hasChannel: Bool,
    ssid: String?
  ) -> WifiTelemetryOverlay {
    let trimmedSsid = ssid?.trimmingCharacters(in: .whitespacesAndNewlines)
    let nonEmptySsid = (trimmedSsid?.isEmpty == false) ? trimmedSsid : nil
    let associated =
      powerOn && (rssiValue != 0 || transmitRate > 0 || hasChannel || nonEmptySsid != nil)
    guard associated else {
      return WifiTelemetryOverlay(
        interfaceName: interfaceName,
        ssid: nil,
        ssidHiddenNoLocationPermission: false,
        rssiDbm: nil,
        linkUp: false
      )
    }
    let rssiDbm: Int32? = rssiValue != 0 ? Int32(clamping: rssiValue) : nil
    let hiddenByLocation = nonEmptySsid == nil
    return WifiTelemetryOverlay(
      interfaceName: interfaceName,
      ssid: nonEmptySsid,
      ssidHiddenNoLocationPermission: hiddenByLocation,
      rssiDbm: rssiDbm,
      linkUp: true
    )
  }

  /// 从单个 IORegistry HID 属性字典解析无线蓝牙外设电量条目并过滤内置键盘与非法电量。
  public static func parseBluetoothHidDevice(
    properties: [String: Any]
  ) -> ExternalDeviceMetric? {
    if let builtIn = properties["Built-In"] as? Bool, builtIn {
      return nil
    }
    guard let rawBattery = extractIntValue(properties["BatteryPercent"]),
      (0...100).contains(rawBattery)
    else {
      return nil
    }
    if let transport = properties["Transport"] as? String {
      let lower = transport.lowercased()
      if lower == "fifo" || lower == "spi" || lower == "i2c" {
        return nil
      }
    }
    let rawName = (properties["Product"] as? String)?
      .trimmingCharacters(in: .whitespacesAndNewlines)
    let name = (rawName?.isEmpty == false) ? (rawName ?? "Bluetooth Device") : "Bluetooth Device"
    let stableKey = extractStableBluetoothIdentifier(properties: properties, fallbackName: name)
    return ExternalDeviceMetric(
      id: "bt:\(stableKey)",
      name: name,
      kind: ExternalDeviceMetric.bluetoothKind,
      totalBytes: nil,
      availableBytes: nil,
      batteryPercent: UInt8(rawBattery),
      mountPath: nil,
      isEjectable: false
    )
  }

  /// 通过 CoreWLAN 读取默认无线网卡的实时 RSSI 与 SSID 信息。
  private func collectWifiOverlay() -> WifiTelemetryOverlay? {
    guard let iface = CWWiFiClient.shared().interface() else {
      return nil
    }
    return Self.resolveWifiTelemetry(
      interfaceName: iface.interfaceName,
      powerOn: iface.powerOn(),
      rssiValue: iface.rssiValue(),
      transmitRate: iface.transmitRate(),
      hasChannel: iface.wlanChannel() != nil,
      ssid: iface.ssid()
    )
  }

  /// 通过 FileManager 与 DiskArbitration 采集可推出外置存储卷展示名称与容量并过滤虚拟镜像。
  private func collectExternalDisks() -> [ExternalDeviceMetric] {
    let keys: [URLResourceKey] = [
      .volumeNameKey,
      .volumeIsInternalKey,
      .volumeIsEjectableKey,
      .volumeIsRemovableKey,
      .volumeIsLocalKey,
      .volumeIsReadOnlyKey,
      .volumeTotalCapacityKey,
      .volumeAvailableCapacityKey,
    ]
    let urls: [URL]?
    if let provider = mountedVolumesProvider {
      urls = provider()
    } else {
      urls = FileManager.default.mountedVolumeURLs(
        includingResourceValuesForKeys: keys,
        options: [.skipHiddenVolumes]
      )
    }
    guard let urls else { return [] }
    let session = diskArbitrationReader == nil ? DASessionCreate(kCFAllocatorDefault) : nil
    var results: [ExternalDeviceMetric] = []
    for url in urls where url.path != "/" {
      if let metric = inspectMountedExternalVolume(url: url, keys: Set(keys), session: session) {
        results.append(metric)
      }
    }
    return results
  }

  /// 检查单个已挂载卷的 DiskArbitration 描述以确认其为非镜像外置存储设备。
  private func inspectMountedExternalVolume(
    url: URL,
    keys: Set<URLResourceKey>,
    session: DASession?
  ) -> ExternalDeviceMetric? {
    let values: MountedVolumeResourceSnapshot?
    if let reader = resourceReader {
      values = reader(url)
    } else if let rawValues = try? url.resourceValues(forKeys: keys) {
      values = MountedVolumeResourceSnapshot(
        volumeName: rawValues.volumeName,
        isInternal: rawValues.volumeIsInternal,
        isEjectable: rawValues.volumeIsEjectable,
        isRemovable: rawValues.volumeIsRemovable,
        isLocal: rawValues.volumeIsLocal,
        isReadOnly: rawValues.volumeIsReadOnly,
        totalCapacity: rawValues.volumeTotalCapacity,
        availableCapacity: rawValues.volumeAvailableCapacity
      )
    } else {
      values = nil
    }
    guard let values else { return nil }
    if values.isInternal == true {
      return nil
    }
    let daInfo =
      diskArbitrationReader?(url) ?? readDiskArbitrationInfo(url: url, session: session)
    if daInfo.isDiskImage || daInfo.isInternal == true {
      return nil
    }
    let isEjectable =
      daInfo.isEjectable ?? values.isEjectable ?? values.isRemovable ?? false
    if values.isReadOnly == true && !isEjectable {
      return nil
    }
    guard values.isLocal != false else {
      return nil
    }
    let name = daInfo.volumeName ?? values.volumeName ?? url.lastPathComponent
    let totalBytes = values.totalCapacity.flatMap { $0 > 0 ? UInt64($0) : nil }
    let availableBytes = values.availableCapacity.flatMap { $0 >= 0 ? UInt64($0) : nil }
    return ExternalDeviceMetric(
      id: "disk:\(url.path)",
      name: name,
      kind: ExternalDeviceMetric.externalDiskKind,
      totalBytes: totalBytes,
      availableBytes: availableBytes,
      batteryPercent: nil,
      mountPath: url.path,
      isEjectable: isEjectable
    )
  }

  /// 查询单个卷挂载路径的 DiskArbitration 描述字典并提取推出属性与磁盘镜像判定。
  private func readDiskArbitrationInfo(
    url: URL,
    session: DASession?
  ) -> DiskArbitrationSnapshot {
    guard let session,
      let disk = DADiskCreateFromVolumePath(kCFAllocatorDefault, session, url as CFURL),
      let desc = DADiskCopyDescription(disk) as? [String: Any]
    else {
      return DiskArbitrationSnapshot()
    }
    let protocolName = (desc[kDADiskDescriptionDeviceProtocolKey as String] as? String)?
      .lowercased()
    let modelName = (desc[kDADiskDescriptionDeviceModelKey as String] as? String)?.lowercased()
    let isDiskImage =
      (protocolName?.contains(Self.diskImageMarker) == true)
      || (modelName?.contains(Self.diskImageMarker) == true)
    let volumeName = desc[kDADiskDescriptionVolumeNameKey as String] as? String
    let ejectable =
      (desc[kDADiskDescriptionMediaEjectableKey as String] as? Bool)
      ?? (desc[kDADiskDescriptionMediaRemovableKey as String] as? Bool)
    let isInternal = desc[kDADiskDescriptionDeviceInternalKey as String] as? Bool
    return DiskArbitrationSnapshot(
      volumeName: volumeName,
      isEjectable: ejectable,
      isInternal: isInternal,
      isDiskImage: isDiskImage
    )
  }

  /// 遍历 IORegistry 中蓝牙外设 HID 节点采集电量并在每项结束后严格释放 IOKit 句柄。
  private func collectBluetoothBatteryDevices() -> [ExternalDeviceMetric] {
    var seenIDs = Set<String>()
    var devices: [ExternalDeviceMetric] = []
    for serviceClass in Self.bluetoothServiceClasses {
      for metric in scanSingleBluetoothServiceClass(serviceClass) {
        if seenIDs.insert(metric.id).inserted {
          devices.append(metric)
        }
      }
    }
    return devices
  }

  /// 扫描单个 IOKit 服务类名下全部注册节点并确保迭代器和服务对象均释放。
  private func scanSingleBluetoothServiceClass(_ serviceClass: String) -> [ExternalDeviceMetric] {
    guard let matching = IOServiceMatching(serviceClass) else {
      return []
    }
    var iterator: io_iterator_t = 0
    let status = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator)
    guard status == KERN_SUCCESS, iterator != 0 else {
      return []
    }
    defer { IOObjectRelease(iterator) }

    var found: [ExternalDeviceMetric] = []
    while true {
      let service = IOIteratorNext(iterator)
      if service == 0 {
        break
      }
      defer { IOObjectRelease(service) }
      var propsRef: Unmanaged<CFMutableDictionary>?
      let propStatus = IORegistryEntryCreateCFProperties(
        service,
        &propsRef,
        kCFAllocatorDefault,
        0
      )
      guard propStatus == KERN_SUCCESS,
        let props = propsRef?.takeRetainedValue() as? [String: Any]
      else {
        continue
      }
      if let metric = Self.parseBluetoothHidDevice(properties: props) {
        found.append(metric)
      }
    }
    return found
  }

  /// 合并 Rust 网络快照与 CoreWLAN 覆盖字段。
  private static func mergeNetwork(
    _ base: NetworkMetricsSnapshot,
    wifi: WifiTelemetryOverlay?
  ) -> NetworkMetricsSnapshot {
    guard let wifi else { return base }
    let interfaceName = base.interfaceName ?? wifi.interfaceName
    return NetworkMetricsSnapshot(
      interfaceName: interfaceName,
      uploadBytesPerSec: base.uploadBytesPerSec,
      downloadBytesPerSec: base.downloadBytesPerSec,
      localIP: base.localIP,
      publicIP: base.publicIP,
      wifiSsid: wifi.ssid ?? base.wifiSsid,
      wifiSsidHiddenNoLocationPermission:
        wifi.ssidHiddenNoLocationPermission || base.wifiSsidHiddenNoLocationPermission,
      wifiRssiDbm: wifi.rssiDbm ?? base.wifiRssiDbm,
      linkUp: base.linkUp || wifi.linkUp
    )
  }

  /// 按挂载路径与设备唯一标识合并外置磁盘与蓝牙外设，并在权威 DiskArbitration 生效时剔除被过滤卷。
  private static func mergeExternalDevices(
    base: [ExternalDeviceMetric],
    disks: [ExternalDeviceMetric],
    bluetooth: [ExternalDeviceMetric],
    authoritativeDisks: Bool
  ) -> [ExternalDeviceMetric] {
    var baseDisksByPath: [String: ExternalDeviceMetric] = [:]
    var nonDiskDevices: [ExternalDeviceMetric] = []
    for item in base {
      if item.kind == ExternalDeviceMetric.externalDiskKind, let path = item.mountPath {
        baseDisksByPath[path] = item
      } else {
        nonDiskDevices.append(item)
      }
    }

    var resolvedDisksByPath: [String: ExternalDeviceMetric] =
      authoritativeDisks ? [:] : baseDisksByPath
    for disk in disks {
      guard let path = disk.mountPath else { continue }
      let existing = baseDisksByPath[path]
      resolvedDisksByPath[path] = ExternalDeviceMetric(
        id: existing?.id ?? disk.id,
        name: disk.name.isEmpty ? (existing?.name ?? disk.name) : disk.name,
        kind: ExternalDeviceMetric.externalDiskKind,
        totalBytes: disk.totalBytes ?? existing?.totalBytes,
        availableBytes: disk.availableBytes ?? existing?.availableBytes,
        batteryPercent: nil,
        mountPath: path,
        isEjectable: disk.isEjectable
      )
    }

    var merged = resolvedDisksByPath.values.sorted {
      $0.name.localizedStandardCompare($1.name) == .orderedAscending
    }
    var seenIDs = Set(merged.map(\.id))
    for item in nonDiskDevices + bluetooth where seenIDs.insert(item.id).inserted {
      merged.append(item)
    }
    return merged
  }

  /// 从任意 Foundation 数值对象安全提取整数值。
  private static func extractIntValue(_ raw: Any?) -> Int? {
    if let number = raw as? NSNumber {
      return number.intValue
    }
    return raw as? Int
  }

  /// 为蓝牙外设提取稳定去重标识（优先序列号或蓝牙地址，缺省回退至设备名称）。
  private static func extractStableBluetoothIdentifier(
    properties: [String: Any],
    fallbackName: String
  ) -> String {
    for key in ["SerialNumber", "DeviceAddress", "BD_ADDR"] {
      if let raw = properties[key] as? String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
          return trimmed.lowercased()
        }
      }
    }
    return fallbackName.lowercased()
  }
}
