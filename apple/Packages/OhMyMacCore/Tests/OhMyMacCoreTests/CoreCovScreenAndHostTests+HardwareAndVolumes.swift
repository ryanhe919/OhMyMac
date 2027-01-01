// 覆盖 MacOSHardwareMetricsCollector 与 ExternalVolumeUtilityService 的硬件过滤、合并与边界异常测试。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 模拟弹出或卷属性查询失败的测试错误。
private struct FakeVolumeError: LocalizedError {
  let message: String
  var errorDescription: String? { message }
}

/// 可配置属性查询抛错的外置卷控制器测试桩。
private struct ThrowingInspectVolumeController: ExternalVolumeControlling {
  /// 始终抛出卷探测错误以验证失败关闭语义。
  func inspectVolume(at url: URL) throws -> VolumeInspectionInfo {
    throw FakeVolumeError(message: "inspect failed for \(url.path)")
  }

  /// 模拟弹出调用空实现。
  func unmountAndEject(at url: URL) async throws {}
}

/// 可按回调自定义单次清理行为的外置卷路径校验测试引擎。
private final class RejectingPathEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let base = MockOhMyMacEngine(simulatedDelayMs: 0)
  private let validator: @Sendable (String) throws -> Bool

  /// 使用自定义路径校验闭包初始化测试引擎。
  init(validator: @escaping @Sendable (String) throws -> Bool) {
    self.validator = validator
  }

  /// 返回基础健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回空缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { [] }
  /// 返回空扫描软件清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }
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
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 转发取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 执行自定义路径安全校验逻辑。
  func validateRemovablePath(_ path: String) throws -> Bool { try validator(path) }
}

/// 覆盖原生硬件指标采集器与外置卷安全清理/弹出服务的正负例与边界测试套件。
@Suite("CoreCov: Hardware Metrics Collector & External Volume Service")
struct CoreCovHardwareAndVolumesTests {
  /// 构造覆盖全部过滤条件（内置、镜像、只读、网络、无资源与合法外置卷）的模拟卷属性字典。
  private static func mockVolumeResources() -> [URL: MountedVolumeResourceSnapshot] {
    [
      URL(fileURLWithPath: "/Volumes/InternalExtra"): MountedVolumeResourceSnapshot(
        isInternal: true, isLocal: true),
      URL(fileURLWithPath: "/Volumes/InstallerDMG"): MountedVolumeResourceSnapshot(
        isInternal: false, isEjectable: true, isLocal: true),
      URL(fileURLWithPath: "/Volumes/DAInternal"): MountedVolumeResourceSnapshot(
        isInternal: false, isLocal: true),
      URL(fileURLWithPath: "/Volumes/ReadOnlyFixed"): MountedVolumeResourceSnapshot(
        isInternal: false, isEjectable: false, isRemovable: false, isLocal: true, isReadOnly: true),
      URL(fileURLWithPath: "/Volumes/NasShare"): MountedVolumeResourceSnapshot(
        isInternal: false, isEjectable: true, isLocal: false, isReadOnly: false),
      URL(fileURLWithPath: "/Volumes/StudioSSD"): MountedVolumeResourceSnapshot(
        volumeName: "Studio", isInternal: false, isEjectable: false, isRemovable: false,
        isLocal: true, isReadOnly: false, totalCapacity: 1_000_000, availableCapacity: 400_000),
      URL(fileURLWithPath: "/Volumes/USB_Backup"): MountedVolumeResourceSnapshot(
        volumeName: nil, isInternal: false, isEjectable: nil, isRemovable: true,
        isLocal: true, isReadOnly: true, totalCapacity: 0, availableCapacity: 0),
    ]
  }

  /// 验证原生硬件采集器对内部卷、磁盘镜像、只读非推出卷、网络卷与正常外置盘的完整过滤分支。
  @Test("MacOSHardwareMetricsCollector filters internal, DMG, non-local, and merges overlays")
  func hardwareCollectorFiltersVolumesAndBluetoothDevices() throws {
    let realCollector = MacOSHardwareMetricsCollector()
    _ = realCollector.collect(mode: .background)
    _ = realCollector.collect(mode: .activePopover)

    let resources = Self.mockVolumeResources()
    let allVolumes =
      [
        URL(fileURLWithPath: "/"),
        URL(fileURLWithPath: "/Volumes/NoResource"),
      ] + Array(resources.keys)

    let fakeCollector = MacOSHardwareMetricsCollector(
      wifiReader: {
        WifiTelemetryOverlay(
          interfaceName: "en0", ssid: "LabWiFi", ssidHiddenNoLocationPermission: false,
          rssiDbm: -45, linkUp: true
        )
      },
      mountedVolumesProvider: { allVolumes },
      resourceReader: { resources[$0] },
      diskArbitrationReader: { url in
        switch url.lastPathComponent {
        case "InstallerDMG": return DiskArbitrationSnapshot(isDiskImage: true)
        case "DAInternal": return DiskArbitrationSnapshot(isInternal: true)
        case "StudioSSD":
          return DiskArbitrationSnapshot(volumeName: "Studio NVMe", isEjectable: false)
        default: return DiskArbitrationSnapshot()
        }
      },
      bluetoothReader: {
        [
          ExternalDeviceMetric(
            id: "bt:kbd-1", name: "Magic Keyboard", kind: ExternalDeviceMetric.bluetoothKind,
            batteryPercent: 80
          )
        ]
      }
    )

    let bg = fakeCollector.collect(mode: .background)
    #expect(bg.externalDisks.isEmpty && !bg.hasAuthoritativeDiskList && bg.wifi?.ssid == "LabWiFi")

    let active = fakeCollector.collect(mode: .activePopover)
    #expect(active.hasAuthoritativeDiskList && active.externalDisks.count == 2)
    #expect(
      active.externalDisks.contains { $0.name == "Studio NVMe" && $0.totalBytes == 1_000_000 })
    #expect(active.externalDisks.contains { $0.name == "USB_Backup" && $0.isEjectable })

    let nilVolumesCollector = MacOSHardwareMetricsCollector(
      wifiReader: { nil }, mountedVolumesProvider: { nil }, bluetoothReader: { [] }
    )
    #expect(nilVolumesCollector.collect(mode: .activePopover).externalDisks.isEmpty)

    let realResourceCollector = MacOSHardwareMetricsCollector(
      wifiReader: { nil },
      mountedVolumesProvider: {
        [
          URL(fileURLWithPath: "/System/Volumes/Data"),
          URL(fileURLWithPath: "/tmp/nonexistent-vol-\(UUID().uuidString)"),
        ]
      },
      bluetoothReader: { [] }
    )
    _ = realResourceCollector.collect(mode: .activePopover)

    let realDACollector = MacOSHardwareMetricsCollector(
      wifiReader: { nil },
      mountedVolumesProvider: {
        [
          URL(fileURLWithPath: "/System/Volumes/Data"),
          URL(fileURLWithPath: "/tmp/nonexistent-da-\(UUID().uuidString)"),
        ]
      },
      resourceReader: { _ in
        MountedVolumeResourceSnapshot(
          volumeName: "Data", isInternal: false, isEjectable: false, isRemovable: false,
          isLocal: true, isReadOnly: false, totalCapacity: 100, availableCapacity: 50
        )
      },
      bluetoothReader: { [] }
    )
    _ = realDACollector.collect(mode: .activePopover)
  }

  /// 验证蓝牙外设 HID 电量解析过滤规则与非权威增量覆盖合并逻辑。
  @Test(
    "MacOSHardwareMetricsCollector parses Bluetooth HID fallbacks and merges non-authoritative overlays"
  )
  func hardwareCollectorBluetoothAndMergeFallbacks() throws {
    #expect(
      MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
        "BatteryPercent": 50, "Transport": "SPI",
      ]) == nil
    )
    #expect(
      MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
        "BatteryPercent": -1, "Transport": "Bluetooth",
      ]) == nil
    )
    let fallbackBt = try #require(
      MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
        "BatteryPercent": NSNumber(value: 42), "Product": "   ", "DeviceAddress": "11-22-33",
      ])
    )
    #expect(fallbackBt.name == "Bluetooth Device" && fallbackBt.id == "bt:11-22-33")
    let nameKeyBt = try #require(
      MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
        "BatteryPercent": 88, "Product": "Trackpad Pro",
      ])
    )
    #expect(nameKeyBt.id == "bt:trackpad pro")

    let baseSnap = SystemMetricsSnapshot(
      network: NetworkMetricsSnapshot(interfaceName: nil),
      externalDevices: [
        ExternalDeviceMetric(
          id: "disk:/Volumes/Base", name: "BaseDisk", kind: ExternalDeviceMetric.externalDiskKind,
          totalBytes: 500, availableBytes: 250, mountPath: "/Volumes/Base", isEjectable: true
        ),
        ExternalDeviceMetric(
          id: "bt:kbd-1", name: "Dup", kind: ExternalDeviceMetric.bluetoothKind, batteryPercent: 50
        ),
      ]
    )
    let nonAuthOverlay = MacOSHardwareOverlay(
      wifi: nil,
      externalDisks: [
        ExternalDeviceMetric(
          id: "disk:no-mount", name: "Ghost", kind: ExternalDeviceMetric.externalDiskKind,
          mountPath: nil
        ),
        ExternalDeviceMetric(
          id: "disk:/Volumes/Base", name: "", kind: ExternalDeviceMetric.externalDiskKind,
          mountPath: "/Volumes/Base", isEjectable: false
        ),
        ExternalDeviceMetric(
          id: "disk:/Volumes/Alpha", name: "AlphaDisk", kind: ExternalDeviceMetric.externalDiskKind,
          mountPath: "/Volumes/Alpha", isEjectable: true
        ),
      ],
      bluetoothDevices: [
        ExternalDeviceMetric(
          id: "bt:kbd-1", name: "Magic Keyboard", kind: ExternalDeviceMetric.bluetoothKind,
          batteryPercent: 80
        )
      ],
      hasAuthoritativeDiskList: false
    )
    let merged = MacOSHardwareMetricsCollector.merge(snapshot: baseSnap, overlay: nonAuthOverlay)
    #expect(merged.externalDevices.count == 3)
    #expect(merged.externalDevices.first?.name == "AlphaDisk")
  }

  /// 验证原生外置卷控制器元数据读取、弹出钩子、错误文案、Unicode 卷名及 TOCTOU/深度上限边界。
  @Test("ExternalVolumeUtilityService covers controller, errors, Unicode names, TOCTOU, and bounds")
  func externalVolumeControllerErrorsToctouAndBounds() async throws {
    let candidate = ExternalVolumeCleanupCandidate(
      path: "/Volumes/USB/.DS_Store", fileName: ".DS_Store", sizeBytes: 128
    )
    #expect(candidate.id == candidate.path)
    #expect(!ExternalVolumeUtilityService.isTargetHiddenServiceFileName("._"))
    #expect(ExternalVolumeUtilityService.isTargetHiddenServiceFileName("._a"))

    let allErrors: [ExternalVolumeUtilityError] = [
      .unsafeVolumePath("/etc"),
      .volumeNotExternalOrWritable("/Volumes/RO"),
      .symlinkRejected("/Volumes/Link"),
      .ejectFailed(volumePath: "/Volumes/USB", reason: "busy"),
    ]
    for err in allErrors {
      #expect(err.errorDescription?.isEmpty == false)
    }

    let ejected = Mutex<[URL]>([])
    let controller = MacOSExternalVolumeController(ejectAction: { url in
      ejected.withLock { $0.append(url) }
    })
    let rootInfo = try controller.inspectVolume(at: URL(fileURLWithPath: "/"))
    #expect(rootInfo.isInternal && !rootInfo.isDiskImage)
    try await controller.unmountAndEject(at: URL(fileURLWithPath: "/Volumes/MockUSB"))
    #expect(ejected.withLock { $0.count } == 1)

    let tmpRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ext-edge-\(UUID().uuidString)", isDirectory: true)
    let volumesDir = tmpRoot.appendingPathComponent("Volumes", isDirectory: true)
    let unicodeVol = volumesDir.appendingPathComponent("Backup SSD (中文) 2027", isDirectory: true)
    let deepDir = unicodeVol.appendingPathComponent("L1/L2/L3", isDirectory: true)
    let regularFileAsVol = volumesDir.appendingPathComponent("NotADir")
    try FileManager.default.createDirectory(at: deepDir, withIntermediateDirectories: true)
    try Data("x".utf8).write(to: regularFileAsVol)
    defer { try? FileManager.default.removeItem(at: tmpRoot) }

    let dsRoot = unicodeVol.appendingPathComponent(".DS_Store")
    let dsL1 = unicodeVol.appendingPathComponent("L1/.DS_Store")
    let dsL3 = deepDir.appendingPathComponent(".DS_Store")
    let appleDoubleVanish = unicodeVol.appendingPathComponent("._vanish")
    let appleDoubleFail = unicodeVol.appendingPathComponent("._fail")
    let appleDoubleSwap = unicodeVol.appendingPathComponent("._swap")
    for url in [dsRoot, dsL1, dsL3, appleDoubleVanish, appleDoubleFail, appleDoubleSwap] {
      try Data("hidden".utf8).write(to: url)
    }

    let throwingService = ExternalVolumeUtilityService(
      engine: MockOhMyMacEngine(simulatedDelayMs: 0),
      volumeController: ThrowingInspectVolumeController(),
      allowedVolumesRoot: volumesDir.path + "/"
    )
    await #expect(throws: ExternalVolumeUtilityError.unsafeVolumePath("/Volumes/bad\0name")) {
      _ = try await throwingService.previewHiddenServiceFiles(at: "/Volumes/bad\0name")
    }
    await #expect(throws: ExternalVolumeUtilityError.unsafeVolumePath(regularFileAsVol.path)) {
      _ = try await throwingService.previewHiddenServiceFiles(at: regularFileAsVol.path)
    }
    await #expect(throws: ExternalVolumeUtilityError.volumeNotExternalOrWritable(unicodeVol.path)) {
      _ = try await throwingService.previewHiddenServiceFiles(at: unicodeVol.path)
    }

    let validController = MacOSExternalVolumeController(ejectAction: { _ in })
    _ = validController
    let boundedService = ExternalVolumeUtilityService(
      engine: RejectingPathEngine { path in
        if path == appleDoubleSwap.path {
          try FileManager.default.removeItem(atPath: path)
          try FileManager.default.createSymbolicLink(
            atPath: path, withDestinationPath: regularFileAsVol.path
          )
        }
        return true
      },
      volumeController: FixedExternalVolumeController(),
      allowedVolumesRoot: volumesDir.path,
      maxDepth: 1,
      maxEntries: 20,
      trashItemHandler: { url in
        if url.path == appleDoubleVanish.path {
          throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
        }
        if url.path == appleDoubleFail.path {
          throw FakeVolumeError(message: "locked")
        }
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )

    let preview = try await boundedService.previewHiddenServiceFiles(at: unicodeVol.path)
    #expect(!preview.candidates.contains { $0.path == dsL3.path })
    #expect(preview.candidates.contains { $0.path == dsRoot.path })

    let cleanResult = try await boundedService.cleanHiddenServiceFiles(at: unicodeVol.path)
    #expect(cleanResult.removedCount >= 2)
    #expect(cleanResult.failedCount == 1)
    #expect(cleanResult.failureMessages.first?.contains("locked") == true)
  }
}

/// 始终返回可写非镜像外置盘属性的内存测试卷控制器。
private struct FixedExternalVolumeController: ExternalVolumeControlling {
  /// 返回允许扫描和清理的外置可写卷属性。
  func inspectVolume(at url: URL) throws -> VolumeInspectionInfo {
    _ = url
    return VolumeInspectionInfo(
      isInternal: false,
      isReadOnly: false,
      isLocal: true,
      isEjectable: true,
      isRemovable: true,
      isDiskImage: false
    )
  }

  /// 空操作模拟弹出。
  func unmountAndEject(at url: URL) async throws {
    _ = url
  }
}
