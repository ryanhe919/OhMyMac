// 验证硬件实时指标模型环形缓冲区、CoreWLAN 无定位权限隐藏、蓝牙外设合并及自适应节奏协调器。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 提供确定性硬件增量覆盖结果的测试采集桩。
private struct StubHardwareCollector: HardwareMetricsOverlayCollecting {
  let overlayByMode: @Sendable (MetricsSamplingMode) -> MacOSHardwareOverlay

  /// 按传入采样模式返回预置的增量硬件覆盖数据。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay {
    overlayByMode(mode)
  }
}

/// 以零固定墙钟等待的方式记录协调器休眠周期并支持取消唤醒的确定性休眠控制器。
private actor DeterministicSleepController {
  private var recordedDurations: [Duration] = []
  private var sleepWaiters: [CheckedContinuation<Duration, Never>] = []
  private var pendingContinuations: [UUID: CheckedContinuation<Void, any Error>] = [:]

  /// 挂起当前轮询协程、通知观测方收到休眠时长并在任务取消时立即抛出 CancellationError。
  func sleep(for duration: Duration) async throws {
    let token = UUID()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
        if Task.isCancelled {
          cont.resume(throwing: CancellationError())
          return
        }
        recordedDurations.append(duration)
        pendingContinuations[token] = cont
        if !sleepWaiters.isEmpty {
          let waiter = sleepWaiters.removeFirst()
          waiter.resume(returning: duration)
        }
      }
    } onCancel: {
      Task {
        await self.cancelSleep(token: token)
      }
    }
  }

  /// 等待下一次协调器进入休眠并返回本次请求的间隔时长。
  func awaitNextSleep(afterIndex index: Int) async -> Duration {
    if recordedDurations.count > index {
      return recordedDurations[index]
    }
    return await withCheckedContinuation { cont in
      sleepWaiters.append(cont)
    }
  }

  /// 返回累计记录的全部休眠间隔序列。
  func durations() -> [Duration] {
    recordedDurations
  }

  /// 在任务被取消时唤醒并终止指定令牌对应的挂起休眠。
  private func cancelSleep(token: UUID) {
    if let cont = pendingContinuations.removeValue(forKey: token) {
      cont.resume(throwing: CancellationError())
    }
  }
}

/// 硬件与系统实时指标采集层单元测试套件。
@Suite("CoreMetricsUnitTests")
struct CoreMetricsUnitTests {
  /// 验证 CPU 与网络历史环形缓冲区在超出 60 条上限后严格淘汰最旧记录并支持清空。
  @Test("Ring buffers cap CPU and network history at configured capacity")
  func cpuAndNetworkHistoryRingBuffersEnforceCapacity() {
    var cpuBuffer = CpuLoadHistoryBuffer(capacity: 60)
    var netBuffer = NetworkRateHistoryBuffer(capacity: 60)

    for idx in 0..<85 {
      cpuBuffer.append(
        CpuLoadHistoryPoint(
          sampledAtEpochSecs: Int64(1_000 + idx),
          totalUsagePercent: Float(idx),
          perCoreUsagePercent: [Float(idx)]
        )
      )
      netBuffer.append(
        NetworkRateHistoryPoint(
          sampledAtEpochSecs: Int64(1_000 + idx),
          uploadBytesPerSec: UInt64(idx * 10),
          downloadBytesPerSec: UInt64(idx * 100)
        )
      )
    }

    #expect(cpuBuffer.count == 60)
    #expect(cpuBuffer.samples.first?.sampledAtEpochSecs == 1_025)
    #expect(cpuBuffer.samples.last?.sampledAtEpochSecs == 1_084)

    #expect(netBuffer.count == 60)
    #expect(netBuffer.samples.first?.sampledAtEpochSecs == 1_025)
    #expect(netBuffer.samples.last?.downloadBytesPerSec == 8_400)

    cpuBuffer.clear()
    netBuffer.clear()
    #expect(cpuBuffer.count == 0)
    #expect(netBuffer.count == 0)
  }

  /// 验证 CoreWLAN 遥测解析可准确区分可见 SSID、未授定位权限隐藏 SSID 与离线状态。
  @Test("CoreWLAN telemetry detects visible SSID, Location-redacted SSID, and offline state")
  func coreWlanResolvesVisibleHiddenLocationAndOfflineStates() {
    let visible = MacOSHardwareMetricsCollector.resolveWifiTelemetry(
      interfaceName: "en0",
      powerOn: true,
      rssiValue: -52,
      transmitRate: 866.0,
      hasChannel: true,
      ssid: "Studio-5G"
    )
    #expect(visible.ssid == "Studio-5G")
    #expect(!visible.ssidHiddenNoLocationPermission)
    #expect(visible.rssiDbm == -52)
    #expect(visible.linkUp)

    let hiddenNoLocation = MacOSHardwareMetricsCollector.resolveWifiTelemetry(
      interfaceName: "en0",
      powerOn: true,
      rssiValue: -49,
      transmitRate: 1_200.0,
      hasChannel: true,
      ssid: nil
    )
    #expect(hiddenNoLocation.ssid == nil)
    #expect(hiddenNoLocation.ssidHiddenNoLocationPermission)
    #expect(hiddenNoLocation.rssiDbm == -49)
    #expect(hiddenNoLocation.linkUp)

    let offline = MacOSHardwareMetricsCollector.resolveWifiTelemetry(
      interfaceName: "en0",
      powerOn: false,
      rssiValue: 0,
      transmitRate: 0.0,
      hasChannel: false,
      ssid: nil
    )
    #expect(offline.ssid == nil)
    #expect(!offline.ssidHiddenNoLocationPermission)
    #expect(offline.rssiDbm == nil)
    #expect(!offline.linkUp)
  }

  /// 验证蓝牙 HID 外设电量解析会提取无线外设电量并过滤内置键盘与非法百分比。
  @Test("Bluetooth HID battery parser extracts wireless peripherals and skips built-in devices")
  func bluetoothHidParserExtractsWirelessBatteryAndSkipsBuiltIn() throws {
    let mouse = MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
      "Product": "Magic Mouse",
      "BatteryPercent": 76,
      "SerialNumber": "AA-BB-CC",
      "Transport": "Bluetooth",
      "Built-In": false,
    ])
    let parsedMouse = try #require(mouse)
    #expect(parsedMouse.id == "bt:aa-bb-cc")
    #expect(parsedMouse.name == "Magic Mouse")
    #expect(parsedMouse.kind == ExternalDeviceMetric.bluetoothKind)
    #expect(parsedMouse.batteryPercent == 76)
    #expect(!parsedMouse.isEjectable)

    let builtInKeyboard = MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
      "Product": "Apple Internal Keyboard / Trackpad",
      "BatteryPercent": 100,
      "Transport": "FIFO",
      "Built-In": true,
    ])
    #expect(builtInKeyboard == nil)

    let outOfRange = MacOSHardwareMetricsCollector.parseBluetoothHidDevice(properties: [
      "Product": "Broken Mouse",
      "BatteryPercent": 150,
    ])
    #expect(outOfRange == nil)
  }

  /// 验证 Swift 硬件增量覆盖合并会去重外置卷、补全 Wi-Fi 隐藏标记并保留蓝牙外设。
  @Test("Hardware overlay merge enriches Wi-Fi, deduplicates external disks, and adds Bluetooth")
  func hardwareOverlayMergeEnrichesWifiExternalDisksAndBluetooth() throws {
    let base = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
      mode: .activePopover,
      battery: MockOhMyMacEngine.sampleDesktopBattery
    )
    let overlay = MacOSHardwareOverlay(
      wifi: WifiTelemetryOverlay(
        interfaceName: "en0",
        ssid: nil,
        ssidHiddenNoLocationPermission: true,
        rssiDbm: -55,
        linkUp: true
      ),
      externalDisks: [
        ExternalDeviceMetric(
          id: "disk:/Volumes/StudioSSD",
          name: "Studio SSD Pro",
          kind: ExternalDeviceMetric.externalDiskKind,
          totalBytes: 2_000_000_000_000,
          availableBytes: 1_200_000_000_000,
          mountPath: "/Volumes/StudioSSD",
          isEjectable: true
        )
      ],
      bluetoothDevices: [
        ExternalDeviceMetric(
          id: "bt:magic-kb",
          name: "Magic Keyboard",
          kind: ExternalDeviceMetric.bluetoothKind,
          batteryPercent: 64
        )
      ]
    )

    let merged = MacOSHardwareMetricsCollector.merge(snapshot: base, overlay: overlay)
    #expect(!merged.battery.isAvailable)
    #expect(merged.network.wifiSsidHiddenNoLocationPermission)
    #expect(merged.network.wifiRssiDbm == -55)
    #expect(merged.externalDevices.count == 2)
    let disk = try #require(merged.externalDevices.first { $0.mountPath == "/Volumes/StudioSSD" })
    #expect(disk.name == "Studio SSD Pro")
    #expect(disk.isEjectable)
    let bt = try #require(merged.externalDevices.first { $0.id == "bt:magic-kb" })
    #expect(bt.batteryPercent == 64)
  }

  /// 验证协调器在后台与面板模式切换时立即切换刷新间隔、累积历史记录并在停止后清理任务。
  @Test("SystemMetricsCoordinator switches cadence deterministically without fixed sleeps")
  @MainActor
  func coordinatorAdaptiveCadenceStartSwitchModeStopAndHistory() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let sleeper = DeterministicSleepController()
    let collector = StubHardwareCollector { mode in
      MacOSHardwareOverlay(
        wifi: WifiTelemetryOverlay(
          interfaceName: "en0",
          ssid: nil,
          ssidHiddenNoLocationPermission: true,
          rssiDbm: -48,
          linkUp: true
        ),
        externalDisks: [],
        bluetoothDevices: mode == .activePopover
          ? [
            ExternalDeviceMetric(
              id: "bt:trackpad",
              name: "Magic Trackpad",
              kind: ExternalDeviceMetric.bluetoothKind,
              batteryPercent: 91
            )
          ]
          : []
      )
    }

    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: collector,
      historyCapacity: 60,
      backgroundInterval: .seconds(15),
      activePopoverInterval: .milliseconds(1_500),
      sleep: { duration in
        try await sleeper.sleep(for: duration)
      }
    )

    coordinator.start()
    let firstInterval = await sleeper.awaitNextSleep(afterIndex: 0)
    #expect(firstInterval == .seconds(15))
    #expect(coordinator.isRunning)
    #expect(coordinator.latestSnapshot?.mode == .background)
    #expect(coordinator.cpuHistory.count == 1)
    #expect(coordinator.networkHistory.count == 1)

    coordinator.setSamplingMode(.activePopover)
    let secondInterval = await sleeper.awaitNextSleep(afterIndex: 1)
    #expect(secondInterval == .milliseconds(1_500))
    #expect(coordinator.latestSnapshot?.mode == .activePopover)
    #expect(coordinator.latestSnapshot?.network.wifiSsidHiddenNoLocationPermission == true)
    #expect(coordinator.latestSnapshot?.externalDevices.contains { $0.id == "bt:trackpad" } == true)
    #expect(coordinator.cpuHistory.count == 2)

    coordinator.stop()
    #expect(!coordinator.isRunning)
    let recorded = await sleeper.durations()
    #expect(recorded == [.seconds(15), .milliseconds(1_500)])
  }

  /// 验证协调器按需网络测速的成功结果更新、错误捕获及主动取消流程。
  @Test("SystemMetricsCoordinator handles on-demand speed test success, error, and cancellation")
  @MainActor
  func coordinatorSpeedTestSuccessErrorAndCancellation() async throws {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let collector = StubHardwareCollector { _ in MacOSHardwareOverlay() }
    let coordinator = SystemMetricsCoordinator(engine: engine, hardwareCollector: collector)

    let result = await coordinator.runSpeedTest()
    let unwrapped = try #require(result)
    #expect(unwrapped == MockOhMyMacEngine.sampleSpeedTestResult)
    #expect(coordinator.lastSpeedTestResult == unwrapped)
    #expect(coordinator.lastSpeedTestError == nil)
    #expect(!coordinator.isRunningSpeedTest)

    engine.metricsMock.setSpeedTestError("network unreachable")
    let failed = await coordinator.runSpeedTest()
    #expect(failed == nil)
    #expect(coordinator.lastSpeedTestError?.contains("network unreachable") == true)
    #expect(!coordinator.isRunningSpeedTest)

    engine.metricsMock.setSpeedTestError(nil)
    let slowEngine = MockOhMyMacEngine(simulatedDelayMs: 5_000)
    let slowCoordinator = SystemMetricsCoordinator(
      engine: slowEngine,
      hardwareCollector: collector
    )
    let task = Task { @MainActor in
      await slowCoordinator.runSpeedTest()
    }
    await Task.yield()
    slowCoordinator.cancelSpeedTest()
    let cancelled = await task.value
    #expect(cancelled == nil)
    #expect(!slowCoordinator.isRunningSpeedTest)
  }
}
