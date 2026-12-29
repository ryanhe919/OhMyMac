// 验证硬件实时指标环形缓冲区、CoreWLAN 隐藏检测、DiskArbitration 权威过滤与协调器并发代际安全。

import Foundation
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

/// 通过挂起门控精准复现并发测速取消竞态与在途慢轮询过期丢弃场景的测试协调桩引擎。
private actor GatedMetricsTestActor {
  private var speedTestCallCount = 0
  private var firstSpeedTestStarted: CheckedContinuation<Void, Never>?
  private var firstSpeedTestRelease: CheckedContinuation<Void, Never>?
  private var firstSpeedTestHasStarted = false
  private var slowPollStarted: CheckedContinuation<Void, Never>?
  private var slowPollRelease: CheckedContinuation<Void, Never>?
  private var slowPollHasStarted = false
  private var blockActivePoll = false

  /// 配置是否对 .activePopover 采样启用门控挂起。
  func setBlockActivePoll(_ enabled: Bool) {
    blockActivePoll = enabled
    slowPollHasStarted = false
  }

  /// 等待首次测速请求进入引擎执行。
  func awaitFirstSpeedTestStarted() async {
    if firstSpeedTestHasStarted { return }
    await withCheckedContinuation { cont in
      firstSpeedTestStarted = cont
    }
  }

  /// 释放首次测速请求以模拟延迟返回的 Rust 取消错误。
  func releaseFirstSpeedTest() {
    firstSpeedTestRelease?.resume()
    firstSpeedTestRelease = nil
  }

  /// 等待慢速 .activePopover 轮询进入挂起态。
  func awaitSlowPollStarted() async {
    if slowPollHasStarted { return }
    await withCheckedContinuation { cont in
      slowPollStarted = cont
    }
  }

  /// 放行挂起中的慢速 .activePopover 轮询。
  func releaseSlowPoll() {
    slowPollRelease?.resume()
    slowPollRelease = nil
  }

  /// 执行受门控控制的系统指标采样。
  func performSample(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    if mode == .activePopover && blockActivePoll {
      blockActivePoll = false
      slowPollHasStarted = true
      slowPollStarted?.resume()
      slowPollStarted = nil
      await withCheckedContinuation { cont in
        slowPollRelease = cont
      }
      return MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
        mode: .activePopover,
        sampledAtEpochSecs: 9_999_999
      )
    }
    return MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
      mode: mode,
      sampledAtEpochSecs: 1_766_550_000
    )
  }

  /// 执行受门控控制的网络测速：首次延迟抛出 Rust 风格取消错误，第二次直接返回目标结果。
  func performSpeedTest(
    secondResult: NetworkSpeedTestResult
  ) async throws -> NetworkSpeedTestResult {
    speedTestCallCount += 1
    if speedTestCallCount == 1 {
      firstSpeedTestHasStarted = true
      firstSpeedTestStarted?.resume()
      firstSpeedTestStarted = nil
      await withCheckedContinuation { cont in
        firstSpeedTestRelease = cont
      }
      throw OhMyMacEngineError.operationFailed("network speed test cancelled")
    }
    return secondResult
  }
}

/// 委托 GatedMetricsTestActor 控制并发时序的精简引擎测试替身。
private final class GatedMetricsEngine: OhMyMacEngineProtocol, Sendable {
  let gate = GatedMetricsTestActor()
  let secondSpeedResult: NetworkSpeedTestResult
  private let base = MockOhMyMacEngine(simulatedDelayMs: 0)

  /// 初始化带第二轮测速期望结果的门控测试引擎。
  init(secondSpeedResult: NetworkSpeedTestResult) {
    self.secondSpeedResult = secondSpeedResult
  }

  /// 返回基础模拟引擎健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回模拟 Homebrew 可用性。
  func isHomebrewInstalled() -> Bool { base.isHomebrewInstalled() }
  /// 返回模拟 mas 可用性。
  func isMasInstalled() -> Bool { base.isMasInstalled() }
  /// 返回空缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { [] }
  /// 返回空软件扫描清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }
  /// 委托基础模拟引擎校验路径安全性。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 委托基础模拟引擎分析应用存储占用。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础模拟引擎扫描全局可清理空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 返回空的 Homebrew 过期更新列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
  /// 委托基础模拟引擎执行 Homebrew 升级。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础模拟引擎执行 Homebrew 安装。
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础模拟引擎执行 Homebrew 版本锁定。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool { true }
  /// 委托基础模拟引擎执行 Homebrew 缓存清理。
  func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 委托基础模拟引擎执行 App Store 升级。
  func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 委托基础模拟引擎执行 App Store 安装。
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 委托基础模拟引擎执行 pkg 安装包安装。
  func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 记录外部触发的操作取消指令。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 委托门控协程执行实时硬件指标采样。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    await gate.performSample(mode: mode)
  }
  /// 委托门控协程执行可精确控制完成时序的按需网络测速。
  func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    try await gate.performSpeedTest(secondResult: secondSpeedResult)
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

  /// 验证权威 DiskArbitration 合并会剔除被拒的内置副卷与可写镜像并保留真实 isEjectable 状态。
  @Test("Authoritative DiskArbitration merge filters rejected Rust disks and preserves ejectable")
  func hardwareOverlayMergeFiltersRejectedDisksAndPreservesEjectable() throws {
    let base = SystemMetricsSnapshot(
      mode: .activePopover,
      battery: MockOhMyMacEngine.sampleDesktopBattery,
      externalDevices: [
        ExternalDeviceMetric(
          id: "disk:/Volumes/StudioSSD",
          name: "StudioSSD",
          kind: ExternalDeviceMetric.externalDiskKind,
          totalBytes: 2_000_000_000_000,
          availableBytes: 1_240_000_000_000,
          mountPath: "/Volumes/StudioSSD",
          isEjectable: true
        ),
        ExternalDeviceMetric(
          id: "disk:/Volumes/WritableDMG",
          name: "WritableDMG",
          kind: ExternalDeviceMetric.externalDiskKind,
          totalBytes: 500_000_000,
          availableBytes: 200_000_000,
          mountPath: "/Volumes/WritableDMG",
          isEjectable: true
        ),
      ]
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
          totalBytes: nil,
          availableBytes: nil,
          mountPath: "/Volumes/StudioSSD",
          isEjectable: false
        )
      ],
      bluetoothDevices: [
        ExternalDeviceMetric(
          id: "bt:magic-kb",
          name: "Magic Keyboard",
          kind: ExternalDeviceMetric.bluetoothKind,
          batteryPercent: 64
        )
      ],
      hasAuthoritativeDiskList: true
    )

    let merged = MacOSHardwareMetricsCollector.merge(snapshot: base, overlay: overlay)
    #expect(!merged.battery.isAvailable)
    #expect(merged.network.wifiSsidHiddenNoLocationPermission)
    #expect(merged.network.wifiRssiDbm == -55)
    #expect(merged.externalDevices.count == 2)
    #expect(!merged.externalDevices.contains { $0.mountPath == "/Volumes/WritableDMG" })
    let disk = try #require(merged.externalDevices.first { $0.mountPath == "/Volumes/StudioSSD" })
    #expect(disk.name == "Studio SSD Pro")
    #expect(disk.totalBytes == 2_000_000_000_000)
    #expect(!disk.isEjectable)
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

  /// 验证取消延迟返回的测速 A 并立即启动测速 B 时不产生伪错误且旧任务不覆盖 B 状态。
  @Test("Cancelled speed test A never clobbers newly started speed test B or sets bogus error")
  @MainActor
  func coordinatorSpeedTestCancellationDoesNotClobberNextRun() async throws {
    let expectedB = NetworkSpeedTestResult(
      downloadMbps: 712.5,
      uploadMbps: 248.2,
      responsivenessRpm: 1_120,
      interfaceName: "en0",
      durationMs: 3_100,
      measuredAtEpochSecs: 1_766_550_500
    )
    let gatedEngine = GatedMetricsEngine(secondSpeedResult: expectedB)
    let collector = StubHardwareCollector { _ in MacOSHardwareOverlay() }
    let coordinator = SystemMetricsCoordinator(engine: gatedEngine, hardwareCollector: collector)

    let taskA = Task { @MainActor in
      await coordinator.runSpeedTest()
    }
    await gatedEngine.gate.awaitFirstSpeedTestStarted()
    coordinator.cancelSpeedTest()
    #expect(!coordinator.isRunningSpeedTest)

    let taskB = Task { @MainActor in
      await coordinator.runSpeedTest()
    }
    await gatedEngine.gate.releaseFirstSpeedTest()

    let resultA = await taskA.value
    let resultB = await taskB.value
    #expect(resultA == nil)
    #expect(try #require(resultB) == expectedB)
    #expect(coordinator.lastSpeedTestResult == expectedB)
    #expect(coordinator.lastSpeedTestError == nil)
    #expect(!coordinator.isRunningSpeedTest)
  }

  /// 验证在途慢速面板轮询在 stop 或切回后台模式后返回时被代际号拦截不写入陈旧快照。
  @Test("In-flight active poll discarded cleanly after stop or mode switch to background")
  @MainActor
  func coordinatorDiscardsStaleInFlightPollAfterStopOrModeSwitch() async {
    let gatedEngine = GatedMetricsEngine(secondSpeedResult: MockOhMyMacEngine.sampleSpeedTestResult)
    let sleeper = DeterministicSleepController()
    let collector = StubHardwareCollector { _ in MacOSHardwareOverlay() }
    let coordinator = SystemMetricsCoordinator(
      engine: gatedEngine,
      hardwareCollector: collector,
      sleep: { duration in
        try await sleeper.sleep(for: duration)
      }
    )

    await gatedEngine.gate.setBlockActivePoll(true)
    coordinator.setSamplingMode(.activePopover)
    coordinator.start()
    await gatedEngine.gate.awaitSlowPollStarted()

    coordinator.setSamplingMode(.background)
    let bgSleep = await sleeper.awaitNextSleep(afterIndex: 0)
    #expect(bgSleep == .seconds(15))
    #expect(coordinator.latestSnapshot?.mode == .background)
    #expect(coordinator.cpuHistory.count == 1)

    await gatedEngine.gate.releaseSlowPoll()
    await Task.yield()
    await Task.yield()
    #expect(coordinator.latestSnapshot?.mode == .background)
    #expect(coordinator.latestSnapshot?.sampledAtEpochSecs != 9_999_999)
    #expect(coordinator.cpuHistory.count == 1)

    await gatedEngine.gate.setBlockActivePoll(true)
    coordinator.setSamplingMode(.activePopover)
    await gatedEngine.gate.awaitSlowPollStarted()
    coordinator.stop()
    #expect(coordinator.latestSnapshot == nil)
    await gatedEngine.gate.releaseSlowPoll()
    await Task.yield()
    await Task.yield()
    #expect(coordinator.latestSnapshot == nil)
    #expect(coordinator.cpuHistory.count == 1)
  }
}
