// 验证 Wi-Fi 测速取消、清倒废纸篓即时归零覆盖与诚实字节审计、受阻释放内存警告态与外置卷部分失败重检。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 用于确定性测试时间推进而无需 Task.sleep 的线程安全虚拟时钟容器。
private final class MutableTestClock: @unchecked Sendable {
  private let lock = NSLock()
  private var current: Date

  /// 使用初始时间戳初始化虚拟时钟。
  init(initial: Date = Date(timeIntervalSince1970: 1_766_550_000)) {
    self.current = initial
  }

  /// 读取当前虚拟时间。
  func now() -> Date {
    lock.withLock { current }
  }

  /// 将虚拟时间向前推进指定秒数。
  func advance(by seconds: TimeInterval) {
    lock.withLock {
      current = current.addingTimeInterval(seconds)
    }
  }
}

/// 门控控制按需网络测速执行时序以验证 toggleSpeedTest 取消分支的测试协调器。
private actor SpeedTestCancelGate {
  private var started = false
  private var startedWaiter: CheckedContinuation<Void, Never>?
  private var releaseWaiter: CheckedContinuation<Void, Never>?

  /// 等待测速进入引擎执行。
  func awaitStarted() async {
    if started { return }
    await withCheckedContinuation { cont in startedWaiter = cont }
  }

  /// 挂起模拟测速直至任务取消或被外部释放。
  func runGatedSpeedTest() async throws -> NetworkSpeedTestResult {
    started = true
    startedWaiter?.resume()
    startedWaiter = nil
    await withCheckedContinuation { cont in releaseWaiter = cont }
    throw CancellationError()
  }

  /// 唤醒挂起中的测速协程。
  func release() {
    releaseWaiter?.resume()
    releaseWaiter = nil
  }
}

/// 将网络测速委托给 SpeedTestCancelGate 的轻量引擎替身。
private final class GatedSpeedTestEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let gate = SpeedTestCancelGate()
  private let base = MockOhMyMacEngine(simulatedDelayMs: 0)
  private let lock = NSLock()
  private var cancelledIDs: [String] = []

  /// 返回记录的取消操作编号列表。
  var recordedCancelledOperationIDs: [String] {
    lock.withLock { cancelledIDs }
  }

  /// 返回基础健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回模拟 Homebrew 可用性。
  func isHomebrewInstalled() -> Bool { true }
  /// 返回模拟 mas 可用性。
  func isMasInstalled() -> Bool { false }
  /// 返回空缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { [] }
  /// 返回空软件扫描清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }
  /// 委托基础引擎校验路径。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 委托基础引擎检查存储。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础引擎扫描空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 返回空过期公式列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
  /// 模拟升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 模拟安装成功。
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 模拟版本锁定成功。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool { true }
  /// 模拟缓存清理成功。
  func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 模拟 MAS 升级成功。
  func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 模拟 MAS 安装成功。
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 模拟 pkg 安装成功。
  func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 记录取消操作编号。
  func cancelOperation(operationID: String) -> Bool {
    lock.withLock { cancelledIDs.append(operationID) }
    return true
  }
  /// 返回模拟系统硬件指标快照。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: mode)
  }
  /// 执行门控网络测速。
  func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    try await gate.runGatedSpeedTest()
  }
}

extension MenuBarStoreUnitTests {
  /// 验证 toggleSpeedTest 在测速运行中再次触发时立即取消操作并向引擎发送取消指令。
  @Test("Wi-Fi toggleSpeedTest cancels in-flight speed test cleanly without bogus errors")
  @MainActor
  func wifiSpeedTestCancelBranch() async {
    let engine = GatedSpeedTestEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    let runTask = Task { @MainActor in
      await store.toggleSpeedTest()
    }
    await engine.gate.awaitStarted()
    #expect(coordinator.isRunningSpeedTest)

    await store.toggleSpeedTest()
    #expect(!coordinator.isRunningSpeedTest)
    #expect(engine.recordedCancelledOperationIDs.count == 1)

    await engine.gate.release()
    await runTask.value
    #expect(coordinator.lastSpeedTestError == nil)
  }

  /// 验证全成功清倒后立即归零废纸篓展示（规避底层 15 秒缓存）、绝不编造 0 B 字节数且过期后自动失效。
  @Test("Trash empty applies immediate 0 B override and never fabricates zero reclaimedBytes")
  @MainActor
  func trashImmediateZeroOverrideAndHonestZeroReclaimedBytes() async {
    let engine = MenuBarRecordingEngine()
    let staleSnapshot = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    engine.setSnapshot(staleSnapshot)
    engine.setDefaultCleanupReclaimedBytes(0)

    let clock = MutableTestClock()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await coordinator.refreshNow()

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus(),
      trashTargetsResolver: { _ in
        [MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/test/.Trash")]
      },
      nowProvider: { clock.now() }
    )

    #expect(store.displayedTrashTotalBytes == staleSnapshot.trashTotalBytes)
    store.requestEmptyTrashConfirmation()
    let ok = await store.confirmAndEmptyTrash()
    #expect(ok)
    #expect(store.displayedTrashTotalBytes == 0)
    #expect(engine.recordedActivities.count == 1)
    #expect(engine.recordedActivities[0].reclaimedBytes == 0)
    #expect(engine.recordedActivities[0].status == .succeeded)

    clock.advance(by: MenuBarStore.postEmptyTrashOverrideTTLSecs + 1.0)
    #expect(store.displayedTrashTotalBytes == staleSnapshot.trashTotalBytes)
  }

  /// 验证多卷废纸篓部分失败时记录 partial 审计事件、保留真实回收字节并显示警告横幅。
  @Test("Partial multi-volume Trash failure records partial ActivityEvent and warning banner")
  @MainActor
  func trashPartialFailureRecordsPartialActivity() async {
    let engine = MenuBarRecordingEngine()
    engine.setSnapshot(MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover))
    engine.setCleanupOutcome(
      CleanupActionOutcome(
        itemID: "a", succeeded: true, reclaimedBytes: 120_000, message: "ok"),
      forPath: "/Users/test/.Trash"
    )
    engine.setCleanupOutcome(
      CleanupActionOutcome(
        itemID: "b", succeeded: false, reclaimedBytes: 0, message: "Permission denied"),
      forPath: "/Volumes/StudioSSD/.Trashes/501"
    )

    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await coordinator.refreshNow()

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus(),
      trashTargetsResolver: { _ in
        [
          MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/test/.Trash"),
          MenuBarTrashTarget(volumeLabel: "StudioSSD", path: "/Volumes/StudioSSD/.Trashes/501"),
        ]
      }
    )

    store.requestEmptyTrashConfirmation()
    let ok = await store.confirmAndEmptyTrash()
    #expect(!ok)
    #expect(store.feedbackBanner?.tone == .warning)
    #expect(store.feedbackBanner?.message.contains("Permission denied") == true)
    #expect(engine.recordedActivities.count == 1)
    #expect(engine.recordedActivities[0].status == .partial)
    #expect(engine.recordedActivities[0].reclaimedBytes == 120_000)
  }

  /// 验证受阻 Free Up RAM 显示警告横幅且外置卷部分清理失败时重新刷新剩余预检并披露失败原因。
  @Test("Blocked Free Up RAM surfaces warning tone and partial volume clean refreshes preview")
  @MainActor
  func blockedFreeRamToneAndPartialExternalCleanRePreviews() async throws {
    let engine = MenuBarRecordingEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    await store.freeUpRam()
    #expect(store.feedbackBanner?.tone == .warning)

    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-mb-partial-\(UUID().uuidString)", isDirectory: true)
    let volumesDir = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskDir = volumesDir.appendingPathComponent("WorkSSD", isDirectory: true)
    try FileManager.default.createDirectory(at: diskDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let fileA = diskDir.appendingPathComponent(".DS_Store")
    let fileB = diskDir.appendingPathComponent("._locked")
    try Data(repeating: 0x01, count: 64).write(to: fileA)
    try Data(repeating: 0x02, count: 64).write(to: fileB)

    let extService = ExternalVolumeUtilityService(
      engine: engine,
      volumeController: MenuBarStubVolumeController(),
      allowedVolumesRoot: volumesDir.path,
      trashItemHandler: { url in
        if url.lastPathComponent == "._locked" {
          throw NSError(
            domain: "MenuBarTest",
            code: 13,
            userInfo: [NSLocalizedDescriptionKey: "File is locked by Finder"]
          )
        }
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )

    let devStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      externalVolumeService: extService,
      mutationBus: WorkspaceMutationBus()
    )
    let ok = await devStore.cleanHiddenFiles(forVolumePath: diskDir.path)
    #expect(!ok)
    #expect(devStore.feedbackBanner?.tone == .warning)
    #expect(devStore.feedbackBanner?.message.contains("File is locked by Finder") == true)
    #expect(devStore.externalVolumePreviews[diskDir.path]?.candidates.count == 1)
  }
}
