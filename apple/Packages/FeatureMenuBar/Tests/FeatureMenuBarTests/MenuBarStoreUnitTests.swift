// 覆盖 FeatureMenuBar 八大监控卡片投影、台式机隐藏电池、释放内存、二次确认清倒废纸篓、测速与外置设备的单元测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 提供确定性无副作用硬件增量覆盖结果的测试采集桩。
struct MenuBarStubHardwareCollector: HardwareMetricsOverlayCollecting {
  let overlay: MacOSHardwareOverlay

  /// 返回预设的硬件覆盖快照。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay { overlay }
}

/// 以零墙钟休眠记录轮询节奏并支持立即取消唤醒的确定性休眠控制器。
private actor MenuBarDeterministicSleeper {
  private var recordedDurations: [Duration] = []
  private var waiters: [CheckedContinuation<Duration, Never>] = []
  private var pending: [UUID: CheckedContinuation<Void, any Error>] = [:]

  /// 记录休眠请求并挂起直至被任务取消唤醒。
  func sleep(for duration: Duration) async throws {
    let id = UUID()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
        if Task.isCancelled {
          cont.resume(throwing: CancellationError())
          return
        }
        recordedDurations.append(duration)
        pending[id] = cont
        if !waiters.isEmpty {
          waiters.removeFirst().resume(returning: duration)
        }
      }
    } onCancel: {
      Task { await self.cancel(id: id) }
    }
  }

  /// 等待下一次协调器进入休眠并返回本次请求的间隔。
  func awaitSleep(at index: Int) async -> Duration {
    if recordedDurations.count > index {
      return recordedDurations[index]
    }
    return await withCheckedContinuation { cont in
      waiters.append(cont)
    }
  }

  /// 唤醒指定挂起的休眠协程以响应任务取消。
  private func cancel(id: UUID) {
    pending.removeValue(forKey: id)?.resume(throwing: CancellationError())
  }
}

/// 记录清倒废纸篓、释放内存调用并支持进程采样出错注入的菜单栏专用引擎测试替身。
final class MenuBarRecordingEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private let base: MockOhMyMacEngine
  private var cleanupRequests: [CleanupActionRequest] = []
  private var maintenanceRequests: [MaintenanceRunRequest] = []
  private var recordedActivitiesList: [NewActivityEvent] = []
  private var processErrorMessage: String?
  private var cleanupOutcomeByPath: [String: CleanupActionOutcome] = [:]
  private var defaultCleanupReclaimedBytes: UInt64 = 842_000_000
  private var cleanupShouldFailMessage: String?
  private var customMetricsSnapshot: SystemMetricsSnapshot?

  /// 使用底层模拟引擎初始化可观测记录的测试替身。
  init(base: MockOhMyMacEngine = MockOhMyMacEngine(simulatedDelayMs: 0)) {
    self.base = base
  }

  /// 覆盖返回的系统硬件指标快照。
  func setSnapshot(_ snapshot: SystemMetricsSnapshot?) {
    lock.withLock { customMetricsSnapshot = snapshot }
  }

  /// 配置实时进程采样失败错误以测试优雅回退行为。
  func setProcessError(_ message: String?) {
    lock.withLock { processErrorMessage = message }
  }

  /// 配置默认清倒废纸篓返回的真实回收字节数。
  func setDefaultCleanupReclaimedBytes(_ bytes: UInt64) {
    lock.withLock { defaultCleanupReclaimedBytes = bytes }
  }

  /// 为指定废纸篓路径配置独立清理执行结果以测试多卷部分成功场景。
  func setCleanupOutcome(_ outcome: CleanupActionOutcome, forPath path: String) {
    lock.withLock { cleanupOutcomeByPath[path] = outcome }
  }

  /// 配置清倒废纸篓返回失败消息以测试错误反馈。
  func setCleanupFailure(_ message: String?) {
    lock.withLock { cleanupShouldFailMessage = message }
  }

  /// 返回记录的全部命令行清理请求。
  var recordedCleanupRequests: [CleanupActionRequest] {
    lock.withLock { cleanupRequests }
  }

  /// 返回记录的全部维护任务执行请求。
  var recordedMaintenanceRequests: [MaintenanceRunRequest] {
    lock.withLock { maintenanceRequests }
  }

  /// 返回记录的全部持久化活动审计事件。
  var recordedActivities: [NewActivityEvent] {
    lock.withLock { recordedActivitiesList }
  }

  /// 返回基础模拟引擎健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回模拟 Homebrew 可用性。
  func isHomebrewInstalled() -> Bool { base.isHomebrewInstalled() }
  /// 返回模拟 mas 可用性。
  func isMasInstalled() -> Bool { base.isMasInstalled() }
  /// 返回缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 委托基础引擎扫描软件。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 委托基础引擎校验路径安全性。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 委托基础引擎检查应用占用。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础引擎扫描全局空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 委托基础引擎查询过期公式。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }
  /// 委托基础引擎执行升级。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础引擎执行安装。
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础引擎执行版本固定。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool { true }
  /// 委托基础引擎执行缓存清理。
  func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 委托基础引擎执行 App Store 升级。
  func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 委托基础引擎执行 App Store 安装。
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }
  /// 委托基础引擎执行 pkg 安装。
  func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础引擎记录操作取消。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 委托基础引擎审计 TCC 权限。
  func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    await base.auditGlobalTccPermissions()
  }
  /// 委托基础引擎扫描隐私痕迹。
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    try await base.scanPrivacyTraces(operationID: operationID)
  }
  /// 返回模拟系统硬件指标快照。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    if let custom = lock.withLock({ customMetricsSnapshot }) {
      return custom
    }
    return await base.sampleSystemMetrics(mode: mode)
  }
  /// 返回恶意软件状态总览以驱动菜单栏安全卡片的真实威胁库配置展示。
  func malwareStatus() throws -> MalwareStatusOverview {
    try base.malwareStatus()
  }
  /// 委托基础引擎执行按需网络测速。
  func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    try await base.runNetworkSpeedTest(operationID: operationID)
  }
  /// 记录并执行维护任务请求。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    lock.withLock { maintenanceRequests.append(request) }
    return try await base.runMaintenanceTasks(request, onLog: onLog)
  }
  /// 记录并返回活动历史事件以便断言真实字节数与部分成功状态。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    lock.withLock { recordedActivitiesList.append(event) }
    return ActivityEvent(
      id: "act:test",
      module: event.module,
      action: event.action,
      title: event.title,
      detail: event.detail,
      reclaimedBytes: event.reclaimedBytes,
      itemCount: event.itemCount,
      status: event.status,
      createdAtEpochSecs: 1_766_550_000
    )
  }
  /// 记录并执行命令行清理请求。
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    let resolved: (override: CleanupActionOutcome?, failure: String?, defaultBytes: UInt64) =
      lock.withLock {
        cleanupRequests.append(request)
        return (
          cleanupOutcomeByPath[request.targetPath], cleanupShouldFailMessage,
          defaultCleanupReclaimedBytes
        )
      }
    if let override = resolved.override {
      return override
    }
    if let failure = resolved.failure {
      return CleanupActionOutcome(
        itemID: request.itemID,
        succeeded: false,
        reclaimedBytes: 0,
        message: failure
      )
    }
    return CleanupActionOutcome(
      itemID: request.itemID,
      succeeded: true,
      reclaimedBytes: resolved.defaultBytes,
      message: "Emptied"
    )
  }
  /// 采样实时进程列表或在注入错误时抛出异常以验证优雅降级。
  func sampleRunningProcesses() async throws -> ProcessSnapshot {
    if let err = lock.withLock({ processErrorMessage }) {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return try await base.sampleRunningProcesses()
  }
}

/// 用于测试外置卷清理与弹出的轻量卷控制器测试桩。
final class MenuBarStubVolumeController: ExternalVolumeControlling, @unchecked Sendable {
  /// 模拟卷被占用的弹出异常。
  struct EjectBusyError: LocalizedError {
    let reason: String
    var errorDescription: String? { reason }
  }

  private let lock = NSLock()
  private var busyReason: String?
  private var ejectedCount = 0

  /// 配置弹出时是否抛出被占用错误。
  func setBusyReason(_ reason: String?) {
    lock.withLock { busyReason = reason }
  }

  /// 返回累计成功弹出的次数。
  var recordedEjectCount: Int {
    lock.withLock { ejectedCount }
  }

  /// 返回可写且可弹出的外置物理磁盘属性。
  func inspectVolume(at url: URL) throws -> VolumeInspectionInfo {
    VolumeInspectionInfo(
      isInternal: false, isReadOnly: false, isLocal: true, isEjectable: true, isRemovable: true)
  }

  /// 模拟卸载并弹出卷，若配置了占用错误则抛出。
  func unmountAndEject(at url: URL) async throws {
    try lock.withLock {
      if let reason = busyReason {
        throw EjectBusyError(reason: reason)
      }
      ejectedCount += 1
    }
  }
}

/// 覆盖 FeatureMenuBar 状态容器、8 大监控卡片、确认护栏与格式化的核心单元测试套件。
@Suite("MenuBarStoreUnitTests")
struct MenuBarStoreUnitTests {
  /// 验证笔记本模式展示全部 8 张卡片，而台式 Mac（battery.isAvailable == false）自动隐藏电池卡片。
  @Test("MenuBarStore projects all 8 cards on laptops and auto-hides Battery on desktop Macs")
  @MainActor
  func visibleCardsAutoHideBatteryOnDesktopMac() async {
    let engine = MenuBarRecordingEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine, metricsCoordinator: coordinator, mutationBus: WorkspaceMutationBus())

    let laptopSnapshot = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
      mode: .activePopover,
      battery: MockOhMyMacEngine.sampleLaptopBattery
    )
    engine.setSnapshot(laptopSnapshot)
    _ = await coordinator.refreshNow()

    #expect(store.visibleCards.count == 8)
    #expect(store.visibleCards.contains(.battery))
    store.openDetail(.battery)
    #expect(store.selectedCard == .battery)
    store.closeDetail()

    let desktopSnapshot = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
      mode: .activePopover,
      battery: MockOhMyMacEngine.sampleDesktopBattery
    )
    engine.setSnapshot(desktopSnapshot)
    _ = await coordinator.refreshNow()

    #expect(store.visibleCards.count == 7)
    #expect(!store.visibleCards.contains(.battery))
    store.openDetail(.battery)
    #expect(store.selectedCard == nil)
  }

  /// 验证面板打开与关闭自动切换 1.5s 高频与 15s 后台省电采样模式，并清理临时确认与详情状态。
  @Test("Popover open/close toggles activePopover and background sampling modes cleanly")
  @MainActor
  func popoverOpenCloseTogglesSamplingCadence() async {
    let engine = MenuBarRecordingEngine()
    let sleeper = MenuBarDeterministicSleeper()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay()),
      sleep: { duration in try await sleeper.sleep(for: duration) }
    )
    let store = MenuBarStore(
      engine: engine, metricsCoordinator: coordinator, mutationBus: WorkspaceMutationBus())

    store.handlePopoverOpen()
    let activeInterval = await sleeper.awaitSleep(at: 0)
    #expect(activeInterval == SystemMetricsCoordinator.defaultActivePopoverInterval)
    #expect(store.isPopoverOpen)
    #expect(coordinator.samplingMode == .activePopover)

    store.openDetail(.trash)
    store.requestEmptyTrashConfirmation()
    #expect(store.pendingTrashConfirmation != nil)

    store.handlePopoverClose()
    let bgInterval = await sleeper.awaitSleep(at: 1)
    #expect(bgInterval == SystemMetricsCoordinator.defaultBackgroundInterval)
    #expect(!store.isPopoverOpen)
    #expect(store.selectedCard == nil)
    #expect(store.pendingTrashConfirmation == nil)
    coordinator.stop()
  }

  /// 验证一键释放 RAM 调用 .freeUpRam 维护任务、生成反馈并立即刷新实时硬件快照。
  @Test("Free Up RAM executes maintenance task, publishes feedback, and refreshes metrics")
  @MainActor
  func freeUpRamExecutesAndRefreshesMetrics() async {
    let engine = MenuBarRecordingEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine, metricsCoordinator: coordinator, mutationBus: WorkspaceMutationBus())

    let beforeCount = coordinator.cpuHistory.count
    await store.freeUpRam()

    #expect(engine.recordedMaintenanceRequests.count == 1)
    #expect(engine.recordedMaintenanceRequests[0].taskIDs == [.freeUpRam])
    #expect(!store.isFreeingRam)
    #expect(store.feedbackBanner != nil)
    #expect(coordinator.cpuHistory.count == beforeCount + 1)
  }

  /// 验证清倒废纸篓必须经过显式二次确认冻结快照，未确认时严禁执行底层清倒请求。
  @Test("Trash emptying enforces explicit confirmation gate and refuses unconfirmed execution")
  @MainActor
  func trashConfirmationGatePreventsSingleClickEmptying() async {
    let engine = MenuBarRecordingEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    _ = await coordinator.refreshNow()

    let targets = [
      MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/test/.Trash"),
      MenuBarTrashTarget(volumeLabel: "StudioSSD", path: "/Volumes/StudioSSD/.Trashes/501"),
    ]
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus(),
      trashTargetsResolver: { _ in targets }
    )

    let unconfirmedResult = await store.confirmAndEmptyTrash()
    #expect(!unconfirmedResult)
    #expect(engine.recordedCleanupRequests.isEmpty)

    store.requestEmptyTrashConfirmation()
    #expect(store.pendingTrashConfirmation?.targets.count == 2)
    #expect(engine.recordedCleanupRequests.isEmpty)

    store.cancelEmptyTrashConfirmation()
    #expect(store.pendingTrashConfirmation == nil)

    store.requestEmptyTrashConfirmation()
    let confirmedResult = await store.confirmAndEmptyTrash()
    #expect(confirmedResult)
    #expect(store.pendingTrashConfirmation == nil)
    #expect(engine.recordedCleanupRequests.count == 2)
    #expect(engine.recordedCleanupRequests.allSatisfy { $0.action == .emptyTrashVolume })
    #expect(store.feedbackBanner?.isError == false)
  }

  /// 验证按需网络测速、Top 5 进程懒加载容错回退、保护状态诚实展示与状态栏告警检测。
  @Test("Speed test, lazy top processes with error fallback, protection honesty, and warning dot")
  @MainActor
  func speedTestProcessesProtectionAndWarningIndicator() async {
    let engine = MenuBarRecordingEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine, metricsCoordinator: coordinator, mutationBus: WorkspaceMutationBus())

    await store.toggleSpeedTest()
    #expect(coordinator.lastSpeedTestResult?.downloadMbps == 486.4)
    #expect(coordinator.lastSpeedTestResult?.responsivenessRpm == 920)

    await store.loadProtectionSummaryNow()
    #expect(store.protectionSummary.isLoaded)
    #expect(store.protectionSummary.isThreatDatabaseConfigured)
    #expect(store.protectionSummary.malwareRuleDbVersion > 0)

    await store.loadTopProcessesNow()
    #expect(!store.topMemoryProcesses.isEmpty)
    #expect(!store.topCpuProcesses.isEmpty)
    #expect(store.processLoadError == nil)

    let activeSnapshot = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    engine.setSnapshot(activeSnapshot)
    _ = await coordinator.refreshNow()

    engine.setProcessError("proc sample unavailable")
    let fallbackStore = MenuBarStore(
      engine: engine, metricsCoordinator: coordinator, mutationBus: WorkspaceMutationBus())
    await fallbackStore.loadTopProcessesNow()
    #expect(fallbackStore.processLoadError?.contains("proc sample unavailable") == true)
    #expect(!fallbackStore.displayedMemoryProcesses.isEmpty)
    #expect(!fallbackStore.displayedCpuProcesses.isEmpty)

    let highPressureSnapshot = SystemMetricsSnapshot(
      mode: .activePopover,
      disk: activeSnapshot.disk,
      memory: MemoryMetricsSnapshot(
        totalBytes: 34_359_738_368,
        usedBytes: 31_000_000_000,
        pressure: .critical
      ),
      cpu: activeSnapshot.cpu,
      network: activeSnapshot.network,
      battery: activeSnapshot.battery
    )
    engine.setSnapshot(highPressureSnapshot)
    _ = await coordinator.refreshNow()
    #expect(store.statusBarIndicator.hasWarning)
  }

  /// 验证 Connected Devices 的隐藏服务文件预检、清理与安全弹出（含忙碌失败提示）。
  @Test("Connected Devices previews, cleans hidden files, and surfaces busy eject errors")
  @MainActor
  func connectedDevicesCleanAndEjectWorkflow() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-mb-dev-\(UUID().uuidString)", isDirectory: true)
    let volumesDir = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskDir = volumesDir.appendingPathComponent("CreatorSSD", isDirectory: true)
    try FileManager.default.createDirectory(at: diskDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let dsStore = diskDir.appendingPathComponent(".DS_Store")
    try Data(repeating: 0x33, count: 128).write(to: dsStore)

    let engine = MenuBarRecordingEngine()
    let volController = MenuBarStubVolumeController()
    let extService = ExternalVolumeUtilityService(
      engine: engine,
      volumeController: volController,
      allowedVolumesRoot: volumesDir.path,
      trashItemHandler: { url in
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      externalVolumeService: extService,
      mutationBus: WorkspaceMutationBus()
    )

    await store.previewHiddenFiles(forVolumePath: diskDir.path)
    #expect(store.externalVolumePreviews[diskDir.path]?.candidates.count == 1)

    let cleaned = await store.cleanHiddenFiles(forVolumePath: diskDir.path)
    #expect(cleaned)
    #expect(!FileManager.default.fileExists(atPath: dsStore.path))

    let ejected = await store.safeEjectVolume(at: diskDir.path, displayName: "CreatorSSD")
    #expect(ejected)
    #expect(volController.recordedEjectCount == 1)

    volController.setBusyReason("Volume busy by Spotlight")
    let failedEject = await store.safeEjectVolume(at: diskDir.path, displayName: "CreatorSSD")
    #expect(!failedEject)
    #expect(store.feedbackBanner?.isError == true)
    #expect(store.feedbackBanner?.message.contains("Volume busy by Spotlight") == true)
  }

  /// 验证菜单栏数值格式化函数（磁盘容量、内存、网速、温度、信号与散热分级）的边界精度。
  @Test("MenuBarFormatters formats disk, memory, rates, temperatures, RSSI, and thermal states")
  func formattersBoundaryAccuracy() {
    #expect(MenuBarFormatters.formatDiskBytes(1_500_000_000_000) == "1.50 TB")
    #expect(MenuBarFormatters.formatDiskBytes(380_000_000_000) == "380.0 GB")
    #expect(MenuBarFormatters.formatDiskBytes(42_000_000) == "42 MB")
    #expect(MenuBarFormatters.formatDiskBytes(512) == "512 B")
    #expect(MenuBarFormatters.formatMemoryBytes(17_179_869_184) == "16.0 GB")
    #expect(MenuBarFormatters.formatTransferRate(2_500_000) == "2.5 MB/s")
    #expect(MenuBarFormatters.formatTransferRate(185_000) == "185 KB/s")
    #expect(MenuBarFormatters.formatTemperature(54.64) == "54.6°C")
    #expect(MenuBarFormatters.formatTemperature(nil) == nil)
    #expect(MenuBarFormatters.formatMbps(486.4) == "486 Mbps")
    #expect(MenuBarFormatters.formatMbps(42.5) == "42.5 Mbps")
    #expect(MenuBarFormatters.wifiSignalFraction(rssiDbm: -30) == 1.0)
    #expect(MenuBarFormatters.wifiSignalFraction(rssiDbm: -90) == 0.0)
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: 85, usagePercent: 20) == .hot)
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: 70, usagePercent: 20) == .warm)
    #expect(
      MenuBarFormatters.classifyThermalLevel(temperatureCelsius: 48, usagePercent: 20) == .nominal
    )
  }
}
