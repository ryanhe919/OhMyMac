// 补充覆盖菜单栏状态指示器三态矩阵、外设过滤、详情刷新、错误分支、总线同步与废纸篓发现测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 模拟会抛出错误的特权 XPC 传输桩以验证自动回退路径。
private struct ThrowingXPCTransport: PrivilegedHelperXPCTransporting, Sendable {
  /// 固定抛出通信失败异常。
  func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    throw OhMyMacEngineError.operationFailed("XPC disconnected")
  }

  /// 返回默认健康信息。
  func queryHealth() async throws -> PrivilegedHelperHealthInfo {
    PrivilegedHelperHealthInfo(
      protocolVersion: 1,
      helperVersion: "1.0.0",
      capabilities: [.purgeRAM]
    )
  }
}

/// 支持注入维护异常与浏览器管家异常的轻量菜单栏测试引擎替身。
private final class FaultInjectingMenuBarEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private let base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
  private var maintenanceError: String?
  private var maintenanceReport: MaintenanceRunReport?
  private var browserCareError: String?
  private var snapshotOverride: SystemMetricsSnapshot?
  private var cleanupFailure: String?

  /// 配置维护任务抛出异常或返回自定义报告。
  func configureMaintenance(error: String? = nil, report: MaintenanceRunReport? = nil) {
    lock.withLock {
      maintenanceError = error
      maintenanceReport = report
    }
  }

  /// 配置浏览器管家动作抛出异常。
  func setBrowserCareError(_ error: String?) {
    lock.withLock { browserCareError = error }
  }

  /// 覆盖系统硬件指标快照。
  func setSnapshot(_ snapshot: SystemMetricsSnapshot?) {
    lock.withLock { snapshotOverride = snapshot }
  }

  /// 配置废纸篓清理失败消息。
  func setCleanupFailure(_ message: String?) {
    lock.withLock { cleanupFailure = message }
  }

  /// 返回基础健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回空缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { [] }
  /// 返回空扫描软件列表。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }
  /// 放行非系统测试路径。
  func validateRemovablePath(_ path: String) throws -> Bool { !path.hasPrefix("/System/") }
  /// 委托基础引擎检查存储。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础引擎扫描空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 返回空过期包列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
  /// 模拟升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 委托全局 TCC 权限审计。
  func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    await base.auditGlobalTccPermissions()
  }
  /// 委托隐私痕迹扫描。
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    try await base.scanPrivacyTraces(operationID: operationID)
  }
  /// 委托恶意软件状态查询。
  func malwareStatus() throws -> MalwareStatusOverview {
    try base.malwareStatus()
  }
  /// 返回自定义或默认系统指标快照。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    if let custom = lock.withLock({ snapshotOverride }) { return custom }
    return await base.sampleSystemMetrics(mode: mode)
  }
  /// 委托运行进程采样。
  func sampleRunningProcesses() async throws -> ProcessSnapshot {
    try await base.sampleRunningProcesses()
  }
  /// 委托浏览器管家总览读取。
  func browserCareOverview() -> BrowserCareOverview {
    base.browserCareOverview()
  }
  /// 在配置了异常时抛出浏览器管家动作失败，否则委托基础引擎。
  func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    if let err = lock.withLock({ browserCareError }) {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return try await base.executeBrowserCareAction(request)
  }
  /// 在配置了异常时抛出维护失败，或在配置了报告时直接返回自定义维护报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    let cfg = lock.withLock { (maintenanceError, maintenanceReport) }
    if let err = cfg.0 {
      throw OhMyMacEngineError.operationFailed(err)
    }
    if let report = cfg.1 {
      return report
    }
    return try await base.runMaintenanceTasks(request, onLog: onLog)
  }
  /// 按配置返回清理成功或失败结果。
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    if let fail = lock.withLock({ cleanupFailure }) {
      return CleanupActionOutcome(
        itemID: request.itemID, succeeded: false, reclaimedBytes: 0, message: fail
      )
    }
    return CleanupActionOutcome(
      itemID: request.itemID, succeeded: true, reclaimedBytes: 1_024, message: "OK"
    )
  }
}

/// 覆盖 MenuBarStore 状态栏三态矩阵、外设与详情页联动、异常反馈及总线响应的深度测试套件。
@MainActor
@Suite("Unit: FeatureMenuBar Store Deep Coverage")
struct MenuBarStoreCoverageTests {
  /// 构造携带指定单个挂载卷的测试系统指标快照。
  private func makeMountedVolumeSnapshot(diskPath: String) -> SystemMetricsSnapshot {
    let baseSnap = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    return SystemMetricsSnapshot(
      mode: .activePopover,
      disk: baseSnap.disk,
      memory: baseSnap.memory,
      cpu: baseSnap.cpu,
      network: baseSnap.network,
      battery: baseSnap.battery,
      trashTotalBytes: 0,
      externalDevices: [
        ExternalDeviceMetric(
          id: "ext:project",
          name: "ProjectSSD",
          kind: ExternalDeviceMetric.externalDiskKind,
          mountPath: diskPath
        )
      ]
    )
  }

  /// 验证蓝牙设备过滤以及无快照/低电量/SMART 异常/后台危急告警驱动的状态栏三态指示。
  @Test(
    "MenuBarStore filters bluetooth devices and derives healthy/warning/critical status bar indicator"
  )
  func bluetoothFilteringAndStatusBarIndicatorMatrix() async {
    let engine = FaultInjectingMenuBarEngine()
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let daemonEngine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let criticalAlert = HealthAlertEvent(
      id: "alert:crit",
      kind: .realtimeMalwareThreat,
      severity: .critical,
      title: "Critical Malware",
      detail: "Immediate action required",
      subjectKey: "malware:1",
      actionLabel: "Inspect",
      targetSection: "protection",
      createdAtEpochSecs: 1_775_000_000
    )
    daemonEngine.daemonMock.configure(alerts: [criticalAlert], offers: [])
    let daemon = BackgroundDaemonCoordinator(
      engine: daemonEngine,
      notificationPoster: InMemoryUserNotificationPoster(),
      mutationBus: WorkspaceMutationBus()
    )
    await daemon.refreshState()

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(store.statusBarIndicator.severity == .critical)

    await store.dismissHealthAlert(criticalAlert)
    #expect(store.statusBarIndicator.severity == .healthy)

    let baseSnap = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    let btDevice = ExternalDeviceMetric(
      id: "bt:airpods",
      name: "AirPods Pro",
      kind: ExternalDeviceMetric.bluetoothKind,
      batteryPercent: 80
    )
    let diskDevice = ExternalDeviceMetric(
      id: "disk:ssd",
      name: "MediaSSD",
      kind: ExternalDeviceMetric.externalDiskKind,
      mountPath: "/Volumes/MediaSSD"
    )
    let lowBatterySnap = SystemMetricsSnapshot(
      mode: .activePopover,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 200_000_000_000,
        availableBytes: 300_000_000_000,
        smartStatus: .verified
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 16_000_000_000, usedBytes: 8_000_000_000, pressure: .normal
      ),
      cpu: baseSnap.cpu,
      network: baseSnap.network,
      battery: BatteryMetricsSnapshot(
        isAvailable: true, chargePercent: 12, isCharging: false, isPluggedIn: false
      ),
      externalDevices: [btDevice, diskDevice]
    )
    engine.setSnapshot(lowBatterySnap)
    _ = await metrics.refreshNow()

    #expect(store.bluetoothDevices.map(\.id) == ["bt:airpods"])
    #expect(store.externalDisks.map(\.id) == ["disk:ssd"])
    #expect(store.statusBarIndicator.severity == .warning)

    let failingSmartSnap = SystemMetricsSnapshot(
      mode: .activePopover,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 200_000_000_000,
        availableBytes: 300_000_000_000,
        smartStatus: .failing
      ),
      memory: lowBatterySnap.memory,
      cpu: baseSnap.cpu,
      network: baseSnap.network,
      battery: BatteryMetricsSnapshot(
        isAvailable: true, chargePercent: 95, isCharging: false, isPluggedIn: true
      )
    )
    engine.setSnapshot(failingSmartSnap)
    _ = await metrics.refreshNow()
    #expect(store.statusBarIndicator.severity == .critical)
  }

  /// 验证面板展开期脏刷新、多卡片详情打开与 refreshAll 分发、外置卷按需预检及横幅/残留弹窗关闭。
  @Test(
    "MenuBarStore handles openDetail, refreshAll across cards, volume preview refresh, and UI dismissals"
  )
  func detailRoutingRefreshAllAndVolumePreviews() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-mb-cov-vol-\(UUID().uuidString)", isDirectory: true)
    let volumesDir = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskDir = volumesDir.appendingPathComponent("ProjectSSD", isDirectory: true)
    try FileManager.default.createDirectory(at: diskDir, withIntermediateDirectories: true)
    try Data(repeating: 0x22, count: 64).write(to: diskDir.appendingPathComponent(".DS_Store"))
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let engine = FaultInjectingMenuBarEngine()
    engine.setSnapshot(makeMountedVolumeSnapshot(diskPath: diskDir.path))
    let bus = WorkspaceMutationBus()
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let extService = ExternalVolumeUtilityService(
      engine: engine,
      volumeController: MenuBarStubVolumeController(),
      allowedVolumesRoot: volumesDir.path
    )
    let daemon = BackgroundDaemonCoordinator(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      notificationPoster: InMemoryUserNotificationPoster(),
      mutationBus: bus
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      externalVolumeService: extService,
      mutationBus: bus
    )

    bus.publish(.browserCareChanged(source: .performance))
    bus.publish(.tccPermissionsChanged(source: .protection, bundleID: nil))
    #expect(store.browserCareNeedsRefresh)
    #expect(store.protectionSummaryNeedsRefresh)

    store.handlePopoverOpen()
    for _ in 0..<25 where !store.hasLoadedBrowserCare || !store.protectionSummary.isLoaded {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(store.hasLoadedBrowserCare)
    #expect(store.protectionSummary.isLoaded)

    bus.publish(.malwareStateChanged(source: .malware, removedPaths: []))
    bus.publish(.browserCareChanged(source: .performance))
    #expect(!store.protectionSummaryNeedsRefresh)
    #expect(!store.browserCareNeedsRefresh)

    store.openDetail(.memory)
    await store.refreshAll()
    store.openDetail(.cpu)
    await store.refreshAll()
    #expect(!store.topCpuProcesses.isEmpty)
    store.openDetail(.protection)
    await store.refreshAll()
    store.openDetail(.connectedDevices)
    store.refreshExternalVolumePreviewsIfNeeded()
    for _ in 0..<25 where store.externalVolumePreviews[diskDir.path] == nil {
      try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(store.externalVolumePreviews[diskDir.path]?.candidates.count == 1)
    await store.refreshAll()

    store.publishFeedback(tone: .warning, message: "Temp warning")
    store.dismissFeedback()
    #expect(store.feedbackBanner == nil)

    let dummyOffer = TrashAppLeftoverOffer(
      id: "offer:close",
      appName: "CloseApp",
      bundleID: "com.close.app",
      trashedAppPath: "/Users/test/.Trash/CloseApp.app",
      leftoverPaths: [],
      totalLeftoverBytes: 0,
      detectedAtEpochSecs: 1_775_000_000
    )
    store.openLeftoverConfirmSheet(for: dummyOffer)
    store.closeLeftoverConfirmSheet()
    #expect(store.pendingLeftoverOfferForSheet == nil)
    #expect(store.leftoverSheetError == nil)

    store.handlePopoverClose()
    metrics.stop()
  }

  /// 验证释放内存 XPC 失败与异常回退、空结果/部分结果/异常反馈、全失败清倒废纸篓、外置卷错误与浏览器动作异常。
  @Test(
    "MenuBarStore surfaces errors cleanly across freeUpRam, emptyTrash, external volume, and BrowserCare"
  )
  func actionErrorAndFallbackPaths() async {
    let engine = FaultInjectingMenuBarEngine()
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let daemon = BackgroundDaemonCoordinator(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      notificationPoster: InMemoryUserNotificationPoster(),
      mutationBus: WorkspaceMutationBus()
    )

    let failedXPCRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubXPCTransport(
        output: PrivilegedHelperCommandOutput(succeeded: false, exitCode: 1, detail: "purge denied")
      )
    )
    let xpcFailStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: failedXPCRouter
    )
    await xpcFailStore.freeUpRam()
    #expect(xpcFailStore.feedbackBanner?.tone == .error)
    #expect(xpcFailStore.feedbackBanner?.message.contains("purge denied") == true)

    let throwingXPCRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: ThrowingXPCTransport()
    )
    engine.configureMaintenance(report: MaintenanceRunReport(results: []))
    let xpcFallbackStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: throwingXPCRouter
    )
    await xpcFallbackStore.freeUpRam()
    #expect(xpcFallbackStore.feedbackBanner?.tone == .success)

    engine.configureMaintenance(
      report: MaintenanceRunReport(results: [
        MaintenanceTaskResult(taskID: .freeUpRam, status: .partial, summary: "", detail: "")
      ])
    )
    await xpcFallbackStore.freeUpRam()
    #expect(xpcFallbackStore.feedbackBanner?.tone == .warning)

    engine.configureMaintenance(error: "maintenance daemon crashed")
    await xpcFallbackStore.freeUpRam()
    #expect(xpcFallbackStore.feedbackBanner?.tone == .error)
    #expect(xpcFallbackStore.feedbackBanner?.message.contains("maintenance daemon crashed") == true)

    engine.setCleanupFailure("Volume is read-only")
    let trashStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      mutationBus: WorkspaceMutationBus(),
      trashTargetsResolver: { _ in
        [MenuBarTrashTarget(volumeLabel: "Locked", path: "/Volumes/Locked/.Trashes/501")]
      }
    )
    trashStore.requestEmptyTrashConfirmation()
    let trashOK = await trashStore.confirmAndEmptyTrash()
    #expect(!trashOK)
    #expect(trashStore.feedbackBanner?.tone == .error)
    #expect(trashStore.feedbackBanner?.message.contains("Volume is read-only") == true)

    let cleanInvalidVol = await trashStore.cleanHiddenFiles(forVolumePath: "/System/Library")
    #expect(!cleanInvalidVol)
    #expect(trashStore.feedbackBanner?.tone == .error)

    engine.setBrowserCareError("native host timeout")
    let bcOK = await trashStore.closeDuplicateBrowserTabsFromMenuBar()
    #expect(!bcOK)
    #expect(trashStore.feedbackBanner?.tone == .error)
    #expect(trashStore.feedbackBanner?.message.contains("native host timeout") == true)
  }

  /// 验证 discoverDefaultTrashTargets 发现真实外置卷 .Trashes/<uid> 目录并拒绝符号链接伪造目标。
  @Test("discoverDefaultTrashTargets finds real external volume trash dirs and rejects symlinks")
  func discoverDefaultTrashTargetsExternalVolumeAndSymlinkRejection() throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-mb-trash-disc-\(UUID().uuidString)", isDirectory: true)
    let realDisk = tempRoot.appendingPathComponent("RealDisk", isDirectory: true)
    let symlinkDisk = tempRoot.appendingPathComponent("SymlinkDisk", isDirectory: true)
    let uid = String(Darwin.geteuid())
    let realTrashDir = realDisk.appendingPathComponent(".Trashes/\(uid)", isDirectory: true)
    let symlinkTrashesParent = symlinkDisk.appendingPathComponent(".Trashes", isDirectory: true)
    let symlinkTrash = symlinkTrashesParent.appendingPathComponent(uid)
    let decoyTarget = tempRoot.appendingPathComponent("Decoy", isDirectory: true)

    try FileManager.default.createDirectory(at: realTrashDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(
      at: symlinkTrashesParent, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: decoyTarget, withIntermediateDirectories: true)
    try FileManager.default.createSymbolicLink(at: symlinkTrash, withDestinationURL: decoyTarget)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let baseSnap = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: .activePopover)
    let snap = SystemMetricsSnapshot(
      mode: .activePopover,
      disk: baseSnap.disk,
      memory: baseSnap.memory,
      cpu: baseSnap.cpu,
      network: baseSnap.network,
      battery: baseSnap.battery,
      externalDevices: [
        ExternalDeviceMetric(
          id: "ext:real",
          name: "RealDisk",
          kind: ExternalDeviceMetric.externalDiskKind,
          mountPath: realDisk.path
        ),
        ExternalDeviceMetric(
          id: "ext:symlink",
          name: "SymlinkDisk",
          kind: ExternalDeviceMetric.externalDiskKind,
          mountPath: symlinkDisk.path
        ),
      ]
    )

    let discovered = MenuBarStore.discoverDefaultTrashTargets(from: snap)
    #expect(discovered.contains { $0.volumeLabel == "RealDisk" && $0.path == realTrashDir.path })
    #expect(!discovered.contains { $0.volumeLabel == "SymlinkDisk" })
  }
}
