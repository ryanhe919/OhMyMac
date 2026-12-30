// 覆盖 Wave 2-C 性能治理告警弹窗防竞态、跨模块同步、活动广播、特权守护进程路由与单一真源谓词回归测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeaturePerformance

/// 记录特权 XPC 守护进程命令并支持模拟连接不可用回退的测试传输桩。
private final class LaunchctlXPCTransportStub: PrivilegedHelperXPCTransporting, @unchecked Sendable
{
  private let failUnavailable: Bool
  private let commandsBox = Mutex<[PrivilegedWhitelistedCommand]>([])

  /// 初始化可选模拟连接断开的 XPC 守护进程传输桩。
  init(failUnavailable: Bool = false) {
    self.failUnavailable = failUnavailable
  }

  /// 记录收到的白名单命令并按配置返回成功或抛出连接不可达错误。
  func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    commandsBox.withLock { $0.append(command) }
    if failUnavailable {
      throw PrivilegedXPCTransportError.connectionUnavailable("mock helper unavailable")
    }
    return PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "xpc-daemon-ok")
  }

  /// 返回模拟健康检查信息。
  func queryHealth() async throws -> PrivilegedHelperHealthInfo {
    PrivilegedHelperHealthInfo(
      protocolVersion: PrivilegedHelperConstants.protocolVersion,
      helperVersion: PrivilegedHelperConstants.helperVersion,
      capabilities: PrivilegedCapability.allCases
    )
  }

  /// 返回已送达 XPC 传输层的命令记录快照。
  func recordedCommands() -> [PrivilegedWhitelistedCommand] {
    commandsBox.withLock { $0 }
  }
}

/// 包装模拟引擎并统计总览刷新、浏览器刷新与取消-only 维护报告的回归测试替身。
private final class CountingPerformanceEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  private var overviewFetchCountStorage = 0
  private var browserCareOverviewCountStorage = 0
  private var returnAllCancelledMaintenance = false
  private var zeroAffectedBrowserCare = false

  /// 使用模拟引擎与可选行为覆盖初始化计数型性能测试引擎。
  init(
    scenario: MockOhMyMacEngine.Scenario = .populated,
    returnAllCancelledMaintenance: Bool = false,
    zeroAffectedBrowserCare: Bool = false
  ) {
    self.base = MockOhMyMacEngine(scenario: scenario, simulatedDelayMs: 0)
    self.returnAllCancelledMaintenance = returnAllCancelledMaintenance
    self.zeroAffectedBrowserCare = zeroAffectedBrowserCare
  }

  var overviewFetchCount: Int { lock.withLock { overviewFetchCountStorage } }
  var browserCareOverviewCount: Int { lock.withLock { browserCareOverviewCountStorage } }

  /// 转发健康信息。
  func health() -> CoreHealthInfo { base.health() }
  /// 转发缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 转发软件扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 转发路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 转发应用存储分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 转发过期检查。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }
  /// 转发升级调用。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await base.runBrewUpgrade(
      operationID: operationID, tokens: tokens, isCask: isCask,
      onLog: onLog, onSudoPrompt: onSudoPrompt
    )
  }
  /// 转发取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 计数并返回维护概览。
  func maintenanceOverview() async -> MaintenanceOverview {
    lock.withLock { overviewFetchCountStorage += 1 }
    return await base.maintenanceOverview()
  }
  /// 按配置返回全取消维护报告或转发底层模拟执行。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    if lock.withLock({ returnAllCancelledMaintenance }) {
      return MaintenanceRunReport(
        results: request.taskIDs.map {
          MaintenanceTaskResult(taskID: $0, status: .cancelled, summary: "cancelled", detail: "")
        },
        succeededCount: 0,
        failedCount: 0,
        blockedCount: 0
      )
    }
    return try await base.runMaintenanceTasks(
      request, onLog: onLog, onSudoPrompt: onSudoPrompt
    )
  }
  /// 转发全局启动项扫描。
  func scanGlobalStartupItems() async -> GlobalStartupInventory {
    await base.scanGlobalStartupItems()
  }
  /// 转发后台启动项启停。
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await base.setLaunchItemEnabled(request, onLog: onLog, onSudoPrompt: onSudoPrompt)
  }
  /// 转发进程采样。
  func sampleRunningProcesses() async throws -> ProcessSnapshot {
    try await base.sampleRunningProcesses()
  }
  /// 转发进程终止。
  func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult {
    try await base.terminateProcess(
      pid: pid, signal: signal, expectedName: expectedName,
      expectedExecutablePath: expectedExecutablePath
    )
  }
  /// 计数并返回浏览器管家总览。
  func browserCareOverview() -> BrowserCareOverview {
    lock.withLock { browserCareOverviewCountStorage += 1 }
    return base.browserCareOverview()
  }
  /// 按配置返回零受影响标签或转发浏览器管家清理动作。
  func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    if lock.withLock({ zeroAffectedBrowserCare }) {
      return BrowserCareActionResult(
        succeeded: true, action: request.action, affectedTabs: 0,
        skippedProtectedTabs: 2, summary: "No tabs changed"
      )
    }
    return try await base.executeBrowserCareAction(request)
  }
  /// 转发注册浏览器宿主清单。
  func registerBrowserCareHost(
    _ request: BrowserCareRegisterRequest
  ) throws -> [BrowserCareHostInstallEntry] {
    try base.registerBrowserCareHost(request)
  }
  /// 转发卸载浏览器宿主清单。
  func unregisterBrowserCareHost(
    browsers: [ChromiumBrowserKind]
  ) throws -> [BrowserCareHostInstallEntry] {
    try base.unregisterBrowserCareHost(browsers: browsers)
  }
  /// 转发活动历史记录写入。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try base.recordActivity(event)
  }
  /// 转发活动历史查询。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    try base.listActivities(limit: limit, module: module)
  }
}

/// 覆盖 Wave 2-C 性能治理全部修复项的回归测试套件。
@MainActor
@Suite("Unit: FeaturePerformance Wave 2-C Regressions")
struct PerformanceStoreWave2RegressionTests {
  /// 验证 SwiftUI 弹窗先清空 pendingTrashStartupItem 后显式传参仍能安全移入废纸篓并广播全部事件。
  @Test("Explicit confirmTrashStartupItem succeeds after alert dismiss clears pending state")
  func confirmTrashStartupItemImmuneToAlertDismissRace() async throws {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-w2c-startup-trash-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let plistURL = tempDir.appendingPathComponent("com.example.w2c.orphan.plist")
    try Data("<plist/>".utf8).write(to: plistURL)

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let orphan = GlobalStartupItem(
      id: "user_launch_agent:\(plistURL.path)",
      label: "com.example.w2c.orphan",
      displayName: "Orphan Tool",
      kind: .userLaunchAgent,
      plistPath: plistURL.path,
      isEnabled: true,
      isOrphaned: true,
      canToggleDirectly: true,
      canRemoveToTrash: true
    )
    engine.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [orphan], orphanedCount: 1)
    )
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let store = PerformanceStore(engine: engine, mutationBus: bus)
    await store.loadStartupItemsIfNeeded()
    store.requestTrashStartupItem(orphan)
    let captured = try #require(store.pendingTrashStartupItem)
    store.cancelTrashStartupItem()
    #expect(store.pendingTrashStartupItem == nil)

    await store.confirmTrashStartupItem(captured)
    #expect(!FileManager.default.fileExists(atPath: plistURL.path))
    #expect(store.startupInventory.backgroundItems.isEmpty)
    #expect(events.contains(.activityRecorded(source: .performance)))
    #expect(
      events.contains {
        if case .launchItemsChanged(let src, _) = $0 { return src == .performance }
        return false
      })
  }

  /// 验证 .launchctlDaemon 优先通过特权 XPC 助手免密执行、写入活动历史，并在连接不可用时无缝回退 Askpass。
  @Test("Global launch daemon routes through XPC helper first and falls back cleanly to askpass")
  func launchctlDaemonRoutesThroughXPCHelperWithAskpassFallback() async throws {
    let daemon = GlobalStartupItem(
      id: "global_launch_daemon:/Library/LaunchDaemons/com.example.w2c.daemon.plist",
      label: "com.example.w2c.daemon",
      displayName: "W2C Daemon",
      kind: .globalLaunchDaemon,
      plistPath: "/Library/LaunchDaemons/com.example.w2c.daemon.plist",
      isEnabled: true,
      isRunning: true,
      runningPID: 4040,
      isAppleSystem: false,
      requiresAdmin: true,
      canToggleDirectly: true,
      canRemoveToTrash: false
    )
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    engine.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [daemon], runningCount: 1)
    )
    let xpc = LaunchctlXPCTransportStub(failUnavailable: false)
    let router = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: xpc
    )
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let store = PerformanceStore(
      engine: engine,
      mutationBus: bus,
      privilegedRouter: router
    )
    await store.loadStartupItemsIfNeeded()
    await store.toggleStartupItem(daemon, enabled: false)

    #expect(
      xpc.recordedCommands() == [
        .launchctlDaemon(
          action: .disable,
          label: daemon.label,
          plistPath: "/Library/LaunchDaemons/com.example.w2c.daemon.plist"
        )
      ]
    )
    #expect(store.pendingSudoPrompt == nil)
    #expect(store.startupInventory.backgroundItems.first?.isEnabled == false)
    #expect(events.contains(.activityRecorded(source: .performance)))
    let recorded = try engine.listActivities(limit: 5, module: .performance)
    #expect(recorded.contains { $0.action == "toggle_launch_item" && $0.status == .succeeded })

    let failingXpc = LaunchctlXPCTransportStub(failUnavailable: true)
    let fallbackRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: failingXpc
    )
    let fallbackStore = PerformanceStore(
      engine: engine,
      mutationBus: bus,
      sudoPasswordValidator: { $0 == "admin-ok" ? .valid : .incorrectPassword },
      privilegedRouter: fallbackRouter
    )
    await fallbackStore.loadStartupItemsIfNeeded()
    let disabledDaemon = try #require(fallbackStore.startupInventory.backgroundItems.first)
    let toggleTask = Task { await fallbackStore.toggleStartupItem(disabledDaemon, enabled: true) }
    for _ in 0..<80 where fallbackStore.pendingSudoPrompt == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(fallbackStore.pendingSudoPrompt != nil)
    let res = await fallbackStore.submitSudoPassword("admin-ok")
    #expect(res == .valid)
    await toggleTask.value
    #expect(fallbackStore.startupInventory.backgroundItems.first?.isEnabled == true)
  }

  /// 验证外部维护完成刷新总览、手动刷新启动项清除脏标记、终止进程同步更新启动项与广播事件。
  @Test("Sync gaps: external maintenance refresh, stale flag reset, and process termination sync")
  func syncGapsMaintenanceRefreshStaleResetAndProcessTermination() async throws {
    let engine = CountingPerformanceEngine()
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let store = PerformanceStore(
      engine: engine,
      mutationBus: bus,
      runningAppOverlayProvider: { [:] }
    )
    await store.loadOverviewIfNeeded()
    let fetchesBefore = engine.overviewFetchCount

    bus.publish(.maintenanceCompleted(source: .menuBar))
    for _ in 0..<80 where engine.overviewFetchCount == fetchesBefore {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.overviewFetchCount == fetchesBefore + 1)

    await store.loadStartupItemsIfNeeded()
    bus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 0))
    #expect(store.needsStartupRefresh)
    await store.refreshStartupItems()
    #expect(!store.needsStartupRefresh)

    let linkedStartup = GlobalStartupItem(
      id: "user_launch_agent:/tmp/linked.plist",
      label: "com.example.linked",
      displayName: "Linked Worker",
      kind: .userLaunchAgent,
      plistPath: "/tmp/linked.plist",
      isEnabled: true,
      isRunning: true,
      runningPID: 9308,
      cpuPercentTenths: 120,
      memoryBytes: 64_000_000
    )
    engine.base.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [linkedStartup], runningCount: 1)
    )
    await store.refreshStartupItems()
    await store.loadProcessesIfNeeded()

    let targetProc = try #require(store.processSnapshot.processes.first { $0.pid == 9308 })
    events.removeAll()
    await store.confirmTerminateProcess(
      PendingProcessQuitRequest(process: targetProc, signal: .forceKill)
    )
    #expect(store.needsStartupRefresh)
    #expect(store.startupInventory.backgroundItems.first?.isRunning == false)
    #expect(store.startupInventory.backgroundItems.first?.runningPID == nil)
    #expect(store.startupRunningCount == 0)
    #expect(
      events.contains(
        .processTerminated(
          source: .performance,
          pid: targetProc.pid,
          bundleID: targetProc.bundleID,
          processName: targetProc.name
        )
      )
    )
    #expect(events.contains(.activityRecorded(source: .performance)))
  }

  /// 验证浏览器管家宿主注册注销广播、闲置阈值切换刷新及仅在影响标签数大于零与实际运行维护时发活动广播。
  @Test("Browser Care broadcasts, idle threshold refresh, and cancelled-only maintenance guard")
  func browserCareBroadcastsIdleThresholdAndCancelledMaintenanceGuard() async {
    let cancelledEngine = CountingPerformanceEngine(
      returnAllCancelledMaintenance: true,
      zeroAffectedBrowserCare: true
    )
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let store = PerformanceStore(engine: cancelledEngine, mutationBus: bus)
    await store.loadOverviewIfNeeded()
    await store.runSelectedTasks()
    #expect(!events.contains(.maintenanceCompleted(source: .performance)))
    #expect(!events.contains(.activityRecorded(source: .performance)))

    await store.loadBrowserCareIfNeeded()
    let fetchesBefore = cancelledEngine.browserCareOverviewCount
    await store.updateBrowserCareIdleMinutes(15)
    #expect(store.browserCareIdleMinutes == 15)
    #expect(store.browserCareSnapshotIdleMinutes == 30)
    #expect(cancelledEngine.browserCareOverviewCount == fetchesBefore + 1)

    events.removeAll()
    await store.closeDuplicateBrowserTabs()
    #expect(events.contains(.browserCareChanged(source: .performance)))
    #expect(!events.contains(.activityRecorded(source: .performance)))

    let activeEngine = CountingPerformanceEngine(zeroAffectedBrowserCare: false)
    let activeStore = PerformanceStore(engine: activeEngine, mutationBus: bus)
    await activeStore.loadBrowserCareIfNeeded()
    events.removeAll()
    await activeStore.discardInactiveBrowserTabs(minIdleMinutes: 15)
    #expect(activeStore.browserCareSnapshotIdleMinutes == 15)
    #expect(events.contains(.activityRecorded(source: .performance)))

    events.removeAll()
    let extID = "abcdefghijklmnopabcdefghijklmnop"
    let registered = await activeStore.registerBrowserCareHost(
      extensionID: extID, browsers: [.chrome]
    )
    #expect(registered)
    #expect(events.contains(.browserCareChanged(source: .performance)))

    events.removeAll()
    let unregistered = await activeStore.unregisterBrowserCareHost(browsers: [.chrome])
    #expect(unregistered)
    #expect(events.contains(.browserCareChanged(source: .performance)))
  }

  /// 验证 PerformanceStore.hasActiveOperations 与三个单一真源谓词准确表达业务资格。
  @Test("hasActiveOperations and canonical ProcessSample, GlobalStartupItem, and admin predicates")
  func activeOperationsAndCanonicalPredicates() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine, mutationBus: WorkspaceMutationBus())
    #expect(!store.hasActiveOperations)

    store.isRunning = true
    #expect(store.hasActiveOperations)
    store.isRunning = false
    store.isRunningBrowserCareAction = true
    #expect(store.hasActiveOperations)
    store.isRunningBrowserCareAction = false
    store.togglingStartupItemIDs.insert("s1")
    #expect(store.hasActiveOperations)
    store.togglingStartupItemIDs.removeAll()
    store.isLoadingOverview = true
    #expect(store.hasActiveOperations)
    store.isLoadingOverview = false
    store.isLoadingStartupItems = true
    #expect(store.hasActiveOperations)
    store.isLoadingStartupItems = false
    store.isSamplingProcesses = true
    #expect(store.hasActiveOperations)
    store.isSamplingProcesses = false
    store.isLoadingBrowserCare = true
    #expect(store.hasActiveOperations)
    store.isLoadingBrowserCare = false
    #expect(!store.hasActiveOperations)

    let normalProc = ProcessSample(
      pid: 99999, ppid: 1, name: "Worker", userName: "demo",
      cpuPercentTenths: 10, memoryBytes: 1024, cpuTimeSecs: 1
    )
    let systemProc = ProcessSample(
      pid: 200, ppid: 1, name: "WindowServer", userName: "root",
      cpuPercentTenths: 10, memoryBytes: 1024, cpuTimeSecs: 1, isSystemProtected: true
    )
    let pidOne = ProcessSample(
      pid: 1, ppid: 0, name: "launchd", userName: "root",
      cpuPercentTenths: 1, memoryBytes: 1024, cpuTimeSecs: 1
    )
    let hostPID = UInt32(ProcessInfo.processInfo.processIdentifier)
    let disguisedSelf = ProcessSample(
      pid: hostPID, ppid: 1, name: "Self", userName: "demo",
      cpuPercentTenths: 1, memoryBytes: 1024, cpuTimeSecs: 1
    )
    #expect(normalProc.canTerminate)
    #expect(!systemProc.canTerminate)
    #expect(!pidOne.canTerminate)
    #expect(!disguisedSelf.canTerminate)

    let trashableStartup = GlobalStartupItem(
      id: "t1", label: "com.demo.agent", displayName: "Demo", kind: .userLaunchAgent,
      plistPath: "/tmp/com.demo.agent.plist", isEnabled: true, canRemoveToTrash: true
    )
    let adminStartup = GlobalStartupItem(
      id: "t2", label: "com.demo.daemon", displayName: "Demo", kind: .globalLaunchDaemon,
      plistPath: "/Library/LaunchDaemons/com.demo.daemon.plist", isEnabled: true,
      requiresAdmin: true, canRemoveToTrash: true
    )
    let pathlessStartup = GlobalStartupItem(
      id: "t3", label: "com.demo.login", displayName: "Demo", kind: .loginItem,
      plistPath: nil, isEnabled: true, canRemoveToTrash: true
    )
    #expect(trashableStartup.canTrashDirectly)
    #expect(!adminStartup.canTrashDirectly)
    #expect(!pathlessStartup.canTrashDirectly)

    let customDescriptor = MaintenanceTaskDescriptor(
      id: .speedUpMail, title: "Mail", summary: "Mail",
      risk: .requiresAdmin, requiresAdmin: true,
      supportsVolumeSelection: false, recommendedSelected: false
    )
    #expect(PerformanceStore.taskRequiresAdmin(.speedUpMail, in: [customDescriptor]))
    #expect(!PerformanceStore.taskRequiresAdmin(.speedUpMail, in: []))
    #expect(PerformanceStore.taskRequiresAdmin(.freeUpRam, in: []))
  }
}
