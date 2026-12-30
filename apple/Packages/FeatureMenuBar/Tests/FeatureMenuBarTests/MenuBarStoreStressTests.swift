// 验证 FeatureMenuBar 在高频切换卡片、并发释放内存与快速开合菜单栏面板场景下的代际隔离与并发锁稳定性。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 零副作用的压测硬件覆盖采集桩。
private struct StressHardwareCollector: HardwareMetricsOverlayCollecting {
  /// 返回空硬件覆盖快照。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay { MacOSHardwareOverlay() }
}

/// 通过显式门控协同控制异步释放内存与慢速进程采样的并发压测协调器。
private actor StressGateActor {
  private var ramCalls = 0
  private var ramStarted = false
  private var ramStartedWaiter: CheckedContinuation<Void, Never>?
  private var ramReleaseWaiter: CheckedContinuation<Void, Never>?
  private var slowProcCalls = 0
  private var slowProcRelease: CheckedContinuation<Void, Never>?
  private var slowProcStartedWaiter: CheckedContinuation<Void, Never>?
  private var slowProcHasStarted = false
  private var blockFirstProcessCall = false

  /// 启用对首次进程采样请求的挂起门控。
  func enableFirstProcessGate() {
    blockFirstProcessCall = true
    slowProcHasStarted = false
  }

  /// 等待首次慢速进程采样进入挂起态。
  func awaitSlowProcessStarted() async {
    if slowProcHasStarted { return }
    await withCheckedContinuation { cont in slowProcStartedWaiter = cont }
  }

  /// 放行挂起中的慢速进程采样。
  func releaseSlowProcess() {
    slowProcRelease?.resume()
    slowProcRelease = nil
  }

  /// 执行受门控的进程采样：首次挂起后返回旧进程样本，后续立即返回最新样本。
  func performProcessSample() async -> ProcessSnapshot {
    slowProcCalls += 1
    if blockFirstProcessCall && slowProcCalls == 1 {
      slowProcHasStarted = true
      slowProcStartedWaiter?.resume()
      slowProcStartedWaiter = nil
      await withCheckedContinuation { cont in slowProcRelease = cont }
      return ProcessSnapshot(
        processes: [
          ProcessSample(
            pid: 9999,
            ppid: 1,
            name: "StaleOldProcess",
            userName: "test",
            cpuPercentTenths: 990,
            memoryBytes: 9_000_000_000,
            cpuTimeSecs: 100
          )
        ],
        totalProcessCount: 1
      )
    }
    return ProcessSnapshot(
      processes: [
        ProcessSample(
          pid: 1001,
          ppid: 1,
          name: "FreshLiveProcess",
          userName: "test",
          cpuPercentTenths: 320,
          memoryBytes: 2_000_000_000,
          cpuTimeSecs: 25
        )
      ],
      totalProcessCount: 1
    )
  }

  /// 等待首个释放内存任务进入引擎执行。
  func awaitRamStarted() async {
    if ramStarted { return }
    await withCheckedContinuation { cont in ramStartedWaiter = cont }
  }

  /// 放行挂起中的首个释放内存任务。
  func releaseRam() {
    ramReleaseWaiter?.resume()
    ramReleaseWaiter = nil
  }

  /// 记录释放内存调用次数并挂起首次调用以验证并发互斥锁。
  func performRamMaintenance() async -> MaintenanceRunReport {
    ramCalls += 1
    if ramCalls == 1 {
      ramStarted = true
      ramStartedWaiter?.resume()
      ramStartedWaiter = nil
      await withCheckedContinuation { cont in ramReleaseWaiter = cont }
    }
    return MaintenanceRunReport(
      results: [
        MaintenanceTaskResult(
          taskID: .freeUpRam,
          status: .succeeded,
          summary: "Memory freed",
          detail: "OK"
        )
      ],
      succeededCount: 1
    )
  }

  /// 返回实际透传至底层引擎的释放内存调用总次数。
  func totalRamCalls() -> Int { ramCalls }
}

/// 将进程采样与释放内存委托给门控协程的并发压测引擎。
private final class StressGatedEngine: OhMyMacEngineProtocol, Sendable {
  let gate = StressGateActor()
  private let base = MockOhMyMacEngine(simulatedDelayMs: 0)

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
  /// 委托基础引擎校验可移除路径。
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
  /// 模拟固定成功。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool { true }
  /// 模拟清理成功。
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
  /// 模拟安装包安装成功。
  func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 记录操作取消。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 返回模拟系统硬件指标快照。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(mode: mode)
  }
  /// 返回模拟网络测速结果。
  func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    MockOhMyMacEngine.sampleSpeedTestResult
  }
  /// 委托门控协程执行进程采样以复现乱序完成竞态。
  func sampleRunningProcesses() async throws -> ProcessSnapshot {
    await gate.performProcessSample()
  }
  /// 委托门控协程执行释放内存以验证并发互斥锁。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    await gate.performRamMaintenance()
  }
}

/// 覆盖高频切换卡片、并发互斥锁与连续刷新稳定性的菜单栏压力测试套件。
@Suite("MenuBarStoreStressTests")
struct MenuBarStoreStressTests {
  /// 验证并发重复触发 Free Up RAM 时互斥锁确保底层仅执行一次而不发生重入风暴。
  @Test("Concurrent Free Up RAM triggers execute exactly once under mutation lock")
  @MainActor
  func concurrentFreeRamHonorsMutationLock() async {
    let engine = StressGatedEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: StressHardwareCollector()
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    let firstTask = Task { @MainActor in
      await store.freeUpRam()
    }
    await engine.gate.awaitRamStarted()
    #expect(store.isFreeingRam)

    let secondTask = Task { @MainActor in
      await store.freeUpRam()
    }
    let thirdTask = Task { @MainActor in
      await store.freeUpRam()
    }
    await secondTask.value
    await thirdTask.value

    await engine.gate.releaseRam()
    await firstTask.value

    #expect(!store.isFreeingRam)
    #expect(await engine.gate.totalRamCalls() == 1)
  }

  /// 验证在高频卡片切换时迟到的旧进程采样结果被代际号拦截，不会覆盖新详情页数据。
  @Test("Rapid card switching discards stale out-of-order process fetch via generation guard")
  @MainActor
  func rapidCardSwitchingDiscardsStaleFetchResults() async {
    let engine = StressGatedEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: StressHardwareCollector()
    )
    _ = await coordinator.refreshNow()
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    await engine.gate.enableFirstProcessGate()
    store.openDetail(.memory)
    await engine.gate.awaitSlowProcessStarted()

    store.openDetail(.wifi)
    store.openDetail(.trash)
    store.openDetail(.cpu)
    await store.loadTopProcessesNow()
    #expect(store.topCpuProcesses.first?.name == "FreshLiveProcess")

    await engine.gate.releaseSlowProcess()
    await Task.yield()
    await Task.yield()

    #expect(store.topCpuProcesses.first?.name == "FreshLiveProcess")
    #expect(!store.topMemoryProcesses.contains { $0.name == "StaleOldProcess" })
  }

  /// 验证高频交替开关下拉面板与刷新指标 60 轮后状态保持一致且无任务泄漏。
  @Test("Rapid popover open/close and refresh cycles leave clean background state")
  @MainActor
  func rapidPopoverOpenCloseCyclesRemainStable() async {
    let engine = StressGatedEngine()
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: StressHardwareCollector(),
      sleep: { _ in
        try await withCheckedThrowingContinuation {
          (cont: CheckedContinuation<Void, any Error>) in
          cont.resume(throwing: CancellationError())
        }
      }
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    for round in 0..<60 {
      store.handlePopoverOpen()
      let card = MenuBarCardKind.allCases[round % MenuBarCardKind.allCases.count]
      store.openDetail(card)
      if round % 10 == 0 {
        await store.refreshAll()
      }
      store.handlePopoverClose()
    }

    #expect(!store.isPopoverOpen)
    #expect(store.selectedCard == nil)
    #expect(store.pendingTrashConfirmation == nil)
    #expect(coordinator.samplingMode == .background)
    coordinator.stop()
  }
}
