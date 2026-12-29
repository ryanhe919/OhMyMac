// 为 FeatureMenuBar Wave 2 回归测试提供共享事件记录器、XPC 传输桩、引擎替身与离线 AI 服务桩。

import Foundation
import OhMyMacCore

@testable import FeatureMenuBar

/// 线程安全记录菜单栏跨模块总线事件序列的测试记录器。
final class MenuBarBusRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private var events: [WorkspaceMutationEvent] = []

  /// 初始化空事件记录器。
  init() {}

  /// 追加一条捕获到的跨模块变更事件。
  func append(_ event: WorkspaceMutationEvent) {
    lock.withLock { events.append(event) }
  }

  /// 返回当前全部事件快照。
  var snapshot: [WorkspaceMutationEvent] {
    lock.withLock { events }
  }

  /// 清空历史事件缓存以便分段校验。
  func clear() {
    lock.withLock { events.removeAll() }
  }
}

/// 模拟已激活 XPC 助手的传输桩以确定性测试 MenuBarStore.freeUpRam 特权快速路径。
struct StubXPCTransport: PrivilegedHelperXPCTransporting, Sendable {
  let output: PrivilegedHelperCommandOutput

  /// 返回预设的 XPC 特权命令执行输出。
  func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    output
  }

  /// 返回健康可用的特权助手元信息。
  func queryHealth() async throws -> PrivilegedHelperHealthInfo {
    PrivilegedHelperHealthInfo(
      protocolVersion: 1,
      helperVersion: "1.0.0",
      capabilities: [.purgeRAM]
    )
  }
}

/// 支持注入自定义维护报告、浏览器管家结果、恶意软件状态并记录指标采样与对账次数的菜单栏回归测试引擎。
final class MenuBarWave2Engine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  private var snapshotOverride: SystemMetricsSnapshot?
  private var malwareStatusOverride: MalwareStatusOverview?
  private var maintenanceOverride: MaintenanceRunReport?
  private var browserCareOverride: BrowserCareActionResult?
  private var cleanupOutcomes: [String: CleanupActionOutcome] = [:]
  private var recordedActivitiesList: [NewActivityEvent] = []
  private var reconciledBatchesList: [(paths: [String], trashEmptied: Bool)] = []
  private var sampleMetricsCalls = 0
  private var sampleProcessesCalls = 0
  private var browserCareOverviewCalls = 0

  /// 初始化菜单栏 Wave 2 回归测试专用引擎替身。
  init(base: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)) {
    self.base = base
  }

  /// 覆盖系统指标快照。
  func setSnapshot(_ snapshot: SystemMetricsSnapshot?) {
    lock.withLock { snapshotOverride = snapshot }
  }

  /// 覆盖恶意软件状态总览。
  func setMalwareStatus(_ status: MalwareStatusOverview?) {
    lock.withLock { malwareStatusOverride = status }
  }

  /// 覆盖维护任务执行报告。
  func setMaintenanceReport(_ report: MaintenanceRunReport?) {
    lock.withLock { maintenanceOverride = report }
  }

  /// 覆盖浏览器管家执行结果。
  func setBrowserCareResult(_ result: BrowserCareActionResult?) {
    lock.withLock { browserCareOverride = result }
  }

  /// 配置指定路径的废纸篓清空回执。
  func setCleanupOutcome(_ outcome: CleanupActionOutcome, forPath path: String) {
    lock.withLock { cleanupOutcomes[path] = outcome }
  }

  /// 返回记录的活动审计事件列表。
  var recordedActivities: [NewActivityEvent] {
    lock.withLock { recordedActivitiesList }
  }

  /// 返回记录的路径对账批次列表。
  var recordedReconciledBatches: [(paths: [String], trashEmptied: Bool)] {
    lock.withLock { reconciledBatchesList }
  }

  /// 返回累计执行的系统指标采样调用次数。
  var metricsSampleCount: Int {
    lock.withLock { sampleMetricsCalls }
  }

  /// 返回累计执行的实时进程采样调用次数。
  var processSampleCount: Int {
    lock.withLock { sampleProcessesCalls }
  }

  /// 返回累计执行的浏览器管家总览读取次数。
  var browserCareFetchCount: Int {
    lock.withLock { browserCareOverviewCalls }
  }

  /// 返回基础健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 委托基础引擎扫描软件。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 放行非系统测试路径。
  func validateRemovablePath(_ path: String) throws -> Bool { !path.hasPrefix("/System/") }
  /// 委托基础引擎检查应用占用。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础引擎扫描全局空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 委托基础引擎检查过期包。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }
  /// 委托基础引擎升级包。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础引擎取消操作。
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
  /// 委托基础引擎查询或返回自定义恶意软件状态总览。
  func malwareStatus() throws -> MalwareStatusOverview {
    if let custom = lock.withLock({ malwareStatusOverride }) {
      return custom
    }
    return try base.malwareStatus()
  }

  /// 计数并返回系统指标快照。
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    let custom = lock.withLock { () -> SystemMetricsSnapshot? in
      sampleMetricsCalls += 1
      return snapshotOverride
    }
    if let custom { return custom }
    return await base.sampleSystemMetrics(mode: mode)
  }

  /// 计数并采样实时运行进程。
  func sampleRunningProcesses() async throws -> ProcessSnapshot {
    lock.withLock { sampleProcessesCalls += 1 }
    return try await base.sampleRunningProcesses()
  }

  /// 计数并返回浏览器管家实时总览。
  func browserCareOverview() -> BrowserCareOverview {
    lock.withLock { browserCareOverviewCalls += 1 }
    return base.browserCareOverview()
  }

  /// 返回定制或默认浏览器管家动作执行结果。
  func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    if let custom = lock.withLock({ browserCareOverride }) {
      return custom
    }
    return try await base.executeBrowserCareAction(request)
  }

  /// 返回定制或默认系统维护任务执行报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    if let custom = lock.withLock({ maintenanceOverride }) {
      return custom
    }
    return try await base.runMaintenanceTasks(request, onLog: onLog)
  }

  /// 执行废纸篓卷清理回执查找。
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    if let custom = lock.withLock({ cleanupOutcomes[request.targetPath] }) {
      return custom
    }
    return CleanupActionOutcome(
      itemID: request.itemID,
      succeeded: true,
      reclaimedBytes: 1_024,
      message: "Emptied"
    )
  }

  /// 记录活动审计事件并转发至基础引擎。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    lock.withLock { recordedActivitiesList.append(event) }
    return try base.recordActivity(event)
  }

  /// 记录路径对账批次并转发至基础引擎。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    lock.withLock {
      reconciledBatchesList.append((paths: removedPaths, trashEmptied: trashEmptied))
    }
    return try base.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }
}

/// 固定返回全部条目为 safeToProceed 的轻量菜单栏 AI 复核测试桩。
struct AlwaysSafeMenuBarAIService: AIReviewServicing, Sendable {
  /// 为所有残留条目返回高置信度 safeToProceed 结论以测试 appBinary 护栏与作用域隔离。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: .safeToProceed,
        confidence: 0.95,
        summary: "Safe",
        rationale: "Test",
        suggestedAction: "Remove",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(items.count)",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回默认模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    [provider.defaultModelID]
  }

  /// 返回模拟连接成功结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: provider.defaultModelID,
      succeeded: true,
      latencyMillis: 5,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}
