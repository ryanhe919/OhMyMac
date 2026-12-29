// 为 FeatureCloudEmail Wave 2 回归测试提供共享事件时间线记录器、可编程引擎替身与离线安全 AI 服务桩。

import Foundation
import OhMyMacCore

@testable import FeatureCloudEmail

/// 线程安全记录跨模块事件与引擎对账顺序的测试记录器。
final class CloudTimelineRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private var entries: [String] = []
  private var events: [WorkspaceMutationEvent] = []

  /// 初始化空时间线记录器。
  init() {}

  /// 追加一条带序标记字符串。
  func recordStep(_ step: String) {
    lock.withLock { entries.append(step) }
  }

  /// 追加一条捕获到的跨模块变更事件。
  func recordEvent(_ event: WorkspaceMutationEvent) {
    lock.withLock {
      events.append(event)
      switch event {
      case .cloudFilesEvicted:
        entries.append("bus:cloudFilesEvicted")
      case .filesRemoved:
        entries.append("bus:filesRemoved")
      case .activityRecorded:
        entries.append("bus:activityRecorded")
      case .remoteCloudChanged:
        entries.append("bus:remoteCloudChanged")
      default:
        break
      }
    }
  }

  /// 返回记录的时序步骤快照。
  var recordedSteps: [String] {
    lock.withLock { entries }
  }

  /// 返回记录的全部总线事件快照。
  var recordedEvents: [WorkspaceMutationEvent] {
    lock.withLock { events }
  }

  /// 清空时间线与总线事件缓存。
  func clear() {
    lock.withLock {
      entries.removeAll()
      events.removeAll()
    }
  }
}

/// 包装模拟引擎以追踪 `reconcileEvictedCloudPaths` 与 `reconcileRemovedPaths` 调用顺序及门控扫描。
final class CloudRegressionEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  let timeline: CloudTimelineRecorder
  private var evictedBatches: [[String]] = []
  private var removedBatches: [[String]] = []
  private var scanStartedContinuation: CheckedContinuation<Void, Never>?
  private var scanReleaseContinuation: CheckedContinuation<Void, Never>?
  private var customScanReport: CloudScanReport?
  private var holdNextScan = false
  private var scanStarted = false
  private var scanCallCount = 0

  /// 初始化云盘回归测试用引擎代理。
  init(
    base: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
    timeline: CloudTimelineRecorder = CloudTimelineRecorder()
  ) {
    self.base = base
    self.timeline = timeline
  }

  /// 配置下一次云盘扫描返回的自定义报告并可选开启门控挂起。
  func configureScan(report: CloudScanReport, hold: Bool) {
    lock.withLock {
      customScanReport = report
      holdNextScan = hold
      scanStarted = false
    }
  }

  /// 等待挂起的云盘扫描进入执行态。
  func waitForScanStart() async {
    let alreadyStarted = lock.withLock { scanStarted }
    if alreadyStarted { return }
    await withCheckedContinuation { cont in
      lock.withLock {
        if scanStarted {
          cont.resume()
        } else {
          scanStartedContinuation = cont
        }
      }
    }
  }

  /// 放行当前挂起的云盘扫描。
  func releaseHeldScan() {
    let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
      let pending = scanReleaseContinuation
      scanReleaseContinuation = nil
      holdNextScan = false
      return pending
    }
    cont?.resume()
  }

  /// 返回记录的全部驱逐路径对账批次。
  var recordedEvictedBatches: [[String]] {
    lock.withLock { evictedBatches }
  }

  /// 返回记录的全部删除路径对账批次。
  var recordedRemovedBatches: [[String]] {
    lock.withLock { removedBatches }
  }

  /// 返回累计触发的云盘扫描次数。
  var recordedScanCalls: Int {
    lock.withLock { scanCallCount }
  }

  /// 返回基础健康信息。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回缓存软件清单。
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
  /// 委托基础引擎查询过期包。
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
  /// 委托基础引擎取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 委托基础引擎记录操作历史。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try base.recordActivity(event)
  }

  /// 记录驱逐路径对账并在时间线上落标以验证先对账后广播顺序。
  func reconcileEvictedCloudPaths(evictedPaths: [String]) throws -> SmartCareReport? {
    lock.withLock { evictedBatches.append(evictedPaths) }
    timeline.recordStep("reconcile:evicted")
    return try base.reconcileEvictedCloudPaths(evictedPaths: evictedPaths)
  }

  /// 记录移除路径对账并在时间线上落标。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    lock.withLock { removedBatches.append(removedPaths) }
    timeline.recordStep("reconcile:removed")
    return try base.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }

  /// 执行可选门控的云盘本地扫描。
  func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    let config = lock.withLock { () -> (report: CloudScanReport?, hold: Bool) in
      scanCallCount += 1
      return (customScanReport, holdNextScan)
    }
    if config.hold {
      await withCheckedContinuation { cont in
        let waiter = lock.withLock { () -> CheckedContinuation<Void, Never>? in
          scanStarted = true
          scanReleaseContinuation = cont
          let pending = scanStartedContinuation
          scanStartedContinuation = nil
          return pending
        }
        waiter?.resume()
      }
    }
    if let report = config.report {
      return report
    }
    return try await base.scanCloudStorage(request, operationID: operationID)
  }
}

/// 固定返回全部条目为 safeToProceed 的轻量 AI 复核服务桩。
struct AlwaysSafeCloudAIService: AIReviewServicing, Sendable {
  /// 为所有输入条目返回高置信度 safeToProceed 结论以测试客户端硬安全护栏。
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
        confidence: 0.96,
        summary: "Safe",
        rationale: "Stub",
        suggestedAction: "Proceed",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "All safe stub",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回默认预置模型列表。
  func fetchModels(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async throws -> [String] {
    [provider.defaultModelID]
  }

  /// 返回模拟连通性成功结果。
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
