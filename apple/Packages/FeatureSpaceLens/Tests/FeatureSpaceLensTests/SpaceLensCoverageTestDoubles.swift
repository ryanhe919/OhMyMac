// 提供空间透镜与文件粉碎机覆盖率单元测试共用的可编程引擎替身与五档 AI 复核桩。

import Foundation
import OhMyMacCore

@testable import FeatureSpaceLens

/// 覆盖五档 AI 结论统计的空间透镜可编程 AI 复核测试桩。
final class AllVerdictsSpaceLensAIService: AIReviewServicing, Sendable {
  private let verdicts: [String: AIReviewVerdictKind]

  /// 初始化按条目 ID 返回预设五档结论的离线测试桩。
  init(verdicts: [String: AIReviewVerdictKind]) {
    self.verdicts = verdicts
  }

  /// 返回确定性五档结论批次且不发起任何网络或磁盘访问。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let mapped = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: verdicts[item.id] ?? .uncertain,
        confidence: 0.91,
        summary: item.title,
        rationale: "metadata",
        suggestedAction: "advisory",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: mapped,
      batchSummary: "done",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回预设模型标识列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    provider.presetModels.map(\.id)
  }

  /// 返回离线成功连通结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: true,
      latencyMillis: 5,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 可编程空间透镜与粉碎机测试引擎，支持模拟进度推送、扫描抛错、层查询失败、剪枝失败与自定义回执。
final class ProgrammableSpaceLensEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  var scanError: Error?
  var emitProgressEvents = false
  var queryLevelError: Error?
  var customLevelView: SpaceLensLevelView?
  var pruneError: Error?
  var inspectShredError: Error?
  var inspectShredOverride: ShredPlanReport?
  var executeShredOverride: Result<ShredExecutionReport, Error>?
  private var reconcileCalls = 0
  private var cancelCalls: [String] = []

  /// 初始化可编程空间透镜与粉碎机测试引擎代理。
  init(scenario: MockOhMyMacEngine.Scenario = .populated) {
    self.base = MockOhMyMacEngine(scenario: scenario, simulatedDelayMs: 0)
  }

  /// 在锁保护下更新模拟异常或自定义返回结果配置。
  func configure(_ mutate: (ProgrammableSpaceLensEngine) -> Void) {
    lock.withLock { mutate(self) }
  }

  /// 返回累计对账调用次数。
  func recordedReconcileCalls() -> Int { lock.withLock { reconcileCalls } }
  /// 返回记录的取消操作编号列表。
  func recordedCancelCalls() -> [String] { lock.withLock { cancelCalls } }

  /// 转发引擎健康状态。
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
  /// 转发应用空间分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 转发 Homebrew 过期检查。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }
  /// 转发 Homebrew 升级。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 记录操作取消编号并转发底层引擎。
  func cancelOperation(operationID: String) -> Bool {
    lock.withLock { cancelCalls.append(operationID) }
    return base.cancelOperation(operationID: operationID)
  }
  /// 按配置推送扫描进度、抛出指定异常或转发空间透镜扫描。
  func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary {
    let cfg = lock.withLock { (emitProgressEvents, scanError) }
    if cfg.0 {
      onProgress?(
        ScanProgressEvent(
          stage: "walking", message: "Scanning \(rootPath)",
          completedSteps: 45, totalSteps: 100, discoveredCount: 250
        )
      )
    }
    if let err = cfg.1 { throw err }
    return try await base.scanSpaceLens(
      rootPath: rootPath, operationID: operationID, onProgress: onProgress
    )
  }
  /// 按配置返回自定义层级视图、抛出查询错误或转发底层懒加载查询。
  func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView {
    let cfg = lock.withLock { (queryLevelError, customLevelView) }
    if let err = cfg.0 { throw err }
    if let custom = cfg.1 { return custom }
    return try base.querySpaceLensLevel(sessionID: sessionID, path: path, limit: limit)
  }
  /// 按配置抛出剪枝错误或转发底层目录树剪枝。
  func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String],
    failedCount: UInt32
  ) throws -> SpaceLensSessionSummary {
    if let err = lock.withLock({ pruneError }) { throw err }
    return try base.pruneSpaceLensPaths(
      sessionID: sessionID, removedPaths: removedPaths, failedCount: failedCount
    )
  }
  /// 转发当前空间透镜会话摘要查询。
  func spaceLensSessionSummary() -> SpaceLensSessionSummary? {
    base.spaceLensSessionSummary()
  }
  /// 按配置返回自定义预检计划、抛错或转发底层粉碎预检。
  func inspectShredTargets(paths: [String]) async throws -> ShredPlanReport {
    let cfg = lock.withLock { (inspectShredError, inspectShredOverride) }
    if let err = cfg.0 { throw err }
    if let custom = cfg.1 { return custom }
    return try await base.inspectShredTargets(paths: paths)
  }
  /// 按配置返回自定义粉碎执行结果、抛错或转发底层粉碎执行。
  func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ShredExecutionReport {
    onProgress?(
      ScanProgressEvent(
        stage: "shredding", message: "Overwriting",
        completedSteps: 1, totalSteps: UInt32(max(paths.count, 1)), discoveredCount: 0
      )
    )
    if let override = lock.withLock({ executeShredOverride }) {
      return try override.get()
    }
    return try await base.executeShredTargets(
      paths: paths, mode: mode, confirmedIrreversible: confirmedIrreversible,
      operationID: operationID, onProgress: onProgress
    )
  }
  /// 计数并转发跨模块路径对账。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    lock.withLock { reconcileCalls += 1 }
    return try base.reconcileRemovedPaths(
      removedIDs: removedIDs, removedPaths: removedPaths, trashEmptied: trashEmptied
    )
  }
}
