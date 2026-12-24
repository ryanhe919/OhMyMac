// 提供深度清理单元测试使用的可控内存引擎桩与故障注入工具。

import Foundation
import OhMyMacCore
import Synchronization

/// 面向深度清理单元测试的可控内存测试引擎桩。
final class StubCleanupEngine: OhMyMacEngineProtocol, Sendable {
  /// 封装桩引擎在并发访问下的可变状态与调用记录。
  private struct State {
    var config: CleanupConfig
    var cachedReport: CleanupScanReport?
    var nextScanReport: CleanupScanReport
    var scanProgressEvents: [ScanProgressEvent]
    var scanError: String?
    var saveConfigError: String?
    var ignorePathError: String?
    var failedCLIItemIDs: Set<String>
    var blockedTrashPaths: Set<String>
    var reclaimedBytesByItemID: [String: UInt64]
    var scanCallCount = 0
    var savedConfigs: [CleanupConfig] = []
    var ignoredKeys: [String] = []
    var executedCLIRequests: [CleanupActionRequest] = []
    var validatedPaths: [String] = []
    var recordedActivities: [NewActivityEvent] = []
  }

  private let state: Mutex<State>

  /// 使用初始配置、报告、进度事件与故障注入规则初始化测试引擎桩。
  init(
    config: CleanupConfig = CleanupConfig(),
    cachedReport: CleanupScanReport? = nil,
    nextScanReport: CleanupScanReport = MockOhMyMacEngine.emptyCleanupReport,
    scanProgressEvents: [ScanProgressEvent] = [],
    scanError: String? = nil,
    saveConfigError: String? = nil,
    ignorePathError: String? = nil,
    failedCLIItemIDs: Set<String> = [],
    blockedTrashPaths: Set<String> = [],
    reclaimedBytesByItemID: [String: UInt64] = [:]
  ) {
    self.state = Mutex(
      State(
        config: config,
        cachedReport: cachedReport,
        nextScanReport: nextScanReport,
        scanProgressEvents: scanProgressEvents,
        scanError: scanError,
        saveConfigError: saveConfigError,
        ignorePathError: ignorePathError,
        failedCLIItemIDs: failedCLIItemIDs,
        blockedTrashPaths: blockedTrashPaths,
        reclaimedBytesByItemID: reclaimedBytesByItemID
      )
    )
  }

  var scanCallCount: Int { state.withLock { $0.scanCallCount } }
  var savedConfigs: [CleanupConfig] { state.withLock { $0.savedConfigs } }
  var ignoredKeys: [String] { state.withLock { $0.ignoredKeys } }
  var executedCLIRequests: [CleanupActionRequest] { state.withLock { $0.executedCLIRequests } }
  var validatedPaths: [String] { state.withLock { $0.validatedPaths } }
  var recordedActivities: [NewActivityEvent] { state.withLock { $0.recordedActivities } }

  /// 更新下一次异步扫描返回的报告或模拟错误。
  func setNextScan(report: CleanupScanReport? = nil, error: String? = nil) {
    state.withLock { current in
      if let report {
        current.nextScanReport = report
      }
      current.scanError = error
    }
  }

  /// 返回测试桩引擎健康快照。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "test-1.0",
      rustTarget: "aarch64-macos",
      hostArch: "aarch64",
      registeredProviders: [],
      uptimeMs: 1
    )
  }

  /// 返回空的软件缓存列表。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空的软件扫描结果。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    []
  }

  /// 记录路径校验请求并对注入的黑名单路径抛出受保护错误。
  func validateRemovablePath(_ path: String) throws -> Bool {
    let blocked = state.withLock { current -> Bool in
      current.validatedPaths.append(path)
      return current.blockedTrashPaths.contains(path)
    }
    if blocked {
      throw OhMyMacEngineError.protectedPath("Protected path rejected: \(path)")
    }
    return true
  }

  /// 返回空的应用存储详情。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID,
      binaryBytes: 0,
      cacheBytes: 0,
      userDataBytes: 0,
      otherBytes: 0,
      artifacts: [],
      restrictedDirCount: 0
    )
  }

  /// 返回空的全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0,
      totalOrphanBytes: 0,
      totalQuickCleanBytes: 0,
      appCacheSummaries: [],
      orphanGroups: [],
      quickCleanItems: [],
      restrictedDirCount: 0
    )
  }

  /// 返回空的 Homebrew 过期列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 模拟 Homebrew 升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    true
  }

  /// 模拟取消后台任务成功。
  func cancelOperation(operationID: String) -> Bool { true }

  /// 返回当前内存配置。
  func cleanupConfig() -> CleanupConfig {
    state.withLock { $0.config }
  }

  /// 持久化配置或在配置故障注入时抛出错误。
  func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
    let err = state.withLock { current -> String? in
      if let message = current.saveConfigError {
        return message
      }
      current.config = config
      current.savedConfigs.append(config)
      return nil
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return config
  }

  /// 记录忽略路径并在故障注入时抛出错误。
  func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    let result = state.withLock { current -> Result<CleanupConfig, OhMyMacEngineError> in
      if let message = current.ignorePathError {
        return .failure(.operationFailed(message))
      }
      current.ignoredKeys.append(pathOrID)
      if !current.config.ignoredPaths.contains(pathOrID) {
        current.config.ignoredPaths.append(pathOrID)
      }
      return .success(current.config)
    }
    return try result.get()
  }

  /// 返回最近一次缓存的清理报告。
  func cachedCleanupReport() -> CleanupScanReport? {
    state.withLock { $0.cachedReport }
  }

  /// 推送进度事件并返回配置的深度清理报告或抛出注入错误。
  func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    let snapshot = state.withLock { current -> ([ScanProgressEvent], String?, CleanupScanReport) in
      current.scanCallCount += 1
      return (current.scanProgressEvents, current.scanError, current.nextScanReport)
    }
    for event in snapshot.0 {
      onProgress?(event)
    }
    if let errorMessage = snapshot.1 {
      throw OhMyMacEngineError.operationFailed(errorMessage)
    }
    state.withLock { $0.cachedReport = snapshot.2 }
    return snapshot.2
  }

  /// 记录命令行清理请求并按故障注入集合返回成功或失败结果。
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    let result = state.withLock { current -> (Bool, UInt64) in
      current.executedCLIRequests.append(request)
      return (
        current.failedCLIItemIDs.contains(request.itemID),
        current.reclaimedBytesByItemID[request.itemID] ?? 0
      )
    }
    if result.0 {
      return CleanupActionOutcome(
        itemID: request.itemID,
        succeeded: false,
        reclaimedBytes: result.1,
        message: "CLI failed for \(request.resourceID)"
      )
    }
    return CleanupActionOutcome(
      itemID: request.itemID,
      succeeded: true,
      reclaimedBytes: result.1,
      message: "CLI removed \(request.resourceID)"
    )
  }

  /// 记录调用方写入的活动历史事件并返回构造的活动记录。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    state.withLock { current in
      current.recordedActivities.append(event)
    }
    return ActivityEvent(
      id: "stub-act-\(UUID().uuidString.prefix(8))",
      module: event.module,
      action: event.action,
      title: event.title,
      detail: event.detail,
      reclaimedBytes: event.reclaimedBytes,
      itemCount: event.itemCount,
      status: event.status,
      createdAtEpochSecs: Int64(Date().timeIntervalSince1970)
    )
  }
}
