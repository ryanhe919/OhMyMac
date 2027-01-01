// 提供智能养护同步覆盖测试使用的可控门控、活动故障注入与快照切换引擎桩。

import Foundation
import OhMyMacCore
import Synchronization

/// 支持控制实时维度同步门控、活动清理故障注入与按需切换快照的智能养护测试引擎桩。
final class GatedSmartCareSyncEngine: OhMyMacEngineProtocol, Sendable {
  /// 记录单次实时维度同步调用的参数。
  struct LiveCall: Equatable, Sendable {
    let invalidateOutdatedCache: Bool
    let resolvedUpdateCount: UInt32
  }

  /// 封装并发可变状态。
  private struct State {
    var cachedReport: SmartCareReport?
    var healthScore: MacHealthScore
    var activities: [ActivityEvent]
    var clearActivitiesError: String?
    var liveCalls: [LiveCall] = []
    var liveSyncDelayMs: UInt64 = 0
    var onLiveSyncStart: (@Sendable () -> Void)?
  }

  private let state: Mutex<State>

  /// 初始化可控同步引擎桩。
  init(
    cachedReport: SmartCareReport? = nil,
    healthScore: MacHealthScore = MacHealthScore(score: 88, grade: .good),
    activities: [ActivityEvent] = [],
    clearActivitiesError: String? = nil,
    liveSyncDelayMs: UInt64 = 0,
    onLiveSyncStart: (@Sendable () -> Void)? = nil
  ) {
    self.state = Mutex(
      State(
        cachedReport: cachedReport,
        healthScore: healthScore,
        activities: activities,
        clearActivitiesError: clearActivitiesError,
        liveSyncDelayMs: liveSyncDelayMs,
        onLiveSyncStart: onLiveSyncStart
      )
    )
  }

  var liveCalls: [LiveCall] { state.withLock { $0.liveCalls } }

  /// 更新引擎缓存的智能养护报告。
  func setCachedReport(_ report: SmartCareReport?) {
    state.withLock { $0.cachedReport = report }
  }

  /// 更新引擎健康评分快照。
  func setHealthScore(_ score: MacHealthScore) {
    state.withLock { $0.healthScore = score }
  }

  /// 设置实时维度同步开始时的回调钩子以制造确定性竞态窗口。
  func setOnLiveSyncStart(_ hook: (@Sendable () -> Void)?) {
    state.withLock { $0.onLiveSyncStart = hook }
  }

  /// 设置实时维度同步延迟毫秒数。
  func setLiveSyncDelayMs(_ delayMs: UInt64) {
    state.withLock { $0.liveSyncDelayMs = delayMs }
  }

  /// 返回基础健康状态。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "gated-1.0",
      rustTarget: "aarch64-macos",
      hostArch: "aarch64",
      registeredProviders: [],
      uptimeMs: 1
    )
  }

  /// 返回空缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空软件扫描结果。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }

  /// 放行非系统目录路径。
  func validateRemovablePath(_ path: String) throws -> Bool { !path.hasPrefix("/System/") }

  /// 返回空应用存储分析。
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

  /// 返回空全局空间报告。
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

  /// 模拟取消操作成功。
  func cancelOperation(operationID: String) -> Bool { true }

  /// 返回缓存报告快照。
  func lastSmartCareReport() throws -> SmartCareReport? {
    state.withLock { $0.cachedReport }
  }

  /// 返回当前健康评分。
  func macHealthScore() throws -> MacHealthScore {
    state.withLock { $0.healthScore }
  }

  /// 返回内存活动列表。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    state.withLock { $0.activities }
  }

  /// 返回内存活动汇总统计。
  func activitySummary() throws -> ActivitySummary {
    let items = state.withLock { $0.activities }
    return ActivitySummary(
      totalEvents: UInt32(items.count),
      totalReclaimedBytes: items.reduce(0) { $0 &+ $1.reclaimedBytes },
      totalItemsProcessed: UInt64(items.reduce(0) { $0 + $1.itemCount })
    )
  }

  /// 清空活动记录或在注入错误时抛出异常。
  func clearActivities() throws -> UInt64 {
    let err = state.withLock { current -> String? in
      if let message = current.clearActivitiesError {
        return message
      }
      current.activities.removeAll()
      return nil
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return 1
  }

  /// 执行实时维度同步并在启动时触发测试钩子与模拟耗时。
  func syncSmartCareLiveDimensions(
    invalidateOutdatedCache: Bool,
    resolvedUpdateCount: UInt32
  ) async throws -> SmartCareReport? {
    let config = state.withLock { current -> (UInt64, (@Sendable () -> Void)?) in
      current.liveCalls.append(
        LiveCall(
          invalidateOutdatedCache: invalidateOutdatedCache,
          resolvedUpdateCount: resolvedUpdateCount
        )
      )
      return (current.liveSyncDelayMs, current.onLiveSyncStart)
    }
    config.1?()
    if config.0 > 0 {
      try? await Task.sleep(for: .milliseconds(config.0))
    }
    return state.withLock { $0.cachedReport }
  }
}
