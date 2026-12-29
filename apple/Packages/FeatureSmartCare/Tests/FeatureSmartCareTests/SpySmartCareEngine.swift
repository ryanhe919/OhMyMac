// 提供智能养护回归测试使用的可控路径校验、实时维度同步与健康评分调用记录桩引擎。

import Foundation
import OhMyMacCore
import Synchronization

/// 用于记录路径校验、实时维度刷新与健康评分读取次数的可控智能养护测试引擎桩。
final class SpySmartCareEngine: OhMyMacEngineProtocol, Sendable {
  /// 记录单次实时维度刷新调用传入的过期缓存失效标志与已解决更新数。
  struct LiveSyncCall: Equatable, Sendable {
    let invalidateOutdatedCache: Bool
    let resolvedUpdateCount: UInt32
  }

  /// 封装测试桩在并发访问下的可变状态与调用计数。
  private struct State {
    var cachedReport: SmartCareReport?
    var healthScore: MacHealthScore
    var blockedPaths: Set<String>
    var liveSyncDelayMs: UInt64
    var validateCalls: [String] = []
    var liveSyncCalls: [LiveSyncCall] = []
    var healthScoreCallCount = 0
  }

  private let state: Mutex<State>

  /// 使用可选持久化报告、健康评分、受保护路径黑名单与实时刷新延迟初始化测试桩。
  init(
    cachedReport: SmartCareReport? = nil,
    healthScore: MacHealthScore = MacHealthScore(score: 92, grade: .excellent),
    blockedPaths: Set<String> = [],
    liveSyncDelayMs: UInt64 = 0
  ) {
    self.state = Mutex(
      State(
        cachedReport: cachedReport,
        healthScore: healthScore,
        blockedPaths: blockedPaths,
        liveSyncDelayMs: liveSyncDelayMs
      )
    )
  }

  var validateCalls: [String] { state.withLock { $0.validateCalls } }
  var liveSyncCalls: [LiveSyncCall] { state.withLock { $0.liveSyncCalls } }
  var healthScoreCallCount: Int { state.withLock { $0.healthScoreCallCount } }

  /// 更新测试桩当前返回的持久化智能养护报告快照。
  func setCachedReport(_ report: SmartCareReport?) {
    state.withLock { $0.cachedReport = report }
  }

  /// 更新测试桩返回的实时 Mac 健康评分。
  func setHealthScore(_ score: MacHealthScore) {
    state.withLock { $0.healthScore = score }
  }

  /// 返回测试桩引擎基础健康信息。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "spy-1.0",
      rustTarget: "aarch64-macos",
      hostArch: "aarch64",
      registeredProviders: [],
      uptimeMs: 1
    )
  }

  /// 返回空缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空扫描软件列表。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    []
  }

  /// 记录每次路径安全校验调用并对黑名单路径抛出受保护异常。
  func validateRemovablePath(_ path: String) throws -> Bool {
    let isBlocked = state.withLock { current -> Bool in
      current.validateCalls.append(path)
      return current.blockedPaths.contains(path)
    }
    if isBlocked {
      throw OhMyMacEngineError.protectedPath(path)
    }
    return true
  }

  /// 返回空应用存储分析结果。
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

  /// 返回空全局空间分析报告。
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

  /// 返回空过期 Homebrew 列表。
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

  /// 返回测试桩缓存的最新智能养护报告。
  func lastSmartCareReport() throws -> SmartCareReport? {
    state.withLock { $0.cachedReport }
  }

  /// 返回测试桩的实时健康评分并递增读取计数。
  func macHealthScore() throws -> MacHealthScore {
    state.withLock { current in
      current.healthScoreCallCount += 1
      return current.healthScore
    }
  }

  /// 记录实时维度同步参数并在模拟耗时后返回最新快照。
  func syncSmartCareLiveDimensions(
    invalidateOutdatedCache: Bool,
    resolvedUpdateCount: UInt32
  ) async throws -> SmartCareReport? {
    let delay = state.withLock { current -> UInt64 in
      current.liveSyncCalls.append(
        LiveSyncCall(
          invalidateOutdatedCache: invalidateOutdatedCache,
          resolvedUpdateCount: resolvedUpdateCount
        )
      )
      return current.liveSyncDelayMs
    }
    if delay > 0 {
      try? await Task.sleep(for: .milliseconds(delay))
    }
    return state.withLock { $0.cachedReport }
  }
}
