// 为 Wave 2-C 软件管理回归测试提供可记录规则、活动、对账顺序与升级治理行为的测试支持引擎。

import Foundation
import OhMyMacCore

@testable import FeatureSoftware

/// 支持记录 SQLite 忽略规则、活动事件、对账顺序、升级清理与治理动作的综合回归测试引擎。
final class Wave2SoftwareEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private var itemsStorage: [SoftwareItem]
  private var outdatedStorage: [BrewOutdatedEntry]
  private var ignoreRulesStorage: [IgnoreRule] = []
  private var activitiesStorage: [NewActivityEvent] = []
  private var orderLogStorage: [String] = []
  private var reconciledPathsStorage: [[String]] = []
  private var brewCleanupCallsStorage: [[String]] = []
  private var enrichAppIDsCallsStorage: [[String]?] = []
  private var softwareUpdateSyncCallsStorage: [(installedCount: UInt32, outdatedIDs: [String])] = []
  private var launchToggleResult = true
  private var tccResetResult = true
  private var brewCleanupResult = true
  private var adoptResult = true
  private var installResult = true
  private var masInstallResult = true
  private var pinResult = true
  private var nextRuleSeq = 1

  /// 使用预置软件清单与过期条目初始化综合回归测试引擎。
  init(
    items: [SoftwareItem],
    outdated: [BrewOutdatedEntry] = []
  ) {
    self.itemsStorage = items
    self.outdatedStorage = outdated
  }

  var ignoreRules: [IgnoreRule] { lock.withLock { ignoreRulesStorage } }
  var recordedActivities: [NewActivityEvent] { lock.withLock { activitiesStorage } }
  var operationOrder: [String] { lock.withLock { orderLogStorage } }
  var reconciledPaths: [[String]] { lock.withLock { reconciledPathsStorage } }
  var brewCleanupCalls: [[String]] { lock.withLock { brewCleanupCallsStorage } }
  var enrichAppIDsCalls: [[String]?] { lock.withLock { enrichAppIDsCallsStorage } }
  var softwareUpdateSyncCalls: [(installedCount: UInt32, outdatedIDs: [String])] {
    lock.withLock { softwareUpdateSyncCallsStorage }
  }

  /// 更新模拟扫描返回的软件清单。
  func setItems(_ items: [SoftwareItem]) {
    lock.withLock { itemsStorage = items }
  }

  /// 更新模拟 Homebrew 过期条目列表。
  func setOutdated(_ entries: [BrewOutdatedEntry]) {
    lock.withLock { outdatedStorage = entries }
  }

  /// 返回默认健康状态。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 返回 Homebrew 可用。
  func isHomebrewInstalled() -> Bool { true }

  /// 返回 mas 可用。
  func isMasInstalled() -> Bool { true }

  /// 返回缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { lock.withLock { itemsStorage } }

  /// 返回最新软件清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    lock.withLock { itemsStorage }
  }

  /// 记录安全元数据采集目标并返回带签名状态的更新副本。
  func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem] {
    lock.withLock {
      enrichAppIDsCallsStorage.append(appIDs)
      return itemsStorage.map {
        $0.withSecurityMetadata(
          codeSignStatus: .signedValid,
          signingTeamID: "W2CTEAM",
          notarizationStatus: .notarized
        )
      }
    }
  }

  /// 校验可移除路径并拦截系统目录。
  func validateRemovablePath(_ path: String) throws -> Bool {
    if path.hasPrefix("/System/") || path == "/" {
      throw OhMyMacEngineError.protectedPath("protected: \(path)")
    }
    return true
  }

  /// 返回空存储明细。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
  }

  /// 返回空全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0,
      appCacheSummaries: [], orphanGroups: [], quickCleanItems: [])
  }

  /// 返回配置的 Homebrew 过期条目。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    lock.withLock { outdatedStorage }
  }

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

  /// 模拟 Homebrew Cask 纳管成功。
  func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    lock.withLock { adoptResult }
  }

  /// 模拟 Homebrew 安装成功。
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    lock.withLock { installResult }
  }

  /// 模拟 mas 安装成功。
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    lock.withLock { masInstallResult }
  }

  /// 模拟固定与取消固定并更新本地软件固定状态。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
    lock.withLock {
      guard pinResult else { return false }
      itemsStorage = itemsStorage.map { item in
        guard item.brewToken == token else { return item }
        return SoftwareItem(
          id: item.id, name: item.name, bundleID: item.bundleID, version: item.version,
          source: item.source, installPath: item.installPath, brewToken: item.brewToken,
          installedOnRequest: item.installedOnRequest, isPinned: pin
        )
      }
      outdatedStorage = outdatedStorage.map { entry in
        guard entry.token == token, entry.isCask == isCask else { return entry }
        return BrewOutdatedEntry(
          token: entry.token, isCask: entry.isCask, installedVersions: entry.installedVersions,
          currentVersion: entry.currentVersion, pinned: pin,
          installedOnRequest: entry.installedOnRequest
        )
      }
      return true
    }
  }

  /// 记录 Homebrew 缓存清理令牌并返回配置结果。
  func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    lock.withLock {
      brewCleanupCallsStorage.append(tokens)
      return brewCleanupResult
    }
  }

  /// 模拟后台启动项启停返回。
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    lock.withLock { launchToggleResult }
  }

  /// 模拟应用 TCC 权限重置返回。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    lock.withLock { tccResetResult }
  }

  /// 模拟 PlugInKit 扩展启停成功返回。
  func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult {
    ExtensionToggleResult(
      extensionID: extensionID,
      identifier: identifier,
      enabled: enabled,
      succeeded: true,
      message: "ok"
    )
  }

  /// 记录活动事件写入顺序并保存载荷。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    lock.withLock {
      activitiesStorage.append(event)
      orderLogStorage.append("recordActivity:\(event.action)")
      return ActivityEvent(
        id: "act:\(activitiesStorage.count)",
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
  }

  /// 记录已移除路径对账顺序。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    lock.withLock {
      reconciledPathsStorage.append(removedPaths)
      orderLogStorage.append("reconcileRemovedPaths")
      return nil
    }
  }

  /// 记录应用管理向核心引擎同步权威软件更新状态的调用顺序与参数。
  func syncSmartCareSoftwareUpdates(
    installedCount: UInt32,
    outdatedIDs: [String]
  ) async throws -> SmartCareReport? {
    lock.withLock {
      softwareUpdateSyncCallsStorage.append(
        (installedCount: installedCount, outdatedIDs: outdatedIDs)
      )
      orderLogStorage.append("syncSmartCareSoftwareUpdates:\(installedCount):\(outdatedIDs.count)")
      return nil
    }
  }

  /// 按作用域过滤返回当前持久化忽略规则列表。
  func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule] {
    lock.withLock {
      guard let scope else { return ignoreRulesStorage }
      return ignoreRulesStorage.filter { $0.scope == scope }
    }
  }

  /// 写入单条忽略规则并按作用域、匹配方式与目标幂等去重。
  func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule {
    lock.withLock {
      if let existing = ignoreRulesStorage.first(where: {
        $0.scope == rule.scope && $0.matchKind == rule.matchKind && $0.target == rule.target
      }) {
        return existing
      }
      let created = IgnoreRule(
        id: "ign:\(nextRuleSeq)",
        scope: rule.scope,
        matchKind: rule.matchKind,
        target: rule.target,
        note: rule.note,
        createdAtEpochSecs: 1_766_550_000
      )
      nextRuleSeq += 1
      ignoreRulesStorage.append(created)
      return created
    }
  }

  /// 按唯一标识删除指定忽略规则。
  func removeIgnoreRule(id: String) throws -> Bool {
    lock.withLock {
      let before = ignoreRulesStorage.count
      ignoreRulesStorage.removeAll { $0.id == id }
      return ignoreRulesStorage.count < before
    }
  }

  /// 模拟取消后台任务。
  func cancelOperation(operationID: String) -> Bool { true }
}

/// 返回按条目 ID 预设结论的离线 AI 复核服务桩（用于孤立分组查询键回归测试）。
struct OrphanLookupAIReviewService: AIReviewServicing, Sendable {
  let verdictsByID: [String: AIReviewVerdictKind]

  /// 返回预设结论批次。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let modelID = config.selectedModel(for: config.activeProvider)
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: verdictsByID[item.id] ?? .uncertain,
        confidence: 0.92,
        summary: "Summary \(item.id)",
        rationale: "Rationale \(item.id)",
        suggestedAction: "Inspect",
        provider: config.activeProvider,
        modelID: modelID,
        reviewedAtEpochSecs: 1_770_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Done",
      provider: config.activeProvider,
      modelID: modelID,
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_770_000_000
    )
  }

  /// 返回默认模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    [provider.defaultModelID]
  }

  /// 返回连通性成功结果。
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
      testedAtEpochSecs: 1_770_000_000
    )
  }
}

/// 构造注入独立总线与离线更新检查器的软件状态容器。
@MainActor
func makeIsolatedSoftwareStore(
  items: [SoftwareItem],
  engine: any OhMyMacEngineProtocol,
  bus: WorkspaceMutationBus,
  rulesURL: URL,
  spaceReport: GlobalSpaceReport? = nil,
  extensionInventory: ExtensionInventory? = nil
) -> SoftwareStore {
  let config = URLSessionConfiguration.ephemeral
  config.protocolClasses = [OfflineStubURLProtocol.self]
  let session = URLSession(configuration: config)
  return SoftwareStore(
    engine: engine,
    autoRefreshOnAppear: false,
    updateChecker: UpdateCheckService(session: session),
    updateRulesStore: UpdateRulesStore(fileURL: rulesURL),
    initialItems: items,
    initialSpaceReport: spaceReport,
    initialExtensionInventory: extensionInventory,
    mutationBus: bus
  )
}
