// 为 FeatureSoftware 全覆盖率测试提供可编程模拟引擎与零宿主机副作用状态容器构造器。

import Foundation
import OhMyMacCore
import Synchronization

@testable import FeatureSoftware

/// 封装可编程覆盖率模拟引擎内部状态以支持全链路并发测试。
struct CoverageEngineState: Sendable {
  var items: [SoftwareItem]
  var outdated: [BrewOutdatedEntry] = []
  var masOutdated: [MasOutdatedEntry] = []
  var breakdowns: [SoftwareItem.ID: AppStorageBreakdown] = [:]
  var launchItems: [SoftwareItem.ID: [LaunchItemRecord]] = [:]
  var spaceReport: GlobalSpaceReport = GlobalSpaceReport(
    totalCacheBytes: 0,
    totalOrphanBytes: 0,
    totalQuickCleanBytes: 0,
    appCacheSummaries: [],
    orphanGroups: [],
    quickCleanItems: []
  )
  var extensionInventory: ExtensionInventory = ExtensionInventory.rebuilt(items: [])
  var homebrewInstalled = true
  var masInstalled = true
  var ignoreRules: [IgnoreRule] = []
  var nextRuleID = 1

  var scanSoftwareError: String?
  var enrichError: String?
  var inspectStorageError: String?
  var scanExtensionsError: String?
  var pinError: String?
  var pinResult = true
  var tccResetError: String?
  var tccResetResult = true
  var toggleExtensionError: String?
  var toggleExtensionResult: ExtensionToggleResult?
  var validateExtensionError: String?

  var spaceScanDelayMs: UInt64 = 0
  var outdatedCheckDelayMs: UInt64 = 0
  var enrichDelayMs: UInt64 = 0

  var scanSoftwareCalls = 0
  var spaceScanCalls = 0
  var checkOutdatedCalls = 0
  var inspectStorageCalls: [String] = []
  var inspectLaunchCalls: [String] = []
  var scanExtensionCalls = 0
  var cancelledOperationIDs: [String] = []
  var recordedActivities: [NewActivityEvent] = []
  var reconciledRemovedPaths: [[String]] = []
  var brewUpgradeCalls: [(tokens: [String], isCask: Bool)] = []
  var brewAdoptCalls: [(token: String, appdir: String?, forceOverwrite: Bool)] = []
  var masUpgradeCalls: [[UInt64]] = []
  var brewInstallCalls: [(token: String, isCask: Bool, appdir: String?)] = []
  var masInstallCalls: [UInt64] = []
  var brewCleanupCalls: [[String]] = []
  var launchToggleCalls: [LaunchItemToggleRequest] = []
  var tccResetCalls: [(service: String, bundleID: String)] = []

  var brewUpgradeHandler:
    (
      @Sendable (
        String, [String], Bool, (@Sendable (OperationLogEvent) -> Void)?,
        (@Sendable (SudoPromptRequest) -> String?)?
      ) async throws -> Bool
    )?
  var brewAdoptHandler:
    (
      @Sendable (
        String, String, String?, Bool, (@Sendable (OperationLogEvent) -> Void)?,
        (@Sendable (SudoPromptRequest) -> String?)?
      ) async throws -> Bool
    )?
  var masUpgradeHandler:
    (@Sendable (String, [UInt64], (@Sendable (OperationLogEvent) -> Void)?) async throws -> Bool)?
  var brewInstallHandler:
    (
      @Sendable (
        String, String, Bool, String?, (@Sendable (OperationLogEvent) -> Void)?,
        (@Sendable (SudoPromptRequest) -> String?)?
      ) async throws -> Bool
    )?
  var masInstallHandler:
    (@Sendable (String, UInt64, (@Sendable (OperationLogEvent) -> Void)?) async throws -> Bool)?
  var brewCleanupHandler:
    (@Sendable (String, [String], (@Sendable (OperationLogEvent) -> Void)?) async throws -> Bool)?
  var launchToggleHandler:
    (
      @Sendable (
        LaunchItemToggleRequest, (@Sendable (OperationLogEvent) -> Void)?,
        (@Sendable (SudoPromptRequest) -> String?)?
      ) async throws -> Bool
    )?
}

/// 支持全接口自定义行为与调用轨迹记录的线程安全模拟核心引擎。
final class CoverageSoftwareEngine: OhMyMacEngineProtocol, Sendable {
  let state: Mutex<CoverageEngineState>

  /// 使用初始软件列表初始化可编程覆盖率测试引擎。
  init(items: [SoftwareItem] = []) {
    self.state = Mutex(CoverageEngineState(items: items))
  }

  /// 在互斥锁保护下更新内部测试状态。
  func configure(_ mutate: (inout CoverageEngineState) -> Void) {
    state.withLock { mutate(&$0) }
  }

  /// 读取当前内部测试状态快照。
  func snapshot() -> CoverageEngineState {
    state.withLock { $0 }
  }

  /// 返回默认健康状态。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 返回配置的 Homebrew 安装标记。
  func isHomebrewInstalled() -> Bool { state.withLock { $0.homebrewInstalled } }

  /// 返回配置的 mas 安装标记。
  func isMasInstalled() -> Bool { state.withLock { $0.masInstalled } }

  /// 返回缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { state.withLock { $0.items } }

  /// 模拟软件扫描并支持错误注入。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    let (items, err) = state.withLock { s -> ([SoftwareItem], String?) in
      s.scanSoftwareCalls += 1
      return (s.items, s.scanSoftwareError)
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "done",
        completedSteps: 2,
        totalSteps: 2,
        discoveredCount: UInt32(items.count)
      )
    )
    return items
  }

  /// 模拟后台安全元数据采集并支持延迟与错误注入。
  func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem] {
    let (delayMs, err, items) = state.withLock { ($0.enrichDelayMs, $0.enrichError, $0.items) }
    if delayMs > 0 {
      try await Task.sleep(for: .milliseconds(delayMs))
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return items.map {
      $0.withSecurityMetadata(
        codeSignStatus: .signedValid,
        signingTeamID: "COVTEAM01",
        notarizationStatus: .notarized
      )
    }
  }

  /// 校验可移除路径并阻断系统目录。
  func validateRemovablePath(_ path: String) throws -> Bool {
    if path.hasPrefix("/System/") || path == "/" {
      throw OhMyMacEngineError.protectedPath("protected: \(path)")
    }
    return true
  }

  /// 返回应用存储明细并支持错误注入。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    let (err, existing) = state.withLock { s -> (String?, AppStorageBreakdown?) in
      s.inspectStorageCalls.append(appID)
      return (s.inspectStorageError, s.breakdowns[appID])
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return existing
      ?? AppStorageBreakdown(
        appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
  }

  /// 返回应用后台启动项列表并记录查询次数。
  func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
    state.withLock { s in
      s.inspectLaunchCalls.append(appID)
      return s.launchItems[appID] ?? []
    }
  }

  /// 模拟全局空间扫描并支持自定义延迟与调用次数统计。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    let (delayMs, report) = state.withLock { s -> (UInt64, GlobalSpaceReport) in
      s.spaceScanCalls += 1
      return (s.spaceScanDelayMs, s.spaceReport)
    }
    if delayMs > 0 {
      try await Task.sleep(for: .milliseconds(delayMs))
    }
    return report
  }

  /// 模拟 Homebrew 过期检测并支持延迟与调用计数。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    let (delayMs, entries) = state.withLock { s -> (UInt64, [BrewOutdatedEntry]) in
      s.checkOutdatedCalls += 1
      return (s.outdatedCheckDelayMs, s.outdated)
    }
    if delayMs > 0 {
      try await Task.sleep(for: .milliseconds(delayMs))
    }
    return entries
  }

  /// 返回预设 App Store 过期列表。
  func checkMasOutdated() async throws -> [MasOutdatedEntry] {
    state.withLock { $0.masOutdated }
  }

  /// 执行可编程 Homebrew 升级回调并记录调用。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.brewUpgradeCalls.append((tokens, isCask))
      return s.brewUpgradeHandler
    }
    if let handler {
      return try await handler(operationID, tokens, isCask, onLog, onSudoPrompt)
    }
    return true
  }

  /// 执行可编程 Homebrew Cask 纳管回调并记录调用。
  func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.brewAdoptCalls.append((token, appdir, forceOverwrite))
      return s.brewAdoptHandler
    }
    if let handler {
      return try await handler(operationID, token, appdir, forceOverwrite, onLog, onSudoPrompt)
    }
    return true
  }

  /// 执行可编程 mas 升级回调并记录调用。
  func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.masUpgradeCalls.append(appIDs)
      return s.masUpgradeHandler
    }
    if let handler {
      return try await handler(operationID, appIDs, onLog)
    }
    return true
  }

  /// 执行可编程 Homebrew 安装回调并记录调用。
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.brewInstallCalls.append((token, isCask, appdir))
      return s.brewInstallHandler
    }
    if let handler {
      return try await handler(operationID, token, isCask, appdir, onLog, onSudoPrompt)
    }
    return true
  }

  /// 执行可编程 mas 安装回调并记录调用。
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.masInstallCalls.append(appID)
      return s.masInstallHandler
    }
    if let handler {
      return try await handler(operationID, appID, onLog)
    }
    return true
  }

  /// 执行可编程版本固定切换并支持错误注入。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
    let (err, result) = state.withLock { ($0.pinError, $0.pinResult) }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return result
  }

  /// 执行可编程 Homebrew 缓存清理回调并记录令牌。
  func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.brewCleanupCalls.append(tokens)
      return s.brewCleanupHandler
    }
    if let handler {
      return try await handler(operationID, tokens, onLog)
    }
    return true
  }

  /// 执行可编程后台启动项启停回调并记录请求。
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let handler = state.withLock { s in
      s.launchToggleCalls.append(request)
      return s.launchToggleHandler
    }
    if let handler {
      return try await handler(request, onLog, onSudoPrompt)
    }
    return true
  }

  /// 执行可编程应用 TCC 隐私权限重置并支持错误注入。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    let (err, result) = state.withLock { s -> (String?, Bool) in
      s.tccResetCalls.append((service, bundleID))
      return (s.tccResetError, s.tccResetResult)
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return result
  }

  /// 返回预设扩展盘点清单并支持错误注入。
  func scanExtensions() async throws -> ExtensionInventory {
    let (err, inv) = state.withLock { s -> (String?, ExtensionInventory) in
      s.scanExtensionCalls += 1
      return (s.scanExtensionsError, s.extensionInventory)
    }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return inv
  }

  /// 执行可编程扩展启停并支持失败结果或异常注入。
  func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult {
    let (err, custom) = state.withLock { ($0.toggleExtensionError, $0.toggleExtensionResult) }
    if let err {
      throw OhMyMacEngineError.operationFailed(err)
    }
    if let custom {
      return custom
    }
    return ExtensionToggleResult(
      extensionID: extensionID,
      identifier: identifier,
      enabled: enabled,
      succeeded: true,
      message: "ok"
    )
  }

  /// 校验扩展是否允许移入废纸篓并支持异常注入。
  func validateRemovableExtension(_ item: ExtensionItem) throws -> Bool {
    if let err = state.withLock({ $0.validateExtensionError }) {
      throw OhMyMacEngineError.protectedPath(err)
    }
    return true
  }

  /// 记录持久化活动事件。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    let seq = state.withLock { s -> Int in
      s.recordedActivities.append(event)
      return s.recordedActivities.count
    }
    return ActivityEvent(
      id: "cov-act:\(seq)",
      module: event.module,
      action: event.action,
      title: event.title,
      detail: event.detail,
      reclaimedBytes: event.reclaimedBytes,
      itemCount: event.itemCount,
      status: event.status,
      createdAtEpochSecs: 1_770_000_000
    )
  }

  /// 记录已移除路径对账调用。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    state.withLock { $0.reconciledRemovedPaths.append(removedPaths) }
    return nil
  }

  /// 按作用域过滤返回持久化忽略规则。
  func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule] {
    state.withLock { s in
      guard let scope else { return s.ignoreRules }
      return s.ignoreRules.filter { $0.scope == scope }
    }
  }

  /// 新增一条内存忽略规则。
  func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule {
    state.withLock { s in
      let created = IgnoreRule(
        id: "cov-ign:\(s.nextRuleID)",
        scope: rule.scope,
        matchKind: rule.matchKind,
        target: rule.target,
        note: rule.note,
        createdAtEpochSecs: 1_770_000_000
      )
      s.nextRuleID += 1
      s.ignoreRules.append(created)
      return created
    }
  }

  /// 按标识删除一条内存忽略规则。
  func removeIgnoreRule(id: String) throws -> Bool {
    state.withLock { s in
      let before = s.ignoreRules.count
      s.ignoreRules.removeAll { $0.id == id }
      return s.ignoreRules.count < before
    }
  }

  /// 记录取消操作标识并返回成功。
  func cancelOperation(operationID: String) -> Bool {
    state.withLock { $0.cancelledOperationIDs.append(operationID) }
    return true
  }
}

/// 构造隔离总线、离线更新检查器与零宿主机副作用钩子的测试状态容器。
@MainActor
func makeCoverageStore(
  items: [SoftwareItem],
  engine: CoverageSoftwareEngine? = nil,
  bus: WorkspaceMutationBus = WorkspaceMutationBus(),
  rulesURL: URL? = nil,
  spaceReport: GlobalSpaceReport? = nil,
  extensionInventory: ExtensionInventory? = nil
) -> (store: SoftwareStore, engine: CoverageSoftwareEngine, bus: WorkspaceMutationBus) {
  let resolvedEngine = engine ?? CoverageSoftwareEngine(items: items)
  let config = URLSessionConfiguration.ephemeral
  config.protocolClasses = [OfflineStubURLProtocol.self]
  let session = URLSession(configuration: config)
  let rulesStore = UpdateRulesStore(
    fileURL: rulesURL
      ?? FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-rules-\(UUID().uuidString).json")
  )
  let store = SoftwareStore(
    engine: resolvedEngine,
    autoRefreshOnAppear: false,
    updateChecker: UpdateCheckService(session: session),
    sparkleUpdater: SparkleUpdaterService(sessionConfiguration: config),
    updateRulesStore: rulesStore,
    initialItems: items,
    initialSpaceReport: spaceReport,
    initialExtensionInventory: extensionInventory,
    mutationBus: bus
  )
  store.homebrewProcessRunningCheck = { false }
  store.terminalUpgradeOpener = { _, _, _, _, _ in true }
  store.isApplicationRunningCheck = { _, _ in false }
  store.applicationTerminator = { _, _ in true }
  return (store, resolvedEngine, bus)
}

/// 在独立 GCD 后台线程执行阻塞式提权回调，避免占用 Swift 并发协作线程池。
func runBlockingOnBackgroundThread<T: Sendable>(
  _ work: @escaping @Sendable () -> T
) async -> T {
  await withCheckedContinuation { continuation in
    DispatchQueue.global(qos: .userInitiated).async {
      continuation.resume(returning: work())
    }
  }
}
