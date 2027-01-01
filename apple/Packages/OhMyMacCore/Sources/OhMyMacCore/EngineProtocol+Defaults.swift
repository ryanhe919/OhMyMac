// 提供核心引擎协议的通用默认兜底实现与便捷重载。
import Foundation

extension OhMyMacEngineProtocol {
  /// 默认通过既有按标识裁剪方法回退执行跨模块路径对账。
  public func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    let _ = (removedPaths, trashEmptied)
    guard !removedIDs.isEmpty else { return try lastSmartCareReport() }
    return try pruneSmartCareReport(removedItemIDs: removedIDs)
  }

  /// 默认在驱逐本地云盘副本后返回最新已缓存智能养护报告作为兜底。
  public func reconcileEvictedCloudPaths(evictedPaths: [String]) throws -> SmartCareReport? {
    let _ = evictedPaths
    return try lastSmartCareReport()
  }

  /// 默认返回最新已缓存的智能养护报告而不触发额外刷新。
  public func syncSmartCareLiveDimensions(
    invalidateOutdatedCache: Bool,
    resolvedUpdateCount: UInt32
  ) async throws -> SmartCareReport? {
    let _ = (invalidateOutdatedCache, resolvedUpdateCount)
    return try lastSmartCareReport()
  }

  /// 默认返回最新已缓存的智能养护报告而不触发额外软件更新同步。
  public func syncSmartCareSoftwareUpdates(
    installedCount: UInt32,
    outdatedIDs: [String]
  ) async throws -> SmartCareReport? {
    let _ = (installedCount, outdatedIDs)
    return try lastSmartCareReport()
  }

  /// 默认直接返回当前缓存软件清单而不触发外部代码签名校验
  public func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem] {
    cachedSoftware()
  }

  /// 返回默认的深度清理配置
  public func cleanupConfig() -> CleanupConfig { CleanupConfig() }

  /// 直接返回传入的深度清理配置作为默认持久化占位
  public func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig { config }

  /// 在默认配置副本中追加忽略路径并返回结果
  public func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    var cfg = cleanupConfig()
    if !cfg.ignoredPaths.contains(pathOrID) {
      cfg.ignoredPaths.append(pathOrID)
    }
    return cfg
  }

  /// 默认返回空的深度清理缓存报告
  public func cachedCleanupReport() -> CleanupScanReport? { nil }

  /// 默认返回空的深度清理扫描结果报告
  public func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    CleanupScanReport(
      items: [],
      categorySummaries: [],
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0
    )
  }

  /// 默认返回不支持命令行清理的失败结果
  public func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    CleanupActionOutcome(
      itemID: request.itemID,
      succeeded: false,
      reclaimedBytes: 0,
      message: L10n.tr("engine.error.cleanupUnsupported")
    )
  }

  /// 默认声明宿主机已安装 Homebrew
  public func isHomebrewInstalled() -> Bool { true }

  /// 默认声明宿主机未安装 mas 工具
  public func isMasInstalled() -> Bool { false }

  /// 默认返回空的后台启动项列表
  public func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] { [] }

  /// 默认返回后台启动项启停成功
  public func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 默认返回隐私权限重置成功
  public func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool { true }

  /// 默认返回偏好设置缓存清理成功
  public func clearAppDefaultsCache(bundleID: String) async throws -> Bool { true }

  /// 默认返回空的 Mac App Store 过期列表
  public func checkMasOutdated() async throws -> [MasOutdatedEntry] { [] }

  /// 不附带提权回调地执行 Homebrew 升级
  public func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    try await runBrewUpgrade(
      operationID: operationID,
      tokens: tokens,
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: nil
    )
  }

  /// 默认通过 Cask 升级接口回退执行纳管安装
  public func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await runBrewUpgrade(
      operationID: operationID,
      tokens: [token],
      isCask: true,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 默认通过升级接口回退执行 Homebrew 安装
  public func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await runBrewUpgrade(
      operationID: operationID,
      tokens: [token],
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 默认返回版本固定操作成功
  public func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool { true }

  /// 默认返回缓存清理操作成功
  public func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }

  /// 默认返回 App Store 升级操作成功
  public func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }

  /// 默认返回 App Store 安装操作成功
  public func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool { true }

  /// 默认抛出不支持系统安装包执行的引擎错误
  public func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    throw OhMyMacEngineError.operationFailed(L10n.tr("engine.error.pkgUnsupported"))
  }

  /// 默认构造并返回内存态活动历史事件占位记录
  public func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    ActivityEvent(
      id: "act:\(UUID().uuidString.prefix(8))",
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

  /// 默认返回空的操作历史记录列表
  public func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    []
  }

  /// 默认返回空的活动汇总统计对象
  public func activitySummary() throws -> ActivitySummary { ActivitySummary() }

  /// 默认返回零条已清理历史记录
  public func clearActivities() throws -> UInt64 { 0 }

  /// 默认返回空的全局忽略规则列表
  public func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule] { [] }

  /// 默认构造并返回单条内存态忽略规则占位记录
  public func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule {
    IgnoreRule(
      id: "ign:\(UUID().uuidString.prefix(8))",
      scope: rule.scope,
      matchKind: rule.matchKind,
      target: rule.target,
      note: rule.note,
      createdAtEpochSecs: Int64(Date().timeIntervalSince1970)
    )
  }

  /// 默认返回未移除任何忽略规则
  public func removeIgnoreRule(id: String) throws -> Bool { false }

  /// 默认返回基础全开启的智能养护偏好配置
  public func smartCarePreferences() throws -> SmartCarePreferences { SmartCarePreferences() }

  /// 默认直接回传传入的智能养护偏好配置
  public func saveSmartCarePreferences(
    _ preferences: SmartCarePreferences
  ) throws -> SmartCarePreferences {
    preferences
  }

  /// 默认返回空的持久化软件快照列表
  public func loadPersistedSoftwareSnapshot() throws -> [SoftwareItem] { [] }

  /// 默认返回空的持久化深度清理快照报告
  public func loadPersistedCleanupReport() throws -> CleanupScanReport? { nil }

  /// 默认返回包含五个标准空状态卡片的智能养护扫描报告
  public func runSmartCareScan(
    operationID: String?,
    preferences: SmartCarePreferences?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SmartCareReport {
    SmartCareReport(
      cards: SmartCareDimension.allCases.map { dimension in
        SmartCareCard(
          dimension: dimension,
          status: .clean,
          headline: SmartCareDimensionStatus.clean.displayName,
          detail: "",
          targetSection: dimension.targetSection
        )
      },
      healthScore: MacHealthScore(score: 100, grade: .excellent)
    )
  }

  /// 默认返回空的最近一次智能养护报告
  public func lastSmartCareReport() throws -> SmartCareReport? { nil }

  /// 默认直接回传最近一次智能养护报告作为裁剪兜底
  public func pruneSmartCareReport(removedItemIDs: [String]) throws -> SmartCareReport? {
    try lastSmartCareReport()
  }

  /// 默认返回满分的占位 Mac 健康评分
  public func macHealthScore() throws -> MacHealthScore {
    MacHealthScore(score: 100, grade: .excellent)
  }

  /// 默认返回空的系统性能维护总览占位数据
  public func maintenanceOverview() async -> MaintenanceOverview {
    MaintenanceOverview()
  }

  /// 默认返回空的批量系统维护执行结果报告
  public func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    MaintenanceRunReport(results: [])
  }

  /// 默认转发至无提权回调的系统维护执行实现以兼容轻量测试替身
  public func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    _ = onSudoPrompt
    return try await runMaintenanceTasks(request, onLog: onLog)
  }

  /// 默认返回空的系统扩展与插件盘点清单
  public func scanExtensions() async throws -> ExtensionInventory {
    ExtensionInventory()
  }

  /// 默认返回不支持切换扩展状态的失败回执
  public func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult {
    ExtensionToggleResult(
      extensionID: extensionID,
      identifier: identifier,
      enabled: enabled,
      succeeded: false,
      message: L10n.tr("ext.error.toggleUnsupported")
    )
  }

  /// 默认按路径安全校验兜底评估扩展可移除性
  public func validateRemovableExtension(_ item: ExtensionItem) throws -> Bool {
    guard !item.isProtected, item.canRemove, item.scope == .user else {
      throw OhMyMacEngineError.protectedPath(item.path)
    }
    return try validateRemovablePath(item.path)
  }

  /// 默认返回空的全机登录项与后台启动项清单
  public func scanGlobalStartupItems() async -> GlobalStartupInventory {
    GlobalStartupInventory()
  }

  /// 默认返回空的全机实时进程采样快照
  public func sampleRunningProcesses() async throws -> ProcessSnapshot {
    ProcessSnapshot()
  }

  /// 默认拒绝终止目标进程并返回不支持结果
  public func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult {
    ProcessActionResult(
      pid: pid,
      processName: expectedName ?? "pid:\(pid)",
      succeeded: false,
      message: L10n.tr("perf.process.error.unsupported")
    )
  }

  /// 不附带预期身份校验字段地便捷调用进程终止接口
  public func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind
  ) async throws -> ProcessActionResult {
    try await terminateProcess(
      pid: pid,
      signal: signal,
      expectedName: nil,
      expectedExecutablePath: nil
    )
  }
}
