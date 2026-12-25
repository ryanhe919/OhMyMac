// 定义核心引擎对外抽象协议及其通用默认实现
import Foundation

/// 解耦上层界面与底层扫描、治理、升级和清理引擎的核心协议
public protocol OhMyMacEngineProtocol: Sendable {
  /// 返回引擎当前健康状态与运行时元数据
  func health() -> CoreHealthInfo
  /// 检查本机是否已安装可用的 Homebrew 环境
  func isHomebrewInstalled() -> Bool
  /// 检查本机是否已安装可用的 mas 命令行工具
  func isMasInstalled() -> Bool
  /// 获取最近一次扫描缓存的已安装软件清单
  func cachedSoftware() -> [SoftwareItem]
  /// 异步扫描本机已安装软件并通过回调上报进度
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem]
  /// 异步采集应用包的静态代码签名、Team ID 与公证状态并更新缓存
  func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem]
  /// 校验指定路径是否允许执行移除或移入废纸篓操作
  func validateRemovablePath(_ path: String) throws -> Bool
  /// 分析指定应用程序的本体、缓存、用户数据及关联产物占用
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown
  /// 查询指定应用关联的后台启动项记录列表
  func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord]
  /// 按请求参数启用或禁用指定的后台启动项
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool
  /// 重置指定应用在某项系统隐私服务中的授权记录
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool
  /// 异步执行全机 TCC 应用隐私权限全局只读审计并聚合双向分组报告
  func auditGlobalTccPermissions() async -> TccGlobalAuditReport
  /// 清除指定应用的系统偏好设置缓存
  func clearAppDefaultsCache(bundleID: String) async throws -> Bool
  /// 执行全局磁盘缓存与孤立残留空间扫描
  func scanGlobalSpace() async throws -> GlobalSpaceReport
  /// 检查本机 Homebrew 软件包的过期更新列表
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry]
  /// 检查本机 Mac App Store 应用的过期更新列表
  func checkMasOutdated() async throws -> [MasOutdatedEntry]
  /// 执行指定 Homebrew Formula 或 Cask 的升级流程
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool
  /// 将独立安装应用纳管至 Homebrew Cask 并执行更新
  func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool
  /// 安装指定的 Homebrew Formula 或 Cask 软件包
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool
  /// 固定或取消固定指定 Homebrew 软件包的当前版本
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool
  /// 清理指定 Homebrew 软件包对应的下载与旧版本缓存
  func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool
  /// 升级指定的 Mac App Store 应用集合
  func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool
  /// 安装指定的 Mac App Store 应用
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool
  /// 使用系统安装器执行指定路径的 pkg 安装包
  func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool
  /// 取消正在执行的长耗时后台操作
  func cancelOperation(operationID: String) -> Bool
  /// 获取当前持久化的深度清理扫描配置
  func cleanupConfig() -> CleanupConfig
  /// 保存更新后的深度清理扫描配置
  func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig
  /// 将指定路径或资源标识加入深度清理忽略清单
  func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig
  /// 获取最近一次缓存的深度清理扫描报告
  func cachedCleanupReport() -> CleanupScanReport?
  /// 按指定或默认配置执行深度清理扫描
  func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport
  /// 执行单项命令行清理动作并返回结果
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome
  /// 持久化记录一条用户操作历史事件
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent
  /// 按时间倒序分页读取持久化操作历史记录
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent]
  /// 获取全部操作历史的累计释放空间与分模块汇总统计
  func activitySummary() throws -> ActivitySummary
  /// 清空全部持久化操作历史记录并返回移除数量
  func clearActivities() throws -> UInt64
  /// 查询全部或指定作用域的全局忽略规则列表
  func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule]
  /// 新增或更新一条跨模块全局忽略规则
  func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule
  /// 按唯一标识移除一条全局忽略规则
  func removeIgnoreRule(id: String) throws -> Bool
  /// 读取持久化的智能养护扫描偏好配置
  func smartCarePreferences() throws -> SmartCarePreferences
  /// 保存更新后的智能养护扫描偏好配置
  func saveSmartCarePreferences(_ preferences: SmartCarePreferences) throws -> SmartCarePreferences
  /// 从持久化快照缓存读取最近一次已安装软件扫描结果
  func loadPersistedSoftwareSnapshot() throws -> [SoftwareItem]
  /// 从持久化快照缓存读取最近一次深度清理扫描报告
  func loadPersistedCleanupReport() throws -> CleanupScanReport?
  /// 执行智能养护五维编排扫描并实时上报统一进度事件
  func runSmartCareScan(
    operationID: String?,
    preferences: SmartCarePreferences?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SmartCareReport
  /// 读取最近一次内存缓存或持久化的智能养护扫描报告
  func lastSmartCareReport() throws -> SmartCareReport?
  /// 在安全清理完成后裁剪缓存与持久化智能养护报告并重算五维卡片、评分和建议
  func pruneSmartCareReport(removedItemIDs: [String]) throws -> SmartCareReport?
  /// 计算并返回当前透明可解释的 Mac 综合健康评分
  func macHealthScore() throws -> MacHealthScore
  /// 异步采集系统性能维护任务目录、可选 Spotlight 挂载卷与宿主机实时内存概览
  func maintenanceOverview() async -> MaintenanceOverview
  /// 异步执行选定的系统维护例程并实时回调流式执行日志
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport
  /// 异步扫描本机系统扩展、传统插件、音频插件与浏览器扩展清单
  func scanExtensions() async throws -> ExtensionInventory
  /// 异步切换指定第三方 PlugInKit 扩展的启用或停用状态
  func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult
  /// 校验指定扩展条目是否允许通过废纸篓安全移除
  func validateRemovableExtension(_ item: ExtensionItem) throws -> Bool
  /// 异步扫描全机登录项、后台启动代理、守护进程与孤立残留项并关联实时进程指标
  func scanGlobalStartupItems() async -> GlobalStartupInventory
  /// 异步采样当前全机活跃进程及高 CPU 与高内存负载快照
  func sampleRunningProcesses() async throws -> ProcessSnapshot
  /// 经由不可绕过保护护栏与预期身份防复用复验后向指定进程发送优雅退出或强制终止信号
  func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult
  /// 异步执行空间透镜并行目录树扫描并流式上报扫描进度事件
  func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary
  /// 按会话标识与目标目录路径懒加载单层 Top-N 空间透镜节点与面包屑视图
  func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView
  /// 将已移入废纸篓的路径从活跃空间透镜目录树中剪枝并按失败数记录操作历史
  func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String],
    failedCount: UInt32
  ) throws -> SpaceLensSessionSummary
  /// 异步枚举当前已挂载且可供个人杂乱整理扫描切换的外置磁盘卷列表
  func listClutterVolumes() async -> [ClutterVolumeOption]
  /// 异步执行个人杂乱文件四维扫描并通过进度回调推送阶段进度
  func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport
  /// 异步预检待粉碎目标列表并返回安全准入判定、不可变标志、占用进程与 APFS 限制提示
  func inspectShredTargets(paths: [String]) async throws -> ShredPlanReport
  /// 异步执行正式不可逆文件粉碎（未显式确认时必须拒绝执行）并实时回调进度事件
  func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ShredExecutionReport
  /// 异步执行相似图片第一阶段 Rust 感知哈希预分桶扫描
  func prescanSimilarImages(
    _ request: SimilarImageScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagePreScanReport
  /// 异步执行相似图片两阶段混合检测（Rust 预分桶 + Apple Vision 特征聚类与最佳主图推荐）
  func scanSimilarImages(
    scanRoots: [String],
    sensitivity: SimilarImageSensitivity,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagesReport
  /// 异步采样实时硬件与系统监控指标快照
  func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot
  /// 异步执行按需网络测速并返回吞吐与响应度结果
  func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult
  /// 异步扫描浏览器隐私痕迹、系统最近记录与 Wi-Fi 历史
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport
  /// 异步清理选定隐私痕迹条目并保护运行中浏览器与白名单登录态
  func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport
  /// 查询持久化保存的 Cookie 站点白名单域名列表
  func listCookieWhitelist() throws -> [String]
  /// 校验并添加 Cookie 站点白名单域名，返回更新后的完整列表
  func addCookieWhitelistDomain(_ domain: String) throws -> [String]
  /// 移除指定 Cookie 站点白名单域名，返回更新后的完整列表
  func removeCookieWhitelistDomain(_ domain: String) throws -> [String]
}

extension OhMyMacEngineProtocol {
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
        let status: SmartCareDimensionStatus = dimension == .protect ? .plannedSlot : .clean
        return SmartCareCard(
          dimension: dimension,
          status: status,
          headline: status.displayName,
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
