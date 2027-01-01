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
  /// 按已移除条目标识、规范路径与废纸篓清空信号统一对账并裁剪跨模块引擎缓存
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport?
  /// 针对 iCloud 本地副本驱逐同步裁剪深度清理、智能养护与空间透镜缓存
  func reconcileEvictedCloudPaths(evictedPaths: [String]) throws -> SmartCareReport?
  /// 结合最新恶意软件状态、系统维护记录与软件更新变更原地同步刷新智能养护实时维度与评分
  func syncSmartCareLiveDimensions(
    invalidateOutdatedCache: Bool,
    resolvedUpdateCount: UInt32
  ) async throws -> SmartCareReport?
  /// 将应用管理实时盘点得到的权威软件总数与待更新标识同步写入核心引擎并刷新智能养护状态
  func syncSmartCareSoftwareUpdates(
    installedCount: UInt32,
    outdatedIDs: [String]
  ) async throws -> SmartCareReport?
  /// 计算并返回当前透明可解释的 Mac 综合健康评分
  func macHealthScore() throws -> MacHealthScore
  /// 异步采集系统性能维护任务目录、可选 Spotlight 挂载卷与宿主机实时内存概览
  func maintenanceOverview() async -> MaintenanceOverview
  /// 异步执行选定的系统维护例程并实时回调流式执行日志
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport
  /// 异步执行选定的系统维护例程、实时回调流式日志并支持管理员提权密码回调
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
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
  /// 返回当前活跃空间透镜会话的最新统计摘要，无活跃会话时返回空值
  func spaceLensSessionSummary() -> SpaceLensSessionSummary?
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
  /// 异步执行三档模式本地恶意软件查杀扫描并通过进度回调推送实时路径与命中数
  func scanMalware(
    _ request: MalwareScanRequest,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> MalwareScanReport
  /// 查询当前恶意软件特征规则库版本、隔离区统计、白名单数量及最近查杀总览
  func malwareStatus() throws -> MalwareStatusOverview
  /// 读取最近一次缓存或持久化落盘的恶意软件扫描报告
  func lastMalwareScanReport() -> MalwareScanReport?
  /// 查询当前 0700 安全隔离区中的全部已隔离文件条目
  func listQuarantineEntries() throws -> [QuarantineEntry]
  /// 将目标常规恶意文件去特征加密移入 0700 安全隔离区
  func quarantineMalwareFile(_ request: QuarantineFileRequest) throws -> QuarantineEntry
  /// 校验完整性后将隔离文件安全还原至原路径，可选同步加入误报白名单
  func restoreQuarantineEntry(
    entryID: String,
    addToWhitelist: Bool
  ) throws -> QuarantineActionOutcome
  /// 在显式二次确认下不可逆覆写并永久销毁指定隔离区条目
  func destroyQuarantineEntry(
    entryID: String,
    confirmed: Bool
  ) throws -> QuarantineActionOutcome
  /// 查询持久化保存在 SQLite 中的全部恶意软件误报白名单记录
  func listMalwareWhitelist() throws -> [MalwareWhitelistEntry]
  /// 校验并幂等新增一条恶意软件误报白名单记录
  func addMalwareWhitelist(
    matchKind: MalwareWhitelistMatchKind,
    value: String,
    note: String?
  ) throws -> MalwareWhitelistEntry
  /// 按唯一标识移除一条恶意软件误报白名单记录
  func removeMalwareWhitelist(id: String) throws -> Bool
  /// 通过强制 HTTPS 通道拉取并 Ed25519 验签更新规则库
  func updateMalwareRulesFromURL(_ url: String) async throws -> MalwareRuleUpdateResult
  /// 从本地签名规则包文件严格验签并热更新恶意软件规则库
  func importMalwareRuleBundleFile(path: String) throws -> MalwareRuleUpdateResult
  /// 读取持久化保存的实时恶意软件监控与后台定期增量查杀配置
  func realtimeProtectionConfig() throws -> RealtimeProtectionConfig
  /// 严格校验并持久化保存实时恶意软件监控配置
  func saveRealtimeProtectionConfig(
    _ config: RealtimeProtectionConfig
  ) throws -> RealtimeProtectionConfig
  /// 启动实时恶意软件监控后端并返回当前运行态统计快照
  func startRealtimeProtection() throws -> RealtimeProtectionStatus
  /// 优雅停止实时恶意软件监控后端并返回最新运行态统计快照
  func stopRealtimeProtection() throws -> RealtimeProtectionStatus
  /// 查询实时监控运行状态、事件过滤去抖统计、活跃告警数与最近增量扫描摘要
  func realtimeProtectionStatus() throws -> RealtimeProtectionStatus
  /// 按检出时间倒序查询持久化的实时恶意威胁告警列表
  func listRealtimeAlerts(
    limit: UInt32,
    activeOnly: Bool
  ) throws -> [RealtimeMalwareAlert]
  /// 将指定实时恶意威胁告警标记为已确认忽略
  func acknowledgeRealtimeAlert(alertID: String) throws -> Bool
  /// 对指定实时告警指向的威胁文件执行安全守卫校验与一键 0700 隔离
  func quarantineRealtimeAlert(alertID: String) throws -> QuarantineEntry
  /// 异步执行后台静默增量恶意软件扫描并跳过未修改洁净文件
  func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport
  /// 清空持久化增量扫描洁净文件缓存并返回移除记录条数
  func clearIncrementalScanCache() throws -> UInt64
  /// 异步执行 iCloud Drive 与本地 FileProvider 云盘的零回拉只读元数据扫描
  func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport
  /// 返回指定第三方云盘提供方的官方 OAuth 2.0 PKCE 端点描述符
  func remoteCloudOAuthDescriptor(
    provider: RemoteCloudProvider
  ) -> OAuthProviderDescriptor
  /// 校验目标 URL 是否符合指定第三方云盘提供方的 HTTPS 与精确主机白名单约束
  func validateRemoteCloudURL(
    provider: RemoteCloudProvider,
    rawURL: String
  ) throws -> String
  /// 校验用户配置的第三方云盘公开 OAuth Client ID 格式合法性
  func validateRemoteCloudClientID(
    provider: RemoteCloudProvider,
    clientID: String
  ) throws -> String
  /// 校验远端云盘文件标识不含路径穿越或查询参数注入
  func validateRemoteCloudFileID(
    provider: RemoteCloudProvider,
    remoteID: String
  ) throws -> String
  /// 校验第三方云盘 OAuth 回调地址是否符合提供方桌面端白名单规范
  func validateRemoteCloudRedirectURI(
    provider: RemoteCloudProvider,
    rawURI: String
  ) throws -> String
  /// 校验 PKCE code_verifier 是否满足 RFC 7636 字符集与熵长要求
  func validateRemoteCloudPKCEVerifier(_ verifier: String) throws -> Bool
  /// 对错误或诊断文本中的敏感 OAuth 令牌与指定密钥执行全量脱敏
  func redactRemoteCloudText(_ input: String, extraSecrets: [String]) -> String
  /// 解析第三方云盘账号存储配额 JSON 响应
  func parseRemoteCloudQuotaJSON(
    provider: RemoteCloudProvider,
    rawJSON: String
  ) throws -> RemoteCloudQuota
  /// 解析第三方云盘单页文件列表 JSON 响应并校验下一页链接安全性
  func parseRemoteCloudFilesPageJSON(
    provider: RemoteCloudProvider,
    rawJSON: String,
    nowEpochSecs: Int64
  ) throws -> RemoteCloudPageParseResult
  /// 异步执行第三方云盘文件去重、大文件/陈旧/重复分析与回收站分离统计
  func analyzeRemoteCloudFiles(
    provider: RemoteCloudProvider,
    quota: RemoteCloudQuota,
    files: [RemoteCloudFile],
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport
  /// 返回全部内置纯 TLS IMAPS 993 邮箱预设列表
  func listMailProviderPresets() -> [MailServerPreset]
  /// 校验并规范化邮箱 IMAPS 服务器非敏感连接配置（强制 TLS 与公网主机）
  func validateMailServerConfig(_ config: MailServerConfig) throws -> MailServerConfig
  /// 校验 IMAP 文件夹名称不含 CRLF 或引号命令注入字符
  func validateIMAPMailboxName(_ rawName: String) throws -> String
  /// 校验并压缩非空正整数 IMAP UID 序列集合字符串
  func validateIMAPUIDs(_ uids: [UInt32]) throws -> String
  /// 将纯 ASCII 且不含控制字符的参数安全编码为防 CRLF 注入的 IMAP 引号字符串
  func buildIMAPQuotedString(_ value: String) throws -> String
  /// 构造仅拉取邮件头、FLAGS、尺寸与附件元数据的零正文 BODY.PEEK 指令
  func buildIMAPHeaderFetchCommand(tag: String, uidSet: String) throws -> String
  /// 构造防注入的可逆 UID MOVE 归档或移入废纸篓指令
  func buildIMAPMoveCommand(tag: String, uidSet: String, targetMailbox: String) throws -> String
  /// 严格校验 RFC 8058 一键退订 URL 满足纯 HTTPS、默认端口与公网域名防 SSRF 约束
  func validateMailUnsubscribeURL(_ rawURL: String) throws -> String
  /// Fail-Closed 校验退订目标主机经 DNS 解析得到的全部 IP 均属于公网单播地址
  func validateMailUnsubscribeResolvedIPs(_ ips: [String]) throws -> Bool
  /// 对邮箱日志或错误文本中的 IMAP 密码、XOAUTH2 与 OAuth 令牌执行全量脱敏
  func redactMailSecrets(_ input: String, extraSecrets: [String]) -> String
  /// 有界解析 JSON 格式的零正文邮件头或原始 IMAP FETCH 元数据块
  func parseMailHeadersJSON(_ rawJSON: String) throws -> [MailHeaderEnvelope]
  /// 异步执行 100% 本地邮箱五大规则分类、发件人聚合与退订目标提取
  func analyzeMailEnvelopes(
    accountID: String,
    accountEmail: String,
    provider: MailProviderPresetKind,
    envelopes: [MailHeaderEnvelope],
    config: MailScanConfig
  ) async throws -> MailAnalysisReport
  /// 读取当前全机 Chromium 浏览器管家实时标签负载与 Native Messaging 宿主注册总览
  func browserCareOverview() -> BrowserCareOverview
  /// 异步向已连接的 Chromium 扩展宿主派发标签页治理动作并返回执行回执
  func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult
  /// 严格校验 32 位扩展 ID 并为目标 Chromium 浏览器写入 Native Messaging Host 清单
  func registerBrowserCareHost(
    _ request: BrowserCareRegisterRequest
  ) throws -> [BrowserCareHostInstallEntry]
  /// 安全移除目标 Chromium 浏览器的 Native Messaging Host 清单
  func unregisterBrowserCareHost(
    browsers: [ChromiumBrowserKind]
  ) throws -> [BrowserCareHostInstallEntry]
  /// 读取持久化保存的后台健康告警配置
  func healthAlertConfig() throws -> HealthAlertConfig
  /// 规整并持久化保存后台健康告警配置
  func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig
  /// 评估单轮宿主机健康指标并返回新增告警与防骚扰抑制计数
  func evaluateHealthAlerts(
    _ input: HealthAlertEvaluationInput
  ) throws -> HealthAlertEvaluationOutcome
  /// 按创建时间倒序查询持久化后台健康告警事件列表
  func listHealthAlerts(limit: UInt32, activeOnly: Bool) throws -> [HealthAlertEvent]
  /// 将指定后台健康告警标记为已确认忽略
  func acknowledgeHealthAlert(alertID: String) throws -> Bool
  /// 启动废纸篓 `.app` 卸载残留监听会话并返回运行态快照
  func startTrashAppWatcher(
    customTrashDir: String?,
    customHomeDir: String?
  ) throws -> TrashAppWatcherStatus
  /// 优雅停止废纸篓 `.app` 卸载残留监听会话并返回最新状态快照
  func stopTrashAppWatcher() throws -> TrashAppWatcherStatus
  /// 查询废纸篓 `.app` 卸载残留监听器当前运行态与活跃提议数量
  func trashAppWatcherStatus() throws -> TrashAppWatcherStatus
  /// 按需立即分析指定废纸篓 `.app` 的非受保护关联残留并落盘提议
  func inspectTrashedAppNow(
    trashedAppPath: String,
    homeDirOverride: String?
  ) throws -> TrashAppLeftoverOffer?
  /// 查询持久化保存的废纸篓 `.app` 卸载残留提议列表
  func listTrashAppLeftoverOffers(activeOnly: Bool) throws -> [TrashAppLeftoverOffer]
  /// 将指定废纸篓 `.app` 卸载残留提议标记为已处理或已忽略
  func dismissTrashAppLeftoverOffer(offerID: String) throws -> Bool
  /// 查询全部持久化只读定时计划任务规则
  func listScheduledTaskRules() throws -> [ScheduledTaskRule]
  /// 强制固化只读标志并持久化保存单条定时计划任务规则
  func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule
  /// 查询最近执行的只读定时计划任务历史结果列表
  func listScheduledTaskRuns(limit: UInt32) throws -> [ScheduledTaskRunResult]
  /// 以严格只读模式异步执行单次指定定时计划任务（零文件删除）
  func executeScheduledTask(
    kind: ScheduledTaskKind,
    nowEpochSecs: Int64
  ) async throws -> ScheduledTaskRunResult
  /// 以严格只读模式异步执行全部已到期定时计划任务（零文件删除）
  func runDueScheduledTasks(nowEpochSecs: Int64) async throws -> [ScheduledTaskRunResult]
}
