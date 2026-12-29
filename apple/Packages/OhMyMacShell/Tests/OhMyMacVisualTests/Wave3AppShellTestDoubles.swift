// 提供 Wave 3 应用与外壳层回归测试专用的可记录引擎桩、挂起式 AI 模型拉取桩与特权助手阻塞探测桩。

import Foundation
import OhMyMacCore

/// 记录跨模块扫描刷新次数并模拟 SQLite 统一忽略规则同步的测试引擎。
final class Wave3SyncRecordingEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let base: MockOhMyMacEngine
  private let lock = NSLock()

  var cachedCleanupOverride: CleanupScanReport?
  var cleanupScanDelayMs: UInt64 = 0
  private var forcedHealthConfigError: String?
  private var forcedScheduledRuleError: String?
  private(set) var listIgnoreRulesCalls = 0
  private(set) var cachedCleanupReportCalls = 0
  private(set) var scanGlobalSpaceCalls = 0
  private(set) var scanExtensionsCalls = 0
  private(set) var smartCareScanCalls = 0
  private(set) var cleanupScanCalls = 0
  private(set) var clutterScanCalls = 0
  private(set) var similarImagesScanCalls = 0
  private(set) var spaceLensScanCalls = 0
  private(set) var cloudScanCalls = 0
  private(set) var privacyScanCalls = 0
  private(set) var malwareScanCalls = 0
  private(set) var startupScanCalls = 0
  private(set) var browserCareReadCalls = 0

  /// 使用底层模拟引擎初始化可记录调用次数的 Wave 3 测试引擎。
  init(base: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)) {
    self.base = base
  }

  /// 更新缓存的深度清理扫描报告覆盖值用于验证选区保护与重载去重。
  func setCachedCleanupOverride(_ report: CleanupScanReport?) {
    lock.withLock { cachedCleanupOverride = report }
  }

  /// 注入后台健康告警配置与定时计划规则保存时的模拟错误。
  func setForcedDaemonErrors(healthConfig: String?, scheduledRule: String?) {
    lock.withLock {
      forcedHealthConfigError = healthConfig
      forcedScheduledRuleError = scheduledRule
    }
  }

  /// 重置全部记录计数器以便分阶段校验触发次数。
  func resetCounts() {
    lock.withLock {
      listIgnoreRulesCalls = 0
      cachedCleanupReportCalls = 0
      scanGlobalSpaceCalls = 0
      scanExtensionsCalls = 0
      smartCareScanCalls = 0
      cleanupScanCalls = 0
      clutterScanCalls = 0
      similarImagesScanCalls = 0
      spaceLensScanCalls = 0
      cloudScanCalls = 0
      privacyScanCalls = 0
      malwareScanCalls = 0
      startupScanCalls = 0
      browserCareReadCalls = 0
    }
  }

  /// 读取当前引擎内核健康信息。
  func health() -> CoreHealthInfo { base.health() }

  /// 读取缓存的软件条目列表。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }

  /// 执行软件清单扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }

  /// 校验指定路径是否允许移除。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }

  /// 查询单个应用的存储占用分解。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }

  /// 记录并执行全局应用空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    lock.withLock { scanGlobalSpaceCalls += 1 }
    return try await base.scanGlobalSpace()
  }

  /// 检查 Homebrew 过期包列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }

  /// 执行模拟 Homebrew 升级。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await base.runBrewUpgrade(
      operationID: operationID,
      tokens: tokens,
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 取消指定运行中的操作标识。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }

  /// 返回并记录模拟深度清理配置（自动合并持久化 cleanup 与 global 忽略规则）。
  func cleanupConfig() -> CleanupConfig {
    let baseCfg = base.cleanupConfig()
    let rules = (try? base.listIgnoreRules(scope: nil)) ?? []
    let syncedPaths =
      rules
      .filter { $0.scope == .global || $0.scope == .cleanup }
      .map(\.target)
    var merged = baseCfg
    merged.ignoredPaths = syncedPaths
    return merged
  }

  /// 持久化深度清理配置并将忽略路径变更同步回统一忽略规则表。
  func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
    let existingRules = (try? base.listIgnoreRules(scope: .cleanup)) ?? []
    for rule in existingRules where !config.ignoredPaths.contains(rule.target) {
      _ = try? base.removeIgnoreRule(id: rule.id)
    }
    for path in config.ignoredPaths {
      _ = try? base.addIgnoreRule(
        NewIgnoreRule(scope: .cleanup, matchKind: .pathPrefix, target: path, note: nil)
      )
    }
    return try base.saveCleanupConfig(config)
  }

  /// 向清理配置与统一忽略规则表追加一条忽略路径。
  func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    _ = try base.addIgnoreRule(
      NewIgnoreRule(scope: .cleanup, matchKind: .pathPrefix, target: pathOrID, note: nil)
    )
    return try base.addCleanupIgnoredPath(pathOrID)
  }

  /// 读取并记录忽略规则列表查询次数。
  func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule] {
    lock.withLock { listIgnoreRulesCalls += 1 }
    return try base.listIgnoreRules(scope: scope)
  }

  /// 写入单条忽略规则。
  func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule {
    try base.addIgnoreRule(rule)
  }

  /// 移除单条忽略规则。
  func removeIgnoreRule(id: String) throws -> Bool {
    try base.removeIgnoreRule(id: id)
  }

  /// 返回缓存的深度清理报告并记录读取次数。
  func cachedCleanupReport() -> CleanupScanReport? {
    let override = lock.withLock { () -> CleanupScanReport? in
      cachedCleanupReportCalls += 1
      return cachedCleanupOverride
    }
    return override ?? base.cachedCleanupReport()
  }

  /// 记录并执行深度清理异步扫描。
  func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    let delayMs = lock.withLock { () -> UInt64 in
      cleanupScanCalls += 1
      return cleanupScanDelayMs
    }
    if delayMs > 0 {
      try await Task.sleep(for: .milliseconds(delayMs))
    }
    return try await base.scanDeepCleanup(config: config, onProgress: onProgress)
  }

  /// 记录并执行系统扩展与插件盘点扫描。
  func scanExtensions() async throws -> ExtensionInventory {
    lock.withLock { scanExtensionsCalls += 1 }
    return try await base.scanExtensions()
  }

  /// 记录并执行智能养护五维编排扫描。
  func runSmartCareScan(
    operationID: String?,
    preferences: SmartCarePreferences?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SmartCareReport {
    lock.withLock { smartCareScanCalls += 1 }
    return try await base.runSmartCareScan(
      operationID: operationID,
      preferences: preferences,
      onProgress: onProgress
    )
  }

  /// 记录并执行个人杂乱文件扫描。
  func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport {
    lock.withLock { clutterScanCalls += 1 }
    return try await base.scanClutter(request, onProgress: onProgress)
  }

  /// 记录并执行相似图片混合检测扫描。
  func scanSimilarImages(
    scanRoots: [String],
    sensitivity: SimilarImageSensitivity,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagesReport {
    lock.withLock { similarImagesScanCalls += 1 }
    return try await base.scanSimilarImages(
      scanRoots: scanRoots,
      sensitivity: sensitivity,
      operationID: operationID,
      onProgress: onProgress
    )
  }

  /// 记录并执行空间透镜目录扫描。
  func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary {
    lock.withLock { spaceLensScanCalls += 1 }
    return try await base.scanSpaceLens(
      rootPath: rootPath,
      operationID: operationID,
      onProgress: onProgress
    )
  }

  /// 查询空间透镜单层节点视图。
  func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView {
    try base.querySpaceLensLevel(sessionID: sessionID, path: path, limit: limit)
  }

  /// 记录并执行云盘本地元数据扫描。
  func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    lock.withLock { cloudScanCalls += 1 }
    return try await base.scanCloudStorage(request, operationID: operationID)
  }

  /// 记录并执行隐私痕迹扫描。
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    lock.withLock { privacyScanCalls += 1 }
    return try await base.scanPrivacyTraces(operationID: operationID)
  }

  /// 记录并执行恶意软件扫描。
  func scanMalware(
    _ request: MalwareScanRequest,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> MalwareScanReport {
    lock.withLock { malwareScanCalls += 1 }
    return try await base.scanMalware(request, operationID: operationID, onProgress: onProgress)
  }

  /// 记录并执行全机登录项与后台启动项扫描。
  func scanGlobalStartupItems() async -> GlobalStartupInventory {
    lock.withLock { startupScanCalls += 1 }
    return await base.scanGlobalStartupItems()
  }

  /// 记录并读取浏览器管家实时总览快照。
  func browserCareOverview() -> BrowserCareOverview {
    lock.withLock { browserCareReadCalls += 1 }
    return base.browserCareOverview()
  }

  /// 保存模拟后台健康告警配置并在注入故障时抛出错误。
  func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig {
    if let err = lock.withLock({ forcedHealthConfigError }) {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return try base.saveHealthAlertConfig(config)
  }

  /// 保存模拟只读定时计划任务规则并在注入故障时抛出错误。
  func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule {
    if let err = lock.withLock({ forcedScheduledRuleError }) {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return try base.saveScheduledTaskRule(rule)
  }
}

/// 在拉取模型列表时可控挂起的 AI 复核服务桩，用于精确观测 isFetchingModels 活跃期。
final class SuspendingModelFetchAIService: AIReviewServicing, @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Void, Never>?
  private var released = false
  private var startedContinuation: CheckedContinuation<Void, Never>?
  private var started = false

  /// 等待 fetchModels 请求进入阻塞态。
  func waitUntilStarted() async {
    let alreadyStarted = lock.withLock { started }
    if alreadyStarted { return }
    await withCheckedContinuation { cont in
      let resumeImmediately = lock.withLock { () -> Bool in
        if started { return true }
        startedContinuation = cont
        return false
      }
      if resumeImmediately { cont.resume() }
    }
  }

  /// 放行挂起中的 fetchModels 调用。
  func release() {
    let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
      released = true
      let current = continuation
      continuation = nil
      return current
    }
    cont?.resume()
  }

  /// 返回空复核结果。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    AIReviewBatchResult(
      domain: domain,
      verdicts: [],
      batchSummary: nil,
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_766_550_000
    )
  }

  /// 挂起直至测试放行后返回预置模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    let startCont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
      started = true
      let current = startedContinuation
      startedContinuation = nil
      return current
    }
    startCont?.resume()

    let alreadyReleased = lock.withLock { released }
    if !alreadyReleased {
      await withCheckedContinuation { cont in
        let shouldResume = lock.withLock { () -> Bool in
          if released { return true }
          continuation = cont
          return false
        }
        if shouldResume { cont.resume() }
      }
    }
    return provider.presetModels.map(\.id)
  }

  /// 返回成功的连通性测试结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: true,
      latencyMillis: 10,
      message: "ok",
      testedAtEpochSecs: 1_766_550_000
    )
  }
}

/// 在异步刷新签名状态时可按门控阻塞的代码签名探测器测试桩。
final class GatedSigningProbe: AppCodeSigningProbing, @unchecked Sendable {
  private let lock = NSLock()
  private var blockNextCall = false
  private let enteredSemaphore = DispatchSemaphore(value: 0)
  private let releaseSemaphore = DispatchSemaphore(value: 0)

  /// 启用下一次 probeCurrentApp 调用的同步阻塞门控。
  func armBlockingNextProbe() {
    lock.withLock { blockNextCall = true }
  }

  /// 等待后台线程进入 probeCurrentApp。
  func waitForProbeEntry() {
    enteredSemaphore.wait()
  }

  /// 放行处于阻塞状态的 probeCurrentApp 调用。
  func releaseProbe() {
    releaseSemaphore.signal()
  }

  /// 返回确定性的签名快照并在已设门控时阻塞等待放行。
  func probeCurrentApp() -> AppCodeSigningSnapshot {
    let shouldBlock = lock.withLock { () -> Bool in
      let current = blockNextCall
      blockNextCall = false
      return current
    }
    if shouldBlock {
      enteredSemaphore.signal()
      releaseSemaphore.wait()
    }
    return AppCodeSigningSnapshot(
      isSignedWithDeveloperID: true,
      isAdHocSigned: false,
      teamID: "A1B2C3D4E5",
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      hasEmbeddedDaemonPlist: true,
      hasEmbeddedHelperBinary: true
    )
  }
}

/// 提供确定性 SMAppService 状态的特权守护进程控制器测试桩。
struct StaticPrivilegedDaemonController: PrivilegedDaemonServiceControlling {
  let status: PrivilegedDaemonServiceStatus

  /// 返回预设守护进程状态。
  func currentStatus() -> PrivilegedDaemonServiceStatus { status }

  /// 空操作注册桩。
  func register() throws {}

  /// 空操作卸载桩。
  func unregister() throws {}

  /// 空操作打开登录项设置桩。
  @MainActor
  func openLoginItemsSettings() {}
}

/// 线程安全记录跨线程异步回调触发次数的轻量计数器。
final class FDACallCounter: @unchecked Sendable {
  private let lock = NSLock()
  private var value = 0

  /// 原子递增当前记录的回调触发次数。
  func increment() {
    lock.withLock { value += 1 }
  }

  /// 读取当前累计记录的回调触发次数。
  var count: Int {
    lock.withLock { value }
  }
}
