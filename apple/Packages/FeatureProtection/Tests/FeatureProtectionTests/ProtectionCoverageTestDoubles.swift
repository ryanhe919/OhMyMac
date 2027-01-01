// 提供安全与隐私工作区覆盖率单元测试共用的可编程引擎替身与五档 AI 复核桩。

import Foundation
import OhMyMacCore
import Synchronization

@testable import FeatureProtection

/// 覆盖五档 AI 结论与分组头高风险优先聚合的可编程复核服务桩。
final class AllVerdictsProtectionAIService: AIReviewServicing, Sendable {
  private let verdicts: [String: AIReviewVerdictKind]

  /// 初始化按条目标识返回对应结论等级的离线桩。
  init(verdicts: [String: AIReviewVerdictKind]) {
    self.verdicts = verdicts
  }

  /// 按静态映射返回确定性批量复核结论且不访问网络。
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
        confidence: 0.92,
        summary: item.title,
        rationale: "metadata-only",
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
      latencyMillis: 6,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 统一可编程安全与隐私测试引擎，支持隐私、恶意软件、实时防护与规则更新的精细错误和边界状态注入。
final class ProgrammableProtectionEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  var privacyScanError: Error?
  var privacyCleanReportOverride: PrivacyCleanReport?
  var removeWhitelistDomainError: Error?
  var malwareScanError: Error?
  var malwareScanEmitProgress = false
  var listQuarantineError: Error?
  var quarantineFileErrorsByPath: [String: Error] = [:]
  var addMalwareWhitelistError: Error?
  var removeMalwareWhitelistError: Error?
  var restoreQuarantineError: Error?
  var destroyQuarantineError: Error?
  var importRuleBundleError: Error?
  var realtimeConfigError: Error?
  var saveRealtimeConfigError: Error?
  var incrementalScanOverride: Result<IncrementalScanReport, Error>?
  var quarantineAlertError: Error?
  var acknowledgeAlertError: Error?
  var acknowledgeAlertBeforeThrowing = false
  private var privacyScanCalls = 0
  private var malwareRefreshCalls = 0

  /// 初始化可编程安全与隐私测试引擎代理。
  init(scenario: MockOhMyMacEngine.Scenario = .populated) {
    self.base = MockOhMyMacEngine(scenario: scenario, simulatedDelayMs: 0)
  }

  /// 在锁保护下批量更新可编程错误与覆盖配置。
  func configure(_ mutate: (ProgrammableProtectionEngine) -> Void) {
    lock.withLock { mutate(self) }
  }

  /// 返回累计执行的隐私扫描调用次数。
  func recordedPrivacyScans() -> Int { lock.withLock { privacyScanCalls } }
  /// 返回累计执行的隔离区读取调用次数。
  func recordedMalwareRefreshes() -> Int { lock.withLock { malwareRefreshCalls } }

  /// 转发健康信息。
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
  /// 转发应用存储分析。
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
  /// 转发操作取消请求。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 转发活动记录写入。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try base.recordActivity(event)
  }
  /// 转发全局 TCC 权限审计。
  func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    await base.auditGlobalTccPermissions()
  }
  /// 转发单条 TCC 权限重置。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    try await base.resetAppTccPermission(service: service, bundleID: bundleID)
  }
  /// 转发 Cookie 白名单查询。
  func listCookieWhitelist() throws -> [String] { try base.listCookieWhitelist() }
  /// 转发 Cookie 白名单添加。
  func addCookieWhitelistDomain(_ domain: String) throws -> [String] {
    try base.addCookieWhitelistDomain(domain)
  }
  /// 按配置执行 Cookie 白名单移除或抛错。
  func removeCookieWhitelistDomain(_ domain: String) throws -> [String] {
    if let err = lock.withLock({ removeWhitelistDomainError }) { throw err }
    return try base.removeCookieWhitelistDomain(domain)
  }
  /// 计数并按配置执行隐私扫描或抛出注入异常。
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    let err = lock.withLock { () -> Error? in
      privacyScanCalls += 1
      return privacyScanError
    }
    if let err { throw err }
    return try await base.scanPrivacyTraces(operationID: operationID)
  }
  /// 按配置返回自定义隐私清理回执或转发底层清理。
  func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport {
    if let custom = lock.withLock({ privacyCleanReportOverride }) { return custom }
    return try await base.cleanPrivacyTraces(
      findingIDs: findingIDs, dryRun: dryRun, operationID: operationID
    )
  }
  /// 转发恶意软件状态总览查询。
  func malwareStatus() throws -> MalwareStatusOverview { try base.malwareStatus() }
  /// 转发最近扫描报告查询。
  func lastMalwareScanReport() -> MalwareScanReport? { base.lastMalwareScanReport() }
  /// 按配置执行恶意软件扫描、可选推送进度路径或抛出指定异常。
  func scanMalware(
    _ request: MalwareScanRequest,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> MalwareScanReport {
    let cfg = lock.withLock { (malwareScanEmitProgress, malwareScanError) }
    if cfg.0 {
      onProgress?(
        ScanProgressEvent(
          stage: "scanning", message: "/Users/demo/Downloads/sample.pkg",
          completedSteps: 1, totalSteps: 2, discoveredCount: 0
        )
      )
      try? await Task.sleep(for: .milliseconds(15))
    }
    if let err = cfg.1 { throw err }
    return try await base.scanMalware(request, operationID: operationID, onProgress: onProgress)
  }
  /// 计数并按配置查询隔离区列表或抛错。
  func listQuarantineEntries() throws -> [QuarantineEntry] {
    let err = lock.withLock { () -> Error? in
      malwareRefreshCalls += 1
      return listQuarantineError
    }
    if let err { throw err }
    return try base.listQuarantineEntries()
  }
  /// 转发恶意软件白名单读取。
  func listMalwareWhitelist() throws -> [MalwareWhitelistEntry] {
    try base.listMalwareWhitelist()
  }
  /// 按路径注入错误或转发威胁隔离请求。
  func quarantineMalwareFile(_ request: QuarantineFileRequest) throws -> QuarantineEntry {
    if let err = lock.withLock({ quarantineFileErrorsByPath[request.filePath] }) { throw err }
    return try base.quarantineMalwareFile(request)
  }
  /// 按配置注入错误或转发恶意软件白名单新增。
  func addMalwareWhitelist(
    matchKind: MalwareWhitelistMatchKind,
    value: String,
    note: String?
  ) throws -> MalwareWhitelistEntry {
    if let err = lock.withLock({ addMalwareWhitelistError }) { throw err }
    return try base.addMalwareWhitelist(matchKind: matchKind, value: value, note: note)
  }
  /// 按配置注入错误或转发恶意软件白名单移除。
  func removeMalwareWhitelist(id: String) throws -> Bool {
    if let err = lock.withLock({ removeMalwareWhitelistError }) { throw err }
    return try base.removeMalwareWhitelist(id: id)
  }
  /// 按配置注入错误或转发隔离区还原。
  func restoreQuarantineEntry(
    entryID: String,
    addToWhitelist: Bool
  ) throws -> QuarantineActionOutcome {
    if let err = lock.withLock({ restoreQuarantineError }) { throw err }
    return try base.restoreQuarantineEntry(entryID: entryID, addToWhitelist: addToWhitelist)
  }
  /// 按配置注入错误或转发隔离区永久销毁。
  func destroyQuarantineEntry(
    entryID: String,
    confirmed: Bool
  ) throws -> QuarantineActionOutcome {
    if let err = lock.withLock({ destroyQuarantineError }) { throw err }
    return try base.destroyQuarantineEntry(entryID: entryID, confirmed: confirmed)
  }
  /// 转发远程规则更新。
  func updateMalwareRulesFromURL(_ url: String) async throws -> MalwareRuleUpdateResult {
    try await base.updateMalwareRulesFromURL(url)
  }
  /// 按配置注入错误或转发本地签名规则导入。
  func importMalwareRuleBundleFile(path: String) throws -> MalwareRuleUpdateResult {
    if let err = lock.withLock({ importRuleBundleError }) { throw err }
    return try base.importMalwareRuleBundleFile(path: path)
  }
  /// 按配置注入错误或转发实时防护配置读取。
  func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    if let err = lock.withLock({ realtimeConfigError }) { throw err }
    return try base.realtimeProtectionConfig()
  }
  /// 按配置注入错误或转发实时防护配置保存。
  func saveRealtimeProtectionConfig(
    _ config: RealtimeProtectionConfig
  ) throws -> RealtimeProtectionConfig {
    if let err = lock.withLock({ saveRealtimeConfigError }) { throw err }
    return try base.saveRealtimeProtectionConfig(config)
  }
  /// 转发实时防护状态查询。
  func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    try base.realtimeProtectionStatus()
  }
  /// 转发实时威胁告警列表查询。
  func listRealtimeAlerts(limit: UInt32, activeOnly: Bool) throws -> [RealtimeMalwareAlert] {
    try base.listRealtimeAlerts(limit: limit, activeOnly: activeOnly)
  }
  /// 按配置注入错误或转发实时威胁告警隔离。
  func quarantineRealtimeAlert(alertID: String) throws -> QuarantineEntry {
    if let err = lock.withLock({ quarantineAlertError }) { throw err }
    return try base.quarantineRealtimeAlert(alertID: alertID)
  }
  /// 按配置在先解除或保持活跃态下抛出注入异常，或转发实时告警忽略。
  func acknowledgeRealtimeAlert(alertID: String) throws -> Bool {
    let cfg = lock.withLock { (acknowledgeAlertError, acknowledgeAlertBeforeThrowing) }
    if let err = cfg.0 {
      if cfg.1 {
        _ = try? base.acknowledgeRealtimeAlert(alertID: alertID)
      }
      throw err
    }
    return try base.acknowledgeRealtimeAlert(alertID: alertID)
  }
  /// 按配置返回可控增量扫描报告或抛错。
  func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    if let override = lock.withLock({ incrementalScanOverride }) {
      return try override.get()
    }
    return try await base.scanMalwareIncremental(request, operationID: operationID)
  }
}
