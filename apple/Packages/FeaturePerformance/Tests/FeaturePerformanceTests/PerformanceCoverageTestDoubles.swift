// 提供性能治理覆盖率单元测试共用的可编程引擎替身、特权 XPC 传输桩、签名探测桩与 AI 复核桩。

import Foundation
import OhMyMacCore
import Synchronization

@testable import FeaturePerformance

/// 可编程特权 XPC 传输桩，支持按命令序列模拟成功、失败输出、服务端拒收、连接不可达与取消。
final class ProgrammableMaintenanceXPCTransport: PrivilegedHelperXPCTransporting,
  @unchecked Sendable
{
  /// 描述单次 XPC 命令执行应返回的测试结果。
  enum Response: Sendable {
    case output(PrivilegedHelperCommandOutput)
    case connectionUnavailable
    case remoteRejected(String)
    case cancelled
  }

  private let lock = NSLock()
  private var responses: [Response]
  private var recordedCommands: [PrivilegedWhitelistedCommand] = []
  private var onExecuteHook: (@Sendable (PrivilegedWhitelistedCommand) async -> Void)?

  /// 使用预设响应队列与可选执行钩子初始化特权 XPC 传输桩。
  init(
    responses: [Response],
    onExecute: (@Sendable (PrivilegedWhitelistedCommand) async -> Void)? = nil
  ) {
    self.responses = responses
    self.onExecuteHook = onExecute
  }

  /// 更新每次命令执行前调用的异步测试钩子。
  func setOnExecute(_ hook: (@Sendable (PrivilegedWhitelistedCommand) async -> Void)?) {
    lock.withLock { onExecuteHook = hook }
  }

  /// 记录白名单命令并弹出下一条预设响应或默认返回成功输出。
  func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    let (next, hook): (Response, (@Sendable (PrivilegedWhitelistedCommand) async -> Void)?) =
      lock.withLock {
        recordedCommands.append(command)
        let response =
          responses.isEmpty
          ? .output(PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "ok"))
          : responses.removeFirst()
        return (response, onExecuteHook)
      }
    await hook?(command)
    switch next {
    case .output(let output): return output
    case .connectionUnavailable:
      throw PrivilegedXPCTransportError.connectionUnavailable("helper offline")
    case .remoteRejected(let detail):
      throw PrivilegedXPCTransportError.remoteRejected(detail)
    case .cancelled:
      throw CancellationError()
    }
  }

  /// 返回模拟的健康检查元数据。
  func queryHealth() async throws -> PrivilegedHelperHealthInfo {
    PrivilegedHelperHealthInfo(
      protocolVersion: PrivilegedHelperConstants.protocolVersion,
      helperVersion: PrivilegedHelperConstants.helperVersion,
      capabilities: PrivilegedCapability.allCases
    )
  }

  /// 返回累计送达 XPC 传输层的全部命令记录快照。
  func commands() -> [PrivilegedWhitelistedCommand] {
    lock.withLock { recordedCommands }
  }
}

/// 静态代码签名探测器桩，用于构造特定就绪态的 PrivilegedHelperManager。
struct StaticSigningProbe: AppCodeSigningProbing {
  let snapshot: AppCodeSigningSnapshot

  /// 返回预设的代码签名快照。
  func probeCurrentApp() -> AppCodeSigningSnapshot { snapshot }
}

/// 静态守护进程控制器桩，用于隔离 SMAppService 状态查询。
struct StaticDaemonController: PrivilegedDaemonServiceControlling {
  let status: PrivilegedDaemonServiceStatus

  /// 返回预设的守护进程注册状态。
  func currentStatus() -> PrivilegedDaemonServiceStatus { status }
  /// 模拟注册守护进程无副作用返回。
  func register() throws {}
  /// 模拟注销守护进程无副作用返回。
  func unregister() throws {}
  /// 模拟打开登录项系统设置无副作用返回。
  @MainActor func openLoginItemsSettings() {}
}

/// 覆盖五档结论统计的可编程性能 AI 复核服务桩。
final class AllVerdictsPerformanceAIService: AIReviewServicing, Sendable {
  private let verdicts: [String: AIReviewVerdictKind]

  /// 初始化按条目标识返回对应结论等级的离线桩。
  init(verdicts: [String: AIReviewVerdictKind]) {
    self.verdicts = verdicts
  }

  /// 返回预设的五档结论批次。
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
        confidence: 0.9,
        summary: item.title,
        rationale: "test",
        suggestedAction: "none",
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
      latencyMillis: 5,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 统一可编程性能测试引擎，支持维护、启动项、进程与浏览器管家的正负例与边界状态注入。
final class ProgrammablePerformanceEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  /// 描述维护任务执行的测试行为模式。
  enum MaintenanceBehavior: Sendable {
    case forward
    case sudoRetrySequence
    case emptyResults
    case blockedSingle
    case throwError(String)
  }

  /// 描述启动项启停调用的测试行为模式。
  enum LaunchToggleBehavior: Sendable {
    case forward
    case returnFalse
    case throwFileNotFound
    case throwError(String)
  }

  private let lock = NSLock()
  let base: MockOhMyMacEngine
  private var maintenanceBehavior: MaintenanceBehavior
  private var launchToggleBehavior: LaunchToggleBehavior
  private var validatePathError: Error?
  private var sampleError: Error?
  private var terminateResultOverride: ProcessActionResult?
  private var terminateError: Error?
  private var browserActionResultOverride: BrowserCareActionResult?
  private var browserActionError: Error?
  private var browserRegisterError: Error?
  private var browserUnregisterError: Error?
  private var customOverview: MaintenanceOverview?
  private var recordedSudoPasswords: [String] = []
  private var overviewFetchCount = 0
  private var startupScanCount = 0
  private var browserOverviewCount = 0
  private var processSampleCount = 0

  /// 初始化可编程性能测试引擎代理。
  init(
    scenario: MockOhMyMacEngine.Scenario = .populated,
    maintenanceBehavior: MaintenanceBehavior = .forward,
    launchToggleBehavior: LaunchToggleBehavior = .forward,
    validatePathError: Error? = nil
  ) {
    self.base = MockOhMyMacEngine(scenario: scenario, simulatedDelayMs: 0)
    self.maintenanceBehavior = maintenanceBehavior
    self.launchToggleBehavior = launchToggleBehavior
    self.validatePathError = validatePathError
  }

  /// 更新维护任务执行行为模式。
  func setMaintenanceBehavior(_ behavior: MaintenanceBehavior) {
    lock.withLock { maintenanceBehavior = behavior }
  }
  /// 更新启动项启停行为模式。
  func setLaunchToggleBehavior(_ behavior: LaunchToggleBehavior) {
    lock.withLock { launchToggleBehavior = behavior }
  }
  /// 配置实时进程采样抛出的模拟异常。
  func setSampleError(_ error: Error?) { lock.withLock { sampleError = error } }
  /// 配置进程终止自定义回执或抛错。
  func setTerminateOverride(result: ProcessActionResult? = nil, error: Error? = nil) {
    lock.withLock {
      terminateResultOverride = result
      terminateError = error
    }
  }
  /// 配置浏览器管家动作自定义回执或抛错。
  func setBrowserActionOverride(result: BrowserCareActionResult? = nil, error: Error? = nil) {
    lock.withLock {
      browserActionResultOverride = result
      browserActionError = error
    }
  }
  /// 配置浏览器宿主注册或卸载抛错。
  func setBrowserHostErrors(register: Error? = nil, unregister: Error? = nil) {
    lock.withLock {
      browserRegisterError = register
      browserUnregisterError = unregister
    }
  }
  /// 配置自定义维护总览用于验证卷切换边界。
  func setCustomOverview(_ overview: MaintenanceOverview?) {
    lock.withLock { customOverview = overview }
  }
  /// 返回通过 Sudo 回调收到的密码历史记录。
  func sudoPasswords() -> [String] { lock.withLock { recordedSudoPasswords } }
  /// 读取累计维护总览查询次数。
  func recordedOverviewFetches() -> Int { lock.withLock { overviewFetchCount } }
  /// 读取累计启动项扫描次数。
  func recordedStartupScans() -> Int { lock.withLock { startupScanCount } }
  /// 读取累计浏览器总览查询次数。
  func recordedBrowserOverviews() -> Int { lock.withLock { browserOverviewCount } }
  /// 读取累计进程采样次数。
  func recordedProcessSamples() -> Int { lock.withLock { processSampleCount } }

  /// 转发引擎健康状态。
  func health() -> CoreHealthInfo { base.health() }
  /// 转发缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 转发软件扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 按测试配置校验可移除路径或抛出指定安全拒绝错误。
  func validateRemovablePath(_ path: String) throws -> Bool {
    if let err = lock.withLock({ validatePathError }) { throw err }
    return try base.validateRemovablePath(path)
  }
  /// 转发应用空间分析。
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
  /// 转发取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 计数并返回自定义或默认维护总览。
  func maintenanceOverview() async -> MaintenanceOverview {
    let custom = lock.withLock { () -> MaintenanceOverview? in
      overviewFetchCount += 1
      return customOverview
    }
    if let custom { return custom }
    return await base.maintenanceOverview()
  }
  /// 按测试配置执行维护任务、模拟 Sudo 重试密码淘汰或返回边界报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    let behavior = lock.withLock { maintenanceBehavior }
    switch behavior {
    case .forward:
      return try await base.runMaintenanceTasks(
        request, onLog: onLog, onSudoPrompt: onSudoPrompt
      )
    case .sudoRetrySequence:
      return try await runSudoRetrySequence(request, onLog: onLog, onSudoPrompt: onSudoPrompt)
    case .emptyResults:
      return MaintenanceRunReport(results: [])
    case .blockedSingle:
      return MaintenanceRunReport(
        results: request.taskIDs.map {
          MaintenanceTaskResult(taskID: $0, status: .blocked, summary: "blocked", detail: "policy")
        },
        blockedCount: UInt32(request.taskIDs.count)
      )
    case .throwError(let message):
      throw OhMyMacEngineError.operationFailed(message)
    }
  }
  /// 模拟首次密码校验失败后输出 stderr 认证错误并触发二次提权弹窗回调。
  private func runSudoRetrySequence(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    let opID = request.operationID ?? "op-retry"
    if let first = onSudoPrompt?(SudoPromptRequest(operationID: opID, prompt: "Pass:", attempt: 1))
    {
      lock.withLock { recordedSudoPasswords.append(first) }
    }
    onLog?(
      MaintenanceLogEvent(
        operationID: opID,
        taskID: .freeUpPurgeableSpace,
        stream: "stderr",
        line: "Sorry, try again.",
        timestampEpochSecs: 1_766_550_001
      )
    )
    try await Task.sleep(for: .milliseconds(30))
    let second = onSudoPrompt?(
      SudoPromptRequest(operationID: opID, prompt: "Retry:", attempt: 2)
    )
    if let second { lock.withLock { recordedSudoPasswords.append(second) } }
    let ok = second == "fresh-pass"
    return MaintenanceRunReport(
      results: request.taskIDs.map {
        MaintenanceTaskResult(
          taskID: $0, status: ok ? .succeeded : .blocked, summary: ok ? "ok" : "blocked", detail: ""
        )
      },
      succeededCount: ok ? UInt32(request.taskIDs.count) : 0,
      blockedCount: ok ? 0 : UInt32(request.taskIDs.count)
    )
  }
  /// 计数并转发全局启动项扫描。
  func scanGlobalStartupItems() async -> GlobalStartupInventory {
    lock.withLock { startupScanCount += 1 }
    return await base.scanGlobalStartupItems()
  }
  /// 按测试配置执行启动项启停或返回失败与文件缺失异常。
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let behavior = lock.withLock { launchToggleBehavior }
    switch behavior {
    case .forward:
      return try await base.setLaunchItemEnabled(
        request, onLog: onLog, onSudoPrompt: onSudoPrompt
      )
    case .returnFalse: return false
    case .throwFileNotFound: throw CocoaError(.fileNoSuchFile)
    case .throwError(let msg): throw OhMyMacEngineError.operationFailed(msg)
    }
  }
  /// 计数并按配置执行进程采样或抛错。
  func sampleRunningProcesses() async throws -> ProcessSnapshot {
    let err = lock.withLock { () -> Error? in
      processSampleCount += 1
      return sampleError
    }
    if let err { throw err }
    return try await base.sampleRunningProcesses()
  }
  /// 按配置执行进程终止并返回自定义结果或抛出错误。
  func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult {
    let state = lock.withLock { (terminateResultOverride, terminateError) }
    if let err = state.1 { throw err }
    if let res = state.0 { return res }
    return try await base.terminateProcess(
      pid: pid, signal: signal, expectedName: expectedName,
      expectedExecutablePath: expectedExecutablePath
    )
  }
  /// 计数并返回浏览器管家总览。
  func browserCareOverview() -> BrowserCareOverview {
    lock.withLock { browserOverviewCount += 1 }
    return base.browserCareOverview()
  }
  /// 按配置执行浏览器管家动作并返回失败结果或抛错。
  func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    let state = lock.withLock { (browserActionResultOverride, browserActionError) }
    if let err = state.1 { throw err }
    if let res = state.0 { return res }
    return try await base.executeBrowserCareAction(request)
  }
  /// 按配置执行宿主清单注册或抛错。
  func registerBrowserCareHost(
    _ request: BrowserCareRegisterRequest
  ) throws -> [BrowserCareHostInstallEntry] {
    if let err = lock.withLock({ browserRegisterError }) { throw err }
    return try base.registerBrowserCareHost(request)
  }
  /// 按配置执行宿主清单卸载或抛错。
  func unregisterBrowserCareHost(
    browsers: [ChromiumBrowserKind]
  ) throws -> [BrowserCareHostInstallEntry] {
    if let err = lock.withLock({ browserUnregisterError }) { throw err }
    return try base.unregisterBrowserCareHost(browsers: browsers)
  }
  /// 转发活动历史记录写入。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try base.recordActivity(event)
  }
  /// 转发活动历史列表查询。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    try base.listActivities(limit: limit, module: module)
  }
}
