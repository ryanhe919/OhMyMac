// 为特权 XPC 助手安全测试提供确定性路径探测、plist 元数据、来电代码签名、守护进程与路由器测试替身。

import Darwin
import Foundation
import Synchronization

@testable import OhMyMacCore

/// 记录指定虚拟路径元数据、Bundle ID 与 LaunchDaemon plist 内容的确定性路径探测桩。
struct StubPrivilegedPathInspector: PrivilegedPathInspecting {
  let stats: [String: PrivilegedPathStat]
  let bundleIDs: [String: String]
  let daemonPlists: [String: PrivilegedDaemonPlistMetadata]

  /// 使用路径元数据表、应用 Bundle ID 表与守护进程 plist 元数据表初始化探测桩。
  init(
    stats: [String: PrivilegedPathStat] = [:],
    bundleIDs: [String: String] = [:],
    daemonPlists: [String: PrivilegedDaemonPlistMetadata] = [:]
  ) {
    self.stats = stats
    self.bundleIDs = bundleIDs
    self.daemonPlists = daemonPlists
  }

  /// 返回预设路径的模拟 lstat 结果，默认返回存在且归属 root 的常规文件状态。
  func lstatPath(_ path: String) -> PrivilegedPathStat {
    stats[path] ?? PrivilegedPathStat(exists: true, isSymlink: false, isRegularFile: true)
  }

  /// 返回预设应用程序包对应的模拟 CFBundleIdentifier。
  func appBundleIdentifier(at appPath: String) -> String? {
    bundleIDs[appPath]
  }

  /// 返回预设 LaunchDaemon plist 的模拟内部 Label 与 Program 元数据。
  func inspectDaemonPlist(at plistPath: String) -> PrivilegedDaemonPlistMetadata? {
    daemonPlists[plistPath]
  }
}

/// 记录来电签名校验请求并返回预设身份或拒绝错误的测试替身校验器。
final class StubPrivilegedCallerVerifier: PrivilegedClientCodeSigningVerifying, @unchecked Sendable
{
  private let lock = NSLock()
  private let handler: @Sendable (audit_token_t, String) throws -> PrivilegedCallerSigningIdentity
  private var recordedRequirements: [String] = []

  /// 使用自定义校验回调初始化模拟来电签名校验器。
  init(
    handler: @escaping @Sendable (audit_token_t, String) throws -> PrivilegedCallerSigningIdentity
  ) {
    self.handler = handler
  }

  /// 记录本次鉴权使用的 Designated Requirement 表达式并委托回调返回模拟身份。
  func inspectCaller(
    auditToken: audit_token_t,
    requirementString: String
  ) throws -> PrivilegedCallerSigningIdentity {
    lock.withLock { recordedRequirements.append(requirementString) }
    return try handler(auditToken, requirementString)
  }

  /// 返回已记录的全部 Designated Requirement 表达式快照。
  func capturedRequirements() -> [String] {
    lock.withLock { recordedRequirements }
  }
}

/// 返回可控代码签名与内置清单状态快照的测试替身探测器。
struct StubPrivilegedSigningProbe: AppCodeSigningProbing {
  let snapshot: AppCodeSigningSnapshot

  /// 返回预设的代码签名与内置守护进程清单探测快照。
  func probeCurrentApp() -> AppCodeSigningSnapshot {
    snapshot
  }
}

/// 在内存中模拟 SMAppService.daemon 注册、批准与卸载状态流转的测试控制器。
final class StubPrivilegedDaemonController: PrivilegedDaemonServiceControlling, @unchecked Sendable
{
  private let state: Mutex<PrivilegedDaemonServiceStatus>
  private let registerCalls = Mutex(0)
  private let unregisterCalls = Mutex(0)
  private let postRegisterStatus: PrivilegedDaemonServiceStatus

  /// 使用初始守护进程状态与注册后目标状态初始化内存测试控制器。
  init(
    initialStatus: PrivilegedDaemonServiceStatus,
    postRegisterStatus: PrivilegedDaemonServiceStatus = .requiresApproval
  ) {
    self.state = Mutex(initialStatus)
    self.postRegisterStatus = postRegisterStatus
  }

  /// 返回当前内存模拟的守护进程注册状态。
  func currentStatus() -> PrivilegedDaemonServiceStatus {
    state.withLock { $0 }
  }

  /// 模拟向系统注册守护进程并更新状态计数。
  func register() throws {
    registerCalls.withLock { $0 += 1 }
    state.withLock { $0 = postRegisterStatus }
  }

  /// 模拟向系统卸载守护进程并恢复未注册状态。
  func unregister() throws {
    unregisterCalls.withLock { $0 += 1 }
    state.withLock { $0 = .notRegistered }
  }

  /// 空操作实现以避免单元测试拉起系统设置窗口。
  @MainActor
  func openLoginItemsSettings() {}

  /// 在测试中手动推进模拟状态以验证系统设置批准后的刷新逻辑。
  func setStatus(_ next: PrivilegedDaemonServiceStatus) {
    state.withLock { $0 = next }
  }

  /// 返回累计触发的注册与卸载调用次数。
  func counts() -> (register: Int, unregister: Int) {
    (registerCalls.withLock { $0 }, unregisterCalls.withLock { $0 })
  }
}

/// 记录 XPC 传输层调用并按预设结果响应成功、连接中断、超时、取消或服务端拒收的测试替身。
final class StubPrivilegedXPCTransport: PrivilegedHelperXPCTransporting, @unchecked Sendable {
  private let resultProvider:
    @Sendable (PrivilegedWhitelistedCommand) throws -> PrivilegedHelperCommandOutput
  private let calls = Mutex<[PrivilegedWhitelistedCommand]>([])

  /// 使用命令响应闭包初始化模拟 XPC 客户端传输器。
  init(
    resultProvider:
      @escaping @Sendable (PrivilegedWhitelistedCommand) throws -> PrivilegedHelperCommandOutput
  ) {
    self.resultProvider = resultProvider
  }

  /// 记录调用命令并返回预设成功回执或抛出模拟传输异常。
  func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    calls.withLock { $0.append(command) }
    return try resultProvider(command)
  }

  /// 返回固定的模拟健康检查元数据。
  func queryHealth() async throws -> PrivilegedHelperHealthInfo {
    PrivilegedHelperHealthInfo(
      protocolVersion: PrivilegedHelperConstants.protocolVersion,
      helperVersion: PrivilegedHelperConstants.helperVersion,
      capabilities: PrivilegedCapability.allCases
    )
  }

  /// 返回已送达 XPC 传输层的全部命令记录快照。
  func recordedCommands() -> [PrivilegedWhitelistedCommand] {
    calls.withLock { $0 }
  }
}

/// 可定制路径守卫、维护任务部分失败结果与启动项切换记录的最小引擎测试替身。
final class StubRouterFallbackEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let base = MockOhMyMacEngine(simulatedDelayMs: 0)
  private let allowRemovablePath: @Sendable (String) throws -> Bool
  private let maintenanceReport: MaintenanceRunReport
  private let launchToggleCalls = Mutex<[LaunchItemToggleRequest]>([])
  private let pathValidationCalls = Mutex<[String]>([])
  private let maintenanceSudoPromptFlags = Mutex<[Bool]>([])

  /// 使用自定义路径校验闭包与维护报告响应初始化路由器测试引擎。
  init(
    allowRemovablePath: @escaping @Sendable (String) throws -> Bool = { _ in true },
    maintenanceReport: MaintenanceRunReport = MaintenanceRunReport(results: [])
  ) {
    self.allowRemovablePath = allowRemovablePath
    self.maintenanceReport = maintenanceReport
  }

  /// 返回记录过的启动项切换请求列表。
  func recordedLaunchToggles() -> [LaunchItemToggleRequest] {
    launchToggleCalls.withLock { $0 }
  }

  /// 返回经过引擎路径守卫核验的全部路径列表。
  func recordedValidatedPaths() -> [String] {
    pathValidationCalls.withLock { $0 }
  }

  /// 返回系统维护回退调用中是否传入管理员提权密码回调的记录列表。
  func recordedMaintenanceSudoPromptFlags() -> [Bool] {
    maintenanceSudoPromptFlags.withLock { $0 }
  }

  /// 返回基础模拟引擎健康元数据。
  func health() -> CoreHealthInfo { base.health() }

  /// 转发已缓存软件列表查询。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }

  /// 转发软件扫描查询。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }

  /// 转发应用存储占用分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }

  /// 转发全局磁盘空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }

  /// 转发 Homebrew 过期包检查。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }

  /// 转发 Homebrew 软件包升级调用。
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

  /// 转发操作取消请求。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }

  /// 转发可移除路径校验并记录被检查路径。
  func validateRemovablePath(_ path: String) throws -> Bool {
    pathValidationCalls.withLock { $0.append(path) }
    return try allowRemovablePath(path)
  }

  /// 记录启动项启停调用并返回成功。
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    _ = onLog
    _ = onSudoPrompt
    launchToggleCalls.withLock { $0.append(request) }
    return true
  }

  /// 返回预设的维护任务执行结果报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    try await runMaintenanceTasks(request, onLog: onLog, onSudoPrompt: nil)
  }

  /// 记录管理员提权回调传递状态并返回预设的维护任务执行结果报告。
  func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    _ = request
    _ = onLog
    maintenanceSudoPromptFlags.withLock { $0.append(onSudoPrompt != nil) }
    return maintenanceReport
  }
}
