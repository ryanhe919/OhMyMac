// 为特权 XPC 助手安全测试提供确定性路径探测、来电代码签名、守护进程状态机与 XPC 传输测试替身。

import Darwin
import Foundation
import Synchronization

@testable import OhMyMacCore

/// 记录指定虚拟路径元数据与 Bundle ID 响应的确定性路径探测桩。
struct StubPrivilegedPathInspector: PrivilegedPathInspecting {
  let stats: [String: PrivilegedPathStat]
  let bundleIDs: [String: String]

  /// 返回预设路径的模拟 lstat 结果，默认返回存在常规文件状态。
  func lstatPath(_ path: String) -> PrivilegedPathStat {
    stats[path] ?? PrivilegedPathStat(exists: true, isSymlink: false, isRegularFile: true)
  }

  /// 返回预设应用程序包对应的模拟 CFBundleIdentifier。
  func appBundleIdentifier(at appPath: String) -> String? {
    bundleIDs[appPath]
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

/// 记录 XPC 传输层调用并按预设结果响应成功、连接中断或服务端拒收的测试替身。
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
