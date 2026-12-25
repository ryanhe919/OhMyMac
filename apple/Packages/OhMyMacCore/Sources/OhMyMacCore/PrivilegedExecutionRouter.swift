// 实现离散特权命令的执行路由层，优先使用经签名校验的 XPC 特权助手并在不可用时自动无感回退至 askpass 链路。

import Foundation
import Synchronization

/// 标识单次特权命令最终实际采用的执行通道。
public enum PrivilegedExecutionRoute: String, Sendable, Equatable {
  case xpcHelper
  case askpassFallback
}

/// 封装特权命令经路由执行完成后的通道溯源、回退原因与结果输出。
public struct PrivilegedExecutionOutcome: Sendable, Equatable {
  public let command: PrivilegedWhitelistedCommand
  public let routeUsed: PrivilegedExecutionRoute
  public let fallbackReason: PrivilegedFallbackReason?
  public let output: PrivilegedHelperCommandOutput

  /// 初始化特权命令执行路由结果模型。
  public init(
    command: PrivilegedWhitelistedCommand,
    routeUsed: PrivilegedExecutionRoute,
    fallbackReason: PrivilegedFallbackReason?,
    output: PrivilegedHelperCommandOutput
  ) {
    self.command = command
    self.routeUsed = routeUsed
    self.fallbackReason = fallbackReason
    self.output = output
  }
}

/// 标识特权执行路由器在参数安全拒收、服务端拒收或回退失败时抛出的错误类型。
public enum PrivilegedRouterError: Error, Sendable, Equatable {
  case validationRejected(PrivilegedHelperValidationFailure)
  case helperRejected(String)
  case fallbackFailed(String)
}

/// 标识底层 XPC 传输层遇到的连接中断、超时或服务端拒绝错误。
public enum PrivilegedXPCTransportError: Error, Sendable, Equatable {
  case connectionUnavailable(String)
  case timedOut
  case remoteRejected(String)
  case invalidReply
}

/// 抽象特权 XPC 客户端传输通道以便安全测试与路由器单测确定性注入。
public protocol PrivilegedHelperXPCTransporting: Sendable {
  /// 向特权 XPC 助手发送单条经校验的白名单离散命令并返回执行结果。
  func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  /// 查询特权 XPC 助手当前的协议版本与受支持能力清单。
  func queryHealth() async throws -> PrivilegedHelperHealthInfo
}

/// 抽象当前特权执行模式查询源以便路由器跨线程安全读取生效模式。
public protocol PrivilegedHelperAvailabilityProviding: Sendable {
  /// 返回当前生效的特权执行模式快照。
  func currentExecutionMode() async -> PrivilegedExecutionMode
}

/// 将主线程隔离的 PrivilegedHelperManager 适配为异步可用的特权执行模式提供者。
public struct PrivilegedHelperManagerAvailability: PrivilegedHelperAvailabilityProviding, Sendable {
  private let manager: PrivilegedHelperManager

  /// 使用主线程可观测特权助手管理器初始化可用性适配器。
  public init(manager: PrivilegedHelperManager) {
    self.manager = manager
  }

  /// 在主线程安全读取特权助手管理器当前生效的执行模式。
  public func currentExecutionMode() async -> PrivilegedExecutionMode {
    await MainActor.run {
      manager.effectiveExecutionMode
    }
  }
}

/// 返回固定预设特权执行模式的轻量静态提供者（用于测试与预览）。
public struct StaticPrivilegedHelperAvailability: PrivilegedHelperAvailabilityProviding, Sendable {
  private let mode: PrivilegedExecutionMode

  /// 使用固定特权执行模式初始化静态可用性提供者。
  public init(mode: PrivilegedExecutionMode) {
    self.mode = mode
  }

  /// 返回初始化时配置的固定特权执行模式。
  public func currentExecutionMode() async -> PrivilegedExecutionMode {
    mode
  }
}

/// 在 Swift 6 严格并发模型下安全持有一次性 NSXPCConnection 引用的线程安全封装盒。
private final class SendableXPCConnectionBox: @unchecked Sendable {
  let connection: NSXPCConnection

  /// 使用新建的 NSXPCConnection 实例初始化并发封装盒。
  init(_ connection: NSXPCConnection) {
    self.connection = connection
  }

  /// 清理连接回调并安全终止底层 XPC 会话。
  func invalidate() {
    connection.invalidationHandler = nil
    connection.interruptionHandler = nil
    connection.invalidate()
  }
}

/// 基于 NSXPCConnection 与有界超时的生产级特权助手 XPC 客户端传输实现。
public final class NSXPCPrivilegedHelperTransport: PrivilegedHelperXPCTransporting, Sendable {
  public static let defaultTimeoutSeconds: Double = 15.0  // 单次 XPC 远程调用的默认超时秒数

  private let machServiceName: String
  private let timeoutSeconds: Double

  /// 使用目标 Mach 服务名与单次调用超时秒数初始化 XPC 客户端传输器。
  public init(
    machServiceName: String = PrivilegedHelperConstants.machServiceName,
    timeoutSeconds: Double = NSXPCPrivilegedHelperTransport.defaultTimeoutSeconds
  ) {
    self.machServiceName = machServiceName
    self.timeoutSeconds = timeoutSeconds
  }

  /// 经由 NSXPCConnection 向特权助手派发五项离散白名单命令之一并强制受控超时。
  public func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    try await performWithConnection { proxy, finish in
      let replyHandler: @Sendable (PrivilegedHelperReply) -> Void = { reply in
        let output = reply.toCommandOutput()
        if output.succeeded {
          finish(.success(output))
        } else {
          finish(.failure(PrivilegedXPCTransportError.remoteRejected(output.detail)))
        }
      }
      switch command {
      case .flushDNS:
        proxy.flushDNS(reply: replyHandler)
      case .purgeRAM:
        proxy.purgeRAM(reply: replyHandler)
      case .thinSnapshots(let bytesToFree, let urgency):
        proxy.thinSnapshots(bytesToFree: bytesToFree, urgency: urgency, reply: replyHandler)
      case .launchctlDaemon(let action, let label, let plistPath):
        proxy.launchctlDaemon(
          action: action.rawValue,
          label: label,
          plistPath: plistPath,
          reply: replyHandler
        )
      case .trashRootOwnedPath(let path):
        proxy.trashRootOwnedPath(path, reply: replyHandler)
      }
    }
  }

  /// 经由 NSXPCConnection 查询特权助手健康元数据与白名单能力清单。
  public func queryHealth() async throws -> PrivilegedHelperHealthInfo {
    try await performWithConnection { proxy, finish in
      proxy.queryHealth { version, helperVersion, rawCapabilities in
        let capabilities = rawCapabilities.compactMap(PrivilegedCapability.init(rawValue:))
        finish(
          .success(
            PrivilegedHelperHealthInfo(
              protocolVersion: version,
              helperVersion: helperVersion,
              capabilities: capabilities
            )
          )
        )
      }
    }
  }

  /// 建立一次性特权 XPC 连接、绑定中断与超时保护并确保续体严格仅恢复一次。
  private func performWithConnection<ResultValue: Sendable>(
    invoke:
      @escaping @Sendable (
        any PrivilegedHelperXPCProtocol,
        @escaping @Sendable (Result<ResultValue, Error>) -> Void
      ) -> Void
  ) async throws -> ResultValue {
    let serviceName = machServiceName
    let timeout = timeoutSeconds
    return try await withCheckedThrowingContinuation { continuation in
      let box = SendableXPCConnectionBox(
        NSXPCConnection(machServiceName: serviceName, options: .privileged)
      )
      box.connection.remoteObjectInterface = PrivilegedHelperXPCInterfaceFactory.makeInterface()
      let settled = Mutex(false)

      let finish: @Sendable (Result<ResultValue, Error>) -> Void = { result in
        let shouldResume = settled.withLock { done -> Bool in
          guard !done else { return false }
          done = true
          return true
        }
        guard shouldResume else { return }
        box.invalidate()
        continuation.resume(with: result)
      }

      box.connection.interruptionHandler = {
        finish(
          .failure(PrivilegedXPCTransportError.connectionUnavailable("XPC connection interrupted"))
        )
      }
      box.connection.invalidationHandler = {
        finish(
          .failure(PrivilegedXPCTransportError.connectionUnavailable("XPC connection invalidated"))
        )
      }
      box.connection.resume()

      let remote = box.connection.remoteObjectProxyWithErrorHandler { error in
        finish(
          .failure(PrivilegedXPCTransportError.connectionUnavailable(error.localizedDescription))
        )
      }
      guard let proxy = remote as? any PrivilegedHelperXPCProtocol else {
        finish(.failure(PrivilegedXPCTransportError.invalidReply))
        return
      }

      DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
        finish(.failure(PrivilegedXPCTransportError.timedOut))
      }
      invoke(proxy, finish)
    }
  }
}

/// 统一调度特权命令执行路由：先做强闭环安全校验，优先走签名 XPC 助手并自动回退至 askpass。
public struct PrivilegedExecutionRouter: Sendable {
  private let availability: any PrivilegedHelperAvailabilityProviding
  private let xpcTransport: any PrivilegedHelperXPCTransporting
  private let validator: PrivilegedHelperRequestValidator
  private let externalPathValidator: (@Sendable (String) throws -> Bool)?

  /// 使用可用性提供者、XPC 传输器、请求校验器与可选外部安全护栏初始化特权执行路由器。
  public init(
    availability: any PrivilegedHelperAvailabilityProviding,
    xpcTransport: any PrivilegedHelperXPCTransporting = NSXPCPrivilegedHelperTransport(),
    validator: PrivilegedHelperRequestValidator = PrivilegedHelperRequestValidator(),
    externalPathValidator: (@Sendable (String) throws -> Bool)? = nil
  ) {
    self.availability = availability
    self.xpcTransport = xpcTransport
    self.validator = validator
    self.externalPathValidator = externalPathValidator
  }

  /// 从核心引擎构造用于叠加校验可移除路径的外部安全护栏闭包。
  public static func makeEnginePathValidator(
    _ engine: (any OhMyMacEngineProtocol)?
  ) -> (@Sendable (String) throws -> Bool)? {
    guard let engine else { return nil }
    return { path in
      try engine.validateRemovablePath(path)
    }
  }

  /// 校验并路由单条白名单特权命令，非法参数立即阻断且绝不回退至 askpass。
  public func execute(
    _ command: PrivilegedWhitelistedCommand,
    askpassFallback:
      @Sendable (PrivilegedWhitelistedCommand) async throws
      -> PrivilegedHelperCommandOutput
  ) async throws -> PrivilegedExecutionOutcome {
    do {
      try validator.validate(command, externalPathValidator: externalPathValidator)
    } catch let failure as PrivilegedHelperValidationFailure {
      throw PrivilegedRouterError.validationRejected(failure)
    }

    let mode = await availability.currentExecutionMode()
    switch mode {
    case .privilegedXPCHelper:
      return try await executePreferringXPC(command, askpassFallback: askpassFallback)
    case .askpassFallback(let reason):
      let output = try await invokeFallback(command, askpassFallback: askpassFallback)
      return PrivilegedExecutionOutcome(
        command: command,
        routeUsed: .askpassFallback,
        fallbackReason: reason,
        output: output
      )
    }
  }

  /// 使用内置 OhMyMacEngineProtocol 现有 askpass 链路作为默认回退执行白名单特权命令。
  public func executeWithEngineFallback(
    _ command: PrivilegedWhitelistedCommand,
    engine: any OhMyMacEngineProtocol,
    operationID: String = UUID().uuidString,
    onLog: (@Sendable (OperationLogEvent) -> Void)? = nil,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)? = nil
  ) async throws -> PrivilegedExecutionOutcome {
    try await execute(command) { fallbackCommand in
      try await Self.runEngineAskpassFallback(
        command: fallbackCommand,
        engine: engine,
        operationID: operationID,
        onLog: onLog,
        onSudoPrompt: onSudoPrompt
      )
    }
  }

  /// 优先调用 XPC 通道并在遇到瞬态连接不可用或超时时自动无缝切换至 askpass 回退闭包。
  private func executePreferringXPC(
    _ command: PrivilegedWhitelistedCommand,
    askpassFallback:
      @Sendable (PrivilegedWhitelistedCommand) async throws
      -> PrivilegedHelperCommandOutput
  ) async throws -> PrivilegedExecutionOutcome {
    do {
      let output = try await xpcTransport.execute(command)
      return PrivilegedExecutionOutcome(
        command: command,
        routeUsed: .xpcHelper,
        fallbackReason: nil,
        output: output
      )
    } catch let transportError as PrivilegedXPCTransportError {
      switch transportError {
      case .connectionUnavailable, .timedOut, .invalidReply:
        let output = try await invokeFallback(command, askpassFallback: askpassFallback)
        return PrivilegedExecutionOutcome(
          command: command,
          routeUsed: .askpassFallback,
          fallbackReason: .helperConnectionUnavailable,
          output: output
        )
      case .remoteRejected(let detail):
        throw PrivilegedRouterError.helperRejected(detail)
      }
    } catch {
      let output = try await invokeFallback(command, askpassFallback: askpassFallback)
      return PrivilegedExecutionOutcome(
        command: command,
        routeUsed: .askpassFallback,
        fallbackReason: .helperConnectionUnavailable,
        output: output
      )
    }
  }

  /// 调用外部提供的 askpass 回退闭包并统一包装回退执行失败错误。
  private func invokeFallback(
    _ command: PrivilegedWhitelistedCommand,
    askpassFallback:
      @Sendable (PrivilegedWhitelistedCommand) async throws
      -> PrivilegedHelperCommandOutput
  ) async throws -> PrivilegedHelperCommandOutput {
    do {
      return try await askpassFallback(command)
    } catch let routerError as PrivilegedRouterError {
      throw routerError
    } catch {
      throw PrivilegedRouterError.fallbackFailed(error.localizedDescription)
    }
  }

  /// 将五项离散白名单命令映射到现有 OhMyMacEngineProtocol / askpass 执行通道。
  private static func runEngineAskpassFallback(
    command: PrivilegedWhitelistedCommand,
    engine: any OhMyMacEngineProtocol,
    operationID: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> PrivilegedHelperCommandOutput {
    switch command {
    case .flushDNS:
      let report = try await engine.runMaintenanceTasks(
        MaintenanceRunRequest(taskIDs: [.flushDnsCache], operationID: operationID),
        onLog: nil
      )
      return outputFromMaintenanceReport(report)
    case .purgeRAM:
      let report = try await engine.runMaintenanceTasks(
        MaintenanceRunRequest(taskIDs: [.freeUpRam], operationID: operationID),
        onLog: nil
      )
      return outputFromMaintenanceReport(report)
    case .thinSnapshots:
      let report = try await engine.runMaintenanceTasks(
        MaintenanceRunRequest(taskIDs: [.freeUpPurgeableSpace], operationID: operationID),
        onLog: nil
      )
      return outputFromMaintenanceReport(report)
    case .launchctlDaemon(let action, let label, let plistPath):
      let enabled = action == .enable
      let request = LaunchItemToggleRequest(
        operationID: operationID,
        label: label,
        plistPath: plistPath,
        scope: .globalDaemon,
        enabled: enabled
      )
      let ok = try await engine.setLaunchItemEnabled(
        request,
        onLog: onLog,
        onSudoPrompt: onSudoPrompt
      )
      return PrivilegedHelperCommandOutput(succeeded: ok, exitCode: ok ? 0 : 1, detail: label)
    case .trashRootOwnedPath(let path):
      let trashed = try MacOSHostServices.moveToTrash(path: path, validatedBy: engine)
      return PrivilegedHelperCommandOutput(
        succeeded: true,
        exitCode: 0,
        detail: path,
        trashedPath: trashed.path
      )
    }
  }

  /// 将维护任务批量执行报告转换为单条特权命令执行输出值模型。
  private static func outputFromMaintenanceReport(
    _ report: MaintenanceRunReport
  ) -> PrivilegedHelperCommandOutput {
    guard let first = report.results.first else {
      return PrivilegedHelperCommandOutput(succeeded: false, exitCode: 1, detail: "No task result")
    }
    let succeeded = first.status == .succeeded || first.status == .partial
    return PrivilegedHelperCommandOutput(
      succeeded: succeeded,
      exitCode: succeeded ? 0 : 1,
      detail: first.summary
    )
  }
}
