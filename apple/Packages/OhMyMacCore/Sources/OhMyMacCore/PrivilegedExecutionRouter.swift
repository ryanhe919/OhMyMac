// 实现离散特权命令的执行路由层，优先使用双向签名认证的 XPC 特权助手并在连接不可用时安全回退至 askpass 链路。

import Darwin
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

/// 标识特权执行路由器在参数安全拒收、服务端拒收、超时或回退失败时抛出的错误类型。
public enum PrivilegedRouterError: Error, Sendable, Equatable {
  case validationRejected(PrivilegedHelperValidationFailure)
  case helperRejected(String)
  case helperTimedOut
  case fallbackFailed(String)
}

/// 标识底层 XPC 传输层遇到的连接中断、超时或服务端拒绝错误。
public enum PrivilegedXPCTransportError: Error, Sendable, Equatable {
  case connectionUnavailable(String)
  case timedOut
  case remoteRejected(String)
  case invalidReply
}

/// 封装需要显式特权语义的引擎回退处理闭包集合，避免无权限回退静默降级或语义混淆。
public struct PrivilegedEngineFallbackHandlers: Sendable {
  public let trashRootOwnedPath: (@Sendable (String) async throws -> PrivilegedHelperCommandOutput)?
  public let bootoutDaemon:
    (@Sendable (String, String) async throws -> PrivilegedHelperCommandOutput)?

  /// 初始化可选的 root 废纸篓与 launchctl bootout 专用回退闭包。
  public init(
    trashRootOwnedPath: (@Sendable (String) async throws -> PrivilegedHelperCommandOutput)? = nil,
    bootoutDaemon: (@Sendable (String, String) async throws -> PrivilegedHelperCommandOutput)? = nil
  ) {
    self.trashRootOwnedPath = trashRootOwnedPath
    self.bootoutDaemon = bootoutDaemon
  }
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

/// 在 Swift 6 严格并发模型下安全持有一次性 NSXPCConnection 与取消超时项的线程安全封装盒。
private final class SendableXPCConnectionBox: @unchecked Sendable {
  let connection: NSXPCConnection
  private let lock = NSLock()
  private var timeoutWorkItem: DispatchWorkItem?

  /// 使用新建的 NSXPCConnection 实例初始化并发封装盒。
  init(_ connection: NSXPCConnection) {
    self.connection = connection
  }

  /// 登记超时调度任务以便在正常响应或任务取消时立即撤回定时器。
  func attachTimeout(_ workItem: DispatchWorkItem) {
    lock.withLock { timeoutWorkItem = workItem }
  }

  /// 取消挂起超时器、清理连接回调并安全终止底层 XPC 会话。
  func invalidate() {
    let item = lock.withLock { () -> DispatchWorkItem? in
      let old = timeoutWorkItem
      timeoutWorkItem = nil
      return old
    }
    item?.cancel()
    connection.invalidationHandler = nil
    connection.interruptionHandler = nil
    connection.invalidate()
  }
}

/// 基于 NSXPCConnection、服务端代码签名反向校验与任务取消感知的生产级 XPC 客户端传输实现。
public final class NSXPCPrivilegedHelperTransport: PrivilegedHelperXPCTransporting, Sendable {
  public static let defaultTimeoutSeconds: Double = 25.0  // 常规特权 XPC 远程调用的默认超时秒数
  public static let thinSnapshotsTimeoutSeconds: Double = 65.0  // Time Machine 快照瘦身调用的客户端对齐超时秒数

  private let machServiceName: String
  private let timeoutSeconds: Double
  private let expectedTeamIdentifier: String?
  private let connectionFactory: @Sendable (String) -> NSXPCConnection
  private let requirementApplier: @Sendable (NSXPCConnection, String) -> Void

  /// 使用目标 Mach 服务名、超时秒数与反向认证服务端所需的预期 Team ID 初始化传输器。
  public convenience init(
    machServiceName: String = PrivilegedHelperConstants.machServiceName,
    timeoutSeconds: Double = NSXPCPrivilegedHelperTransport.defaultTimeoutSeconds,
    expectedTeamIdentifier: String? = PrivilegedHelperAuditValidator.currentProcessTeamIdentifier()
  ) {
    self.init(
      machServiceName: machServiceName,
      timeoutSeconds: timeoutSeconds,
      expectedTeamIdentifier: expectedTeamIdentifier,
      connectionFactory: { NSXPCConnection(machServiceName: $0, options: .privileged) },
      requirementApplier: { $0.setCodeSigningRequirement($1) }
    )
  }

  /// 供内部测试注入自定义 XPC 连接工厂与签名需求应用钩子的构造器。
  init(
    machServiceName: String,
    timeoutSeconds: Double,
    expectedTeamIdentifier: String?,
    connectionFactory: @escaping @Sendable (String) -> NSXPCConnection,
    requirementApplier: @escaping @Sendable (NSXPCConnection, String) -> Void
  ) {
    self.machServiceName = machServiceName
    self.timeoutSeconds = timeoutSeconds
    self.expectedTeamIdentifier = expectedTeamIdentifier
    self.connectionFactory = connectionFactory
    self.requirementApplier = requirementApplier
  }

  /// 经由双向签名认证的 NSXPCConnection 向特权助手派发五项白名单命令之一。
  public func execute(_ command: PrivilegedWhitelistedCommand) async throws
    -> PrivilegedHelperCommandOutput
  {
    let effectiveTimeout: Double
    if case .thinSnapshots = command {
      effectiveTimeout = max(timeoutSeconds, Self.thinSnapshotsTimeoutSeconds)
    } else {
      effectiveTimeout = timeoutSeconds
    }
    return try await performWithConnection(timeoutOverride: effectiveTimeout) { proxy, finish in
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

  /// 经由双向签名认证的 NSXPCConnection 查询特权助手健康元数据与白名单能力清单。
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

  /// 建立带服务端代码签名约束、可取消超时与协作式任务取消的一次性特权 XPC 连接。
  private func performWithConnection<ResultValue: Sendable>(
    timeoutOverride: Double? = nil,
    invoke:
      @escaping @Sendable (
        any PrivilegedHelperXPCProtocol,
        @escaping @Sendable (Result<ResultValue, Error>) -> Void
      ) -> Void
  ) async throws -> ResultValue {
    try Task.checkCancellation()
    guard let teamID = expectedTeamIdentifier,
      let helperRequirement = try? PrivilegedHelperAuditValidator.buildHelperDesignatedRequirement(
        teamIdentifier: teamID
      )
    else {
      throw PrivilegedXPCTransportError.connectionUnavailable(
        "Missing valid Developer ID team identifier to verify helper"
      )
    }

    let box = SendableXPCConnectionBox(connectionFactory(machServiceName))
    box.connection.remoteObjectInterface = PrivilegedHelperXPCInterfaceFactory.makeInterface()
    requirementApplier(box.connection, helperRequirement)
    let timeout = timeoutOverride ?? timeoutSeconds
    let settled = Mutex(false)
    let continuationHolder = Mutex<CheckedContinuation<ResultValue, Error>?>(nil)

    let finish: @Sendable (Result<ResultValue, Error>) -> Void = { result in
      let pending = settled.withLock { done -> CheckedContinuation<ResultValue, Error>? in
        guard !done else { return nil }
        done = true
        return continuationHolder.withLock { current in
          let old = current
          current = nil
          return old
        }
      }
      box.invalidate()
      pending?.resume(with: result)
    }

    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        let alreadySettled = settled.withLock { done -> Bool in
          if done { return true }
          continuationHolder.withLock { $0 = continuation }
          return false
        }
        if alreadySettled {
          continuation.resume(throwing: CancellationError())
          return
        }

        box.connection.interruptionHandler = {
          finish(
            .failure(
              PrivilegedXPCTransportError.connectionUnavailable("XPC connection interrupted"))
          )
        }
        box.connection.invalidationHandler = {
          finish(
            .failure(
              PrivilegedXPCTransportError.connectionUnavailable("XPC connection invalidated"))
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

        let workItem = DispatchWorkItem {
          finish(.failure(PrivilegedXPCTransportError.timedOut))
        }
        box.attachTimeout(workItem)
        DispatchQueue.global(qos: .utility).asyncAfter(
          deadline: .now() + timeout, execute: workItem)
        invoke(proxy, finish)
      }
    } onCancel: {
      finish(.failure(CancellationError()))
    }
  }
}

/// 统一调度特权命令执行路由：先做强闭环安全校验，优先走签名 XPC 助手并在安全条件下回退至 askpass。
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

  /// 校验并路由单条白名单特权命令，非法参数立即阻断且绝不在超时或取消时重复执行回退。
  public func execute(
    _ command: PrivilegedWhitelistedCommand,
    askpassFallback:
      @Sendable (PrivilegedWhitelistedCommand) async throws
      -> PrivilegedHelperCommandOutput
  ) async throws -> PrivilegedExecutionOutcome {
    try await executeInternal(
      command,
      combinedPathValidator: externalPathValidator,
      askpassFallback: askpassFallback
    )
  }

  /// 使用内置 OhMyMacEngineProtocol 现有 askpass 链路并叠加引擎路径守卫执行白名单特权命令。
  public func executeWithEngineFallback(
    _ command: PrivilegedWhitelistedCommand,
    engine: any OhMyMacEngineProtocol,
    operationID: String = UUID().uuidString,
    onLog: (@Sendable (OperationLogEvent) -> Void)? = nil,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)? = nil,
    fallbackHandlers: PrivilegedEngineFallbackHandlers = PrivilegedEngineFallbackHandlers()
  ) async throws -> PrivilegedExecutionOutcome {
    let baseValidator = externalPathValidator
    let engineValidator = Self.makeEnginePathValidator(engine)
    let combinedValidator: @Sendable (String) throws -> Bool = { path in
      if let baseValidator, !(try baseValidator(path)) {
        return false
      }
      if let engineValidator, !(try engineValidator(path)) {
        return false
      }
      return true
    }
    return try await executeInternal(command, combinedPathValidator: combinedValidator) {
      fallbackCommand in
      try await Self.runEngineAskpassFallback(
        command: fallbackCommand,
        engine: engine,
        operationID: operationID,
        onLog: onLog,
        onSudoPrompt: onSudoPrompt,
        fallbackHandlers: fallbackHandlers
      )
    }
  }

  /// 执行共享的前置强闭环校验、取消传播与 XPC/askpass 路由分发核心流程。
  private func executeInternal(
    _ command: PrivilegedWhitelistedCommand,
    combinedPathValidator: (@Sendable (String) throws -> Bool)?,
    askpassFallback:
      @Sendable (PrivilegedWhitelistedCommand) async throws
      -> PrivilegedHelperCommandOutput
  ) async throws -> PrivilegedExecutionOutcome {
    try Task.checkCancellation()
    do {
      try validator.validate(command, externalPathValidator: combinedPathValidator)
    } catch let failure as PrivilegedHelperValidationFailure {
      throw PrivilegedRouterError.validationRejected(failure)
    }

    let mode = await availability.currentExecutionMode()
    try Task.checkCancellation()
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

  /// 优先调用 XPC 通道，仅在连接不可达时回退 askpass，绝不在超时、取消或服务端拒收时重试回退。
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
    } catch is CancellationError {
      throw CancellationError()
    } catch let transportError as PrivilegedXPCTransportError {
      switch transportError {
      case .connectionUnavailable, .invalidReply:
        let output = try await invokeFallback(command, askpassFallback: askpassFallback)
        return PrivilegedExecutionOutcome(
          command: command,
          routeUsed: .askpassFallback,
          fallbackReason: .helperConnectionUnavailable,
          output: output
        )
      case .timedOut:
        throw PrivilegedRouterError.helperTimedOut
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

  /// 调用外部提供的 askpass 回退闭包，透传取消错误并统一包装其他回退执行异常。
  private func invokeFallback(
    _ command: PrivilegedWhitelistedCommand,
    askpassFallback:
      @Sendable (PrivilegedWhitelistedCommand) async throws
      -> PrivilegedHelperCommandOutput
  ) async throws -> PrivilegedHelperCommandOutput {
    do {
      return try await askpassFallback(command)
    } catch is CancellationError {
      throw CancellationError()
    } catch let routerError as PrivilegedRouterError {
      throw routerError
    } catch {
      throw PrivilegedRouterError.fallbackFailed(error.localizedDescription)
    }
  }

  /// 将五项离散白名单命令映射到现有 OhMyMacEngineProtocol / askpass 回退通道并严格保留语义边界。
  private static func runEngineAskpassFallback(
    command: PrivilegedWhitelistedCommand,
    engine: any OhMyMacEngineProtocol,
    operationID: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?,
    fallbackHandlers: PrivilegedEngineFallbackHandlers
  ) async throws -> PrivilegedHelperCommandOutput {
    switch command {
    case .flushDNS:
      let report = try await engine.runMaintenanceTasks(
        MaintenanceRunRequest(taskIDs: [.flushDnsCache], operationID: operationID),
        onLog: nil,
        onSudoPrompt: onSudoPrompt
      )
      return outputFromMaintenanceReport(report)
    case .purgeRAM:
      let report = try await engine.runMaintenanceTasks(
        MaintenanceRunRequest(taskIDs: [.freeUpRam], operationID: operationID),
        onLog: nil,
        onSudoPrompt: onSudoPrompt
      )
      return outputFromMaintenanceReport(report)
    case .thinSnapshots:
      let report = try await engine.runMaintenanceTasks(
        MaintenanceRunRequest(taskIDs: [.freeUpPurgeableSpace], operationID: operationID),
        onLog: nil,
        onSudoPrompt: onSudoPrompt
      )
      return outputFromMaintenanceReport(report)
    case .launchctlDaemon(let action, let label, let plistPath):
      if action == .bootout {
        if let bootoutHandler = fallbackHandlers.bootoutDaemon {
          return try await bootoutHandler(label, plistPath)
        }
        return PrivilegedHelperCommandOutput(
          succeeded: false,
          exitCode: ENOTSUP,
          detail: "launchctl bootout requires Privileged XPC Helper or explicit bootout handler"
        )
      }
      let request = LaunchItemToggleRequest(
        operationID: operationID,
        label: label,
        plistPath: plistPath,
        scope: .globalDaemon,
        enabled: action == .enable
      )
      let ok = try await engine.setLaunchItemEnabled(
        request,
        onLog: onLog,
        onSudoPrompt: onSudoPrompt
      )
      return PrivilegedHelperCommandOutput(succeeded: ok, exitCode: ok ? 0 : 1, detail: label)
    case .trashRootOwnedPath(let path):
      if let trashHandler = fallbackHandlers.trashRootOwnedPath {
        return try await trashHandler(path)
      }
      return PrivilegedHelperCommandOutput(
        succeeded: false,
        exitCode: EACCES,
        detail: "Root elevation required to quarantine root-owned path without XPC helper"
      )
    }
  }

  /// 将维护任务报告映射为特权执行输出，且将需管理员提权的 partial 状态准确判定为失败。
  private static func outputFromMaintenanceReport(
    _ report: MaintenanceRunReport
  ) -> PrivilegedHelperCommandOutput {
    guard let first = report.results.first else {
      return PrivilegedHelperCommandOutput(succeeded: false, exitCode: 1, detail: "No task result")
    }
    if first.status == .partial && first.requiresAdminElevation {
      return PrivilegedHelperCommandOutput(
        succeeded: false,
        exitCode: EACCES,
        detail: first.summary
      )
    }
    let succeeded = first.status == .succeeded || first.status == .partial
    return PrivilegedHelperCommandOutput(
      succeeded: succeeded,
      exitCode: succeeded ? 0 : 1,
      detail: first.summary
    )
  }
}
