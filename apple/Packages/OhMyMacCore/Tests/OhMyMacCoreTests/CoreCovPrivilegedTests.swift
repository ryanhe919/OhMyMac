// 覆盖特权执行路由、本地匿名 XPC 传输全链路、超时取消、引擎回退与特权协议模型的正负例及边界测试。

import Darwin
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 供匿名进程内 NSXPCListener 托管的轻量测试特权 XPC 服务端实现。
private final class InProcessFakeHelperService: NSObject, PrivilegedHelperXPCProtocol,
  NSXPCListenerDelegate, @unchecked Sendable
{
  /// 描述单次 XPC 请求的模拟响应行为策略。
  enum Mode: Sendable {
    case succeed
    case reject(String)
    case hang
    case invalidateImmediately
  }

  private let lock = NSLock()
  private var mode: Mode
  private var receivedActions: [String] = []

  /// 使用指定响应策略初始化进程内模拟特权 XPC 服务端。
  init(mode: Mode = .succeed) {
    self.mode = mode
    super.init()
  }

  /// 更新后续请求采用的模拟响应策略。
  func setMode(_ next: Mode) {
    lock.withLock { mode = next }
  }

  /// 读取服务端收到的全部动作轨迹快照。
  func recordedActions() -> [String] {
    lock.withLock { receivedActions }
  }

  /// 接收匿名监听器新连接并按当前模式导出服务对象或立即断开连接。
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection)
    -> Bool
  {
    let currentMode = lock.withLock { mode }
    if case .invalidateImmediately = currentMode {
      return false
    }
    newConnection.exportedInterface = PrivilegedHelperXPCInterfaceFactory.makeInterface()
    newConnection.exportedObject = self
    newConnection.resume()
    return true
  }

  /// 响应健康查询请求并返回固定协议版本与全部白名单能力标识。
  func queryHealth(reply: @escaping @Sendable (Int, String, [String]) -> Void) {
    let currentMode = lock.withLock { () -> Mode in
      receivedActions.append("queryHealth")
      return mode
    }
    if case .hang = currentMode { return }
    reply(
      PrivilegedHelperConstants.protocolVersion,
      "2.1.0-test",
      PrivilegedCapability.allCases.map(\.rawValue)
    )
  }

  /// 响应刷新 DNS 缓存请求。
  func flushDNS(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void) {
    completeCommand("flushDNS", detail: "dns-flushed", trashedPath: nil, reply: reply)
  }

  /// 响应回收内存缓存请求。
  func purgeRAM(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void) {
    completeCommand("purgeRAM", detail: "ram-purged", trashedPath: nil, reply: reply)
  }

  /// 响应快照瘦身请求并记录传入字节数与紧急度。
  func thinSnapshots(
    bytesToFree: UInt64,
    urgency: Int,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    completeCommand(
      "thinSnapshots:\(bytesToFree):\(urgency)",
      detail: "snapshots-thinned",
      trashedPath: nil,
      reply: reply
    )
  }

  /// 响应守护进程启停与卸载控制请求。
  func launchctlDaemon(
    action: String,
    label: String,
    plistPath: String,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    completeCommand(
      "launchctl:\(action):\(label):\(plistPath)",
      detail: "daemon-\(action)",
      trashedPath: nil,
      reply: reply
    )
  }

  /// 响应 root 属主目标隔离移入废纸篓请求。
  func trashRootOwnedPath(
    _ path: String,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    completeCommand(
      "trash:\(path)",
      detail: "trashed",
      trashedPath: "/private/var/root/.Trash/item",
      reply: reply
    )
  }

  /// 按当前模拟模式回复成功、服务端拒收或挂起以测试客户端超时与取消逻辑。
  private func completeCommand(
    _ tag: String,
    detail: String,
    trashedPath: String?,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    let currentMode = lock.withLock { () -> Mode in
      receivedActions.append(tag)
      return mode
    }
    switch currentMode {
    case .succeed:
      reply(
        PrivilegedHelperReply(
          succeeded: true, exitCode: 0, detail: detail, trashedPath: trashedPath)
      )
    case .reject(let reason):
      reply(PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: reason))
    case .hang, .invalidateImmediately:
      return
    }
  }
}

/// 包装不可直接跨线程标记的匿名监听器端点以供传输器工厂闭包安全捕获。
private final class SendableEndpointBox: @unchecked Sendable {
  let endpoint: NSXPCListenerEndpoint

  /// 封装进程内匿名 XPC 监听器端点。
  init(endpoint: NSXPCListenerEndpoint) {
    self.endpoint = endpoint
  }
}

/// 模拟调用 askpass 回退闭包时抛出的常规底层错误。
private struct FakeFallbackError: LocalizedError {
  let message: String
  var errorDescription: String? { message }
}

/// 线程安全记录 XPC 连接上施加的服务端代码签名要求字符串。
private final class RequirementLogBox: @unchecked Sendable {
  private let lock = NSLock()
  private var items: [String] = []

  /// 记录单条服务端 Designated Requirement 字符串。
  func append(_ requirement: String) {
    lock.withLock { items.append(requirement) }
  }

  /// 返回累计记录的全部签名要求字符串快照。
  func snapshot() -> [String] {
    lock.withLock { items }
  }
}

/// 覆盖特权执行路由器、进程内 XPC 传输器与特权协议值模型的完整单元测试套件。
@Suite("CoreCov: Privileged Execution Router & XPC Transport")
struct CoreCovPrivilegedTests {
  private static let testTeamID = "K6GAQ4B4FH"  // 测试用合规 10 位 Apple Developer Team ID

  /// 创建运行在当前进程内的匿名 XPC 监听器与对应客户端传输器。
  private func makeInProcessTransport(
    service: InProcessFakeHelperService,
    timeoutSeconds: Double = 2.0,
    teamID: String? = CoreCovPrivilegedTests.testTeamID
  ) -> (
    listener: NSXPCListener, transport: NSXPCPrivilegedHelperTransport,
    requirements: RequirementLogBox
  ) {
    let listener = NSXPCListener.anonymous()
    listener.delegate = service
    listener.resume()
    let endpointBox = SendableEndpointBox(endpoint: listener.endpoint)
    let capturedRequirements = RequirementLogBox()
    let transport = NSXPCPrivilegedHelperTransport(
      machServiceName: PrivilegedHelperConstants.machServiceName,
      timeoutSeconds: timeoutSeconds,
      expectedTeamIdentifier: teamID,
      connectionFactory: { _ in NSXPCConnection(listenerEndpoint: endpointBox.endpoint) },
      requirementApplier: { _, req in
        capturedRequirements.append(req)
      }
    )
    return (listener, transport, capturedRequirements)
  }

  /// 验证进程内真实 NSXPCConnection 传输器完整覆盖五项白名单命令、健康检查与服务端签名要求构建。
  @Test("NSXPCPrivilegedHelperTransport executes all five whitelisted commands and queryHealth")
  func xpcTransportExecutesAllCommandsAndHealth() async throws {
    let service = InProcessFakeHelperService(mode: .succeed)
    let (listener, transport, reqs) = makeInProcessTransport(service: service)
    defer { listener.invalidate() }

    let health = try await transport.queryHealth()
    #expect(health.protocolVersion == PrivilegedHelperConstants.protocolVersion)
    #expect(health.helperVersion == "2.1.0-test")
    #expect(health.capabilities == PrivilegedCapability.allCases)

    let dns = try await transport.execute(.flushDNS)
    #expect(dns.succeeded && dns.detail == "dns-flushed")

    let ram = try await transport.execute(.purgeRAM)
    #expect(ram.succeeded && ram.detail == "ram-purged")

    let snap = try await transport.execute(
      .thinSnapshots(bytesToFree: PrivilegedHelperConstants.minThinSnapshotBytes, urgency: 3)
    )
    #expect(snap.succeeded && snap.detail == "snapshots-thinned")

    let daemon = try await transport.execute(
      .launchctlDaemon(
        action: .disable,
        label: "com.example.agent",
        plistPath: "/Library/LaunchDaemons/com.example.agent.plist"
      )
    )
    #expect(daemon.succeeded && daemon.detail == "daemon-disable")

    let trash = try await transport.execute(
      .trashRootOwnedPath(path: "/Library/Caches/com.example"))
    #expect(trash.succeeded && trash.trashedPath == "/private/var/root/.Trash/item")

    let recordedReqs = reqs.snapshot()
    #expect(recordedReqs.count == 6)
    #expect(recordedReqs.allSatisfy { $0.contains("identifier \"dev.ohmymac.app.helper\"") })
    #expect(service.recordedActions().count == 6)
  }

  /// 验证 XPC 传输器在缺失 Team ID、服务端拒收、连接失效、超时与任务取消时的故障关闭行为。
  @Test(
    "NSXPCPrivilegedHelperTransport handles missing Team ID, rejection, invalidation, timeout, cancel"
  )
  func xpcTransportHandlesErrorAndCancellationPaths() async throws {
    let service = InProcessFakeHelperService(mode: .succeed)
    let (missingListener, missingTeamTransport, _) = makeInProcessTransport(
      service: service,
      teamID: nil
    )
    defer { missingListener.invalidate() }
    await #expect(throws: PrivilegedXPCTransportError.self) {
      _ = try await missingTeamTransport.queryHealth()
    }

    service.setMode(.reject("helper policy rejected"))
    let (rejectListener, rejectTransport, _) = makeInProcessTransport(service: service)
    defer { rejectListener.invalidate() }
    await #expect(throws: PrivilegedXPCTransportError.remoteRejected("helper policy rejected")) {
      _ = try await rejectTransport.execute(.flushDNS)
    }

    service.setMode(.invalidateImmediately)
    let (invalidListener, invalidTransport, _) = makeInProcessTransport(service: service)
    defer { invalidListener.invalidate() }
    do {
      _ = try await invalidTransport.execute(.purgeRAM)
      Issue.record("Expected connectionUnavailable error on rejected XPC connection")
    } catch let error as PrivilegedXPCTransportError {
      if case .connectionUnavailable = error {
      } else {
        Issue.record("Unexpected XPC error: \(error)")
      }
    }

    service.setMode(.hang)
    let (timeoutListener, timeoutTransport, _) = makeInProcessTransport(
      service: service,
      timeoutSeconds: 0.05
    )
    defer { timeoutListener.invalidate() }
    await #expect(throws: PrivilegedXPCTransportError.timedOut) {
      _ = try await timeoutTransport.execute(.flushDNS)
    }

    let (cancelListener, cancelTransport, _) = makeInProcessTransport(
      service: service,
      timeoutSeconds: 5.0
    )
    defer { cancelListener.invalidate() }
    let task = Task {
      try await cancelTransport.execute(.purgeRAM)
    }
    try? await Task.sleep(for: .milliseconds(25))
    task.cancel()
    await #expect(throws: CancellationError.self) {
      _ = try await task.value
    }
  }

  /// 验证路由器在服务端拒收、未知传输异常、回退异常包装、取消传播及完整引擎回退映射中的全部路径。
  @Test(
    "PrivilegedExecutionRouter covers rejection, fallback error wrapping, and engine fallback routes"
  )
  func routerHandlesRejectionFallbackErrorsAndEngineMappings() async throws {
    #expect(PrivilegedExecutionRouter.makeEnginePathValidator(nil) == nil)

    let signedManager = await MainActor.run {
      PrivilegedHelperManager(
        codeSigningProbe: StubPrivilegedSigningProbe(
          snapshot: AppCodeSigningSnapshot(
            isSignedWithDeveloperID: true,
            isAdHocSigned: false,
            teamID: Self.testTeamID,
            bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
            hasEmbeddedDaemonPlist: true,
            hasEmbeddedHelperBinary: true
          )
        ),
        daemonController: StubPrivilegedDaemonController(initialStatus: .enabled),
        observeAppActivation: false
      )
    }
    let availability = PrivilegedHelperManagerAvailability(manager: signedManager)
    #expect(await availability.currentExecutionMode() == .privilegedXPCHelper)

    let rejectedRouter = PrivilegedExecutionRouter(
      availability: availability,
      xpcTransport: StubPrivilegedXPCTransport { _ in
        throw PrivilegedXPCTransportError.remoteRejected("denied-by-helper")
      }
    )
    await #expect(throws: PrivilegedRouterError.helperRejected("denied-by-helper")) {
      _ = try await rejectedRouter.execute(.flushDNS) { _ in
        PrivilegedHelperCommandOutput(succeeded: true)
      }
    }

    let genericErrorRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubPrivilegedXPCTransport { _ in throw FakeFallbackError(message: "socket-eof")
      }
    )
    let fallbackRecovered = try await genericErrorRouter.execute(.purgeRAM) { _ in
      PrivilegedHelperCommandOutput(succeeded: true, detail: "recovered-generic")
    }
    #expect(fallbackRecovered.routeUsed == .askpassFallback)
    #expect(fallbackRecovered.fallbackReason == .helperConnectionUnavailable)

    let invalidReplyRouter = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
      xpcTransport: StubPrivilegedXPCTransport { _ in throw PrivilegedXPCTransportError.invalidReply
      }
    )
    await #expect(throws: PrivilegedRouterError.fallbackFailed("askpass-failed")) {
      _ = try await invalidReplyRouter.execute(.flushDNS) { _ in
        throw FakeFallbackError(message: "askpass-failed")
      }
    }
    await #expect(throws: CancellationError.self) {
      _ = try await invalidReplyRouter.execute(.flushDNS) { _ in throw CancellationError() }
    }
    await #expect(throws: PrivilegedRouterError.helperTimedOut) {
      _ = try await invalidReplyRouter.execute(.flushDNS) { _ in
        throw PrivilegedRouterError.helperTimedOut
      }
    }
  }

  /// 验证引擎 askpass 回退覆盖 purgeRAM、thinSnapshots、launchctl enable/disable、自定义句柄与空/成功/失败维护报告。
  @Test("PrivilegedExecutionRouter engine fallback maps all commands and maintenance report states")
  func routerEngineFallbackCoversAllCommandsAndMaintenanceReports() async throws {
    let daemonPath = "/Library/LaunchDaemons/com.example.worker.plist"
    let validator = PrivilegedHelperRequestValidator(
      inspector: StubPrivilegedPathInspector(
        daemonPlists: [daemonPath: PrivilegedDaemonPlistMetadata(label: "com.example.worker")]
      )
    )
    let router = PrivilegedExecutionRouter(
      availability: StaticPrivilegedHelperAvailability(
        mode: .askpassFallback(reason: .helperNotInstalled)
      ),
      validator: validator,
      externalPathValidator: { path in !path.contains("blocked-base") }
    )

    let okEngine = StubRouterFallbackEngine(
      maintenanceReport: MaintenanceRunReport(
        results: [
          MaintenanceTaskResult(
            taskID: .freeUpRam,
            status: .succeeded,
            summary: "ok",
            detail: "done",
            requiresAdminElevation: false
          )
        ]
      )
    )
    let ramOut = try await router.executeWithEngineFallback(.purgeRAM, engine: okEngine)
    #expect(ramOut.output.succeeded && ramOut.output.exitCode == 0)

    let snapOut = try await router.executeWithEngineFallback(
      .thinSnapshots(bytesToFree: PrivilegedHelperConstants.minThinSnapshotBytes, urgency: 2),
      engine: okEngine
    )
    #expect(snapOut.output.succeeded)

    let emptyEngine = StubRouterFallbackEngine(maintenanceReport: MaintenanceRunReport(results: []))
    let emptyOut = try await router.executeWithEngineFallback(.flushDNS, engine: emptyEngine)
    #expect(!emptyOut.output.succeeded && emptyOut.output.detail == "No task result")

    let failedEngine = StubRouterFallbackEngine(
      maintenanceReport: MaintenanceRunReport(
        results: [
          MaintenanceTaskResult(
            taskID: .flushDnsCache,
            status: .failed,
            summary: "command failed",
            detail: "err",
            requiresAdminElevation: false
          )
        ]
      )
    )
    let failedOut = try await router.executeWithEngineFallback(.flushDNS, engine: failedEngine)
    #expect(!failedOut.output.succeeded && failedOut.output.exitCode == 1)

    let enableOut = try await router.executeWithEngineFallback(
      .launchctlDaemon(action: .enable, label: "com.example.worker", plistPath: daemonPath),
      engine: okEngine
    )
    #expect(enableOut.output.succeeded)
    #expect(okEngine.recordedLaunchToggles().first?.enabled == true)

    let disableOut = try await router.executeWithEngineFallback(
      .launchctlDaemon(action: .disable, label: "com.example.worker", plistPath: daemonPath),
      engine: okEngine
    )
    #expect(disableOut.output.succeeded)
    #expect(okEngine.recordedLaunchToggles().last?.enabled == false)

    let customHandlers = PrivilegedEngineFallbackHandlers(
      trashRootOwnedPath: { path in
        PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "custom:\(path)")
      },
      bootoutDaemon: { label, path in
        PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "\(label)@\(path)")
      }
    )
    let bootoutOut = try await router.executeWithEngineFallback(
      .launchctlDaemon(action: .bootout, label: "com.example.worker", plistPath: daemonPath),
      engine: okEngine,
      fallbackHandlers: customHandlers
    )
    #expect(bootoutOut.output.succeeded && bootoutOut.output.detail.contains("com.example.worker"))

    let trashOut = try await router.executeWithEngineFallback(
      .trashRootOwnedPath(path: "/Library/Caches/com.example.cache"),
      engine: okEngine,
      fallbackHandlers: customHandlers
    )
    #expect(trashOut.output.succeeded && trashOut.output.detail.contains("custom:"))

    await #expect(throws: PrivilegedRouterError.validationRejected(.externalSafetyGuardRejected)) {
      _ = try await router.executeWithEngineFallback(
        .trashRootOwnedPath(path: "/Library/Caches/blocked-base"),
        engine: okEngine
      )
    }
  }

  /// 验证特权协议常量、能力枚举元数据、命令能力映射与健康信息模型属性完整覆盖。
  @Test("PrivilegedHelperProtocol constants, capabilities, commands, and health metadata")
  func privilegedProtocolModelsAndMetadata() throws {
    #expect(!PrivilegedHelperConstants.helperVersion.isEmpty)
    for capability in PrivilegedCapability.allCases {
      #expect(capability.id == capability.rawValue)
      #expect(!capability.systemImage.isEmpty)
      let zhTitle = LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
        capability.localizedTitle
      }
      let enTitle = LocalizationStore.shared.withTemporaryLanguage(.english) {
        capability.localizedTitle
      }
      #expect(!zhTitle.isEmpty && !enTitle.isEmpty)
    }

    let commands: [(PrivilegedWhitelistedCommand, PrivilegedCapability)] = [
      (.flushDNS, .flushDNS),
      (.purgeRAM, .purgeRAM),
      (.thinSnapshots(bytesToFree: 2_000_000, urgency: 2), .thinSnapshots),
      (
        .launchctlDaemon(
          action: .enable, label: "com.demo.svc", plistPath: "/Library/LaunchDaemons/a.plist"),
        .launchctlDaemon
      ),
      (.trashRootOwnedPath(path: "/Library/Caches/com.demo"), .trashRootOwnedPath),
    ]
    for (command, expectedCap) in commands {
      #expect(command.capability == expectedCap)
      let encoded = try JSONEncoder().encode(command)
      let decoded = try JSONDecoder().decode(PrivilegedWhitelistedCommand.self, from: encoded)
      #expect(decoded == command)
    }

    let health = PrivilegedHelperHealthInfo(
      protocolVersion: 1,
      helperVersion: "1.0.0",
      capabilities: PrivilegedCapability.allCases
    )
    let encodedHealth = try JSONEncoder().encode(health)
    let decodedHealth = try JSONDecoder().decode(
      PrivilegedHelperHealthInfo.self, from: encodedHealth)
    #expect(decodedHealth == health)
  }
}
