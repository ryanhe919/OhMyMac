// 使用本地 127.0.0.1 回环 NWListener 验证 IMAPS 传输、DNS 解析器与异步续体结算盒。

import Foundation
import Network
import Testing

@testable import OhMyMacCore

/// 基于 Apple Network.framework 仅绑定 127.0.0.1 临时端口的本地回环 TCP 模拟服务器。
final class LocalLoopbackTCPServer: @unchecked Sendable {
  private let listener: NWListener
  private let queue = DispatchQueue(label: "dev.ohmymac.tests.loopback.server")
  private let lock = NSLock()
  private var connections: [NWConnection] = []
  private(set) var port: UInt16 = 0

  /// 启动仅监听 127.0.0.1 随机空闲端口的本地回环服务器并为每个接入连接执行自定义处理器。
  init(onConnection: @escaping @Sendable (NWConnection, DispatchQueue) -> Void) async throws {
    let params = NWParameters.tcp
    params.requiredLocalEndpoint = NWEndpoint.hostPort(
      host: NWEndpoint.Host("127.0.0.1"),
      port: .any
    )
    let nwListener = try NWListener(using: params)
    self.listener = nwListener
    let queueRef = queue

    nwListener.newConnectionHandler = { [weak self] conn in
      self?.track(conn)
      conn.start(queue: queueRef)
      onConnection(conn, queueRef)
    }

    let boundPort: UInt16 = try await withCheckedThrowingContinuation { cont in
      let box = PendingAsyncResolution<UInt16>()
      box.install(cont)
      nwListener.stateUpdateHandler = { state in
        switch state {
        case .ready:
          if let raw = nwListener.port?.rawValue, raw > 0 {
            box.finish(with: .success(raw))
          } else {
            box.finish(with: .failure(MailCleanupError.imapConnectionFailed("Missing bound port")))
          }
        case .failed(let error):
          box.finish(with: .failure(error))
        case .cancelled:
          box.finish(with: .failure(CancellationError()))
        default:
          break
        }
      }
      nwListener.start(queue: queueRef)
    }
    self.port = boundPort
  }

  /// 释放服务器时无条件取消监听与全部活跃测试连接。
  deinit {
    stop()
  }

  /// 关闭监听套接字与所有已接受连接。
  func stop() {
    listener.cancel()
    let active = lock.withLock { () -> [NWConnection] in
      let copy = connections
      connections.removeAll()
      return copy
    }
    for conn in active {
      conn.cancel()
    }
  }

  /// 登记单个已接入的回环连接以便测试结束后统一清理。
  private func track(_ conn: NWConnection) {
    lock.withLock { connections.append(conn) }
  }
}

/// 驱动简单回环服务器按行接收 IMAP 命令并分片回复文本与字面量的会话处理函数。
private func runScriptedLoopbackIMAP(
  connection: NWConnection,
  queue: DispatchQueue,
  headerBlock: Data
) {
  let greeting = Data("* OK [CAPABILITY IMAP4rev1 MOVE] Loopback IMAP Ready\r\n".utf8)
  connection.send(content: greeting, completion: .contentProcessed { _ in })
  receiveNextIMAPCommand(
    connection: connection,
    queue: queue,
    accumulated: Data(),
    headerBlock: headerBlock
  )
}

/// 递归读取回环客户端发出的 IMAP 命令行并回写标准多行或字面量响应。
private func receiveNextIMAPCommand(
  connection: NWConnection,
  queue: DispatchQueue,
  accumulated: Data,
  headerBlock: Data
) {
  connection.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { data, _, isComplete, err in
    guard err == nil, let data, !data.isEmpty else {
      connection.cancel()
      return
    }
    var buf = accumulated + data
    while let range = buf.range(of: Data("\r\n".utf8)) {
      let lineData = buf[..<range.lowerBound]
      buf.removeSubrange(..<range.upperBound)
      let line = String(decoding: lineData, as: UTF8.self)
      let reply = buildLoopbackIMAPReply(for: line, headerBlock: headerBlock)
      let half = max(1, reply.count / 2)
      connection.send(content: Data(reply.prefix(half)), completion: .contentProcessed { _ in })
      connection.send(
        content: Data(reply.dropFirst(half)),
        completion: .contentProcessed { _ in
          if line.contains(" LOGOUT") {
            connection.cancel()
          }
        }
      )
    }
    if !isComplete {
      receiveNextIMAPCommand(
        connection: connection,
        queue: queue,
        accumulated: buf,
        headerBlock: headerBlock
      )
    }
  }
}

/// 为单条回环 IMAP 命令构造对应服务端响应字节流。
private func buildLoopbackIMAPReply(for line: String, headerBlock: Data) -> Data {
  let tag = String(line.split(separator: " ").first ?? "T0")
  if line.contains(" UID SEARCH UNDELETED") {
    return Data("* SEARCH 11\r\n\(tag) OK SEARCH completed\r\n".utf8)
  }
  if line.contains(" UID FETCH ") {
    let prefix =
      "* 1 FETCH (UID 11 FLAGS (\\Seen) RFC822.SIZE 12000 BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE X-AUTO-RESPONSE-SUPPRESS)] {\(headerBlock.count)}\r\n"
    var out = Data(prefix.utf8)
    out.append(headerBlock)
    out.append(Data(")\r\n\(tag) OK FETCH completed\r\n".utf8))
    return out
  }
  if line.contains(" CAPABILITY") {
    return Data("* CAPABILITY IMAP4rev1 MOVE\r\n\(tag) OK CAPABILITY\r\n".utf8)
  }
  if line.contains(" LOGOUT") {
    return Data("* BYE closing\r\n\(tag) OK LOGOUT\r\n".utf8)
  }
  return Data("\(tag) OK done\r\n".utf8)
}

/// 覆盖 IMAPS 网络传输、DNS 解析器与异步续体结算盒完整路径的测试套件。
@Suite("CoreCov: Mail IMAPS Network Transport & DNS", .serialized)
struct CoreCovMailNetworkTransportTests {
  /// 验证 PendingAsyncResolution 的提前完成、正常完成、定时器取消与幂等二次提交。
  @Test("PendingAsyncResolution handles early finish, normal finish, timer cancel, and idempotency")
  func pendingAsyncResolutionStates() async throws {
    let early = PendingAsyncResolution<String>()
    early.finish(with: .success("early-value"))
    early.finish(with: .success("ignored-second"))
    let earlyResult = try await withCheckedThrowingContinuation { cont in
      let timer = DispatchSource.makeTimerSource(queue: .global())
      timer.schedule(deadline: .now() + 10)
      early.install(cont, timer: timer)
    }
    #expect(earlyResult == "early-value")

    let normal = PendingAsyncResolution<Int>()
    let normalResult = try await withCheckedThrowingContinuation { cont in
      let timer = DispatchSource.makeTimerSource(queue: .global())
      timer.schedule(deadline: .now() + 10)
      normal.install(cont, timer: timer)
      DispatchQueue.global().async {
        normal.finish(with: .success(42))
        normal.finish(with: .success(99))
      }
    }
    #expect(normalResult == 42)
  }

  /// 验证 POSIXMailDNSResolver 可本地解析 IPv4/IPv6 字面量与 localhost，并拒绝非法域名与任务取消。
  @Test(
    "POSIXMailDNSResolver resolves local IPv4/IPv6 literals, rejects invalid hosts, and cancels")
  func posixDNSResolverLocalAndErrors() async throws {
    let resolver = POSIXMailDNSResolver(timeoutSeconds: 2)
    #expect(try await resolver.resolveIPAddresses(for: "127.0.0.1") == ["127.0.0.1"])
    #expect(try await resolver.resolveIPAddresses(for: "::1") == ["::1"])

    let local = try await resolver.resolveIPAddresses(for: "localhost")
    #expect(local.contains("127.0.0.1") || local.contains("::1"))

    await #expect(throws: MailCleanupError.self) {
      _ = try await resolver.resolveIPAddresses(for: "bad host with spaces")
    }

    let cancelTask = Task { try await resolver.resolveIPAddresses(for: "localhost") }
    cancelTask.cancel()
    _ = try? await cancelTask.value
  }

  /// 验证 NetworkFrameworkIMAPSClient 与真实回环服务器完成全链路 IMAP 扫描、行/字面量读取及安全边界检查。
  @Test(
    "NetworkFrameworkIMAPSClient executes full loopback IMAP session, chunked reads, and guards")
  func imapsNetworkTransportLoopbackSession() async throws {
    let headerBlock = Data(
      [
        "From: \"News\" <news@example.com>",
        "Subject: Weekly Digest",
        "Date: Mon, 01 Sep 2025 10:00:00 +0000",
        "Message-ID: <loop11@example.com>",
        "",
      ].joined(separator: "\r\n").utf8
    )
    let server = try await LocalLoopbackTCPServer { conn, queue in
      runScriptedLoopbackIMAP(connection: conn, queue: queue, headerBlock: headerBlock)
    }
    defer { server.stop() }

    let engine = try RustOhMyMacEngine(inMemory: true)
    let transport = NetworkFrameworkIMAPSClient(
      dnsResolver: StubMailDNSResolver(ips: ["::1", "127.0.0.1"]),
      ipValidator: { _ in true },
      parametersFactory: { _ in .tcp }
    )
    let client = MailIMAPClient(engine: engine, transport: transport)
    let cfg = MailServerConfig(
      preset: .customImap,
      email: "user@example.com",
      imapHost: "imap.example.com",
      imapPort: server.port,
      tlsRequired: true
    )
    let cred = MailCredentialRecord(
      accountID: "acct", authKind: .imapPassword, appPassword: "valid-password"
    )
    let envelopes = try await client.fetchHeaderEnvelopes(
      config: cfg, credential: cred, mailboxes: ["INBOX"], maxMessages: 10
    )
    #expect(envelopes.count == 1 && envelopes[0].uid == 11)
    #expect(envelopes[0].senderEmail == "news@example.com")

    let session = try await transport.connectTLS(
      host: "imap.example.com", port: server.port, timeoutSeconds: 2
    )
    #expect((try await session.readLine()).hasPrefix("* OK"))
    await #expect(throws: MailCleanupError.self) { try await session.sendLine("A1 NOOP\r\nINJECT") }
    await #expect(throws: MailCleanupError.self) { try await session.sendLine("A1 NOOP \u{00}") }
    await #expect(throws: MailCleanupError.self) { _ = try await session.readExact(bytes: -1) }
    await #expect(throws: MailCleanupError.self) {
      _ = try await session.readExact(bytes: 17 * 1_024 * 1_024)
    }
    #expect(try await session.readExact(bytes: 0).isEmpty)

    try await session.sendLine("Z9 LOGOUT")
    _ = try await session.readLine()
    await session.close()
    await session.close()
  }

  /// 验证 IMAPS 网络传输对非法主机、IP 校验异常、TLS 握手失败、读超时、断连与任务取消的处理。
  @Test("NetworkFrameworkIMAPSClient handles TLS mismatch, read timeout, EOF, cancel, and bad host")
  func imapsNetworkTransportErrorsAndTimeouts() async throws {
    let invalidHostClient = NetworkFrameworkIMAPSClient(
      dnsResolver: StubMailDNSResolver(ips: ["127.0.0.1"]),
      ipValidator: { _ in true }
    )
    await #expect(throws: MailCleanupError.self) {
      _ = try await invalidHostClient.connectTLS(host: "   ", port: 993, timeoutSeconds: 1)
    }
    await #expect(throws: MailCleanupError.self) {
      _ = try await invalidHostClient.connectTLS(host: "bad host", port: 993, timeoutSeconds: 1)
    }
    let falseValidatorClient = NetworkFrameworkIMAPSClient(
      dnsResolver: StubMailDNSResolver(ips: ["127.0.0.1"]),
      ipValidator: { _ in false }
    )
    await #expect(throws: MailCleanupError.self) {
      _ = try await falseValidatorClient.connectTLS(
        host: "mail.example.com", port: 993, timeoutSeconds: 1)
    }

    let garbageServer = try await LocalLoopbackTCPServer { conn, _ in
      conn.send(
        content: Data("NOT-A-TLS-SERVER-RESPONSE\r\n".utf8),
        completion: .contentProcessed { _ in conn.cancel() }
      )
    }
    defer { garbageServer.stop() }
    let prodTLSClient = NetworkFrameworkIMAPSClient(
      dnsResolver: StubMailDNSResolver(ips: ["127.0.0.1"]),
      ipValidator: { _ in true }
    )
    await #expect(throws: MailCleanupError.self) {
      _ = try await prodTLSClient.connectTLS(
        host: "tls-mismatch.example.com", port: garbageServer.port, timeoutSeconds: 2
      )
    }

    let silentServer = try await LocalLoopbackTCPServer { _, _ in }
    defer { silentServer.stop() }
    let cancelTLSTask = Task {
      try await prodTLSClient.connectTLS(
        host: "tls-cancel.example.com", port: silentServer.port, timeoutSeconds: 10
      )
    }
    try await Task.sleep(for: .milliseconds(80))
    cancelTLSTask.cancel()
    await #expect(throws: (any Error).self) { _ = try await cancelTLSTask.value }

    let tcpClient = NetworkFrameworkIMAPSClient(
      dnsResolver: StubMailDNSResolver(ips: ["127.0.0.1"]),
      ipValidator: { _ in true },
      parametersFactory: { _ in .tcp }
    )
    let timeoutSession = try await tcpClient.connectTLS(
      host: "silent.example.com", port: silentServer.port, timeoutSeconds: 1
    )
    await #expect(throws: MailCleanupError.self) { _ = try await timeoutSession.readLine() }
    await timeoutSession.close()

    let cancelReadSession = try await tcpClient.connectTLS(
      host: "silent.example.com", port: silentServer.port, timeoutSeconds: 10
    )
    let readTask = Task { try await cancelReadSession.readLine() }
    try await Task.sleep(for: .milliseconds(80))
    readTask.cancel()
    await #expect(throws: (any Error).self) { _ = try await readTask.value }
    await cancelReadSession.close()

    let eofServer = try await LocalLoopbackTCPServer { conn, _ in
      conn.send(
        content: Data("partial-without-newline".utf8),
        completion: .contentProcessed { _ in conn.cancel() }
      )
    }
    defer { eofServer.stop() }
    let eofSession = try await tcpClient.connectTLS(
      host: "eof.example.com", port: eofServer.port, timeoutSeconds: 2
    )
    await #expect(throws: MailCleanupError.self) { _ = try await eofSession.readLine() }
    await eofSession.close()
  }
}
