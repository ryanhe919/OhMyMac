// 提供基于 Apple Network.framework TLS 1.2+ 的原生 IMAPS 993 防 SSRF（IP 钉扎+SNI）与全阶段超时会话实现。

import Foundation
import Network
import Security

/// 抽象单条已建立 TLS 加密的 IMAPS 文本行/字面量会话通道，便于安全单元测试注入假服务器。
public protocol MailIMAPWireSession: Sendable {
  /// 发送单条以 CRLF 结尾的原始 IMAP 协议命令行（严禁包含控制字符或嵌入式换行）。
  func sendLine(_ line: String) async throws
  /// 读取单条以 CRLF 结尾的服务器响应行（受 16 MiB 缓冲上限与超时控制保护）。
  func readLine() async throws -> String
  /// 精确读取指定字节数的 IMAP 字面量块（用于读取邮件头片段，绝不拉取正文）。
  func readExact(bytes count: Int) async throws -> Data
  /// 立即关闭底层 TLS 连接并释放全部网络资源。
  func close() async
}

/// 抽象创建强制 TLS 1.2+ IMAPS 连接的底层网络工厂边界。
public protocol MailIMAPWireTransporting: Sendable {
  /// 仅允许通过 TLS 1.2+ 且经过 DNS SSRF 公网 IP 校验后建立 IMAPS 会话。
  func connectTLS(
    host: String,
    port: UInt16,
    timeoutSeconds: TimeInterval
  ) async throws -> any MailIMAPWireSession
}

/// 生产级 Apple `Network.framework` IMAPS TLS 1.2+ 会话实现（16 MiB 上限、全操作超时与任务取消联动）。
private final class NetworkFrameworkIMAPSession: MailIMAPWireSession, @unchecked Sendable {
  private static let maxBufferBytes = 16 * 1024 * 1024  // 单次 IMAPS 会话读缓冲区最大字节上限（16 MiB）
  private static let readChunkSize = 65_536  // 单次 NWConnection 分片读取大小

  private let connection: NWConnection
  private let queue: DispatchQueue
  private let timeoutSeconds: TimeInterval
  private let lock = NSLock()
  private var buffer = Data()
  private var isClosed = false

  /// 使用已进入就绪态的 TLS `NWConnection` 与读写超时秒数初始化 IMAPS 会话。
  init(connection: NWConnection, queue: DispatchQueue, timeoutSeconds: TimeInterval) {
    self.connection = connection
    self.queue = queue
    self.timeoutSeconds = max(timeoutSeconds, 1)
  }

  /// 释放会话时无条件取消底层 TLS 连接防止套接字泄漏。
  deinit {
    connection.cancel()
  }

  /// 校验单行协议命令不含控制字符/嵌入式 CRLF 或非 ASCII 字节，并在限时内写入 TLS 连接。
  func sendLine(_ line: String) async throws {
    guard Self.isSafeProtocolLine(line) else {
      throw MailCleanupError.imapProtocolError(
        "IMAP protocol line contains forbidden CRLF, control, or non-ASCII bytes."
      )
    }
    let payload = Data((line + "\r\n").utf8)
    let resolution = PendingAsyncResolution<Void>()
    let conn = connection
    let q = queue
    let timeout = timeoutSeconds
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: q)
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler {
          conn.cancel()
          resolution.finish(
            with: .failure(MailCleanupError.imapConnectionFailed("IMAPS write timed out"))
          )
        }
        resolution.install(cont, timer: timer)
        conn.send(
          content: payload,
          completion: .contentProcessed { error in
            if let error {
              resolution.finish(
                with: .failure(
                  MailCleanupError.imapConnectionFailed(error.localizedDescription)
                )
              )
            } else {
              resolution.finish(with: .success(()))
            }
          }
        )
      }
    } onCancel: {
      conn.cancel()
      resolution.finish(with: .failure(CancellationError()))
    }
  }

  /// 按 `\r\n` 边界读取单行响应文本并受总体超时与 16 MiB 缓冲硬上限保护。
  func readLine() async throws -> String {
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while true {
      if let lineData = takeBufferedLine() {
        return String(decoding: lineData, as: UTF8.self)
      }
      try await appendNextChunk(until: deadline)
    }
  }

  /// 从缓冲区或底层 TLS 流中精确读取指定长度的原始字节块并受总体超时保护。
  func readExact(bytes count: Int) async throws -> Data {
    guard count >= 0, count <= Self.maxBufferBytes else {
      throw MailCleanupError.responseTooLarge(Self.maxBufferBytes)
    }
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while true {
      if let chunk = takeBufferedBytes(count) {
        return chunk
      }
      try await appendNextChunk(until: deadline)
    }
  }

  /// 幂等关闭底层 TLS 连接。
  func close() async {
    let shouldCancel = lock.withLock { () -> Bool in
      guard !isClosed else { return false }
      isClosed = true
      buffer.removeAll()
      return true
    }
    if shouldCancel {
      connection.cancel()
    }
  }

  /// 校验命令行仅由可打印 ASCII 字符构成，阻断任何嵌入 `\r`/`\n`/`\0` 命令注入。
  private static func isSafeProtocolLine(_ line: String) -> Bool {
    !line.utf8.contains { byte in
      byte < 0x20 || byte >= 0x7F
    }
  }

  /// 尝试从内部缓冲区切出首条以 `\n` 结尾的行并去除尾部 `\r\n`。
  private func takeBufferedLine() -> Data? {
    lock.withLock {
      guard let lfIdx = buffer.firstIndex(of: 0x0A) else { return nil }
      var line = Data(buffer[..<lfIdx])
      if line.last == 0x0D {
        line.removeLast()
      }
      buffer.removeSubrange(...lfIdx)
      return line
    }
  }

  /// 尝试从内部缓冲区切出精确字节数。
  private func takeBufferedBytes(_ count: Int) -> Data? {
    lock.withLock {
      guard buffer.count >= count else { return nil }
      let chunk = Data(buffer.prefix(count))
      buffer.removeFirst(count)
      return chunk
    }
  }

  /// 在截止时间前从 `NWConnection` 读取下一块明文分片，杜绝空分片死循环并强制 16 MiB 上限。
  private func appendNextChunk(until deadline: Date) async throws {
    let remaining = deadline.timeIntervalSinceNow
    guard remaining > 0 else {
      connection.cancel()
      throw MailCleanupError.imapConnectionFailed("IMAPS read timed out")
    }
    let resolution = PendingAsyncResolution<Data>()
    let conn = connection
    let q = queue
    let chunk: Data = try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: q)
        timer.schedule(deadline: .now() + remaining)
        timer.setEventHandler {
          conn.cancel()
          resolution.finish(
            with: .failure(MailCleanupError.imapConnectionFailed("IMAPS read timed out"))
          )
        }
        resolution.install(cont, timer: timer)
        conn.receive(minimumIncompleteLength: 1, maximumLength: Self.readChunkSize) {
          data, _, isComplete, error in
          if let error {
            resolution.finish(
              with: .failure(MailCleanupError.imapConnectionFailed(error.localizedDescription))
            )
            return
          }
          if let data, !data.isEmpty {
            resolution.finish(with: .success(data))
            return
          }
          let reason =
            isComplete
            ? "IMAPS server closed connection"
            : "IMAPS connection returned empty read chunk"
          resolution.finish(with: .failure(MailCleanupError.imapConnectionFailed(reason)))
        }
      }
    } onCancel: {
      conn.cancel()
      resolution.finish(with: .failure(CancellationError()))
    }
    try lock.withLock {
      if buffer.count + chunk.count > Self.maxBufferBytes {
        throw MailCleanupError.responseTooLarge(Self.maxBufferBytes)
      }
      buffer.append(chunk)
    }
  }
}

/// 生产级强制 TLS 1.2+ IMAPS 传输工厂（阻断明文端口、前置 DNS 公网 IP 校验、IP 钉扎与显式 TLS SNI）。
public final class NetworkFrameworkIMAPSClient: MailIMAPWireTransporting, Sendable {
  private static let forbiddenPorts: Set<UInt16> = [0, 25, 80, 110, 143]  // 明确拒绝的零端口与明文协议端口集合

  private let dnsResolver: any MailDNSResolving
  private let ipValidator: @Sendable ([String]) throws -> Bool
  private let parametersFactory: @Sendable (String) -> NWParameters

  /// 使用引擎内置 Rust SSRF 校验器与异步离池 DNS 解析器初始化纯 TLS IMAPS 传输客户端。
  public init(
    engine: any OhMyMacEngineProtocol,
    dnsResolver: any MailDNSResolving = POSIXMailDNSResolver()
  ) {
    self.dnsResolver = dnsResolver
    self.ipValidator = { ips in
      try engine.validateMailUnsubscribeResolvedIPs(ips)
    }
    self.parametersFactory = Self.makeProductionTLSParameters
  }

  /// 支持显式注入自定义 DNS 解析器与 IP 校验闭包（用于防 SSRF 单元测试）。
  public init(
    dnsResolver: any MailDNSResolving = POSIXMailDNSResolver(),
    ipValidator: @escaping @Sendable ([String]) throws -> Bool
  ) {
    self.dnsResolver = dnsResolver
    self.ipValidator = ipValidator
    self.parametersFactory = Self.makeProductionTLSParameters
  }

  /// 内部测试构造器，允许注入本地环回连接参数工厂以无外网验证完整 IMAPS 读写超时与取消链路。
  init(
    dnsResolver: any MailDNSResolving = POSIXMailDNSResolver(),
    ipValidator: @escaping @Sendable ([String]) throws -> Bool,
    parametersFactory: @escaping @Sendable (String) -> NWParameters
  ) {
    self.dnsResolver = dnsResolver
    self.ipValidator = ipValidator
    self.parametersFactory = parametersFactory
  }

  /// 校验非明文端口与全量 DNS 公网 IP，钉扎目标 IP 并配置显式 TLS SNI 后建立 IMAPS 会话。
  public func connectTLS(
    host: String,
    port: UInt16,
    timeoutSeconds: TimeInterval
  ) async throws -> any MailIMAPWireSession {
    guard !Self.forbiddenPorts.contains(port), let nwPort = NWEndpoint.Port(rawValue: port) else {
      throw MailCleanupError.invalidConfig("Plaintext or invalid IMAP port \(port) rejected.")
    }
    let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !cleanHost.isEmpty, !cleanHost.utf8.contains(where: { $0 <= 0x20 || $0 >= 0x7F }) else {
      throw MailCleanupError.invalidConfig("Invalid IMAPS hostname.")
    }
    let pinnedIPs = try await resolveAndValidatePinnedIPs(for: cleanHost)
    let effectiveTimeout = max(timeoutSeconds, 1)
    let perAttemptTimeout = max(effectiveTimeout / Double(min(pinnedIPs.count, 4)), 3)
    var lastError: Error = MailCleanupError.imapConnectionFailed(
      "Failed to connect to IMAPS host '\(cleanHost)'."
    )

    for pinnedIP in pinnedIPs.prefix(4) {
      let parameters = parametersFactory(cleanHost)
      let connection = NWConnection(
        host: NWEndpoint.Host(pinnedIP),
        port: nwPort,
        using: parameters
      )
      let queue = DispatchQueue(label: "dev.ohmymac.mail.imaps.\(UUID().uuidString.prefix(8))")
      do {
        try await waitUntilReady(
          connection: connection,
          queue: queue,
          timeoutSeconds: perAttemptTimeout
        )
        return NetworkFrameworkIMAPSession(
          connection: connection,
          queue: queue,
          timeoutSeconds: effectiveTimeout
        )
      } catch {
        connection.cancel()
        lastError = error
      }
    }
    throw lastError
  }

  /// 构造生产环境强制 TLS 1.2+ 且绑定显式 SNI 主机名的 IMAPS 传输参数。
  private static func makeProductionTLSParameters(serverName: String) -> NWParameters {
    let tlsOptions = NWProtocolTLS.Options()
    sec_protocol_options_set_min_tls_protocol_version(
      tlsOptions.securityProtocolOptions,
      .TLSv12
    )
    sec_protocol_options_set_tls_server_name(
      tlsOptions.securityProtocolOptions,
      serverName
    )
    return NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
  }

  /// 异步解析目标域名并通过 Rust SSRF 校验全部 IP，返回按 IPv4/IPv6 回退排序的公网钉扎 IP 列表。
  private func resolveAndValidatePinnedIPs(for host: String) async throws -> [String] {
    let resolvedIPs = try await dnsResolver.resolveIPAddresses(for: host)
    guard !resolvedIPs.isEmpty else {
      throw MailCleanupError.imapConnectionFailed("DNS returned no IP addresses for '\(host)'.")
    }
    let isAllowed: Bool
    do {
      isAllowed = try ipValidator(resolvedIPs)
    } catch {
      throw MailCleanupError.invalidConfig(
        "IMAPS host '\(host)' resolved to a blocked IP address."
      )
    }
    guard isAllowed else {
      throw MailCleanupError.invalidConfig(
        "IMAPS host '\(host)' resolved to a blocked IP address."
      )
    }
    let ipv4 = resolvedIPs.filter { !$0.contains(":") }
    let ipv6 = resolvedIPs.filter { $0.contains(":") }
    return ipv4.isEmpty ? resolvedIPs : (ipv4 + ipv6)
  }

  /// 等待 `NWConnection` 完成 TLS 握手进入 `.ready` 状态，并在超时或任务取消时干净中止连接。
  private func waitUntilReady(
    connection: NWConnection,
    queue: DispatchQueue,
    timeoutSeconds: TimeInterval
  ) async throws {
    let resolution = PendingAsyncResolution<Void>()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + timeoutSeconds)
        timer.setEventHandler {
          connection.cancel()
          resolution.finish(
            with: .failure(MailCleanupError.imapConnectionFailed("TLS handshake timed out"))
          )
        }
        resolution.install(cont, timer: timer)

        connection.stateUpdateHandler = { state in
          switch state {
          case .ready:
            resolution.finish(with: .success(()))
          case .failed(let error):
            connection.cancel()
            resolution.finish(
              with: .failure(MailCleanupError.imapConnectionFailed(error.localizedDescription))
            )
          case .cancelled:
            resolution.finish(with: .failure(CancellationError()))
          default:
            break
          }
        }
        connection.start(queue: queue)
      }
    } onCancel: {
      connection.cancel()
      resolution.finish(with: .failure(CancellationError()))
    }
  }
}
