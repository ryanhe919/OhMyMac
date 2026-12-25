// 提供基于 Apple Network.framework TLS 1.2+ 的原生 IMAPS 993 底层网络传输与有界会话实现。

import Foundation
import Network
import Security

/// 抽象单条已建立 TLS 加密的 IMAPS 文本行/字面量会话通道，便于安全单元测试注入假服务器。
public protocol MailIMAPWireSession: Sendable {
  /// 发送单条以 CRLF 结尾的原始 IMAP 协议命令行。
  func sendLine(_ line: String) async throws
  /// 读取单条以 CRLF 结尾的服务器响应行（受 16 MiB 缓冲上限保护）。
  func readLine() async throws -> String
  /// 精确读取指定字节数的 IMAP 字面量块（用于读取邮件头片段，绝不拉取正文）。
  func readExact(bytes count: Int) async throws -> Data
  /// 立即关闭底层 TLS 连接并释放全部网络资源。
  func close() async
}

/// 抽象创建强制 TLS 1.2+ IMAPS 连接的底层网络工厂边界。
public protocol MailIMAPWireTransporting: Sendable {
  /// 仅允许通过 TLS 1.2+ 建立到指定公网主机与端口的 IMAPS 会话。
  func connectTLS(
    host: String,
    port: UInt16,
    timeoutSeconds: TimeInterval
  ) async throws -> any MailIMAPWireSession
}

/// 生产级 Apple `Network.framework` IMAPS TLS 1.2+ 会话实现（16 MiB 缓冲硬上限与超时控制）。
private final class NetworkFrameworkIMAPSession: MailIMAPWireSession, @unchecked Sendable {
  private static let maxBufferBytes = 16 * 1024 * 1024  // 单次 IMAPS 会话读缓冲区最大字节上限（16 MiB）
  private static let readChunkSize = 65_536  // 单次 NWConnection 分片读取大小

  private let connection: NWConnection
  private let queue: DispatchQueue
  private let lock = NSLock()
  private var buffer = Data()
  private var isClosed = false

  /// 使用已进入就绪态的 TLS `NWConnection` 初始化 IMAPS 会话。
  init(connection: NWConnection, queue: DispatchQueue) {
    self.connection = connection
    self.queue = queue
  }

  /// 释放会话时无条件取消底层 TLS 连接防止套接字泄漏。
  deinit {
    connection.cancel()
  }

  /// 发送带 CRLF 换行符的 UTF-8 IMAP 命令行。
  func sendLine(_ line: String) async throws {
    let payload = Data((line + "\r\n").utf8)
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
      connection.send(
        content: payload,
        completion: .contentProcessed { error in
          if let error {
            cont.resume(throwing: MailCleanupError.imapConnectionFailed(error.localizedDescription))
          } else {
            cont.resume(returning: ())
          }
        }
      )
    }
  }

  /// 按 `\r\n` 边界读取单行响应文本并实时强制 16 MiB 缓冲上限。
  func readLine() async throws -> String {
    while true {
      if let lineData = takeBufferedLine() {
        return String(decoding: lineData, as: UTF8.self)
      }
      try await appendNextChunk()
    }
  }

  /// 从缓冲区或底层 TLS 流中精确读取指定长度的原始字节块。
  func readExact(bytes count: Int) async throws -> Data {
    guard count >= 0, count <= Self.maxBufferBytes else {
      throw MailCleanupError.responseTooLarge(Self.maxBufferBytes)
    }
    while true {
      if let chunk = takeBufferedBytes(count) {
        return chunk
      }
      try await appendNextChunk()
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

  /// 从 `NWConnection` 读取下一块密文解密后的明文分片并校验 16 MiB 上限。
  private func appendNextChunk() async throws {
    let chunk: Data = try await withCheckedThrowingContinuation { cont in
      connection.receive(minimumIncompleteLength: 1, maximumLength: Self.readChunkSize) {
        data, _, isComplete, error in
        if let error {
          cont.resume(throwing: MailCleanupError.imapConnectionFailed(error.localizedDescription))
          return
        }
        if let data, !data.isEmpty {
          cont.resume(returning: data)
          return
        }
        if isComplete {
          cont.resume(
            throwing: MailCleanupError.imapConnectionFailed("IMAPS server closed connection"))
          return
        }
        cont.resume(returning: Data())
      }
    }
    try lock.withLock {
      if buffer.count + chunk.count > Self.maxBufferBytes {
        throw MailCleanupError.responseTooLarge(Self.maxBufferBytes)
      }
      buffer.append(chunk)
    }
  }
}

/// 生产级强制 TLS 1.2+ IMAPS 传输工厂（严禁任何明文非 TLS IMAP 连接）。
public final class NetworkFrameworkIMAPSClient: MailIMAPWireTransporting, Sendable {
  /// 初始化基于 Apple `Network.framework` 的纯 TLS IMAPS 传输客户端。
  public init() {}

  /// 建立强制启用 TLS 1.2+ 且带连接超时保护的 IMAPS 会话。
  public func connectTLS(
    host: String,
    port: UInt16,
    timeoutSeconds: TimeInterval
  ) async throws -> any MailIMAPWireSession {
    guard let nwPort = NWEndpoint.Port(rawValue: port), port != 143 else {
      throw MailCleanupError.invalidConfig("Plaintext or invalid IMAP port \(port) rejected.")
    }
    let tlsOptions = NWProtocolTLS.Options()
    sec_protocol_options_set_min_tls_protocol_version(
      tlsOptions.securityProtocolOptions,
      .TLSv12
    )
    let parameters = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
    let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters)
    let queue = DispatchQueue(label: "dev.ohmymac.mail.imaps.\(UUID().uuidString.prefix(8))")
    try await waitUntilReady(connection: connection, queue: queue, timeoutSeconds: timeoutSeconds)
    return NetworkFrameworkIMAPSession(connection: connection, queue: queue)
  }

  /// 等待 `NWConnection` 完成 TLS 握手进入 `.ready` 状态或在超时后自动取消。
  private func waitUntilReady(
    connection: NWConnection,
    queue: DispatchQueue,
    timeoutSeconds: TimeInterval
  ) async throws {
    let settled = ConnectionSettleBox()
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
      let timer = DispatchSource.makeTimerSource(queue: queue)
      timer.schedule(deadline: .now() + max(timeoutSeconds, 1))
      timer.setEventHandler {
        if settled.trySettle() {
          connection.cancel()
          cont.resume(throwing: MailCleanupError.imapConnectionFailed("TLS handshake timed out"))
        }
      }
      timer.resume()

      connection.stateUpdateHandler = { state in
        switch state {
        case .ready:
          if settled.trySettle() {
            timer.cancel()
            cont.resume(returning: ())
          }
        case .failed(let error):
          if settled.trySettle() {
            timer.cancel()
            connection.cancel()
            cont.resume(
              throwing: MailCleanupError.imapConnectionFailed(error.localizedDescription))
          }
        case .cancelled:
          if settled.trySettle() {
            timer.cancel()
            cont.resume(throwing: CancellationError())
          }
        default:
          break
        }
      }
      connection.start(queue: queue)
    }
  }
}

/// 线程安全的一次性状态位，保证 TLS 握手续体至多被恢复一次。
private final class ConnectionSettleBox: @unchecked Sendable {
  private let lock = NSLock()
  private var didSettle = false

  /// 原子尝试标记已结算并返回本次调用是否获得恢复权。
  func trySettle() -> Bool {
    lock.withLock {
      guard !didSettle else { return false }
      didSettle = true
      return true
    }
  }
}
