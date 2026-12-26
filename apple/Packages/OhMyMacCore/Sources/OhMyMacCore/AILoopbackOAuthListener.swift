// 提供严格绑定 127.0.0.1 默认端口 1455 的 OpenAI Codex OAuth 一次性本地回环回调监听器。

import AppKit
import Darwin
import Foundation

/// 抽象已绑定本地回环端口的单次 Codex OAuth 回调监听会话。
public protocol AILoopbackOAuthSession: Sendable {
  /// 返回当前会话对应的回调地址（形如 `http://localhost:1455/auth/callback`）。
  var redirectURI: String { get }
  /// 异步等待浏览器重定向回本地回环端口并返回解析后的回调 URL。
  func waitForCallbackURL() async throws -> URL
  /// 立即关闭底层监听套接字并释放绑定端口。
  func close()
}

/// 抽象创建本地回环 OAuth 监听会话的工厂边界，便于单元测试注入可控回调会话。
public protocol AILoopbackOAuthListening: Sendable {
  /// 在 `127.0.0.1` 上绑定指定端口与回调路径并启动监听会话。
  func startSession(
    port: UInt16,
    callbackPath: String,
    timeoutSeconds: TimeInterval
  ) throws -> any AILoopbackOAuthSession
}

/// 抽象通过系统默认浏览器打开外部 OAuth 授权地址的能力。
public protocol AIExternalURLOpening: Sendable {
  /// 在主线程通过系统默认浏览器打开指定授权 URL。
  @MainActor
  func open(_ url: URL) -> Bool
}

/// 基于 AppKit `NSWorkspace` 的默认浏览器外部授权链接打开器。
public final class AIWorkspaceExternalURLOpener: AIExternalURLOpening, Sendable {
  /// 初始化系统默认浏览器链接打开器。
  public init() {}

  /// 通过默认浏览器打开 OpenAI Codex OAuth 登录授权页。
  @MainActor
  public func open(_ url: URL) -> Bool {
    NSWorkspace.shared.open(url)
  }
}

/// 基于 Darwin POSIX 套接字且严格绑定 `127.0.0.1` 的一次性 OAuth 回环监听器实现。
public final class AILoopbackOAuthListener: AILoopbackOAuthListening, Sendable {
  public static let defaultPort: UInt16 = 1455  // Codex OAuth 默认本地回环回调端口
  public static let defaultCallbackPath = "/auth/callback"  // Codex OAuth 默认回调路径
  public static let defaultTimeoutSeconds: TimeInterval = 180  // 等待浏览器回调的默认超时秒数

  /// 初始化 POSIX 本地回环 OAuth 回调监听器。
  public init() {}

  /// 绑定 `127.0.0.1` 指定端口并启动单次 OAuth 回调监听会话。
  public func startSession(
    port: UInt16 = defaultPort,
    callbackPath: String = defaultCallbackPath,
    timeoutSeconds: TimeInterval = defaultTimeoutSeconds
  ) throws -> any AILoopbackOAuthSession {
    try POSIXAILoopbackOAuthSession(
      port: port,
      callbackPath: callbackPath,
      timeoutSeconds: timeoutSeconds
    )
  }
}

/// 持有单个 `127.0.0.1` 监听套接字、限制 8 KiB 请求头并在回调后立即释放的会话实现。
private final class POSIXAILoopbackOAuthSession: AILoopbackOAuthSession, @unchecked Sendable {
  private static let maxRequestBytes = 8_192  // 本地回环单次 HTTP 回调请求允许的最大字节数（8 KiB）
  private static let pollStepMillis: Int32 = 250  // 套接字 poll 轮询单步等待毫秒数
  private static let successHTMLBody =  // 授权回跳完成后向浏览器展示的静态安全确认页
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>OhMyMac</title></head>"
    + "<body style=\"font-family:-apple-system,sans-serif;padding:32px;text-align:center\">"
    + "<h3>Sign-in complete</h3><p>You can close this browser tab and return to OhMyMac.</p>"
    + "</body></html>"

  public let redirectURI: String

  private let port: UInt16
  private let callbackPath: String
  private let timeoutSeconds: TimeInterval
  private let lock = NSLock()
  private var listenFD: Int32
  private var closed = false

  /// 绑定 `127.0.0.1` 指定端口并开始监听，遇到端口占用时抛出 `oauthPortInUse`。
  init(port: UInt16, callbackPath: String, timeoutSeconds: TimeInterval) throws {
    let normalizedPath = callbackPath.hasPrefix("/") ? callbackPath : "/\(callbackPath)"
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
      throw AIReviewError.oauthFailed("Unable to create local loopback socket")
    }
    var optionOn: Int32 = 1
    _ = Darwin.setsockopt(
      fd,
      SOL_SOCKET,
      SO_NOSIGPIPE,
      &optionOn,
      socklen_t(MemoryLayout<Int32>.size)
    )
    _ = Darwin.setsockopt(
      fd,
      SOL_SOCKET,
      SO_REUSEADDR,
      &optionOn,
      socklen_t(MemoryLayout<Int32>.size)
    )
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

    let bindResult = withUnsafePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
        Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    if bindResult != 0 {
      let bindErrno = errno
      Darwin.close(fd)
      if bindErrno == EADDRINUSE {
        throw AIReviewError.oauthPortInUse(port)
      }
      throw AIReviewError.oauthFailed("Failed to bind 127.0.0.1:\(port)")
    }
    guard Darwin.listen(fd, 4) == 0 else {
      Darwin.close(fd)
      throw AIReviewError.oauthFailed("Failed to listen on 127.0.0.1:\(port)")
    }

    var boundAddr = sockaddr_in()
    var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
        Darwin.getsockname(fd, sockPtr, &addrLen)
      }
    }
    let resolvedPort = UInt16(bigEndian: boundAddr.sin_port)
    guard nameResult == 0, resolvedPort > 0 else {
      Darwin.close(fd)
      throw AIReviewError.oauthFailed("Failed to resolve bound loopback port")
    }
    self.listenFD = fd
    self.port = resolvedPort
    self.callbackPath = normalizedPath
    self.timeoutSeconds = max(timeoutSeconds, 1)
    self.redirectURI = "http://localhost:\(resolvedPort)\(normalizedPath)"
  }

  /// 实例销毁前确保底层监听套接字被彻底关闭。
  deinit {
    close()
  }

  /// 在后台队列阻塞等待首个合法 `GET <callbackPath>` 请求并支持 Swift Task 取消。
  func waitForCallbackURL() async throws -> URL {
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
          guard let self else {
            continuation.resume(throwing: AIReviewError.oauthCancelled)
            return
          }
          do {
            let url = try self.blockingAcceptLoop()
            continuation.resume(returning: url)
          } catch {
            continuation.resume(throwing: error)
          }
        }
      }
    } onCancel: { [weak self] in
      self?.close()
    }
  }

  /// 线程安全关闭监听套接字并立即释放本地回环端口。
  func close() {
    let fdToClose: Int32? = lock.withLock {
      guard !closed else { return nil }
      closed = true
      let fd = listenFD
      listenFD = -1
      return fd >= 0 ? fd : nil
    }
    if let fdToClose {
      _ = Darwin.shutdown(fdToClose, SHUT_RDWR)
      Darwin.close(fdToClose)
    }
  }

  /// 在超时窗口内通过 poll 轮询等待首个命中回调路径的合法请求并在结束后立即关停套接字。
  private func blockingAcceptLoop() throws -> URL {
    defer { close() }
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while Date() < deadline {
      let currentFD = currentListenFD()
      guard currentFD >= 0 else {
        throw AIReviewError.oauthCancelled
      }
      var pfd = pollfd(fd: currentFD, events: Int16(POLLIN), revents: 0)
      let pollRet = Darwin.poll(&pfd, 1, Self.pollStepMillis)
      if pollRet == 0 {
        continue
      }
      if pollRet < 0 {
        if errno == EINTR { continue }
        throw AIReviewError.oauthCancelled
      }
      if (pfd.revents & Int16(POLLNVAL | POLLERR | POLLHUP)) != 0 {
        throw AIReviewError.oauthCancelled
      }
      var clientAddr = sockaddr_in()
      var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
      let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
          Darwin.accept(currentFD, sockPtr, &clientLen)
        }
      }
      if clientFD < 0 {
        if errno == EINTR { continue }
        throw AIReviewError.oauthCancelled
      }
      if let callbackURL = handleClientSocket(clientFD) {
        return callbackURL
      }
    }
    throw AIReviewError.oauthFailed("Timed out waiting for browser OAuth callback")
  }

  /// 读取单个客户端请求（严格限制 8 KiB）、校验请求方法与路径并写回静态安全响应。
  private func handleClientSocket(_ clientFD: Int32) -> URL? {
    defer {
      _ = Darwin.shutdown(clientFD, SHUT_RDWR)
      Darwin.close(clientFD)
    }
    var noSigPipe: Int32 = 1
    _ = Darwin.setsockopt(
      clientFD,
      SOL_SOCKET,
      SO_NOSIGPIPE,
      &noSigPipe,
      socklen_t(MemoryLayout<Int32>.size)
    )
    var timeout = timeval(tv_sec: 5, tv_usec: 0)
    _ = Darwin.setsockopt(
      clientFD,
      SOL_SOCKET,
      SO_RCVTIMEO,
      &timeout,
      socklen_t(MemoryLayout<timeval>.size)
    )

    let (requestBytes, exceededLimit) = readBoundedRequest(from: clientFD)
    if exceededLimit {
      writeStaticResponse(
        to: clientFD,
        statusLine: "413 Payload Too Large",
        body: "Payload Too Large"
      )
      return nil
    }
    guard let requestText = String(data: requestBytes, encoding: .utf8),
      let firstLine = requestText.components(separatedBy: "\r\n").first
    else {
      writeStaticResponse(to: clientFD, statusLine: "400 Bad Request", body: "Bad Request")
      return nil
    }
    let parts = firstLine.split(separator: " ", omittingEmptySubsequences: false)
    guard parts.count == 3,
      parts[0] == "GET",
      parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0"
    else {
      writeStaticResponse(
        to: clientFD,
        statusLine: "405 Method Not Allowed",
        body: "Method Not Allowed"
      )
      return nil
    }
    let target = String(parts[1])
    guard target == callbackPath || target.hasPrefix("\(callbackPath)?") else {
      writeStaticResponse(to: clientFD, statusLine: "404 Not Found", body: "Not Found")
      return nil
    }
    guard let callbackURL = URL(string: "http://localhost:\(port)\(target)") else {
      writeStaticResponse(to: clientFD, statusLine: "400 Bad Request", body: "Invalid Callback")
      return nil
    }
    writeStaticResponse(to: clientFD, statusLine: "200 OK", body: Self.successHTMLBody)
    return callbackURL
  }

  /// 从客户端套接字最多读取 8 KiB 请求头字节并检测是否超出请求大小上限。
  private func readBoundedRequest(from clientFD: Int32) -> (Data, Bool) {
    var collected = Data()
    var chunk = [UInt8](repeating: 0, count: 1024)
    let headerTerminator = Data("\r\n\r\n".utf8)
    let hardCap = Self.maxRequestBytes + 1
    while collected.count < hardCap {
      let remaining = min(chunk.count, hardCap - collected.count)
      let count = Darwin.recv(clientFD, &chunk, remaining, 0)
      if count <= 0 {
        break
      }
      collected.append(contentsOf: chunk[0..<count])
      if collected.count > Self.maxRequestBytes {
        return (Data(), true)
      }
      if collected.range(of: headerTerminator) != nil {
        return (collected, false)
      }
    }
    return (collected, false)
  }

  /// 向浏览器回写附带 `Content-Security-Policy: default-src 'none'` 的静态短连接响应。
  private func writeStaticResponse(to clientFD: Int32, statusLine: String, body: String) {
    let bodyData = Data(body.utf8)
    let headers =
      "HTTP/1.1 \(statusLine)\r\n"
      + "Content-Type: text/html; charset=utf-8\r\n"
      + "Content-Security-Policy: default-src 'none'\r\n"
      + "Cache-Control: no-store\r\n"
      + "X-Content-Type-Options: nosniff\r\n"
      + "Connection: close\r\n"
      + "Content-Length: \(bodyData.count)\r\n\r\n"
    let payload = Data(headers.utf8) + bodyData
    payload.withUnsafeBytes { rawBuf in
      guard let base = rawBuf.baseAddress else { return }
      var written = 0
      while written < payload.count {
        let sent = Darwin.send(clientFD, base.advanced(by: written), payload.count - written, 0)
        if sent <= 0 { break }
        written += sent
      }
    }
  }

  /// 线程安全读取当前监听套接字描述符（已关闭时返回 -1）。
  private func currentListenFD() -> Int32 {
    lock.withLock { closed ? -1 : listenFD }
  }
}
