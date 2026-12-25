// 提供符合 RFC 8252 的 Google Drive 桌面端本地回环（127.0.0.1:0）一次性 OAuth 回调监听器。

import AppKit
import Darwin
import Foundation

/// 抽象已绑定本机回环随机端口的单次 OAuth 回调监听会话。
public protocol CloudOAuthLoopbackSession: Sendable {
  /// 返回当前会话绑定的完整本地回环回调 URI（形如 `http://127.0.0.1:<port>/oauth/callback`）。
  var redirectURI: String { get }
  /// 异步等待浏览器完成授权并重定向至本地回环端口，返回解析后的完整回调 URL。
  func waitForCallbackURL() async throws -> URL
  /// 立即关闭底层监听套接字并释放本地回环端口。
  func close()
}

/// 抽象启动本地回环 OAuth 回调监听器的工厂边界，便于单测注入可控回环会话。
public protocol CloudOAuthLoopbackListening: Sendable {
  /// 绑定本机 `127.0.0.1:0` 随机端口并返回活跃回调会话。
  func startSession(timeoutSeconds: TimeInterval) throws -> any CloudOAuthLoopbackSession
}

/// 抽象在系统默认浏览器中打开外部 OAuth 授权地址的能力。
public protocol CloudOAuthExternalURLOpening: Sendable {
  /// 在主线程打开指定授权 URL 并返回系统是否接受启动请求。
  @MainActor
  func open(_ url: URL) -> Bool
}

/// 基于 AppKit `NSWorkspace` 的默认系统浏览器外部链接打开器。
public final class WorkspaceExternalURLOpener: CloudOAuthExternalURLOpening, Sendable {
  /// 初始化系统浏览器外部链接打开器。
  public init() {}

  /// 通过默认浏览器打开 Google Drive 等桌面端 OAuth 授权页面。
  @MainActor
  public func open(_ url: URL) -> Bool {
    NSWorkspace.shared.open(url)
  }
}

/// 基于 Darwin POSIX 套接字且严格绑定 `127.0.0.1:0` 的一次性 OAuth 回环监听器实现。
public final class POSIXLoopbackOAuthListener: CloudOAuthLoopbackListening, Sendable {
  /// 初始化 Darwin POSIX 本地回环 OAuth 监听器。
  public init() {}

  /// 绑定 `127.0.0.1:0` 临时端口并启动单次 OAuth 回调监听会话。
  public func startSession(timeoutSeconds: TimeInterval) throws -> any CloudOAuthLoopbackSession {
    try POSIXLoopbackOAuthSession(timeoutSeconds: timeoutSeconds)
  }
}

/// 持有单个 `127.0.0.1` 临时监听套接字、限制 8 KiB 请求体并在收到回调后即刻关闭的会话实现。
private final class POSIXLoopbackOAuthSession: CloudOAuthLoopbackSession, @unchecked Sendable {
  private static let maxRequestBytes = 8_192  // 本地回环单次 HTTP 回调请求允许的最大字节数（8 KiB）
  private static let callbackPath = "/oauth/callback"  // 本地回环 OAuth 回调固定路径
  private static let pollStepMillis: Int32 = 250  // 套接字 poll 轮询单步超时毫秒数
  private static let successHTMLBody =  // 授权回跳完成后向浏览器返回的静态安全提示页
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>OhMyMac</title></head>"
    + "<body style=\"font-family:-apple-system,sans-serif;padding:32px;text-align:center\">"
    + "<h3>Authorization received</h3><p>You can close this browser tab and return to OhMyMac.</p>"
    + "</body></html>"

  public let redirectURI: String

  private let port: UInt16
  private let timeoutSeconds: TimeInterval
  private let lock = NSLock()
  private var listenFD: Int32
  private var closed = false

  /// 绑定 `127.0.0.1:0` 临时端口并进入监听态，失败时立即关闭套接字并抛出脱敏错误。
  init(timeoutSeconds: TimeInterval) throws {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
      throw RemoteCloudError.loopbackListenerFailed("Unable to create loopback socket")
    }
    var noSigPipe: Int32 = 1
    _ = Darwin.setsockopt(
      fd,
      SOL_SOCKET,
      SO_NOSIGPIPE,
      &noSigPipe,
      socklen_t(MemoryLayout<Int32>.size)
    )
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

    let bindResult = withUnsafePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
        Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    guard bindResult == 0 else {
      Darwin.close(fd)
      throw RemoteCloudError.loopbackListenerFailed("Failed to bind 127.0.0.1 loopback port")
    }
    guard Darwin.listen(fd, 4) == 0 else {
      Darwin.close(fd)
      throw RemoteCloudError.loopbackListenerFailed("Failed to listen on 127.0.0.1 loopback port")
    }

    var boundAddr = sockaddr_in()
    var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
        Darwin.getsockname(fd, sockPtr, &addrLen)
      }
    }
    let boundPort = UInt16(bigEndian: boundAddr.sin_port)
    guard nameResult == 0, boundPort >= 1024 else {
      Darwin.close(fd)
      throw RemoteCloudError.loopbackListenerFailed("Failed to resolve ephemeral loopback port")
    }
    self.listenFD = fd
    self.port = boundPort
    self.timeoutSeconds = max(timeoutSeconds, 1)
    self.redirectURI = "http://127.0.0.1:\(boundPort)\(Self.callbackPath)"
  }

  /// 释放实例前确保底层监听套接字已彻底关闭。
  deinit {
    close()
  }

  /// 在后台队列阻塞等待单次合法 `GET /oauth/callback` 回跳请求并支持 Swift Task 取消中断。
  func waitForCallbackURL() async throws -> URL {
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
          guard let self else {
            continuation.resume(throwing: RemoteCloudError.authorizationCancelled)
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

  /// 线程安全地关闭本地监听套接字以立即释放端口并唤醒阻塞等待。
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

  /// 在超时窗口内轮询并接收首个命中 `/oauth/callback` 的合法 GET 请求，结束后立即关闭监听端口。
  private func blockingAcceptLoop() throws -> URL {
    defer { close() }
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while Date() < deadline {
      let currentFD = currentListenFD()
      guard currentFD >= 0 else {
        throw RemoteCloudError.authorizationCancelled
      }
      var pfd = pollfd(fd: currentFD, events: Int16(POLLIN), revents: 0)
      let pollRet = Darwin.poll(&pfd, 1, Self.pollStepMillis)
      if pollRet == 0 {
        continue
      }
      if pollRet < 0 {
        if errno == EINTR { continue }
        throw RemoteCloudError.authorizationCancelled
      }
      if (pfd.revents & Int16(POLLNVAL | POLLERR | POLLHUP)) != 0 {
        throw RemoteCloudError.authorizationCancelled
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
        throw RemoteCloudError.authorizationCancelled
      }
      if let callbackURL = try handleClientSocket(clientFD) {
        return callbackURL
      }
    }
    throw RemoteCloudError.loopbackListenerFailed("Timed out waiting for browser OAuth callback")
  }

  /// 读取单个回环客户端 HTTP 请求（严格限制 8 KiB）、校验请求行并写回静态安全响应。
  private func handleClientSocket(_ clientFD: Int32) throws -> URL? {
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

    let requestBytes = readBoundedRequest(from: clientFD)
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
    guard target == Self.callbackPath || target.hasPrefix("\(Self.callbackPath)?") else {
      writeStaticResponse(to: clientFD, statusLine: "404 Not Found", body: "Not Found")
      return nil
    }
    guard let callbackURL = URL(string: "http://127.0.0.1:\(port)\(target)") else {
      writeStaticResponse(to: clientFD, statusLine: "400 Bad Request", body: "Invalid Callback")
      return nil
    }
    writeStaticResponse(to: clientFD, statusLine: "200 OK", body: Self.successHTMLBody)
    return callbackURL
  }

  /// 从客户端套接字最多读取 8 KiB HTTP 头部字节并在遇到头部结束标记时立即停止。
  private func readBoundedRequest(from clientFD: Int32) -> Data {
    var collected = Data()
    var chunk = [UInt8](repeating: 0, count: 1024)
    let headerTerminator = Data("\r\n\r\n".utf8)
    while collected.count < Self.maxRequestBytes {
      let remaining = min(chunk.count, Self.maxRequestBytes - collected.count)
      let count = Darwin.recv(clientFD, &chunk, remaining, 0)
      if count <= 0 {
        break
      }
      collected.append(contentsOf: chunk[0..<count])
      if collected.range(of: headerTerminator) != nil {
        break
      }
    }
    return collected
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

  /// 线程安全地读取当前监听套接字描述符（已关闭时返回 -1）。
  private func currentListenFD() -> Int32 {
    lock.withLock { closed ? -1 : listenFD }
  }
}
