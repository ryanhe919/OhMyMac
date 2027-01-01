// 实现严格遵循 RFC 8058 的一键安全 HTTPS POST 退订客户端：异步离池 DNS 公网 IP 校验、零重定向与 1 MiB 上限。

import Darwin
import Foundation

/// 抽象退订目标与自定义 IMAPS 主机的异步前置 DNS 解析边界，便于安全测试注入私有/环回解析结果。
public protocol MailDNSResolving: Sendable {
  /// 在独立线程异步解析目标域名对应的全部 IPv4 与 IPv6 地址字符串列表。
  func resolveIPAddresses(for host: String) async throws -> [String]
}

/// 线程安全的一次性异步续体结算盒，确保超时、取消与后台回调三方竞争下续体恰被恢复一次且不泄漏。
final class PendingAsyncResolution<Value: Sendable>: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Value, any Error>?
  private var timer: DispatchSourceTimer?
  private var earlyResult: Result<Value, any Error>?
  private var settled = false

  /// 描述安装续体时是立即恢复已提前到达的结果还是启动超时计时器。
  private enum InstallAction {
    case resumeNow(Result<Value, any Error>)
    case startTimer
  }

  /// 绑定续体与定时器；若在绑定前已被提前取消或完成则立即恢复续体并销毁定时器。
  func install(
    _ continuation: CheckedContinuation<Value, any Error>,
    timer: DispatchSourceTimer? = nil
  ) {
    let action: InstallAction = lock.withLock {
      if let early = earlyResult {
        settled = true
        return .resumeNow(early)
      }
      self.continuation = continuation
      self.timer = timer
      return .startTimer
    }
    switch action {
    case .resumeNow(let result):
      timer?.cancel()
      timer?.resume()
      continuation.resume(with: result)
    case .startTimer:
      timer?.resume()
    }
  }

  /// 原子提交结果：若续体已安装则立即取消定时器并恢复续体，否则暂存供安装时立即结算。
  func finish(with result: Result<Value, any Error>) {
    let payload: (CheckedContinuation<Value, any Error>, DispatchSourceTimer?)? = lock.withLock {
      guard !settled else { return nil }
      if let cont = continuation {
        settled = true
        continuation = nil
        let activeTimer = timer
        timer = nil
        return (cont, activeTimer)
      }
      if earlyResult == nil {
        earlyResult = result
      }
      return nil
    }
    if let (cont, activeTimer) = payload {
      activeTimer?.cancel()
      cont.resume(with: result)
    }
  }
}

/// 基于 POSIX `getaddrinfo` 且完全脱离 Swift 协作线程池并支持超时的生产级异步 DNS 解析器。
public final class POSIXMailDNSResolver: MailDNSResolving, Sendable {
  public static let defaultTimeoutSeconds: TimeInterval = 10  // 单次前置 DNS 解析超时秒数
  private static let dnsQueue = DispatchQueue(  // 专用阻塞式 DNS 解析并发队列（隔离 Swift 协作池）
    label: "dev.ohmymac.mail.dns.resolver",
    qos: .userInitiated,
    attributes: .concurrent
  )

  private let timeoutSeconds: TimeInterval

  /// 初始化脱离 Swift 协作线程池的异步 POSIX DNS 解析器。
  public init(timeoutSeconds: TimeInterval = defaultTimeoutSeconds) {
    self.timeoutSeconds = max(timeoutSeconds, 1)
  }

  /// 在专用后台队列异步解析给定域名的全部 IPv4/IPv6 地址，带超时与任务取消防护。
  public func resolveIPAddresses(for host: String) async throws -> [String] {
    let resolution = PendingAsyncResolution<[String]>()
    let timeout = timeoutSeconds
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let timer = DispatchSource.makeTimerSource(queue: Self.dnsQueue)
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler {
          resolution.finish(
            with: .failure(MailCleanupError.unsubscribeSSRFBlocked("DNS resolution timed out"))
          )
        }
        resolution.install(cont, timer: timer)

        Self.dnsQueue.async {
          let result = Result { try Self.resolveSynchronously(host: host) }
          resolution.finish(with: result)
        }
      }
    } onCancel: {
      resolution.finish(with: .failure(CancellationError()))
    }
  }

  /// 在专用非协作线程中执行 POSIX `getaddrinfo` 并格式化全部去重 IPv4/IPv6 字符串。
  private static func resolveSynchronously(host: String) throws -> [String] {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_STREAM
    var resultPtr: UnsafeMutablePointer<addrinfo>?
    let status = getaddrinfo(host, "443", &hints, &resultPtr)
    guard status == 0, let first = resultPtr else {
      throw MailCleanupError.unsubscribeSSRFBlocked("DNS resolution failed for host '\(host)'")
    }
    defer { freeaddrinfo(first) }
    var ips: [String] = []
    var cursor: UnsafeMutablePointer<addrinfo>? = first
    while let entry = cursor {
      if let ipText = formatSockAddr(entry.pointee.ai_addr, family: entry.pointee.ai_family),
        !ips.contains(ipText)
      {
        ips.append(ipText)
      }
      cursor = entry.pointee.ai_next
    }
    return ips
  }

  /// 将单个 `sockaddr` 结构体格式化为标准 IPv4 或 IPv6 文本字符串。
  private static func formatSockAddr(
    _ addr: UnsafeMutablePointer<sockaddr>?,
    family: Int32
  ) -> String? {
    guard let addr else { return nil }
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    if family == AF_INET {
      var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
      guard inet_ntop(AF_INET, &sin, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
        return nil
      }
      return String(decoding: buffer.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }
    if family == AF_INET6 {
      var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
        $0.pointee.sin6_addr
      }
      guard inet_ntop(AF_INET6, &sin6, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
        return nil
      }
      return String(decoding: buffer.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }
    return nil
  }
}

/// 抽象执行 RFC 8058 一键安全 HTTPS POST 退订的客户端边界。
public protocol MailUnsubscribeExecuting: Sendable {
  /// 严格校验目标支持 RFC 8058 且通过 HTTPS/DNS SSRF 防护后发送一键退订 POST 请求。
  func executeOneClickUnsubscribe(
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult
}

/// 生产级 RFC 8058 一键安全退订客户端（零缓存、零 Cookie、零 3xx 重定向、1 MiB 上限与 15 秒超时）。
public final class MailUnsubscribeClient: MailUnsubscribeExecuting, Sendable {
  public static let maxResponseBytes = 1_048_576  // 退订响应体最大允许字节上限（1 MiB）
  public static let requestTimeoutSeconds: TimeInterval = 15  // 单次退订 HTTPS POST 请求超时秒数
  public static let oneClickPostBody = "List-Unsubscribe=One-Click"  // RFC 8058 标准表单正文

  private let engine: any OhMyMacEngineProtocol
  private let dnsResolver: any MailDNSResolving
  private let customTransport: (any CloudHTTPTransporting)?
  private let pinnedPostSender: @Sendable (PinnedIPHTTPSPostTransport.Request) async throws -> Int

  /// 初始化 RFC 8058 一键安全退订客户端；默认启用 IP 钉扎 TLS 传输，支持测试注入 URLProtocol 传输层。
  public init(
    engine: any OhMyMacEngineProtocol,
    dnsResolver: any MailDNSResolving = POSIXMailDNSResolver(),
    transport: (any CloudHTTPTransporting)? = nil,
    protocolClasses: [AnyClass]? = nil
  ) {
    self.engine = engine
    self.dnsResolver = dnsResolver
    self.pinnedPostSender = { req in
      try await PinnedIPHTTPSPostTransport.sendOneClickPost(req)
    }
    if let transport {
      self.customTransport = transport
    } else if let protocolClasses, !protocolClasses.isEmpty {
      self.customTransport = RedirectBlockingCloudHTTPTransport(
        timeoutInterval: Self.requestTimeoutSeconds,
        maxResponseBytes: Self.maxResponseBytes,
        protocolClasses: protocolClasses
      )
    } else {
      self.customTransport = nil
    }
  }

  /// 内部测试构造器，支持注入可控 IP 钉扎发送闭包以验证默认钉扎路径与错误脱敏映射。
  init(
    engine: any OhMyMacEngineProtocol,
    dnsResolver: any MailDNSResolving = POSIXMailDNSResolver(),
    pinnedPostSender: @escaping @Sendable (PinnedIPHTTPSPostTransport.Request) async throws -> Int
  ) {
    self.engine = engine
    self.dnsResolver = dnsResolver
    self.customTransport = nil
    self.pinnedPostSender = pinnedPostSender
  }

  /// 校验 RFC 8058 声明、HTTPS URL 与全部解析 IP 后发送无重定向的一键退订 HTTPS POST 请求。
  public func executeOneClickUnsubscribe(
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult {
    guard target.supportsRFC8058OneClick else {
      throw MailCleanupError.unsubscribeNotOneClick
    }
    let validatedURLString: String
    do {
      validatedURLString = try engine.validateMailUnsubscribeURL(target.httpsURL)
    } catch {
      throw MailCleanupError.unsubscribeSSRFBlocked(error.localizedDescription)
    }
    guard let url = URL(string: validatedURLString), let host = url.host, !host.isEmpty else {
      throw MailCleanupError.unsubscribeSSRFBlocked("Invalid unsubscribe URL host")
    }
    let resolvedIPs = try await dnsResolver.resolveIPAddresses(for: host)
    do {
      _ = try engine.validateMailUnsubscribeResolvedIPs(resolvedIPs)
    } catch {
      throw MailCleanupError.unsubscribeSSRFBlocked(error.localizedDescription)
    }

    let statusCode: Int
    if let customTransport {
      var request = URLRequest(url: url)
      request.httpMethod = "POST"
      request.setValue(
        "application/x-www-form-urlencoded",
        forHTTPHeaderField: "Content-Type"
      )
      request.setValue("OhMyMac-RFC8058-Unsubscribe/1.0", forHTTPHeaderField: "User-Agent")
      request.httpBody = Data(Self.oneClickPostBody.utf8)

      let response: HTTPURLResponse
      do {
        (_, response) = try await customTransport.send(request)
      } catch let cloudErr as RemoteCloudError {
        throw mapTransportError(cloudErr)
      } catch {
        throw MailCleanupError.imapConnectionFailed(
          engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
        )
      }
      statusCode = response.statusCode
    } else {
      do {
        statusCode = try await pinnedPostSender(
          PinnedIPHTTPSPostTransport.Request(
            url: url,
            host: host,
            resolvedIPs: resolvedIPs,
            body: Data(Self.oneClickPostBody.utf8),
            userAgent: "OhMyMac-RFC8058-Unsubscribe/1.0",
            timeoutSeconds: Self.requestTimeoutSeconds,
            maxResponseBytes: Self.maxResponseBytes
          )
        )
      } catch let mailErr as MailCleanupError {
        throw mailErr
      } catch {
        throw MailCleanupError.imapConnectionFailed(
          engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
        )
      }
    }

    guard (200..<300).contains(statusCode) else {
      throw MailCleanupError.unsubscribeHTTPFailed(statusCode)
    }
    return MailUnsubscribeResult(
      senderEmail: senderEmail,
      httpsURL: validatedURLString,
      httpStatusCode: statusCode,
      succeeded: true
    )
  }

  /// 将底层重定向阻断与响应体超限错误精确映射为邮箱退订错误类型。
  private func mapTransportError(_ error: RemoteCloudError) -> MailCleanupError {
    switch error {
    case .redirectBlocked(let detail):
      return .redirectBlocked(detail)
    case .responseTooLarge(let limit):
      return .responseTooLarge(limit)
    default:
      return .imapConnectionFailed(error.localizedDescription)
    }
  }
}
