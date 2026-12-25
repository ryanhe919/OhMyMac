// 实现严格遵循 RFC 8058 的一键安全 HTTPS POST 退订客户端：连接前 DNS 公网 IP 校验、零重定向与 1 MiB 响应上限。

import Darwin
import Foundation

/// 抽象退订目标域名的前置 DNS 解析边界，便于安全测试注入私有/环回解析结果。
public protocol MailDNSResolving: Sendable {
  /// 解析目标公网域名对应的全部 IPv4 与 IPv6 地址字符串列表。
  func resolveIPAddresses(for host: String) throws -> [String]
}

/// 基于 POSIX `getaddrinfo` 的生产级前置 DNS 解析器。
public final class POSIXMailDNSResolver: MailDNSResolving, Sendable {
  /// 初始化 POSIX DNS 解析器。
  public init() {}

  /// 解析给定域名的全部 IPv4/IPv6 地址，用于建立 HTTPS 连接前交由 Rust SSRF 卫士校验。
  public func resolveIPAddresses(for host: String) throws -> [String] {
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
      if let ipText = formatSockAddr(entry.pointee.ai_addr, family: entry.pointee.ai_family) {
        if !ips.contains(ipText) {
          ips.append(ipText)
        }
      }
      cursor = entry.pointee.ai_next
    }
    return ips
  }

  /// 将单个 `sockaddr` 结构体格式化为标准 IPv4 或 IPv6 文本字符串。
  private func formatSockAddr(_ addr: UnsafeMutablePointer<sockaddr>?, family: Int32) -> String? {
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
  private let transport: any CloudHTTPTransporting

  /// 初始化 RFC 8058 一键安全退订客户端，支持注入 DNS 解析器与 URLProtocol 测试传输层。
  public init(
    engine: any OhMyMacEngineProtocol,
    dnsResolver: any MailDNSResolving = POSIXMailDNSResolver(),
    transport: (any CloudHTTPTransporting)? = nil,
    protocolClasses: [AnyClass]? = nil
  ) {
    self.engine = engine
    self.dnsResolver = dnsResolver
    self.transport =
      transport
      ?? RedirectBlockingCloudHTTPTransport(
        timeoutInterval: Self.requestTimeoutSeconds,
        maxResponseBytes: Self.maxResponseBytes,
        protocolClasses: protocolClasses
      )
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
    let resolvedIPs = try dnsResolver.resolveIPAddresses(for: host)
    do {
      _ = try engine.validateMailUnsubscribeResolvedIPs(resolvedIPs)
    } catch {
      throw MailCleanupError.unsubscribeSSRFBlocked(error.localizedDescription)
    }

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
      (_, response) = try await transport.send(request)
    } catch let cloudErr as RemoteCloudError {
      throw mapTransportError(cloudErr)
    } catch {
      throw MailCleanupError.imapConnectionFailed(
        engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
      )
    }

    guard (200..<300).contains(response.statusCode) else {
      throw MailCleanupError.unsubscribeHTTPFailed(response.statusCode)
    }
    return MailUnsubscribeResult(
      senderEmail: senderEmail,
      httpsURL: validatedURLString,
      httpStatusCode: response.statusCode,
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
