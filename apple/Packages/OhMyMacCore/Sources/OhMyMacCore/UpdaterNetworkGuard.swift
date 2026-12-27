// 为自更新客户端、Sparkle 更新器与更新目录拉取提供统一的 SSRF、HTTPS 重定向防降级与流式字节上限守卫。

import Darwin
import Foundation

/// 提供更新链路专用的主机合法性校验、私有/环回 IP 拦截与受限响应读取能力。
public enum UpdaterNetworkGuard {
  public static let defaultMetadataMaxBytes = 4 * 1024 * 1024  // 元数据响应上限（4 MiB）
  public static let defaultCatalogMaxBytes = 32 * 1024 * 1024  // Cask 目录响应上限（32 MiB）
  public static let defaultSelfUpdateDMGMaxBytes: Int64 = 512 * 1024 * 1024  // 自更新 DMG 上限（512 MiB）
  public static let githubAllowedDomainSuffixes = [  // 官方 GitHub Release 与附件分发白名单域名后缀
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
  ]

  /// 校验目标 URL 满足协议安全、无内嵌凭据、非内网/环回地址以及可选域名白名单约束。
  static func validateURL(
    _ url: URL,
    allowHTTP: Bool = false,
    allowedDomainSuffixes: [String] = []
  ) throws {
    let scheme = url.scheme?.lowercased() ?? ""
    guard scheme == "https" || (allowHTTP && scheme == "http") else {
      throw AppUpdateError.networkFailure("Blocked insecure URL scheme: \(scheme)")
    }
    guard url.user == nil, url.password == nil else {
      throw AppUpdateError.networkFailure("Blocked URL containing embedded credentials")
    }
    guard let rawHost = url.host, !rawHost.isEmpty else {
      throw AppUpdateError.networkFailure("Missing URL host")
    }
    let host = normalizeHost(rawHost)
    guard isPublicHost(host) else {
      throw AppUpdateError.networkFailure("Blocked non-public or loopback host: \(host)")
    }
    if !allowedDomainSuffixes.isEmpty {
      let allowed = allowedDomainSuffixes.contains { suffix in
        host == suffix || host.hasSuffix(".\(suffix)")
      }
      guard allowed else {
        throw AppUpdateError.networkFailure("Blocked redirect to untrusted host: \(host)")
      }
    }
  }

  /// 通过异步 DNS 预解析确认远端主机对应的全部 IP 均为公网单播地址（防内网域名 SSRF）。
  static func verifyResolvedIPsArePublic(
    for url: URL,
    resolver: any MailDNSResolving = POSIXMailDNSResolver(timeoutSeconds: 6)
  ) async throws {
    guard let rawHost = url.host, !rawHost.isEmpty else {
      throw AppUpdateError.networkFailure("Missing URL host")
    }
    let host = normalizeHost(rawHost)
    guard isPublicHost(host) else {
      throw AppUpdateError.networkFailure("Blocked non-public host: \(host)")
    }
    if isIPLiteral(host) {
      return
    }
    let ips = try await resolver.resolveIPAddresses(for: host)
    guard !ips.isEmpty else {
      throw AppUpdateError.networkFailure("DNS resolved no addresses for host: \(host)")
    }
    for ip in ips {
      guard isPublicIPAddress(ip) else {
        throw AppUpdateError.networkFailure(
          "Blocked host resolving to private/loopback IP: \(host)")
      }
    }
  }

  /// 判断标准化主机名或 IP 字面量是否排除环回、链路本地、内网地址及过渡前缀。
  static func isPublicHost(_ rawHost: String) -> Bool {
    let host = normalizeHost(rawHost)
    guard !host.isEmpty, !host.contains("%"), !host.contains("..") else { return false }
    let blockedHostnames: Set<String> = [
      "localhost",
      "localhost.localdomain",
      "ip6-localhost",
      "ip6-loopback",
      "broadcasthost",
      "metadata.google.internal",
      "metadata",
    ]
    if blockedHostnames.contains(host) {
      return false
    }
    for suffix in [".localhost", ".local", ".internal", ".home.arpa", ".localdomain"] {
      if host.hasSuffix(suffix) {
        return false
      }
    }
    if isIPLiteral(host) {
      return isPublicIPAddress(host)
    }
    return true
  }

  /// 通过流式分块读取 HTTP 响应体并在超过指定字节上限时立即中止连接。
  static func fetchBoundedData(
    session: URLSession,
    request: URLRequest,
    maxBytes: Int
  ) async throws -> (Data, HTTPURLResponse) {
    let (asyncBytes, response) = try await session.bytes(for: request)
    guard let http = response as? HTTPURLResponse else {
      throw AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse"))
    }
    if http.expectedContentLength > Int64(maxBytes) {
      throw AppUpdateError.networkFailure(
        "Response exceeds maximum allowed size (\(maxBytes) bytes)")
    }
    var data = Data()
    if http.expectedContentLength > 0 {
      data.reserveCapacity(min(Int(http.expectedContentLength), maxBytes))
    }
    for try await byte in asyncBytes {
      try Task.checkCancellation()
      if data.count >= maxBytes {
        throw AppUpdateError.networkFailure(
          "Response exceeded maximum allowed size (\(maxBytes) bytes)"
        )
      }
      data.append(byte)
    }
    return (data, http)
  }

  /// 标准化主机名文本并去除首尾方括号及末尾点号。
  private static func normalizeHost(_ rawHost: String) -> String {
    var trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
      trimmed = String(trimmed.dropFirst().dropLast())
    }
    while trimmed.hasSuffix(".") {
      trimmed.removeLast()
    }
    return trimmed
  }

  /// 判断给定主机名文本是否为 IPv4 或 IPv6 字面量。
  private static func isIPLiteral(_ host: String) -> Bool {
    var v4 = in_addr()
    if inet_pton(AF_INET, host, &v4) == 1 { return true }
    var v6 = in6_addr()
    if inet_pton(AF_INET6, host, &v6) == 1 { return true }
    return false
  }

  /// 校验单个 IPv4 或 IPv6 地址字符串属于可路由公网单播空间。
  static func isPublicIPAddress(_ rawIP: String) -> Bool {
    let ip = normalizeHost(rawIP)
    guard !ip.contains("%") else { return false }
    var v4 = in_addr()
    if inet_pton(AF_INET, ip, &v4) == 1 {
      return isPublicIPv4(UInt32(bigEndian: v4.s_addr))
    }
    var v6 = in6_addr()
    if inet_pton(AF_INET6, ip, &v6) == 1 {
      return isPublicIPv6(v6)
    }
    return false
  }

  /// 判断网络字节序转换后的 32 位 IPv4 数值是否属于公网单播段。
  private static func isPublicIPv4(_ addr: UInt32) -> Bool {
    let a = (addr >> 24) & 0xFF
    let b = (addr >> 16) & 0xFF
    let c = (addr >> 8) & 0xFF
    if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
    if a == 100 && (b & 0xC0) == 64 { return false }
    if a == 169 && b == 254 { return false }
    if a == 172 && (b & 0xF0) == 16 { return false }
    if a == 192 && b == 168 { return false }
    if a == 192 && b == 0 && (c == 0 || c == 2) { return false }
    if a == 198 && (b == 18 || b == 19) { return false }
    if a == 198 && b == 51 && c == 100 { return false }
    if a == 203 && b == 0 && c == 113 { return false }
    return true
  }

  /// 判断 128 位 IPv6 地址是否属于公网全局单播空间并排除过渡与文档前缀。
  private static func isPublicIPv6(_ addr: in6_addr) -> Bool {
    let bytes = withUnsafeBytes(of: addr) { Array($0) }
    guard bytes.count == 16 else { return false }
    if bytes.prefix(12) == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF][...] {
      let v4 =
        (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16) | (UInt32(bytes[14]) << 8)
        | UInt32(bytes[15])
      return isPublicIPv4(v4)
    }
    let first16 = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
    let second16 = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
    guard (bytes[0] & 0xE0) == 0x20 else { return false }
    if first16 == 0x2002 { return false }
    if first16 == 0x2001 && (second16 == 0x0000 || second16 == 0x0DB8) { return false }
    return true
  }
}

/// 拦截更新请求中的 HTTPS→HTTP 降级与内网/越界重定向的会话代理。
final class UpdaterRedirectSecurityDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  private let allowHTTP: Bool
  private let allowedDomainSuffixes: [String]

  /// 使用协议降级开关与可选域名后缀白名单初始化重定向安全代理。
  init(allowHTTP: Bool = false, allowedDomainSuffixes: [String] = []) {
    self.allowHTTP = allowHTTP
    self.allowedDomainSuffixes = allowedDomainSuffixes
    super.init()
  }

  /// 在每次 HTTP 重定向前校验目标协议不得由 HTTPS 降级且目标主机合法可信。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    guard let nextURL = request.url else {
      completionHandler(nil)
      return
    }
    let prevScheme = response.url?.scheme?.lowercased() ?? ""
    let nextScheme = nextURL.scheme?.lowercased() ?? ""
    if prevScheme == "https" && nextScheme != "https" {
      completionHandler(nil)
      return
    }
    do {
      try UpdaterNetworkGuard.validateURL(
        nextURL,
        allowHTTP: allowHTTP && prevScheme != "https",
        allowedDomainSuffixes: allowedDomainSuffixes
      )
      completionHandler(request)
    } catch {
      completionHandler(nil)
    }
  }
}
