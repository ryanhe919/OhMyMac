// 提供全仓统一的公网主机合法性校验、特殊 IPv4/IPv6 与混淆数字主机拦截及异步 DNS 公网解析防 SSRF 守卫。

import CFNetwork
import Darwin
import Foundation

/// 描述公网主机校验或异步 DNS 公网 IP 核验被安全护栏拒绝的具体原因。
public enum PublicEndpointViolation: Error, LocalizedError, Sendable, Equatable {
  case missingHost
  case nonPublicHost(String)
  case obfuscatedNumericHost(String)
  case dnsNoAddresses(String)
  case dnsResolvedNonPublicIP(host: String, ip: String)

  public var errorDescription: String? {
    switch self {
    case .missingHost:
      return "Missing URL host"
    case .nonPublicHost(let host):
      return "Blocked non-public or loopback host: \(host)"
    case .obfuscatedNumericHost(let host):
      return "Blocked obfuscated numeric IP host: \(host)"
    case .dnsNoAddresses(let host):
      return "DNS resolved no addresses for host: \(host)"
    case .dnsResolvedNonPublicIP(let host, _):
      return "Blocked host resolving to private/loopback IP: \(host)"
    }
  }
}

/// 统一承载自更新器、Sparkle 更新器与 AI 端点共用的 SSRF、公网 IP 范围、元数据主机及 DNS 预解析守卫。
public enum PublicEndpointNetworkGuard {
  private static let blockedHostnames: Set<String> = [  // 禁止访问的环回、广播与云元数据主机名白名单反向黑名单
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
    "metadata.google.internal",
    "metadata",
  ]
  private static let blockedHostSuffixes: [String] = [  // 禁止访问的本机、局域网与内网域名后缀集合
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".localdomain",
  ]

  /// 标准化主机名文本，转换为小写并去除首尾空白、IPv6 外层方括号及末尾点号。
  public static func normalizeHost(_ rawHost: String) -> String {
    var trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") && trimmed.count >= 2 {
      trimmed = String(trimmed.dropFirst().dropLast())
    }
    while trimmed.hasSuffix(".") {
      trimmed.removeLast()
    }
    return trimmed
  }

  /// 判断标准化主机名或 IP 字面量是否排除环回、内网、云元数据、特殊过渡前缀及混淆数字主机。
  public static func isPublicHost(_ rawHost: String) -> Bool {
    let host = normalizeHost(rawHost)
    guard !host.isEmpty, !host.contains("%"), !host.contains("..") else { return false }
    if blockedHostnames.contains(host) {
      return false
    }
    for suffix in blockedHostSuffixes where host.hasSuffix(suffix) {
      return false
    }
    if isObfuscatedNumericHost(host) {
      return false
    }
    if isIPLiteral(host) {
      return isPublicIPAddress(host)
    }
    return true
  }

  /// 拦截纯数字、短格式、十六进制或前导零八进制等可能绕过标准 IPv4 字面量解析的混淆数字主机名。
  public static func isObfuscatedNumericHost(_ rawHost: String) -> Bool {
    let host = normalizeHost(rawHost)
    guard !host.contains(":") else { return false }
    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard !labels.isEmpty else { return true }
    let allNumeric = labels.allSatisfy { label in
      let str = String(label)
      guard !str.isEmpty else { return false }
      if str.hasPrefix("0x") {
        return UInt64(str.dropFirst(2), radix: 16) != nil
      }
      return UInt64(str, radix: 10) != nil
    }
    guard allNumeric else { return false }
    if labels.count != 4 {
      return true
    }
    return labels.contains { label in
      let str = String(label)
      return str.hasPrefix("0x") || (str.count > 1 && str.hasPrefix("0"))
    }
  }

  /// 判断给定主机名文本是否为标准点分十进制 IPv4 或冒号分隔 IPv6 字面量。
  public static func isIPLiteral(_ rawHost: String) -> Bool {
    let host = normalizeHost(rawHost)
    var v4 = in_addr()
    if Darwin.inet_pton(AF_INET, host, &v4) == 1 { return true }
    var v6 = in6_addr()
    if Darwin.inet_pton(AF_INET6, host, &v6) == 1 { return true }
    return false
  }

  /// 校验单个 IPv4 或 IPv6 地址字符串严格属于公网可路由单播地址空间。
  public static func isPublicIPAddress(_ rawIP: String) -> Bool {
    let ip = normalizeHost(rawIP)
    guard !ip.contains("%") else { return false }
    var v4 = in_addr()
    if Darwin.inet_pton(AF_INET, ip, &v4) == 1 {
      return isPublicIPv4(UInt32(bigEndian: v4.s_addr))
    }
    var v6 = in6_addr()
    if Darwin.inet_pton(AF_INET6, ip, &v6) == 1 {
      return isPublicIPv6(v6)
    }
    return false
  }

  /// 校验单个 IPv4 地址字符串是否属于透明代理常用的 RFC 2544 Fake-IP 网段（198.18.0.0/15）。
  public static func isTransparentProxyFakeIPAddress(_ rawIP: String) -> Bool {
    let ip = normalizeHost(rawIP)
    guard !ip.contains("%") else { return false }
    var v4 = in_addr()
    guard Darwin.inet_pton(AF_INET, ip, &v4) == 1 else { return false }
    return isBenchmarkFakeIPv4(UInt32(bigEndian: v4.s_addr))
  }

  /// 判断经由合法公网域名解析得到的单个 IP 地址是否属于公网单播空间或 RFC 2544 透明代理 Fake-IP 网段。
  public static func isPermittedResolvedIPAddress(_ rawIP: String) -> Bool {
    isPublicIPAddress(rawIP) || isTransparentProxyFakeIPAddress(rawIP)
  }

  /// 查询 macOS 系统网络代理配置，判断目标 URL 是否将通过 HTTP/HTTPS/SOCKS/PAC 系统代理转发。
  public static func hasConfiguredSystemProxy(for url: URL) -> Bool {
    guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() else {
      return false
    }
    let proxies =
      CFNetworkCopyProxiesForURL(url as CFURL, settings).takeRetainedValue() as NSArray
    guard let first = proxies.firstObject as? [String: Any],
      let proxyType = first[kCFProxyTypeKey as String] as? String
    else {
      return false
    }
    return proxyType != (kCFProxyTypeNone as String)
  }

  /// 通过静态主机核验与异步 DNS 预解析确认远端主机全部解析地址合法（兼容系统代理与 RFC 2544 透明代理 Fake-IP）。
  public static func verifyResolvedIPsArePublic(
    for url: URL,
    resolver: any MailDNSResolving = POSIXMailDNSResolver(timeoutSeconds: 6),
    usesSystemProxy: (@Sendable (URL) -> Bool)? = nil
  ) async throws {
    guard let rawHost = url.host, !rawHost.isEmpty else {
      throw PublicEndpointViolation.missingHost
    }
    let host = normalizeHost(rawHost)
    guard isPublicHost(host) else {
      if isObfuscatedNumericHost(host) {
        throw PublicEndpointViolation.obfuscatedNumericHost(host)
      }
      throw PublicEndpointViolation.nonPublicHost(host)
    }
    if isIPLiteral(host) {
      return
    }
    if usesSystemProxy?(url) == true {
      return
    }
    let ips = try await resolver.resolveIPAddresses(for: host)
    guard !ips.isEmpty else {
      throw PublicEndpointViolation.dnsNoAddresses(host)
    }
    for ip in ips {
      guard isPermittedResolvedIPAddress(ip) else {
        throw PublicEndpointViolation.dnsResolvedNonPublicIP(host: host, ip: ip)
      }
    }
  }

  /// 判断主机字节序 32 位 IPv4 地址是否落入 RFC 2544 基准测试暨透明代理 Fake-IP 网段（198.18.0.0/15）。
  private static func isBenchmarkFakeIPv4(_ addr: UInt32) -> Bool {
    let a = (addr >> 24) & 0xFF
    let b = (addr >> 16) & 0xFF
    return a == 198 && (b == 18 || b == 19)
  }

  /// 判断主机字节序 32 位 IPv4 地址是否排除私有、环回、链路本地、CGNAT、文档与保留网段。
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
    if isBenchmarkFakeIPv4(addr) { return false }
    if a == 198 && b == 51 && c == 100 { return false }
    if a == 203 && b == 0 && c == 113 { return false }
    return true
  }

  /// 判断 128 位 IPv6 地址是否属于公网全局单播空间并排除 IPv4 映射私网、6to4、Teredo 与文档前缀。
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
