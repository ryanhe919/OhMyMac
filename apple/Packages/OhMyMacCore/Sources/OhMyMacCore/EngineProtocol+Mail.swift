// 为核心引擎协议提供邮箱预设、IMAPS 安全校验、退订防 SSRF 校验与本地分类的默认兜底实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回全部 7 组纯 TLS IMAPS 993 与可选 Gmail BYO OAuth 预设列表。
  public func listMailProviderPresets() -> [MailServerPreset] {
    MailProviderPresetKind.allCases.map { kind in
      MailServerPreset(
        preset: kind,
        displayName: kind.displayName,
        imapHost: kind.defaultIMAPHost,
        imapPort: 993,
        tlsRequired: true,
        authKind: kind.authKind,
        defaultArchiveMailbox: kind.defaultArchiveMailbox,
        defaultTrashMailbox: kind.defaultTrashMailbox,
        appPasswordHelpHint: kind.localizedAppPasswordHelpHint
      )
    }
  }

  /// 默认校验邮箱服务器配置强制 TLS、拒绝明文端口与非法主机地址。
  public func validateMailServerConfig(_ config: MailServerConfig) throws -> MailServerConfig {
    guard config.tlsRequired else {
      throw OhMyMacEngineError.invalidArgument("TLS is required for IMAPS connections")
    }
    guard config.imapPort > 0, ![25, 80, 110, 143].contains(config.imapPort) else {
      throw OhMyMacEngineError.invalidArgument("Plaintext IMAP port is forbidden")
    }
    let email = config.email.trimmingCharacters(in: .whitespacesAndNewlines)
    guard email.contains("@"),
      email.unicodeScalars.allSatisfy({ $0.value >= 0x21 && $0.value <= 0x7E }),
      !email.contains("\""), !email.contains("\\")
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid email address")
    }
    let host =
      config.imapHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      ? config.preset.defaultIMAPHost
      : config.imapHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard Self.isSafePublicHostname(host) else {
      throw OhMyMacEngineError.invalidArgument("Invalid or non-public IMAPS hostname")
    }
    let archive = try validateIMAPMailboxName(
      config.archiveMailbox.isEmpty ? config.preset.defaultArchiveMailbox : config.archiveMailbox
    )
    let trash = try validateIMAPMailboxName(
      config.trashMailbox.isEmpty ? config.preset.defaultTrashMailbox : config.trashMailbox
    )
    return MailServerConfig(
      preset: config.preset,
      email: email,
      imapHost: host,
      imapPort: config.imapPort,
      tlsRequired: true,
      archiveMailbox: archive,
      trashMailbox: trash
    )
  }

  /// 默认校验 IMAP 文件夹名称不含 CRLF、空字节或引号字符。
  public func validateIMAPMailboxName(_ rawName: String) throws -> String {
    let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.count <= 256,
      trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }),
      !trimmed.contains("\""), !trimmed.contains("\\")
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid IMAP mailbox name")
    }
    return trimmed
  }

  /// 默认校验正整数 UID 集合并输出排序去重后的序列串。
  public func validateIMAPUIDs(_ uids: [UInt32]) throws -> String {
    guard !uids.isEmpty, !uids.contains(0) else {
      throw OhMyMacEngineError.invalidArgument("IMAP UID set must be non-empty positive integers")
    }
    let sorted = Array(Set(uids)).sorted()
    return sorted.map(String.init).joined(separator: ",")
  }

  /// 默认将纯可打印 ASCII 参数安全编码为防 CRLF 注入的 IMAP 引号字符串。
  public func buildIMAPQuotedString(_ value: String) throws -> String {
    guard value.unicodeScalars.allSatisfy({ $0.isASCII && $0.value >= 0x20 && $0.value != 0x7F })
    else {
      throw OhMyMacEngineError.invalidArgument(
        "IMAP quoted string must be printable ASCII without CRLF or control characters"
      )
    }
    let escaped =
      value
      .replacingOccurrences(of: "\\", with: "\\\\")
      .replacingOccurrences(of: "\"", with: "\\\"")
    return "\"\(escaped)\""
  }

  /// 默认构造零正文 `BODY.PEEK[HEADER.FIELDS ...]` IMAP 指令。
  public func buildIMAPHeaderFetchCommand(tag: String, uidSet: String) throws -> String {
    guard !tag.isEmpty, !uidSet.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("Tag and UID set must not be empty")
    }
    return
      "\(tag) UID FETCH \(uidSet) (UID FLAGS RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE X-AUTO-RESPONSE-SUPPRESS)])"
  }

  /// 默认构造防注入的可逆 `UID MOVE` 归档或废纸篓指令。
  public func buildIMAPMoveCommand(
    tag: String,
    uidSet: String,
    targetMailbox: String
  ) throws -> String {
    let safeMailbox = try validateIMAPMailboxName(targetMailbox)
    let quoted = try buildIMAPQuotedString(safeMailbox)
    return "\(tag) UID MOVE \(uidSet) \(quoted)"
  }

  /// 默认校验退订 URL 严格为纯 ASCII 公网 `https://` 地址（拒绝 IP 字面量与内网域名）。
  public func validateMailUnsubscribeURL(_ rawURL: String) throws -> String {
    guard rawURL.hasPrefix("https://"),
      rawURL.count <= 2048,
      rawURL.unicodeScalars.allSatisfy({ $0.value >= 0x21 && $0.value <= 0x7E }),
      !rawURL.contains("#"), !rawURL.contains("\\"), !rawURL.contains("@"),
      !rawURL.contains("["), !rawURL.contains("]"),
      let url = URL(string: rawURL),
      let host = url.host?.lowercased(),
      Self.isSafePublicHostname(host)
    else {
      throw OhMyMacEngineError.invalidArgument("Unsubscribe URL rejected by SSRF guard")
    }
    if let port = url.port, port != 443 {
      throw OhMyMacEngineError.invalidArgument("Non-443 port rejected")
    }
    return rawURL
  }

  /// 默认 Fail-Closed 校验已解析 IP 列表非空且全部属于公网单播地址。
  public func validateMailUnsubscribeResolvedIPs(_ ips: [String]) throws -> Bool {
    guard !ips.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("Empty DNS resolution result")
    }
    for raw in ips {
      let ip = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      guard Self.isSafePublicIPLiteral(ip) else {
        throw OhMyMacEngineError.invalidArgument("Non-public IP rejected: \(ip)")
      }
    }
    return true
  }

  /// 默认脱敏邮箱 `LOGIN` 密码、`XOAUTH2` 凭据与 OAuth 令牌字符串。
  public func redactMailSecrets(_ input: String, extraSecrets: [String]) -> String {
    MailSecretRedactor.redact(input, extraSecrets: extraSecrets)
  }

  /// 默认解码规范零正文邮件头 JSON 数组。
  public func parseMailHeadersJSON(_ rawJSON: String) throws -> [MailHeaderEnvelope] {
    let data = Data(rawJSON.utf8)
    return (try? JSONDecoder().decode([MailHeaderEnvelope].self, from: data)) ?? []
  }

  /// 默认返回空邮箱本地分析报告。
  public func analyzeMailEnvelopes(
    accountID: String,
    accountEmail: String,
    provider: MailProviderPresetKind,
    envelopes: [MailHeaderEnvelope],
    config: MailScanConfig
  ) async throws -> MailAnalysisReport {
    MailAnalysisReport(
      accountID: accountID,
      accountEmail: accountEmail,
      provider: provider,
      totalScannedMessages: UInt64(envelopes.count)
    )
  }

  /// 判断域名是否为合法公网 FQDN（拒绝 IP 字面量、数字简写、尾部点与内网保留后缀）。
  private static func isSafePublicHostname(_ host: String) -> Bool {
    guard !host.isEmpty, host.count <= 253, host.contains("."), !host.hasPrefix("."),
      !host.hasSuffix("."), !host.contains(".."), host != "localhost",
      !host.hasSuffix(".localhost"), !host.hasSuffix(".local"), !host.hasSuffix(".internal"),
      !host.hasSuffix(".lan"), !host.hasSuffix(".home.arpa")
    else {
      return false
    }
    let labels = host.split(separator: ".")
    guard labels.count >= 2 else { return false }
    if labels.allSatisfy({ label in
      if label.hasPrefix("0x") {
        return label.dropFirst(2).allSatisfy(\.isHexDigit)
      }
      return label.allSatisfy(\.isNumber)
    }) {
      return false
    }
    return !(labels.last?.allSatisfy(\.isNumber) ?? true)
  }

  /// 判断单枚 IPv4/IPv6 字符串是否属于公网单播段（兜底拦截私网、环回、6to4、Teredo 与文档段）。
  private static func isSafePublicIPLiteral(_ ip: String) -> Bool {
    guard !ip.isEmpty else { return false }
    if ip.contains(":") {
      let blockedPrefixes = [
        "::", "fe80:", "fc", "fd", "ff", "2002:", "2001:0", "2001:1", "2001:db8:",
        "3fff:", "64:ff9b:", "100:",
      ]
      if ip == "::1" || ip.contains("::ffff:")
        || blockedPrefixes.contains(where: { ip.hasPrefix($0) })
      {
        return false
      }
      return ip.hasPrefix("2") || ip.hasPrefix("3")
    }
    let octets = ip.split(separator: ".").compactMap { UInt8($0) }
    guard octets.count == 4 else { return false }
    let (a, b) = (octets[0], octets[1])
    let isPrivate =
      a == 0 || a == 10 || a == 127 || (a == 169 && b == 254)
      || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168)
      || (a == 100 && (64...127).contains(b)) || a >= 224
    return !isPrivate
  }
}
