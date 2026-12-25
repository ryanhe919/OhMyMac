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
        appPasswordHelpHint: Self.defaultHelpHint(for: kind)
      )
    }
  }

  /// 返回单个邮箱服务商预设的默认应用专用密码或授权码引导说明。
  private static func defaultHelpHint(for kind: MailProviderPresetKind) -> String {
    switch kind {
    case .iCloud: "Generate an App-Specific Password at account.apple.com"
    case .outlook: "Enable IMAP in Outlook settings and use an App Password"
    case .qqMail: "Enable POP3/IMAP in QQ Mail Settings and copy your 16-char Authorization Code"
    case .netEase163:
      "Enable IMAP in 163 Mail Settings and generate a client Authorization Password"
    case .gmailAppPassword:
      "Enable 2-Step Verification and create a 16-char Google App Password (no CASA review needed)"
    case .gmailOAuthByo:
      "Optional: sign in with your own Google Desktop OAuth 2.0 PKCE Client ID (XOAUTH2)"
    case .customImap:
      "Enter your mail server FQDN and TLS port (default 993; plaintext IMAP 143 is blocked)"
    }
  }

  /// 默认校验邮箱服务器配置强制 TLS、拒绝明文端口 143 与非法地址。
  public func validateMailServerConfig(_ config: MailServerConfig) throws -> MailServerConfig {
    guard config.tlsRequired else {
      throw OhMyMacEngineError.invalidArgument("TLS is required for IMAPS connections")
    }
    guard config.imapPort > 0, ![25, 80, 110, 143].contains(config.imapPort) else {
      throw OhMyMacEngineError.invalidArgument("Plaintext IMAP port is forbidden")
    }
    let email = config.email.trimmingCharacters(in: .whitespacesAndNewlines)
    guard email.contains("@"), !email.contains("\r"), !email.contains("\n") else {
      throw OhMyMacEngineError.invalidArgument("Invalid email address")
    }
    let host =
      config.imapHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      ? config.preset.defaultIMAPHost
      : config.imapHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !host.isEmpty, host.contains("."), !host.hasSuffix("."), !host.contains("\r"),
      !host.contains("\n"), host != "localhost"
    else {
      throw OhMyMacEngineError.invalidArgument("Invalid IMAPS hostname")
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
      !trimmed.contains("\r"), !trimmed.contains("\n"), !trimmed.contains("\0"),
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

  /// 默认构造零正文 `BODY.PEEK[HEADER.FIELDS ...]` IMAP 指令。
  public func buildIMAPHeaderFetchCommand(tag: String, uidSet: String) throws -> String {
    guard !tag.isEmpty, !uidSet.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("Tag and UID set must not be empty")
    }
    return
      "\(tag) UID FETCH \(uidSet) (UID FLAGS RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE)])"
  }

  /// 默认构造防注入的可逆 `UID MOVE` 归档或废纸篓指令。
  public func buildIMAPMoveCommand(
    tag: String,
    uidSet: String,
    targetMailbox: String
  ) throws -> String {
    let safeMailbox = try validateIMAPMailboxName(targetMailbox)
    return "\(tag) UID MOVE \(uidSet) \"\(safeMailbox)\""
  }

  /// 默认校验退订 URL 严格为纯 ASCII 公网 `https://` 地址。
  public func validateMailUnsubscribeURL(_ rawURL: String) throws -> String {
    guard rawURL.hasPrefix("https://"),
      !rawURL.contains("#"), !rawURL.contains("\\"), !rawURL.contains("@"),
      let url = URL(string: rawURL),
      let host = url.host?.lowercased(),
      !host.isEmpty, host.contains("."), !host.hasSuffix("."),
      host != "localhost", !host.hasSuffix(".local"), !host.hasSuffix(".internal")
    else {
      throw OhMyMacEngineError.invalidArgument("Unsubscribe URL rejected by SSRF guard")
    }
    if let port = url.port, port != 443 {
      throw OhMyMacEngineError.invalidArgument("Non-443 port rejected")
    }
    return rawURL
  }

  /// 默认校验已解析 IP 列表非空且不含明显环回或私网前缀。
  public func validateMailUnsubscribeResolvedIPs(_ ips: [String]) throws -> Bool {
    guard !ips.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("Empty DNS resolution result")
    }
    for ip in ips {
      let lower = ip.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      if lower.hasPrefix("127.") || lower.hasPrefix("10.") || lower.hasPrefix("169.254.")
        || lower.hasPrefix("192.168.") || lower.hasPrefix("100.64.") || lower == "::1"
        || lower.hasPrefix("fe80:") || lower.hasPrefix("fc") || lower.hasPrefix("fd")
        || lower.hasPrefix("::ffff:")
      {
        throw OhMyMacEngineError.invalidArgument("Private/loopback IP rejected: \(lower)")
      }
    }
    return true
  }

  /// 默认脱敏邮箱凭据与 Bearer 令牌字符串。
  public func redactMailSecrets(_ input: String, extraSecrets: [String]) -> String {
    CloudTokenRedactor.redact(input, extraSecrets: extraSecrets)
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
}
