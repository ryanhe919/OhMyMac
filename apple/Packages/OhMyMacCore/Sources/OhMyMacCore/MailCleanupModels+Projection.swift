// 提供邮箱账号非敏感档案、实时状态快照、批量可逆处置回执、自脱敏错误枚举、饱和算术及报告投影扩展。

import Foundation

/// 提供邮箱统计场景专用的饱和无溢出整数加法与通用脱敏辅助工具。
public enum MailMath {
  /// 执行防回绕的 `UInt64` 饱和加法。
  public static func saturatingAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
    let (sum, overflow) = lhs.addingReportingOverflow(rhs)
    return overflow ? UInt64.max : sum
  }

  /// 执行防回绕的 `UInt32` 饱和加法。
  public static func saturatingAdd(_ lhs: UInt32, _ rhs: UInt32) -> UInt32 {
    let (sum, overflow) = lhs.addingReportingOverflow(rhs)
    return overflow ? UInt32.max : sum
  }
}

/// 在 Swift 端同步抹除 IMAP `LOGIN` 密码、`AUTHENTICATE XOAUTH2/PLAIN` 载荷与 OAuth 敏感令牌。
public enum MailSecretRedactor {
  private static let loginRegex = try? NSRegularExpression(  // 预编译 IMAP LOGIN 密码脱敏正则
    pattern: #"(?i)(\bLOGIN\s+(?:"(?:\\.|[^"\\])*"|\S+)\s+)(?:"(?:\\.|[^"\\])*"|\S+)"#
  )
  private static let authRegex = try? NSRegularExpression(  // IMAP AUTHENTICATE 脱敏正则
    pattern: #"(?i)(\bAUTHENTICATE\s+(?:XOAUTH2|PLAIN)\s+)\S+"#
  )

  /// 对邮箱日志、协议诊断与错误对象执行全量敏感凭据脱敏。
  public static func redact(_ input: String, extraSecrets: [String] = []) -> String {
    var result = CloudTokenRedactor.redact(input, extraSecrets: extraSecrets)
    if let loginRegex {
      let range = NSRange(result.startIndex..<result.endIndex, in: result)
      result = loginRegex.stringByReplacingMatches(
        in: result,
        range: range,
        withTemplate: "$1[REDACTED]"
      )
    }
    if let authRegex {
      let range = NSRange(result.startIndex..<result.endIndex, in: result)
      result = authRegex.stringByReplacingMatches(
        in: result,
        range: range,
        withTemplate: "$1[REDACTED]"
      )
    }
    return result
  }
}

extension MailAnalysisReport {
  /// 在归档或移入废纸篓成功后将已移除消息投影至当前内存报告并按 Rust 一致规则重算全部统计。
  public func applyingRemovedMessageIDs(_ removedIDs: Set<String>) -> MailAnalysisReport {
    guard !removedIDs.isEmpty else { return self }
    var nextGroups: [MailSenderGroup] = []
    var remainingMessages: [MailClassifiedMessage] = []
    for group in senderGroups {
      let kept = group.messages.filter { !removedIDs.contains($0.id) }
      guard !kept.isEmpty else { continue }
      remainingMessages.append(contentsOf: kept)
      let totalBytes = kept.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.sizeBytes) }
      let attachBytes = kept.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.attachmentBytes) }
      let oldest = kept.map(\.ageDays).max() ?? 0
      let bestTarget =
        kept.compactMap(\.unsubscribe).first(where: \.supportsRFC8058OneClick)
        ?? kept.compactMap(\.unsubscribe).first
      nextGroups.append(
        MailSenderGroup(
          senderEmail: group.senderEmail,
          senderName: group.senderName,
          primaryCategory: Self.pickPrimaryCategory(for: kept, fallback: group.primaryCategory),
          messageCount: UInt64(kept.count),
          totalBytes: totalBytes,
          attachmentBytes: attachBytes,
          oldestAgeDays: oldest,
          supportsOneClickUnsubscribe: bestTarget?.supportsRFC8058OneClick ?? false,
          unsubscribeTarget: bestTarget,
          messages: kept
        )
      )
    }
    nextGroups.sort { lhs, rhs in
      if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
      if lhs.messageCount != rhs.messageCount { return lhs.messageCount > rhs.messageCount }
      return lhs.senderEmail < rhs.senderEmail
    }
    let summaries = MailCategory.allCases.map { cat in
      let matching = remainingMessages.filter { $0.category == cat }
      return MailCategorySummary(
        category: cat,
        messageCount: UInt64(matching.count),
        totalBytes: matching.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.sizeBytes) }
      )
    }
    return MailAnalysisReport(
      accountID: accountID,
      accountEmail: accountEmail,
      provider: provider,
      totalScannedMessages: totalScannedMessages,
      totalReclaimableBytes: remainingMessages.reduce(UInt64(0)) {
        MailMath.saturatingAdd($0, $1.sizeBytes)
      },
      totalAttachmentBytes: remainingMessages.reduce(UInt64(0)) {
        MailMath.saturatingAdd($0, $1.attachmentBytes)
      },
      unsubscribableSenderCount: UInt64(nextGroups.filter(\.supportsOneClickUnsubscribe).count),
      categorySummaries: summaries,
      senderGroups: nextGroups,
      truncated: truncated,
      warnings: warnings,
      durationMs: durationMs
    )
  }

  /// 与 Rust `pick_primary_category` 保持一致：按各类别累计字节数（再按件数）选出主导分类。
  private static func pickPrimaryCategory(
    for messages: [MailClassifiedMessage],
    fallback: MailCategory
  ) -> MailCategory {
    var totals: [MailCategory: (bytes: UInt64, count: UInt64)] = [:]
    for msg in messages {
      let prev = totals[msg.category] ?? (0, 0)
      totals[msg.category] = (
        MailMath.saturatingAdd(prev.bytes, msg.sizeBytes),
        MailMath.saturatingAdd(prev.count, 1)
      )
    }
    var bestCategory = fallback
    var bestScore: (bytes: UInt64, count: UInt64) = (0, 0)
    var hasBest = false
    for cat in MailCategory.allCases {
      guard let score = totals[cat] else { continue }
      if !hasBest || score.bytes > bestScore.bytes
        || (score.bytes == bestScore.bytes && score.count > bestScore.count)
      {
        bestCategory = cat
        bestScore = score
        hasBest = true
      }
    }
    return bestCategory
  }
}

/// 描述持久化保存的非敏感邮箱账号档案元数据（严禁包含任何密码或令牌）。
public struct MailAccountProfile: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let email: String
  public let provider: MailProviderPresetKind
  public let imapHost: String
  public let imapPort: UInt16
  public let authKind: MailAuthKind
  public let archiveMailbox: String
  public let trashMailbox: String
  public let addedAtEpochSecs: Int64

  /// 初始化单条非敏感邮箱账号配置档案。
  public init(
    id: String,
    email: String,
    provider: MailProviderPresetKind,
    imapHost: String,
    imapPort: UInt16 = 993,
    authKind: MailAuthKind,
    archiveMailbox: String,
    trashMailbox: String,
    addedAtEpochSecs: Int64 = 0
  ) {
    self.id = id
    self.email = email
    self.provider = provider
    self.imapHost = imapHost
    self.imapPort = imapPort
    self.authKind = authKind
    self.archiveMailbox = archiveMailbox
    self.trashMailbox = trashMailbox
    self.addedAtEpochSecs = addedAtEpochSecs
  }
}

/// 描述界面层展示的单个已连接邮箱账号实时状态与汇总指标快照。
public struct MailAccountSnapshot: Identifiable, Sendable, Equatable, Hashable {
  public let profile: MailAccountProfile
  public let hasStoredCredential: Bool
  public let lastScannedEpochSecs: Int64?
  public let scannedMessageCount: UInt64
  public let reclaimableBytes: UInt64
  public let unsubscribableSenderCount: UInt64

  public var id: String { profile.id }

  /// 初始化单个邮箱账号实时状态快照。
  public init(
    profile: MailAccountProfile,
    hasStoredCredential: Bool,
    lastScannedEpochSecs: Int64? = nil,
    scannedMessageCount: UInt64 = 0,
    reclaimableBytes: UInt64 = 0,
    unsubscribableSenderCount: UInt64 = 0
  ) {
    self.profile = profile
    self.hasStoredCredential = hasStoredCredential
    self.lastScannedEpochSecs = lastScannedEpochSecs
    self.scannedMessageCount = scannedMessageCount
    self.reclaimableBytes = reclaimableBytes
    self.unsubscribableSenderCount = unsubscribableSenderCount
  }
}

/// 描述单封邮件执行可逆归档或移入废纸篓后的单项执行结果。
public struct MailActionItemOutcome: Sendable, Equatable, Hashable {
  public let messageID: String
  public let uid: UInt32
  public let mailbox: String
  public let succeeded: Bool
  public let sizeBytes: UInt64
  public let error: String?

  /// 初始化单封邮件处置结果。
  public init(
    messageID: String,
    uid: UInt32,
    mailbox: String,
    succeeded: Bool,
    sizeBytes: UInt64,
    error: String? = nil
  ) {
    self.messageID = messageID
    self.uid = uid
    self.mailbox = mailbox
    self.succeeded = succeeded
    self.sizeBytes = sizeBytes
    self.error = error
  }
}

/// 描述批量可逆归档或移入邮箱废纸篓动作的汇总回执。
public struct MailActionBatchReport: Sendable, Equatable, Hashable {
  public let accountID: String
  public let action: MailCleanupActionKind
  public let succeededCount: UInt32
  public let failedCount: UInt32
  public let totalReclaimedBytes: UInt64
  public let outcomes: [MailActionItemOutcome]

  /// 初始化批量邮件处置回执。
  public init(
    accountID: String,
    action: MailCleanupActionKind,
    succeededCount: UInt32,
    failedCount: UInt32,
    totalReclaimedBytes: UInt64,
    outcomes: [MailActionItemOutcome]
  ) {
    self.accountID = accountID
    self.action = action
    self.succeededCount = succeededCount
    self.failedCount = failedCount
    self.totalReclaimedBytes = totalReclaimedBytes
    self.outcomes = outcomes
  }
}

/// 描述一次 RFC 8058 一键安全退订请求的结果回执。
public struct MailUnsubscribeResult: Sendable, Equatable, Hashable {
  public let senderEmail: String
  public let httpsURL: String
  public let httpStatusCode: Int
  public let succeeded: Bool

  /// 初始化 RFC 8058 一键退订回执。
  public init(senderEmail: String, httpsURL: String, httpStatusCode: Int, succeeded: Bool) {
    self.senderEmail = senderEmail
    self.httpsURL = httpsURL
    self.httpStatusCode = httpStatusCode
    self.succeeded = succeeded
  }
}

/// 统一表达邮箱连接、Keychain 存储、IMAPS 通信与 RFC 8058 退订过程中的自脱敏错误类型。
public enum MailCleanupError:
  LocalizedError, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible
{
  case invalidConfig(String)
  case missingCredential(String)
  case keychainFailure(OSStatus)
  case accountNotFound(String)
  case imapConnectionFailed(String)
  case imapAuthFailed(String)
  case imapProtocolError(String)
  case unsubscribeNotOneClick
  case unsubscribeSSRFBlocked(String)
  case redirectBlocked(String)
  case responseTooLarge(Int)
  case unsubscribeHTTPFailed(Int)

  public var description: String { errorDescription ?? "MailCleanupError" }
  public var debugDescription: String { "MailCleanupError(\(description))" }

  public var errorDescription: String? {
    switch self {
    case .invalidConfig(let msg): MailSecretRedactor.redact(msg)
    case .missingCredential(let msg): MailSecretRedactor.redact(msg)
    case .keychainFailure(let status): "macOS Keychain operation failed (OSStatus \(status))."
    case .accountNotFound(let id):
      "Mail account '\(MailSecretRedactor.redact(id))' is not connected."
    case .imapConnectionFailed(let msg):
      "IMAPS TLS connection failed: \(MailSecretRedactor.redact(msg))"
    case .imapAuthFailed(let msg): "IMAPS authentication failed: \(MailSecretRedactor.redact(msg))"
    case .imapProtocolError(let msg): "IMAPS protocol error: \(MailSecretRedactor.redact(msg))"
    case .unsubscribeNotOneClick:
      "Sender does not advertise RFC 8058 List-Unsubscribe=One-Click HTTPS POST support."
    case .unsubscribeSSRFBlocked(let msg):
      "Unsubscribe target blocked by SSRF guard: \(MailSecretRedactor.redact(msg))"
    case .redirectBlocked(let detail):
      "HTTP redirect blocked for security: \(MailSecretRedactor.redact(detail))"
    case .responseTooLarge(let limit): "Server response exceeded \(limit) byte safety cap."
    case .unsubscribeHTTPFailed(let code): "Unsubscribe endpoint returned HTTP \(code)."
    }
  }
}
