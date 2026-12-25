// 提供邮箱智能清理工作台预览、单元测试与视觉回归测试使用的确定性多账号模拟服务实现。

import Foundation

/// 面向界面预览、单元测试与视觉快照回归的多账号确定性邮箱清理模拟服务。
public final class MockMailCleanupService: MailCleanupServicing, @unchecked Sendable {
  public static let fixedEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单元测试统一固定时间戳

  private let engine: any OhMyMacEngineProtocol
  private let lock = NSLock()
  private var profiles: [MailAccountProfile]
  private var reportsByAccount: [String: MailAnalysisReport]
  private var lastScannedByAccount: [String: Int64]
  private var unsubscribedByAccount: [String: Set<String>] = [:]
  public var simulatedActionError: String?

  /// 初始化邮箱清理模拟服务，可选是否预置 iCloud + Gmail + QQ 三账号丰富样本数据。
  public init(
    engine: any OhMyMacEngineProtocol,
    initiallyPopulated: Bool = true
  ) {
    self.engine = engine
    if initiallyPopulated {
      let seeded = Self.makeSampleAccountsAndReports()
      self.profiles = seeded.profiles
      self.reportsByAccount = seeded.reports
      self.lastScannedByAccount = Dictionary(
        uniqueKeysWithValues: seeded.profiles.map { ($0.id, Self.fixedEpochSecs) }
      )
    } else {
      self.profiles = []
      self.reportsByAccount = [:]
      self.lastScannedByAccount = [:]
    }
  }

  /// 返回全部 7 组纯 TLS IMAPS 993 预设列表。
  public func presets() -> [MailServerPreset] {
    engine.listMailProviderPresets()
  }

  /// 返回当前全部模拟已连接邮箱账号快照列表（自动扣除已退订发件人数量）。
  public func accountSnapshots() async -> [MailAccountSnapshot] {
    lock.withLock {
      profiles.map { profile in
        let report = reportsByAccount[profile.id]
        let unsubSet = unsubscribedByAccount[profile.id] ?? []
        let remainingUnsub: UInt64 =
          report?.senderGroups.reduce(into: UInt64(0)) { acc, group in
            if group.supportsOneClickUnsubscribe
              && !unsubSet.contains(group.senderEmail.lowercased())
            {
              acc = MailMath.saturatingAdd(acc, 1)
            }
          } ?? 0
        return MailAccountSnapshot(
          profile: profile,
          hasStoredCredential: true,
          lastScannedEpochSecs: lastScannedByAccount[profile.id],
          scannedMessageCount: report?.totalScannedMessages ?? 0,
          reclaimableBytes: report?.totalReclaimableBytes ?? 0,
          unsubscribableSenderCount: remainingUnsub
        )
      }
    }
  }

  /// 校验服务器配置与凭据格式并新增一条模拟邮箱账号（凭据绝不保存在非敏感档案中）。
  public func addAccount(
    config: MailServerConfig,
    appPassword: String?,
    oauthClientID: String?
  ) async throws -> MailAccountSnapshot {
    let validated: MailServerConfig
    do {
      validated = try engine.validateMailServerConfig(config)
    } catch {
      throw MailCleanupError.invalidConfig(error.localizedDescription)
    }
    if validated.preset.usesGmailOAuthBYO {
      let clientID = (oauthClientID ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      guard !clientID.isEmpty else {
        throw MailCleanupError.invalidConfig("Please enter a public Google OAuth Client ID.")
      }
      _ = try engine.validateRemoteCloudClientID(provider: .googleDrive, clientID: clientID)
    } else {
      let rawSecret = appPassword ?? ""
      guard !rawSecret.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F })
      else {
        throw MailCleanupError.invalidConfig(
          "IMAP App Password contains forbidden CRLF or control characters."
        )
      }
      let secret = rawSecret.trimmingCharacters(in: .whitespaces)
      guard !secret.isEmpty else {
        throw MailCleanupError.missingCredential("Please enter an App-Specific Password.")
      }
      _ = try engine.buildIMAPQuotedString(secret)
    }
    let cleanEmail = validated.email.lowercased().replacingOccurrences(of: "@", with: "_at_")
    let accountID: String =
      if validated.preset == .customImap {
        "mail_\(validated.preset.rawValue)_\(validated.imapHost.replacingOccurrences(of: ".", with: "_"))_\(cleanEmail)"
      } else {
        "mail_\(validated.preset.rawValue)_\(cleanEmail)"
      }
    let profile = MailAccountProfile(
      id: accountID,
      email: validated.email,
      provider: validated.preset,
      imapHost: validated.imapHost,
      imapPort: validated.imapPort,
      authKind: validated.preset.authKind,
      archiveMailbox: validated.archiveMailbox,
      trashMailbox: validated.trashMailbox,
      addedAtEpochSecs: Self.fixedEpochSecs
    )
    let report = Self.makeReportForNewAccount(profile)
    lock.withLock {
      if let idx = profiles.firstIndex(where: { $0.id == accountID }) {
        profiles[idx] = profile
      } else {
        profiles.append(profile)
      }
      reportsByAccount[accountID] = report
      lastScannedByAccount[accountID] = Self.fixedEpochSecs
    }
    return MailAccountSnapshot(
      profile: profile,
      hasStoredCredential: true,
      lastScannedEpochSecs: Self.fixedEpochSecs,
      scannedMessageCount: report.totalScannedMessages,
      reclaimableBytes: report.totalReclaimableBytes,
      unsubscribableSenderCount: report.unsubscribableSenderCount
    )
  }

  /// 断开并彻底清除模拟账号档案与内存报告缓存。
  public func disconnectAndWipeAccount(accountID: String) async throws {
    lock.withLock {
      profiles.removeAll { $0.id == accountID }
      reportsByAccount.removeValue(forKey: accountID)
      lastScannedByAccount.removeValue(forKey: accountID)
      unsubscribedByAccount.removeValue(forKey: accountID)
    }
  }

  /// 返回指定模拟账号的确定性分析报告。
  public func scanAccount(
    accountID: String,
    config: MailScanConfig
  ) async throws -> MailAnalysisReport {
    try lock.withLock {
      if let err = simulatedActionError {
        throw MailCleanupError.imapConnectionFailed(err)
      }
      guard let profile = profiles.first(where: { $0.id == accountID }) else {
        throw MailCleanupError.accountNotFound(accountID)
      }
      let report = reportsByAccount[accountID] ?? Self.makeReportForNewAccount(profile)
      reportsByAccount[accountID] = report
      lastScannedByAccount[accountID] = Self.fixedEpochSecs
      return report
    }
  }

  /// 对选定模拟邮件执行可逆归档或移入废纸篓动作（禁止同目录自移动）并即时更新缓存报告。
  public func executeCleanupAction(
    accountID: String,
    messages: [MailClassifiedMessage],
    action: MailCleanupActionKind
  ) async throws -> MailActionBatchReport {
    try lock.withLock {
      if let err = simulatedActionError {
        throw MailCleanupError.imapProtocolError(err)
      }
      guard let profile = profiles.first(where: { $0.id == accountID }) else {
        throw MailCleanupError.accountNotFound(accountID)
      }
      let destination = action == .archive ? profile.archiveMailbox : profile.trashMailbox
      var outcomes: [MailActionItemOutcome] = []
      var removedIDs: Set<String> = []
      var succeeded: UInt32 = 0
      var failed: UInt32 = 0
      var totalBytes: UInt64 = 0
      for msg in messages {
        if msg.mailbox.caseInsensitiveCompare(destination) == .orderedSame {
          failed = MailMath.saturatingAdd(failed, 1)
          outcomes.append(
            MailActionItemOutcome(
              messageID: msg.id,
              uid: msg.uid,
              mailbox: msg.mailbox,
              succeeded: false,
              sizeBytes: 0,
              error: "Messages are already in '\(destination)'."
            )
          )
        } else {
          succeeded = MailMath.saturatingAdd(succeeded, 1)
          totalBytes = MailMath.saturatingAdd(totalBytes, msg.sizeBytes)
          removedIDs.insert(msg.id)
          outcomes.append(
            MailActionItemOutcome(
              messageID: msg.id,
              uid: msg.uid,
              mailbox: msg.mailbox,
              succeeded: true,
              sizeBytes: msg.sizeBytes
            )
          )
        }
      }
      if !removedIDs.isEmpty, let current = reportsByAccount[accountID] {
        reportsByAccount[accountID] = current.applyingRemovedMessageIDs(removedIDs)
      }
      return MailActionBatchReport(
        accountID: accountID,
        action: action,
        succeededCount: succeeded,
        failedCount: failed,
        totalReclaimedBytes: totalBytes,
        outcomes: outcomes
      )
    }
  }

  /// 执行模拟 RFC 8058 一键安全退订并校验 URL 安全性。
  public func unsubscribeOneClick(
    accountID: String,
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult {
    guard target.supportsRFC8058OneClick else {
      throw MailCleanupError.unsubscribeNotOneClick
    }
    let validated = try engine.validateMailUnsubscribeURL(target.httpsURL)
    return lock.withLock {
      var set = unsubscribedByAccount[accountID] ?? []
      set.insert(senderEmail.lowercased())
      unsubscribedByAccount[accountID] = set
      return MailUnsubscribeResult(
        senderEmail: senderEmail,
        httpsURL: validated,
        httpStatusCode: 200,
        succeeded: true
      )
    }
  }

  /// 读取模拟账号的内存分析报告缓存。
  public func cachedReport(for accountID: String) -> MailAnalysisReport? {
    lock.withLock { reportsByAccount[accountID] }
  }

  /// 读取模拟账号已完成一键退订的发件人集合。
  public func unsubscribedSenders(for accountID: String) -> Set<String> {
    lock.withLock { unsubscribedByAccount[accountID] ?? [] }
  }
}
