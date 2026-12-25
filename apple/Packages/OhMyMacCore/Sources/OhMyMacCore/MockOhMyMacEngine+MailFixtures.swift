// 提供邮箱智能清理工作台预览、单元测试与视觉回归测试使用的确定性多账号模拟服务与样本数据。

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

  /// 返回当前全部模拟已连接邮箱账号快照列表。
  public func accountSnapshots() async -> [MailAccountSnapshot] {
    lock.withLock {
      profiles.map { profile in
        let report = reportsByAccount[profile.id]
        return MailAccountSnapshot(
          profile: profile,
          hasStoredCredential: true,
          lastScannedEpochSecs: lastScannedByAccount[profile.id],
          scannedMessageCount: report?.totalScannedMessages ?? 0,
          reclaimableBytes: report?.totalReclaimableBytes ?? 0,
          unsubscribableSenderCount: report?.unsubscribableSenderCount ?? 0
        )
      }
    }
  }

  /// 校验服务器配置并新增一条模拟邮箱账号（凭据绝不保存在非敏感档案中）。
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
      let secret = (appPassword ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      guard !secret.isEmpty else {
        throw MailCleanupError.missingCredential("Please enter an App-Specific Password.")
      }
    }
    let accountID =
      "mail_\(validated.preset.rawValue)_\(validated.email.lowercased().replacingOccurrences(of: "@", with: "_at_"))"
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

  /// 对选定模拟邮件执行可逆归档或移入废纸篓动作并即时更新缓存报告。
  public func executeCleanupAction(
    accountID: String,
    messages: [MailClassifiedMessage],
    action: MailCleanupActionKind
  ) async throws -> MailActionBatchReport {
    try lock.withLock {
      if let err = simulatedActionError {
        throw MailCleanupError.imapProtocolError(err)
      }
      guard profiles.contains(where: { $0.id == accountID }) else {
        throw MailCleanupError.accountNotFound(accountID)
      }
      let removedIDs = Set(messages.map(\.id))
      if let current = reportsByAccount[accountID] {
        reportsByAccount[accountID] = current.applyingRemovedMessageIDs(removedIDs)
      }
      let outcomes = messages.map { msg in
        MailActionItemOutcome(
          messageID: msg.id,
          uid: msg.uid,
          mailbox: msg.mailbox,
          succeeded: true,
          sizeBytes: msg.sizeBytes
        )
      }
      let totalBytes = messages.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      return MailActionBatchReport(
        accountID: accountID,
        action: action,
        succeededCount: UInt32(clamping: messages.count),
        failedCount: 0,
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

  /// 构造覆盖 iCloud Mail、Gmail App Password 与 QQ Mail 三账号及全部五大分类的丰富确定性夹具。
  public static func makeSampleAccountsAndReports() -> (
    profiles: [MailAccountProfile],
    reports: [String: MailAnalysisReport]
  ) {
    let iCloudProfile = MailAccountProfile(
      id: "mail_icloud_alex",
      email: "alex.chen@icloud.com",
      provider: .iCloud,
      imapHost: "imap.mail.me.com",
      imapPort: 993,
      authKind: .imapPassword,
      archiveMailbox: "Archive",
      trashMailbox: "Deleted Messages",
      addedAtEpochSecs: fixedEpochSecs - 86_400 * 30
    )
    let gmailProfile = MailAccountProfile(
      id: "mail_gmail_alex",
      email: "alex.studio@gmail.com",
      provider: .gmailAppPassword,
      imapHost: "imap.gmail.com",
      imapPort: 993,
      authKind: .imapPassword,
      archiveMailbox: "[Gmail]/All Mail",
      trashMailbox: "[Gmail]/Trash",
      addedAtEpochSecs: fixedEpochSecs - 86_400 * 14
    )
    let qqProfile = MailAccountProfile(
      id: "mail_qq_alex",
      email: "alex.work@qq.com",
      provider: .qqMail,
      imapHost: "imap.qq.com",
      imapPort: 993,
      authKind: .imapPassword,
      archiveMailbox: "Archive",
      trashMailbox: "Deleted Messages",
      addedAtEpochSecs: fixedEpochSecs - 86_400 * 7
    )

    let iCloudReport = makeICloudSampleReport(profile: iCloudProfile)
    let gmailReport = makeGmailSampleReport(profile: gmailProfile)
    let qqReport = makeQQSampleReport(profile: qqProfile)

    return (
      [iCloudProfile, gmailProfile, qqProfile],
      [
        iCloudProfile.id: iCloudReport,
        gmailProfile.id: gmailReport,
        qqProfile.id: qqReport,
      ]
    )
  }

  /// 构造 iCloud Mail 账号的旧促销、大附件与遗忘未读样本报告。
  private static func makeICloudSampleReport(profile: MailAccountProfile) -> MailAnalysisReport {
    assembleReport(
      profile: profile,
      totalScanned: 486,
      messages: makeICloudAttachmentAndForgottenMessages() + makeICloudPromotionMessages()
    )
  }

  /// 构造 iCloud Mail 样本中的旧促销邮件（均附带 RFC 8058 一键退订目标）。
  private static func makeICloudPromotionMessages() -> [MailClassifiedMessage] {
    let oneClickDeals = MailUnsubscribeTarget(
      httpsURL: "https://unsubscribe.nordicgear.example.com/rfc8058/alex",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )
    let oneClickDesign = MailUnsubscribeTarget(
      httpsURL: "https://unsubscribe.creativeweekly.example.com/one-click/882",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )
    return [
      MailClassifiedMessage(
        id: "ic_promo_1",
        uid: 1001,
        mailbox: "INBOX",
        senderEmail: "deals@nordicgear.example.com",
        senderName: "Nordic Gear Store",
        subject: "Autumn Gear Flash Sale — 45% Off Backpacks & Cases",
        receivedEpochSecs: fixedEpochSecs - 86_400 * 54,
        ageDays: 54,
        sizeBytes: 1_850_000,
        attachmentBytes: 0,
        category: .oldPromotions,
        reason: "Promotional/newsletter email (54 days old)",
        isSeen: false,
        unsubscribe: oneClickDeals
      ),
      MailClassifiedMessage(
        id: "ic_promo_2",
        uid: 1002,
        mailbox: "INBOX",
        senderEmail: "deals@nordicgear.example.com",
        senderName: "Nordic Gear Store",
        subject: "Final Hours: Member Exclusive 35% Coupon Inside",
        receivedEpochSecs: fixedEpochSecs - 86_400 * 88,
        ageDays: 88,
        sizeBytes: 1_620_000,
        attachmentBytes: 0,
        category: .oldPromotions,
        reason: "Promotional/newsletter email (88 days old)",
        isSeen: true,
        unsubscribe: oneClickDeals
      ),
      MailClassifiedMessage(
        id: "ic_promo_3",
        uid: 1003,
        mailbox: "INBOX",
        senderEmail: "newsletter@creativeweekly.example.com",
        senderName: "Creative Weekly Digest",
        subject: "Issue #248: 120 Free Icon Packs & Annual Pro Discount",
        receivedEpochSecs: fixedEpochSecs - 86_400 * 67,
        ageDays: 67,
        sizeBytes: 2_140_000,
        attachmentBytes: 0,
        category: .oldPromotions,
        reason: "Promotional/newsletter email (67 days old)",
        isSeen: false,
        unsubscribe: oneClickDesign
      ),
    ]
  }

  /// 构造 iCloud Mail 样本中的大附件与长期遗忘未读邮件。
  private static func makeICloudAttachmentAndForgottenMessages() -> [MailClassifiedMessage] {
    [
      MailClassifiedMessage(
        id: "ic_attach_1",
        uid: 1010,
        mailbox: "INBOX",
        senderEmail: "media@pixelcraft.example.com",
        senderName: "PixelCraft Video Studio",
        subject: "Q4 Keynote Teaser Master + RAW Stills (28.4 MB)",
        receivedEpochSecs: fixedEpochSecs - 86_400 * 21,
        ageDays: 21,
        sizeBytes: 28_400_000,
        attachmentBytes: 27_900_000,
        category: .largeAttachments,
        reason: "Large attachment (~28 MB)",
        isSeen: true
      ),
      MailClassifiedMessage(
        id: "ic_attach_2",
        uid: 1011,
        mailbox: "INBOX",
        senderEmail: "media@pixelcraft.example.com",
        senderName: "PixelCraft Video Studio",
        subject: "Brand Guidelines Print PDF v4.2 (14.6 MB)",
        receivedEpochSecs: fixedEpochSecs - 86_400 * 44,
        ageDays: 44,
        sizeBytes: 14_600_000,
        attachmentBytes: 14_200_000,
        category: .largeAttachments,
        reason: "Large attachment (~14 MB)",
        isSeen: true
      ),
      MailClassifiedMessage(
        id: "ic_forgot_1",
        uid: 1020,
        mailbox: "INBOX",
        senderEmail: "events@macdevconf.example.com",
        senderName: "MacDev Conference",
        subject: "Early Bird Workshop Schedule & Venue Map",
        receivedEpochSecs: fixedEpochSecs - 86_400 * 145,
        ageDays: 145,
        sizeBytes: 940_000,
        attachmentBytes: 0,
        category: .forgottenEmails,
        reason: "Unread for 145 days",
        isSeen: false
      ),
    ]
  }

  /// 构造 Gmail App Password 账号的自动通知、大附件与草稿废纸篓样本报告。
  private static func makeGmailSampleReport(profile: MailAccountProfile) -> MailAnalysisReport {
    let oneClickCloud = MailUnsubscribeTarget(
      httpsURL: "https://unsubscribe.cloudcraft.example.com/one-click/gm7",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )
    let auto1 = MailClassifiedMessage(
      id: "gm_auto_1",
      uid: 2001,
      mailbox: "INBOX",
      senderEmail: "no-reply@buildkite.example.com",
      senderName: "Build CI Notifications",
      subject: "CI Pipeline #4182 Succeeded — release/v2.4-macos",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 12,
      ageDays: 12,
      sizeBytes: 420_000,
      attachmentBytes: 0,
      category: .automatedEmails,
      reason: "Automated notification, receipt, or system message",
      isSeen: true
    )
    let auto2 = MailClassifiedMessage(
      id: "gm_auto_2",
      uid: 2002,
      mailbox: "INBOX",
      senderEmail: "no-reply@buildkite.example.com",
      senderName: "Build CI Notifications",
      subject: "Nightly Artifact Summary & Coverage Report #4169",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 24,
      ageDays: 24,
      sizeBytes: 510_000,
      attachmentBytes: 0,
      category: .automatedEmails,
      reason: "Automated notification, receipt, or system message",
      isSeen: true
    )
    let auto3 = MailClassifiedMessage(
      id: "gm_auto_3",
      uid: 2003,
      mailbox: "INBOX",
      senderEmail: "billing@cloudcraft.example.com",
      senderName: "CloudCraft Billing",
      subject: "Monthly Usage Receipt #INV-2026-09 (Auto-Paid)",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 38,
      ageDays: 38,
      sizeBytes: 680_000,
      attachmentBytes: 0,
      category: .automatedEmails,
      reason: "Automated notification, receipt, or system message",
      isSeen: true,
      unsubscribe: oneClickCloud
    )
    let attach = MailClassifiedMessage(
      id: "gm_attach_1",
      uid: 2010,
      mailbox: "INBOX",
      senderEmail: "assets@soundlab.example.com",
      senderName: "SoundLab Mastering",
      subject: "Podcast Episode 38 Uncompressed WAV Stems (36.8 MB)",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 19,
      ageDays: 19,
      sizeBytes: 36_800_000,
      attachmentBytes: 36_400_000,
      category: .largeAttachments,
      reason: "Large attachment (~36 MB)",
      isSeen: true
    )
    let draft = MailClassifiedMessage(
      id: "gm_draft_1",
      uid: 2020,
      mailbox: "[Gmail]/Drafts",
      senderEmail: "alex.studio@gmail.com",
      senderName: "Alex Studio",
      subject: "(Draft) Q3 Architecture Migration Notes — Copy",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 62,
      ageDays: 62,
      sizeBytes: 3_250_000,
      attachmentBytes: 3_100_000,
      category: .draftsAndTrash,
      reason: "Unfinished draft message",
      isSeen: true
    )
    return assembleReport(
      profile: profile,
      totalScanned: 742,
      messages: [attach, draft, auto1, auto2, auto3]
    )
  }

  /// 构造 QQ Mail 账号的旧促销与已删除冗余样本报告。
  private static func makeQQSampleReport(profile: MailAccountProfile) -> MailAnalysisReport {
    let oneClickMall = MailUnsubscribeTarget(
      httpsURL: "https://unsubscribe.digitalmall.example.com/rfc8058/qq99",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )
    let promo = MailClassifiedMessage(
      id: "qq_promo_1",
      uid: 3001,
      mailbox: "INBOX",
      senderEmail: "edm@digitalmall.example.com",
      senderName: "数码优选会员中心",
      subject: "限时满减大促：外设配件专场立减 200 元",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 48,
      ageDays: 48,
      sizeBytes: 2_380_000,
      attachmentBytes: 0,
      category: .oldPromotions,
      reason: "Promotional/newsletter email (48 days old)",
      isSeen: false,
      unsubscribe: oneClickMall
    )
    let trash = MailClassifiedMessage(
      id: "qq_trash_1",
      uid: 3005,
      mailbox: "Deleted Messages",
      senderEmail: "archive@vendor.example.com",
      senderName: "Vendor Export Bot",
      subject: "2025 年度历史对账单打包备份.zip",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 110,
      ageDays: 110,
      sizeBytes: 11_400_000,
      attachmentBytes: 11_200_000,
      category: .draftsAndTrash,
      reason: "Message already sitting in Mail Trash",
      isSeen: true
    )
    return assembleReport(profile: profile, totalScanned: 315, messages: [trash, promo])
  }

  /// 为新接入的模拟邮箱账号构造轻量样本报告。
  private static func makeReportForNewAccount(_ profile: MailAccountProfile) -> MailAnalysisReport {
    let msg = MailClassifiedMessage(
      id: "\(profile.id)_promo_1",
      uid: 5001,
      mailbox: "INBOX",
      senderEmail: "newsletter@welcome.example.com",
      senderName: "Welcome Digest",
      subject: "Seasonal Offers & Highlights",
      receivedEpochSecs: fixedEpochSecs - 86_400 * 42,
      ageDays: 42,
      sizeBytes: 1_240_000,
      attachmentBytes: 0,
      category: .oldPromotions,
      reason: "Promotional/newsletter email (42 days old)",
      isSeen: false,
      unsubscribe: MailUnsubscribeTarget(
        httpsURL: "https://unsubscribe.welcome.example.com/one-click/new",
        oneClickPostBody: "List-Unsubscribe=One-Click",
        supportsRFC8058OneClick: true
      )
    )
    return assembleReport(profile: profile, totalScanned: 128, messages: [msg])
  }

  /// 将分类邮件数组按发件人聚合组装为完整的 `MailAnalysisReport`。
  private static func assembleReport(
    profile: MailAccountProfile,
    totalScanned: UInt64,
    messages: [MailClassifiedMessage]
  ) -> MailAnalysisReport {
    let grouped = Dictionary(grouping: messages, by: \.senderEmail)
    let groups: [MailSenderGroup] = grouped.map { email, items in
      let sorted = items.sorted { $0.sizeBytes > $1.sizeBytes }
      let bestTarget =
        sorted.compactMap(\.unsubscribe).first(where: \.supportsRFC8058OneClick)
        ?? sorted.compactMap(\.unsubscribe).first
      return MailSenderGroup(
        senderEmail: email,
        senderName: sorted.first?.senderName ?? email,
        primaryCategory: sorted.first?.category ?? .oldPromotions,
        messageCount: UInt64(sorted.count),
        totalBytes: sorted.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
        attachmentBytes: sorted.reduce(UInt64(0)) { $0 &+ $1.attachmentBytes },
        oldestAgeDays: sorted.map(\.ageDays).max() ?? 0,
        supportsOneClickUnsubscribe: bestTarget?.supportsRFC8058OneClick ?? false,
        unsubscribeTarget: bestTarget,
        messages: sorted
      )
    }.sorted { lhs, rhs in
      if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
      return lhs.senderEmail < rhs.senderEmail
    }
    let summaries = MailCategory.allCases.map { cat in
      let matching = messages.filter { $0.category == cat }
      return MailCategorySummary(
        category: cat,
        messageCount: UInt64(matching.count),
        totalBytes: matching.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      )
    }
    return MailAnalysisReport(
      accountID: profile.id,
      accountEmail: profile.email,
      provider: profile.provider,
      totalScannedMessages: totalScanned,
      totalReclaimableBytes: messages.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      totalAttachmentBytes: messages.reduce(UInt64(0)) { $0 &+ $1.attachmentBytes },
      unsubscribableSenderCount: UInt64(groups.filter(\.supportsOneClickUnsubscribe).count),
      categorySummaries: summaries,
      senderGroups: groups,
      truncated: false,
      warnings: [],
      durationMs: 24
    )
  }
}
