// 提供 MockMailCleanupService 使用的多账号确定性邮箱清理样本数据与聚合报告构造器。

import Foundation

extension MockMailCleanupService {
  /// 构造覆盖 iCloud Mail、Gmail App Password 与 QQ Mail 三账号及全部五大分类的丰富确定性夹具。
  public static func makeSampleAccountsAndReports() -> (
    profiles: [MailAccountProfile],
    reports: [String: MailAnalysisReport]
  ) {
    let iCloud = MailAccountProfile(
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
    let gmail = MailAccountProfile(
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
    let qq = MailAccountProfile(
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
    return (
      [iCloud, gmail, qq],
      [
        iCloud.id: makeICloudSampleReport(profile: iCloud),
        gmail.id: makeGmailSampleReport(profile: gmail),
        qq.id: makeQQSampleReport(profile: qq),
      ]
    )
  }

  /// 为新接入的模拟邮箱账号构造轻量样本报告。
  static func makeReportForNewAccount(_ profile: MailAccountProfile) -> MailAnalysisReport {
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
      unsubscribe: oneClickTarget("https://unsubscribe.welcome.example.com/one-click/new")
    )
    return assembleReport(profile: profile, totalScanned: 128, messages: [msg])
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
    let deals = oneClickTarget("https://unsubscribe.nordicgear.example.com/rfc8058/alex")
    let design = oneClickTarget("https://unsubscribe.creativeweekly.example.com/one-click/882")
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
        unsubscribe: deals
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
        unsubscribe: deals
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
        unsubscribe: design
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

  /// 构造 Gmail App Password 账号的自动通知、大附件与草稿冗余样本报告。
  private static func makeGmailSampleReport(profile: MailAccountProfile) -> MailAnalysisReport {
    let cloudTarget = oneClickTarget("https://unsubscribe.cloudcraft.example.com/one-click/gm7")
    return assembleReport(
      profile: profile,
      totalScanned: 742,
      messages: [
        MailClassifiedMessage(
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
        ),
        MailClassifiedMessage(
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
        ),
        MailClassifiedMessage(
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
        ),
        MailClassifiedMessage(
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
        ),
        MailClassifiedMessage(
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
          unsubscribe: cloudTarget
        ),
      ]
    )
  }

  /// 构造 QQ Mail 账号的旧促销与已在废纸篓冗余样本报告。
  private static func makeQQSampleReport(profile: MailAccountProfile) -> MailAnalysisReport {
    let mallTarget = oneClickTarget("https://unsubscribe.digitalmall.example.com/rfc8058/qq99")
    return assembleReport(
      profile: profile,
      totalScanned: 315,
      messages: [
        MailClassifiedMessage(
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
          isSeen: true,
          isInTrash: true
        ),
        MailClassifiedMessage(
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
          unsubscribe: mallTarget
        ),
      ]
    )
  }

  /// 快捷构造支持 RFC 8058 一键退订的标准 HTTPS 目标模型。
  private static func oneClickTarget(_ url: String) -> MailUnsubscribeTarget {
    MailUnsubscribeTarget(
      httpsURL: url,
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )
  }

  /// 将分类邮件数组按发件人聚合组装为完整的 `MailAnalysisReport`（全程饱和加法）。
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
        primaryCategory: dominantCategory(in: sorted),
        messageCount: UInt64(sorted.count),
        totalBytes: sorted.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.sizeBytes) },
        attachmentBytes: sorted.reduce(UInt64(0)) {
          MailMath.saturatingAdd($0, $1.attachmentBytes)
        },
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
        totalBytes: matching.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.sizeBytes) }
      )
    }
    return MailAnalysisReport(
      accountID: profile.id,
      accountEmail: profile.email,
      provider: profile.provider,
      totalScannedMessages: totalScanned,
      totalReclaimableBytes: messages.reduce(UInt64(0)) {
        MailMath.saturatingAdd($0, $1.sizeBytes)
      },
      totalAttachmentBytes: messages.reduce(UInt64(0)) {
        MailMath.saturatingAdd($0, $1.attachmentBytes)
      },
      unsubscribableSenderCount: UInt64(groups.filter(\.supportsOneClickUnsubscribe).count),
      categorySummaries: summaries,
      senderGroups: groups,
      truncated: false,
      warnings: [],
      durationMs: 24
    )
  }

  /// 按类别累计体积选出主导分类（与 Rust 聚合口径保持一致）。
  private static func dominantCategory(in messages: [MailClassifiedMessage]) -> MailCategory {
    var totals: [MailCategory: UInt64] = [:]
    for msg in messages {
      totals[msg.category] = MailMath.saturatingAdd(totals[msg.category] ?? 0, msg.sizeBytes)
    }
    return MailCategory.allCases.max { lhs, rhs in
      (totals[lhs] ?? 0) < (totals[rhs] ?? 0)
    } ?? .oldPromotions
  }
}
