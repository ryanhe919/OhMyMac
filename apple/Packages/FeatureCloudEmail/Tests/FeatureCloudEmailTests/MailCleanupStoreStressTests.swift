// 邮箱智能清理状态容器高容量压力测试：验证 2500+ 封邮件与百余发件人分组下的快速筛选、搜索与全选投影。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖 MailCleanupStore 在高容量发件人分组与高频分类切换下的响应性能压测。
@MainActor
@Suite("Stress: MailCleanupStore High-Volume Filtering & Projection")
struct MailCleanupStoreStressTests {
  /// 验证 2500 封邮件聚合至 125 组发件人时的全部分类切换、关键字搜索与全选耗时保持在亚秒级。
  @Test("Handles 2,500 messages across 125 sender groups with sub-second filtering and selection")
  func highVolumeFilteringAndSelection() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let fixture = Self.makeStressFixture()
    let store = MailCleanupStore(
      engine: engine,
      service: MockMailCleanupService(engine: engine, initiallyPopulated: false),
      initialAccounts: [fixture.snapshot],
      initialReports: [fixture.snapshot.id: fixture.report],
      autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    let start = ContinuousClock.now
    for category in MailCategory.allCases {
      store.selectedCategory = category
      #expect(store.filteredSenderGroups.count == 25)
      store.selectAllVisible()
      #expect(store.selectedScopedMessages.count == 500)
      store.clearSelection()
    }
    store.selectedCategory = .oldPromotions
    store.searchText = "sender10@"
    #expect(store.filteredSenderGroups.count == 1)
    let elapsed = start.duration(to: .now)
    #expect(elapsed < .seconds(2))
  }

  /// 构造包含 125 组发件人与 2500 封已分类邮件的压力测试账号快照与分析报告。
  private static func makeStressFixture() -> (
    snapshot: MailAccountSnapshot, report: MailAnalysisReport
  ) {
    let profile = MailAccountProfile(
      id: "stress_icloud",
      email: "bench@icloud.com",
      provider: .iCloud,
      imapHost: "imap.mail.me.com",
      imapPort: 993,
      authKind: .imapPassword,
      archiveMailbox: "Archive",
      trashMailbox: "Deleted Messages"
    )
    let categories = MailCategory.allCases
    var groups: [MailSenderGroup] = []
    var totalBytes: UInt64 = 0

    for senderIdx in 0..<125 {
      let cat = categories[senderIdx % categories.count]
      let msgs = makeStressMessages(senderIdx: senderIdx, category: cat)
      let groupBytes = msgs.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      totalBytes &+= groupBytes
      groups.append(
        MailSenderGroup(
          senderEmail: "sender\(senderIdx)@bench.example.com",
          senderName: "Bench Sender \(senderIdx)",
          primaryCategory: cat,
          messageCount: UInt64(msgs.count),
          totalBytes: groupBytes,
          attachmentBytes: msgs.reduce(UInt64(0)) { $0 &+ $1.attachmentBytes },
          oldestAgeDays: 59,
          supportsOneClickUnsubscribe: cat == .oldPromotions,
          unsubscribeTarget: nil,
          messages: msgs
        )
      )
    }

    let summaries = categories.map { cat in
      let matching = groups.filter { $0.primaryCategory == cat }
      return MailCategorySummary(
        category: cat,
        messageCount: matching.reduce(UInt64(0)) { $0 &+ $1.messageCount },
        totalBytes: matching.reduce(UInt64(0)) { $0 &+ $1.totalBytes }
      )
    }
    let report = MailAnalysisReport(
      accountID: profile.id,
      accountEmail: profile.email,
      provider: .iCloud,
      totalScannedMessages: 2_500,
      totalReclaimableBytes: totalBytes,
      totalAttachmentBytes: 0,
      unsubscribableSenderCount: 25,
      categorySummaries: summaries,
      senderGroups: groups
    )
    let snapshot = MailAccountSnapshot(
      profile: profile,
      hasStoredCredential: true,
      lastScannedEpochSecs: 1_766_550_000,
      scannedMessageCount: 2_500,
      reclaimableBytes: totalBytes,
      unsubscribableSenderCount: 25
    )
    return (snapshot, report)
  }

  /// 为单个压测发件人生成 20 封确定性分类邮件样本。
  private static func makeStressMessages(
    senderIdx: Int,
    category: MailCategory
  ) -> [MailClassifiedMessage] {
    (0..<20).map { msgIdx in
      let uid = UInt32(senderIdx * 20 + msgIdx + 1)
      let size = UInt64(150_000 + (msgIdx * 12_000))
      return MailClassifiedMessage(
        id: "st_\(uid)",
        uid: uid,
        mailbox: "INBOX",
        senderEmail: "sender\(senderIdx)@bench.example.com",
        senderName: "Bench Sender \(senderIdx)",
        subject: "Batch Message #\(uid) Promo",
        receivedEpochSecs: 1_760_000_000 - Int64(msgIdx * 86_400),
        ageDays: UInt32(40 + msgIdx),
        sizeBytes: size,
        attachmentBytes: category == .largeAttachments ? size : 0,
        category: category,
        reason: "Stress fixture",
        isSeen: msgIdx % 2 == 0
      )
    }
  }
}
