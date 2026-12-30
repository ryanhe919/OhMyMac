// 验证云盘直连、本地云盘与邮箱清理 AI 复核严格纯元数据约束及主副本/保留邮件安全勾选护栏。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 云盘与邮箱单测用可编程 AI 复核服务桩，按条目 ID 返回确定性结论。
private final class CloudEmailStubAIReviewService: AIReviewServicing, Sendable {
  private let verdictsByItemID: [String: AIReviewVerdictKind]

  /// 初始化按条目标识返回预设结论的离线测试桩。
  init(verdictsByItemID: [String: AIReviewVerdictKind]) {
    self.verdictsByItemID = verdictsByItemID
  }

  /// 返回确定性批量结论且不发起任何外部网络请求。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: verdictsByItemID[item.id] ?? .uncertain,
        confidence: 0.93,
        summary: "Review for \(item.title)",
        rationale: "Strict metadata analysis",
        suggestedAction: "Advisory recommendation only",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(verdicts.count) cloud/email items",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回预置模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    provider.presetModels.map(\.id)
  }

  /// 返回离线连接成功结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: true,
      latencyMillis: 15,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 封装远端云盘重复测试夹具所需的分组与成员文件引用。
private struct RemoteDuplicateFixture {
  let primaryCopy: RemoteCloudFile
  let redundantSafe: RemoteCloudFile
  let redundantNameSize: RemoteCloudFile
  let hashGroup: RemoteCloudDuplicateGroup
  let nameSizeGroup: RemoteCloudDuplicateGroup
  let report: RemoteCloudAnalysisReport
}

/// 封装邮箱清理测试夹具所需的账号报告与三类发件人消息样本。
private struct MailReviewFixture {
  let promoMsg: MailClassifiedMessage
  let promoInvoiceMsg: MailClassifiedMessage
  let invoiceMsg: MailClassifiedMessage
  let securityMsg: MailClassifiedMessage
  let account: MailAccountSnapshot
  let report: MailAnalysisReport
}

/// 覆盖第三方云盘重复保护、本地云盘未上传拦截与邮箱严格零正文 AI 复核的单元测试套件。
@Suite("FeatureCloudEmail AI Review Unit Tests")
@MainActor
struct CloudEmailAIReviewUnitTests {
  /// 构造注入指定确定性测试桩的已配置主线程 AI 复核协调器。
  private static func makeCoordinator(
    verdictsByItemID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-test-cloudemail-123456",
        updatedAtEpochSecs: 1_775_000_000
      )
    ])
    return AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: CloudEmailStubAIReviewService(verdictsByItemID: verdictsByItemID),
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 构造包含内容哈希重复组、同名同大小重复组与回收站文件的远端云盘测试夹具。
  private static func makeRemoteDuplicateFixture() -> RemoteDuplicateFixture {
    let primaryCopy = RemoteCloudFile(
      remoteID: "f-primary",
      provider: .googleDrive,
      name: "Budget2026.xlsx",
      pathDisplay: "/Finance/Budget2026.xlsx",
      sizeBytes: 4_500_000,
      modifiedEpochSecs: 1_775_000_000,
      ageDays: 5,
      contentHash: "abc123",
      mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    let redundantSafe = RemoteCloudFile(
      remoteID: "f-dup-1",
      provider: .googleDrive,
      name: "Budget2026.xlsx",
      pathDisplay: "/Archive/Budget2026.xlsx",
      sizeBytes: 4_500_000,
      modifiedEpochSecs: 1_770_000_000,
      ageDays: 60,
      contentHash: "abc123",
      mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    let nameSizePrimary = RemoteCloudFile(
      remoteID: "f-ns-primary",
      provider: .googleDrive,
      name: "Scan.pdf",
      pathDisplay: "/Docs/Scan.pdf",
      sizeBytes: 2_000_000,
      modifiedEpochSecs: 1_774_000_000,
      ageDays: 10,
      contentHash: nil,
      mimeType: "application/pdf"
    )
    let redundantNameSize = RemoteCloudFile(
      remoteID: "f-dup-2",
      provider: .googleDrive,
      name: "Scan.pdf",
      pathDisplay: "/Inbox/Scan.pdf",
      sizeBytes: 2_000_000,
      modifiedEpochSecs: 1_769_000_000,
      ageDays: 70,
      contentHash: nil,
      mimeType: "application/pdf"
    )
    let hashGroup = RemoteCloudDuplicateGroup(
      groupID: "grp-hash",
      provider: .googleDrive,
      matchKind: .contentHash,
      matchKey: "abc123",
      sizeBytes: 4_500_000,
      reclaimableBytes: 4_500_000,
      files: [primaryCopy, redundantSafe]
    )
    let nameSizeGroup = RemoteCloudDuplicateGroup(
      groupID: "grp-namesize",
      provider: .googleDrive,
      matchKind: .nameAndSize,
      matchKey: "scan.pdf:2000000",
      sizeBytes: 2_000_000,
      reclaimableBytes: 2_000_000,
      files: [nameSizePrimary, redundantNameSize]
    )
    let report = RemoteCloudAnalysisReport(
      provider: .googleDrive,
      quota: RemoteCloudQuota(
        provider: .googleDrive,
        usedBytes: 20_000_000,
        totalBytes: 100_000_000
      ),
      duplicateGroups: [hashGroup, nameSizeGroup],
      trashedFiles: [
        RemoteCloudFile(
          remoteID: "f-trash",
          provider: .googleDrive,
          name: "OldTrash.zip",
          pathDisplay: "/Trash/OldTrash.zip",
          sizeBytes: 1_000_000,
          modifiedEpochSecs: 1_760_000_000,
          ageDays: 180,
          isTrashed: true
        )
      ]
    )
    return RemoteDuplicateFixture(
      primaryCopy: primaryCopy,
      redundantSafe: redundantSafe,
      redundantNameSize: redundantNameSize,
      hashGroup: hashGroup,
      nameSizeGroup: nameSizeGroup,
      report: report
    )
  }

  /// 构造单条已分类测试邮件辅助记录以精简夹具代码。
  private static func makeMailMessage(
    id: String,
    uid: UInt32,
    senderEmail: String,
    senderName: String,
    subject: String,
    sizeBytes: UInt64
  ) -> MailClassifiedMessage {
    MailClassifiedMessage(
      id: id,
      uid: uid,
      mailbox: "INBOX",
      senderEmail: senderEmail,
      senderName: senderName,
      subject: subject,
      receivedEpochSecs: 1_765_000_000,
      ageDays: 80,
      sizeBytes: sizeBytes,
      attachmentBytes: 0,
      category: .oldPromotions,
      reason: "Rule match",
      isSeen: true
    )
  }

  /// 将同发件人测试邮件数组封装为发件人聚合分组以保持夹具简洁。
  private static func makeSenderGroup(
    messages: [MailClassifiedMessage],
    supportsUnsubscribe: Bool = false
  ) -> MailSenderGroup {
    let first = messages[0]
    return MailSenderGroup(
      senderEmail: first.senderEmail,
      senderName: first.senderName,
      primaryCategory: .oldPromotions,
      messageCount: UInt64(messages.count),
      totalBytes: messages.reduce(0) { $0 + $1.sizeBytes },
      attachmentBytes: 0,
      oldestAgeDays: first.ageDays,
      supportsOneClickUnsubscribe: supportsUnsubscribe,
      unsubscribeTarget: nil,
      messages: messages
    )
  }

  /// 构造包含促销、账单发票与安全告警发件人分组的零正文邮箱测试夹具。
  private static func makeMailReviewFixture() -> MailReviewFixture {
    let promoMsg = makeMailMessage(
      id: "msg-promo-1",
      uid: 101,
      senderEmail: "deals@store.example",
      senderName: "Mega Store Deals",
      subject: "Weekend 40% Off Flash Sale",
      sizeBytes: 120_000
    )
    let promoInvoiceMsg = makeMailMessage(
      id: "msg-promo-receipt",
      uid: 104,
      senderEmail: "deals@store.example",
      senderName: "Mega Store Deals",
      subject: "Order Receipt #9001",
      sizeBytes: 90_000
    )
    let invoiceMsg = makeMailMessage(
      id: "msg-invoice-1",
      uid: 102,
      senderEmail: "billing@cloud.example",
      senderName: "Cloud Billing",
      subject: "Your Annual Tax Invoice #2026-88",
      sizeBytes: 420_000
    )
    let securityMsg = makeMailMessage(
      id: "msg-sec-1",
      uid: 103,
      senderEmail: "alerts@bank.example",
      senderName: "Bank Security",
      subject: "Security Alert: New Device Login",
      sizeBytes: 64_000
    )
    let groups = [
      makeSenderGroup(messages: [promoMsg, promoInvoiceMsg], supportsUnsubscribe: true),
      makeSenderGroup(messages: [invoiceMsg]),
      makeSenderGroup(messages: [securityMsg]),
    ]
    let account = MailAccountSnapshot(
      profile: MailAccountProfile(
        id: "acct-1",
        email: "alice@icloud.com",
        provider: .iCloud,
        imapHost: "imap.mail.me.com",
        imapPort: 993,
        authKind: .imapPassword,
        archiveMailbox: "Archive",
        trashMailbox: "Deleted Messages"
      ),
      hasStoredCredential: true
    )
    let report = MailAnalysisReport(
      accountID: "acct-1",
      accountEmail: "alice@icloud.com",
      provider: .iCloud,
      totalScannedMessages: 4,
      totalReclaimableBytes: 694_000,
      senderGroups: groups
    )
    return MailReviewFixture(
      promoMsg: promoMsg,
      promoInvoiceMsg: promoInvoiceMsg,
      invoiceMsg: invoiceMsg,
      securityMsg: securityMsg,
      account: account,
      report: report
    )
  }

  /// 验证远端云盘重复分组按 AI 安全勾选绝不选中索引 0 主副本，即使模型错误标记其为安全。
  @Test("Remote cloud duplicate AI safe-selection strictly never selects primary index-0 copy")
  func remoteDuplicatesNeverSelectPrimaryCopyOrTrash() async {
    let fixture = Self.makeRemoteDuplicateFixture()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = RemoteCloudStore(
      engine: engine,
      initialReports: [.googleDrive: fixture.report],
      initialTab: .duplicates,
      autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    let primaryInput = CloudEmailAIReviewSupport.makeRemoteDuplicateMemberInput(
      fixture.primaryCopy,
      group: fixture.hashGroup,
      isPrimary: true
    )
    let dupSafeInput = CloudEmailAIReviewSupport.makeRemoteDuplicateMemberInput(
      fixture.redundantSafe,
      group: fixture.hashGroup,
      isPrimary: false
    )
    let nameSizeGroupInput = CloudEmailAIReviewSupport.makeRemoteDuplicateGroupInput(
      fixture.nameSizeGroup
    )
    let nameSizeCopyInput = CloudEmailAIReviewSupport.makeRemoteDuplicateMemberInput(
      fixture.redundantNameSize,
      group: fixture.nameSizeGroup,
      isPrimary: false
    )
    #expect(primaryInput.metadata["isPrimary"] == "true")
    #expect(nameSizeGroupInput.metadata["matchKind"] == "name_and_size")
    #expect(nameSizeGroupInput.metadata["confidenceWarning"] == "name_and_size_not_hash_verified")

    let coordinator = Self.makeCoordinator(verdictsByItemID: [
      primaryInput.id: .safeToProceed,
      dupSafeInput.id: .safeToProceed,
      nameSizeCopyInput.id: .reviewCarefully,
    ])
    _ = await coordinator.review(
      domain: .cloudAndEmail,
      items: [primaryInput, dupSafeInput, nameSizeCopyInput]
    )

    CloudEmailAIReviewSupport.applyAISafeRemoteSelection(to: store, coordinator: coordinator)

    #expect(store.selectedFileIDs == [fixture.redundantSafe.id])
    #expect(!store.selectedFileIDs.contains(fixture.primaryCopy.id))
    #expect(!store.selectedFileIDs.contains(fixture.redundantNameSize.id))
    #expect(store.pendingTrashConfirmation == nil)
    #expect(!store.isMutating)

    let trashSafe = CloudEmailAIReviewSupport.safeSelectableRemoteFileIDs(
      tab: .cloudTrash,
      largeFiles: [],
      staleFiles: [],
      duplicateGroups: [],
      coordinator: coordinator
    )
    #expect(trashSafe.isEmpty)
  }

  /// 验证邮箱 AI 复核严格仅传零正文元数据且按 AI 建议勾选强排除建议保留与可疑发件人及单封收据。
  @Test(
    "Mail AI review is strictly metadata-only and excludes recommendKeep and suspicious senders")
  func mailMetadataOnlyAndSafeSelectionExcludesRecommendKeep() async throws {
    let fixture = Self.makeMailReviewFixture()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = MailCleanupStore(
      engine: engine,
      initialAccounts: [fixture.account],
      initialReports: ["acct-1": fixture.report],
      initialCategory: .oldPromotions,
      autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    let rows = store.filteredSenderGroups
    let promoRow = try #require(rows.first { $0.group.senderEmail == fixture.promoMsg.senderEmail })
    let invoiceRow = try #require(
      rows.first { $0.group.senderEmail == fixture.invoiceMsg.senderEmail }
    )
    let securityRow = try #require(
      rows.first { $0.group.senderEmail == fixture.securityMsg.senderEmail }
    )

    let attachmentMeta = MailAttachmentMeta(
      filename: "invoice-2026.pdf",
      mimeType: "application/pdf",
      sizeBytes: 350_000
    )
    let invoiceInput = CloudEmailAIReviewSupport.makeMailSenderGroupInput(
      invoiceRow,
      sampleAttachments: [attachmentMeta]
    )
    #expect(invoiceInput.metadata["senderEmail"] == "billing@cloud.example")
    #expect(invoiceInput.metadata["sampleSubjects"]?.contains("Annual Tax Invoice") == true)
    #expect(invoiceInput.metadata["sampleAttachments"]?.contains("invoice-2026.pdf") == true)
    #expect(invoiceInput.metadata["body"] == nil)
    #expect(invoiceInput.metadata["htmlBody"] == nil)
    #expect(invoiceInput.thumbnailJPEGData == nil)

    let promoInput = CloudEmailAIReviewSupport.makeMailSenderGroupInput(promoRow)
    let securityInput = CloudEmailAIReviewSupport.makeMailSenderGroupInput(securityRow)
    let promoReceiptInput = CloudEmailAIReviewSupport.makeMailMessageInput(
      accountID: "acct-1",
      message: fixture.promoInvoiceMsg
    )
    let invoiceMsgInput = CloudEmailAIReviewSupport.makeMailMessageInput(
      accountID: "acct-1",
      message: fixture.invoiceMsg
    )

    let coordinator = Self.makeCoordinator(verdictsByItemID: [
      promoInput.id: .safeToProceed,
      promoReceiptInput.id: .recommendKeep,
      invoiceInput.id: .recommendKeep,
      invoiceMsgInput.id: .safeToProceed,
      securityInput.id: .suspicious,
    ])
    _ = await coordinator.review(
      domain: .cloudAndEmail,
      items: [promoInput, promoReceiptInput, invoiceInput, invoiceMsgInput, securityInput]
    )

    CloudEmailAIReviewSupport.applyAISafeMailSelection(to: store, coordinator: coordinator)

    let expectedPromoKey = MailCleanupStore.messageSelectionKey(
      accountID: "acct-1",
      messageID: fixture.promoMsg.id
    )
    let promoReceiptKey = MailCleanupStore.messageSelectionKey(
      accountID: "acct-1",
      messageID: fixture.promoInvoiceMsg.id
    )
    let invoiceKey = MailCleanupStore.messageSelectionKey(
      accountID: "acct-1",
      messageID: fixture.invoiceMsg.id
    )
    let securityKey = MailCleanupStore.messageSelectionKey(
      accountID: "acct-1",
      messageID: fixture.securityMsg.id
    )
    #expect(store.selectedMessageKeys == [expectedPromoKey])
    #expect(!store.selectedMessageKeys.contains(promoReceiptKey))
    #expect(!store.selectedMessageKeys.contains(invoiceKey))
    #expect(!store.selectedMessageKeys.contains(securityKey))
    #expect(store.pendingCleanupConfirmation == nil)
    #expect(store.pendingUnsubscribeConfirmation == nil)
  }

  /// 验证本地云盘按 AI 建议勾选严格排除纯云端占位文件与未上传受保护文件且不自动驱逐或删除。
  @Test("Local cloud AI safe-selection excludes dataless and un-uploaded protected files")
  func localCloudSafeSelectionExcludesDatalessAndUnuploaded() async {
    let evictable = CloudStorageItem(
      id: "lc-1",
      provider: .iCloudDrive,
      displayName: "OldExport.mov",
      path: "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/OldExport.mov",
      relativePath: "OldExport.mov",
      logicalBytes: 800_000_000,
      physicalBytes: 800_000_000,
      isDataless: false,
      ageDays: 200,
      supportsSafeEviction: true
    )
    let unuploaded = CloudStorageItem(
      id: "lc-2",
      provider: .iCloudDrive,
      displayName: "DraftDeck.key",
      path: "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/DraftDeck.key",
      relativePath: "DraftDeck.key",
      logicalBytes: 90_000_000,
      physicalBytes: 90_000_000,
      isDataless: false,
      ageDays: 1,
      supportsSafeEviction: true
    )
    let dataless = CloudStorageItem(
      id: "lc-3",
      provider: .iCloudDrive,
      displayName: "AlreadyInCloud.zip",
      path: "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/AlreadyInCloud.zip",
      relativePath: "AlreadyInCloud.zip",
      logicalBytes: 500_000_000,
      physicalBytes: 0,
      isDataless: true,
      ageDays: 300,
      supportsSafeEviction: true
    )
    let report = CloudScanReport(items: [evictable, unuploaded, dataless])
    let safetyChecks: [String: CloudEvictionSafetyCheck] = [
      unuploaded.path: CloudEvictionSafetyCheck(
        path: unuploaded.path,
        canEvict: false,
        blockReason: .notUploaded,
        physicalBytes: unuploaded.physicalBytes
      )
    ]
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = CloudCleanupStore(
      engine: engine,
      initialReport: report,
      initialSafetyChecks: safetyChecks,
      initialAvailabilityFilter: .allIncludingCloudOnly,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    let coordinator = Self.makeCoordinator(verdictsByItemID: [
      CloudEmailAIReviewSupport.localCloudItemID(for: evictable): .safeToProceed,
      CloudEmailAIReviewSupport.localCloudItemID(for: unuploaded): .safeToProceed,
      CloudEmailAIReviewSupport.localCloudItemID(for: dataless): .safeToProceed,
    ])
    let inputs = [evictable, unuploaded, dataless].map {
      CloudEmailAIReviewSupport.makeLocalCloudItemInput($0, safetyCheck: safetyChecks[$0.path])
    }
    _ = await coordinator.review(domain: .cloudAndEmail, items: inputs)

    CloudEmailAIReviewSupport.applyAISafeLocalCloudSelection(to: store, coordinator: coordinator)

    #expect(store.selectedItemIDs == [evictable.id])
    #expect(!store.selectedItemIDs.contains(unuploaded.id))
    #expect(!store.selectedItemIDs.contains(dataless.id))
    #expect(store.pendingEvictConfirmation == nil)
    #expect(store.pendingDeleteConfirmation == nil)
  }

  /// 验证未配置 AI 模型时云盘与邮箱复核触发快捷接入回调而非静默失败。
  @Test("Unconfigured coordinator opens quick setup for cloud and email review")
  func unconfiguredCoordinatorOpensQuickSetup() {
    let coordinator = AIReviewCoordinator.makeMock(configured: false)
    var quickSetupCalls = 0
    let actions = AIConfigActions(
      openModelConfig: {},
      openQuickSetup: { quickSetupCalls += 1 }
    )
    let file = RemoteCloudFile(
      remoteID: "r-1",
      provider: .dropbox,
      name: "Archive.zip",
      pathDisplay: "/Archive.zip",
      sizeBytes: 150_000_000,
      modifiedEpochSecs: 1_760_000_000,
      ageDays: 200
    )
    CloudEmailAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: actions,
      items: [CloudEmailAIReviewSupport.makeRemoteFileInput(file)]
    )
    #expect(quickSetupCalls == 1)
  }
}
