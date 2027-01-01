// 覆盖云盘与邮箱 AI 复核纯元数据批处理、上限截断、五档统计、置信度门限与配置触发路径的单元测试。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureCloudEmail

/// 支持按条目标识自定义结论与置信度的云盘邮箱 AI 复核测试服务桩。
private final class ConfidenceConfigurableAIService: AIReviewServicing, Sendable {
  private let verdictsByID: [String: (kind: AIReviewVerdictKind, confidence: Double)]

  /// 使用按条目 ID 映射的结论与置信度字典初始化测试服务桩。
  init(verdictsByID: [String: (kind: AIReviewVerdictKind, confidence: Double)]) {
    self.verdictsByID = verdictsByID
  }

  /// 按预设结论与置信度返回离线批量审核结果。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let verdicts = items.map { item in
      let preset = verdictsByID[item.id] ?? (.uncertain, 0.50)
      return AIReviewVerdict(
        itemID: item.id,
        verdict: preset.kind,
        confidence: preset.confidence,
        summary: "Summary \(item.title)",
        rationale: "Rationale",
        suggestedAction: "Action",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(verdicts.count)",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回默认模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    [provider.defaultModelID]
  }

  /// 返回离线连通成功结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: provider.defaultModelID,
      succeeded: true,
      latencyMillis: 8,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 覆盖 CloudEmailAIReviewSupport 元数据构建、批上限、统计计数与安全选择边界的单元测试套件。
@MainActor
@Suite("Coverage: FeatureCloudEmail AI Review Support & Selection")
struct CloudEmailAIReviewCoverageTests {
  /// 构造注入指定结论与置信度映射的测试用 AI 复核协调器。
  private static func makeCoordinator(
    verdictsByID: [String: (kind: AIReviewVerdictKind, confidence: Double)],
    configured: Bool = true
  ) -> AIReviewCoordinator {
    let apiKeys: [AIProviderKind: AIAPIKeyCredential] =
      configured
      ? [
        .openAIAPI: AIAPIKeyCredential(
          apiKey: "sk-test-ai-cov-987654",
          updatedAtEpochSecs: 1_775_000_000
        )
      ]
      : [:]
    let credStore = InMemoryAICredentialStore(apiKeys: apiKeys)
    return AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: ConfidenceConfigurableAIService(verdictsByID: verdictsByID),
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 构造包含 40 条大文件、1 条回收站陈旧文件与 20 组重复文件的批上限测试夹具。
  private static func makeRemoteBatchFixtures() -> (
    large: [RemoteCloudFile],
    stale: [RemoteCloudFile],
    dups: [RemoteCloudDuplicateGroup]
  ) {
    let large = (0..<40).map { idx in
      RemoteCloudFile(
        remoteID: "lg-\(idx)", provider: .googleDrive, name: "Video-\(idx).mp4",
        pathDisplay: "/Media/Video-\(idx).mp4", sizeBytes: UInt64(10_000_000 + idx),
        modifiedEpochSecs: 1_760_000_000, ageDays: 120, contentHash: "h-\(idx)",
        mimeType: "video/mp4"
      )
    }
    let stale = [
      RemoteCloudFile(
        remoteID: "st-1", provider: .oneDrive, name: "OldBackup.tar",
        pathDisplay: "/Archive/OldBackup.tar", sizeBytes: 50_000_000,
        modifiedEpochSecs: 1_700_000_000, ageDays: 400, mimeType: "application/x-tar",
        isTrashed: true
      )
    ]
    let dups = (0..<20).map { idx in
      let primary = RemoteCloudFile(
        remoteID: "dp-\(idx)-0", provider: .dropbox, name: "Doc-\(idx).pdf",
        pathDisplay: "/A/Doc-\(idx).pdf", sizeBytes: 5_000_000,
        modifiedEpochSecs: 1_775_000_000, ageDays: 5, contentHash: "ch-\(idx)",
        mimeType: "application/pdf"
      )
      let copy = RemoteCloudFile(
        remoteID: "dp-\(idx)-1", provider: .dropbox, name: "Doc-\(idx).pdf",
        pathDisplay: "/B/Doc-\(idx).pdf", sizeBytes: 5_000_000,
        modifiedEpochSecs: 1_770_000_000, ageDays: 50, contentHash: "ch-\(idx)",
        mimeType: "application/pdf"
      )
      return RemoteCloudDuplicateGroup(
        groupID: "g-\(idx)", provider: .dropbox, matchKind: .contentHash, matchKey: "ch-\(idx)",
        sizeBytes: 5_000_000, reclaimableBytes: 5_000_000, files: [primary, copy]
      )
    }
    return (large, stale, dups)
  }

  /// 验证 CloudEmailAIReviewCounts、色调映射、提供商文案及云端四标签批输入上限与可见 ID 映射。
  @Test("Verdict tones, captions, remote batch inputs cap at 35, and visible IDs across all 4 tabs")
  func remoteBatchInputsCapAndVisibleIDs() {
    let counts = CloudEmailAIReviewCounts(safe: 2, caution: 1, keep: 3, suspicious: 1, uncertain: 2)
    #expect(counts.total == 9)
    #expect(CloudEmailAIReviewSupport.verdictTone(for: .safeToProceed) == .safe)
    #expect(CloudEmailAIReviewSupport.verdictTone(for: .reviewCarefully) == .caution)
    #expect(CloudEmailAIReviewSupport.verdictTone(for: .recommendKeep) == .keep)
    #expect(CloudEmailAIReviewSupport.verdictTone(for: .suspicious) == .suspicious)
    #expect(CloudEmailAIReviewSupport.verdictTone(for: .uncertain) == .uncertain)

    let sampleVerdict = AIReviewVerdict(
      itemID: "x", verdict: .safeToProceed, confidence: 0.9, summary: "s", rationale: "r",
      suggestedAction: "a", provider: .openAIAPI, modelID: "gpt-4.1-mini",
      reviewedAtEpochSecs: 1_775_000_000
    )
    #expect(CloudEmailAIReviewSupport.providerCaption(for: sampleVerdict).contains("gpt-4.1-mini"))

    let fixture = Self.makeRemoteBatchFixtures()
    let largeBatch = CloudEmailAIReviewSupport.makeRemoteBatchInputs(
      tab: .largeFiles, largeFiles: fixture.large, staleFiles: fixture.stale,
      duplicateGroups: fixture.dups
    )
    #expect(largeBatch.count == CloudEmailAIReviewSupport.maxBatchItems)
    #expect(largeBatch[0].metadata["mimeType"] == "video/mp4")

    let staleBatch = CloudEmailAIReviewSupport.makeRemoteBatchInputs(
      tab: .staleFiles, largeFiles: fixture.large, staleFiles: fixture.stale,
      duplicateGroups: fixture.dups
    )
    #expect(staleBatch.count == 1)
    #expect(staleBatch[0].riskOrConfidenceLabel.contains("trash"))

    let dupBatch = CloudEmailAIReviewSupport.makeRemoteBatchInputs(
      tab: .duplicates, largeFiles: fixture.large, staleFiles: fixture.stale,
      duplicateGroups: fixture.dups
    )
    #expect(dupBatch.count == CloudEmailAIReviewSupport.maxBatchItems)
    #expect(
      CloudEmailAIReviewSupport.makeRemoteBatchInputs(
        tab: .cloudTrash, largeFiles: fixture.large, staleFiles: fixture.stale,
        duplicateGroups: fixture.dups
      ).isEmpty
    )
    #expect(
      CloudEmailAIReviewSupport.remoteVisibleItemIDs(
        tab: .largeFiles, largeFiles: fixture.large, staleFiles: fixture.stale,
        duplicateGroups: fixture.dups
      ).count == 40
    )
    #expect(
      CloudEmailAIReviewSupport.remoteVisibleItemIDs(
        tab: .staleFiles, largeFiles: fixture.large, staleFiles: fixture.stale,
        duplicateGroups: fixture.dups
      ).count == 1
    )
    #expect(
      CloudEmailAIReviewSupport.remoteVisibleItemIDs(
        tab: .duplicates, largeFiles: fixture.large, staleFiles: fixture.stale,
        duplicateGroups: fixture.dups
      ).count == 60
    )
    #expect(
      CloudEmailAIReviewSupport.remoteVisibleItemIDs(
        tab: .cloudTrash, largeFiles: fixture.large, staleFiles: fixture.stale,
        duplicateGroups: fixture.dups
      ).isEmpty
    )
  }

  /// 验证邮箱零正文批输入展开/折叠、附件元数据截断、主题风险分类以及批量五档统计计数。
  @Test("Mail batch inputs, attachment metadata, risk labels, and batchCounts cover all verdicts")
  func mailBatchInputsAttachmentsAndBatchCounts() async {
    let chineseInvoice = MailClassifiedMessage(
      id: "m-cn", uid: 1, mailbox: "INBOX", senderEmail: "fin@corp.cn", senderName: "",
      subject: "2026 年度电子发票通知", receivedEpochSecs: 1_765_000_000, ageDays: 40,
      sizeBytes: 90_000, attachmentBytes: 40_000, category: .largeAttachments,
      reason: "Large attachment", isSeen: true
    )
    let emptySubjectMsg = MailClassifiedMessage(
      id: "m-empty", uid: 2, mailbox: "Trash", senderEmail: "promo@shop.test", senderName: "Shop",
      subject: "", receivedEpochSecs: 1_760_000_000, ageDays: 90,
      sizeBytes: 12_000, attachmentBytes: 0, category: .draftsAndTrash,
      reason: "Trash", isSeen: true, isInTrash: true
    )
    let attachments = (0..<6).map { idx in
      MailAttachmentMeta(filename: "file-\(idx).pdf", mimeType: "application/pdf", sizeBytes: 1_000)
    }
    let msgInput = CloudEmailAIReviewSupport.makeMailMessageInput(
      accountID: "acc-1",
      message: chineseInvoice,
      attachments: attachments
    )
    #expect(msgInput.riskOrConfidenceLabel.contains("keep"))
    #expect(msgInput.metadata["attachments"]?.contains("file-4.pdf") == true)
    #expect(msgInput.metadata["attachments"]?.contains("file-5.pdf") == false)

    let emptyInput = CloudEmailAIReviewSupport.makeMailMessageInput(
      accountID: "acc-1",
      message: emptySubjectMsg
    )
    #expect(emptyInput.title == "promo@shop.test")
    #expect(emptyInput.riskOrConfidenceLabel.contains("safe"))

    let rowA = MailSenderGroupRowModel(
      accountID: "acc-1",
      accountEmail: "u@icloud.com",
      provider: .iCloud,
      group: MailSenderGroup(
        senderEmail: "fin@corp.cn", senderName: "", primaryCategory: .largeAttachments,
        messageCount: 1, totalBytes: 90_000, attachmentBytes: 40_000, oldestAgeDays: 40,
        supportsOneClickUnsubscribe: false, unsubscribeTarget: nil, messages: [chineseInvoice]
      ),
      visibleMessages: [chineseInvoice],
      isUnsubscribed: false
    )
    let rowB = MailSenderGroupRowModel(
      accountID: "acc-1",
      accountEmail: "u@icloud.com",
      provider: .iCloud,
      group: MailSenderGroup(
        senderEmail: "promo@shop.test", senderName: "Shop", primaryCategory: .draftsAndTrash,
        messageCount: 1, totalBytes: 12_000, attachmentBytes: 0, oldestAgeDays: 90,
        supportsOneClickUnsubscribe: true, unsubscribeTarget: nil, messages: [emptySubjectMsg]
      ),
      visibleMessages: [emptySubjectMsg],
      isUnsubscribed: false
    )

    let batchInputs = CloudEmailAIReviewSupport.makeMailBatchInputs(
      rows: [rowA, rowB],
      expandedSenderKeys: [rowA.id]
    )
    #expect(batchInputs.count == 3)
    let visibleIDs = CloudEmailAIReviewSupport.mailVisibleItemIDs(
      rows: [rowA, rowB],
      expandedSenderKeys: [rowA.id]
    )
    #expect(visibleIDs.count == 3)

    let coordinator = Self.makeCoordinator(verdictsByID: [
      "id:safe": (.safeToProceed, 0.92),
      "id:caution": (.reviewCarefully, 0.85),
      "id:keep": (.recommendKeep, 0.95),
      "id:susp": (.suspicious, 0.88),
      "id:unc": (.uncertain, 0.40),
    ])
    let reviewInputs = ["id:safe", "id:caution", "id:keep", "id:susp", "id:unc"].map {
      AIReviewItemInput(id: $0, title: $0)
    }
    _ = await coordinator.review(domain: .cloudAndEmail, items: reviewInputs)

    let tallied = CloudEmailAIReviewSupport.batchCounts(
      for: ["id:safe", "id:caution", "id:keep", "id:susp", "id:unc", "id:missing"],
      coordinator: coordinator
    )
    #expect(
      tallied == CloudEmailAIReviewCounts(safe: 1, caution: 1, keep: 1, suspicious: 1, uncertain: 1)
    )
    #expect(tallied.total == 5)
  }

  /// 验证扁平云端大文件/陈旧文件安全选择以及邮箱 0.75 置信度门限与超 5 封不级联护栏。
  @Test("Flat remote selection and mail 0.75 confidence and >5 message non-cascade guardrails")
  func flatRemoteAndMailConfidenceGuardrails() async {
    let okLarge = RemoteCloudFile(
      remoteID: "r-ok", provider: .googleDrive, name: "Big.mov", pathDisplay: "/Big.mov",
      sizeBytes: 100_000, modifiedEpochSecs: 1_760_000_000, ageDays: 200
    )
    let trashedLarge = RemoteCloudFile(
      remoteID: "r-trash", provider: .googleDrive, name: "Old.mov", pathDisplay: "/Trash/Old.mov",
      sizeBytes: 100_000, modifiedEpochSecs: 1_760_000_000, ageDays: 200, isTrashed: true
    )
    let okStale = RemoteCloudFile(
      remoteID: "r-stale", provider: .oneDrive, name: "Stale.zip", pathDisplay: "/Stale.zip",
      sizeBytes: 80_000, modifiedEpochSecs: 1_750_000_000, ageDays: 300
    )
    let msgsSix = (0..<6).map { idx in
      MailClassifiedMessage(
        id: "six-\(idx)", uid: UInt32(idx + 1), mailbox: "INBOX",
        senderEmail: "bulk@promo.test", senderName: "Bulk", subject: "Deal \(idx)",
        receivedEpochSecs: 1_760_000_000, ageDays: 100, sizeBytes: 10_000,
        attachmentBytes: 0, category: .oldPromotions, reason: "Rule", isSeen: true
      )
    }
    let sixRow = MailSenderGroupRowModel(
      accountID: "acc-bulk", accountEmail: "u@icloud.com", provider: .iCloud,
      group: MailSenderGroup(
        senderEmail: "bulk@promo.test", senderName: "Bulk", primaryCategory: .oldPromotions,
        messageCount: 6, totalBytes: 60_000, attachmentBytes: 0, oldestAgeDays: 100,
        supportsOneClickUnsubscribe: true, unsubscribeTarget: nil, messages: msgsSix
      ),
      visibleMessages: msgsSix,
      isUnsubscribed: false
    )

    let largeKey = CloudEmailAIReviewSupport.remoteFileItemID(for: okLarge)
    let trashKey = CloudEmailAIReviewSupport.remoteFileItemID(for: trashedLarge)
    let staleKey = CloudEmailAIReviewSupport.remoteFileItemID(for: okStale)
    let senderKey = CloudEmailAIReviewSupport.mailSenderGroupItemID(for: sixRow)
    let highConfMsgKey = CloudEmailAIReviewSupport.mailMessageItemID(
      accountID: "acc-bulk", messageID: "six-0"
    )
    let lowConfMsgKey = CloudEmailAIReviewSupport.mailMessageItemID(
      accountID: "acc-bulk", messageID: "six-1"
    )

    let coordinator = Self.makeCoordinator(verdictsByID: [
      largeKey: (.safeToProceed, 0.91),
      trashKey: (.safeToProceed, 0.95),
      staleKey: (.safeToProceed, 0.88),
      senderKey: (.safeToProceed, 0.95),
      highConfMsgKey: (.safeToProceed, 0.86),
      lowConfMsgKey: (.safeToProceed, 0.60),
    ])
    _ = await coordinator.review(
      domain: .cloudAndEmail,
      items: [
        CloudEmailAIReviewSupport.makeRemoteFileInput(okLarge),
        CloudEmailAIReviewSupport.makeRemoteFileInput(trashedLarge),
        CloudEmailAIReviewSupport.makeRemoteFileInput(okStale),
        CloudEmailAIReviewSupport.makeMailSenderGroupInput(sixRow),
        CloudEmailAIReviewSupport.makeMailMessageInput(accountID: "acc-bulk", message: msgsSix[0]),
        CloudEmailAIReviewSupport.makeMailMessageInput(accountID: "acc-bulk", message: msgsSix[1]),
      ]
    )

    #expect(
      CloudEmailAIReviewSupport.safeSelectableRemoteFileIDs(
        tab: .largeFiles, largeFiles: [okLarge, trashedLarge], staleFiles: [okStale],
        duplicateGroups: [], coordinator: coordinator
      ) == [okLarge.id]
    )
    #expect(
      CloudEmailAIReviewSupport.safeSelectableRemoteFileIDs(
        tab: .staleFiles, largeFiles: [okLarge, trashedLarge], staleFiles: [okStale],
        duplicateGroups: [], coordinator: coordinator
      ) == [okStale.id]
    )
    let expectedHighKey = MailCleanupStore.messageSelectionKey(
      accountID: "acc-bulk", messageID: "six-0"
    )
    #expect(
      CloudEmailAIReviewSupport.safeSelectableMailMessageKeys(
        from: [sixRow], coordinator: coordinator
      ) == [expectedHighKey]
    )
  }

  /// 验证 triggerReview 在空列表、无快捷配置回调的未配置状态与已配置异步复核三条路径的正确行为。
  @Test(
    "triggerReview handles empty no-op, unconfigured without configActions, and configured review")
  func triggerReviewAllDispatchPaths() async {
    let okLarge = RemoteCloudFile(
      remoteID: "r-trig", provider: .googleDrive, name: "Clip.mov", pathDisplay: "/Clip.mov",
      sizeBytes: 100_000, modifiedEpochSecs: 1_760_000_000, ageDays: 200
    )
    let largeKey = CloudEmailAIReviewSupport.remoteFileItemID(for: okLarge)
    let input = CloudEmailAIReviewSupport.makeRemoteFileInput(okLarge)

    let unconfigured = Self.makeCoordinator(verdictsByID: [:], configured: false)
    CloudEmailAIReviewSupport.triggerReview(
      coordinator: unconfigured,
      configActions: nil,
      items: []
    )
    #expect(unconfigured.domainError(for: .cloudAndEmail) == nil)

    CloudEmailAIReviewSupport.triggerReview(
      coordinator: unconfigured,
      configActions: nil,
      items: [input]
    )
    let unconfiguredErrored = await waitForCloudCondition {
      unconfigured.domainError(for: .cloudAndEmail) != nil
    }
    #expect(unconfiguredErrored)

    let configured = Self.makeCoordinator(verdictsByID: [largeKey: (.safeToProceed, 0.90)])
    CloudEmailAIReviewSupport.triggerReview(
      coordinator: configured,
      configActions: nil,
      items: [input]
    )
    let reviewed = await waitForCloudCondition {
      configured.verdict(for: largeKey, in: .cloudAndEmail)?.verdict == .safeToProceed
    }
    #expect(reviewed)
  }
}
