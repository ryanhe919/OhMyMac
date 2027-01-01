// 提供第三方云盘、本地云盘与邮箱清理的严格纯元数据 AI 复核输入构造与安全勾选逻辑。

import CryptoKit
import Foundation
import OhMyMacCore
import OhMyMacUI

/// 汇总云盘与邮箱模块指定条目集合在各档 AI 审核结论下的分布计数。
public struct CloudEmailAIReviewCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  /// 初始化云盘与邮箱各档 AI 结论统计计数。
  public init(
    safe: Int = 0,
    caution: Int = 0,
    keep: Int = 0,
    suspicious: Int = 0,
    uncertain: Int = 0
  ) {
    self.safe = safe
    self.caution = caution
    self.keep = keep
    self.suspicious = suspicious
    self.uncertain = uncertain
  }

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }
}

/// 封装第三方云盘直连、本地云盘与邮箱智能清理的严格元数据 AI 复核辅助工具。
public enum CloudEmailAIReviewSupport {
  public static let maxBatchItems = 35  // 单次批量提交 AI 审核的最大条目数量上限
  static let maxSampleSubjects = 5  // 发件人分组摘要中附带的最大邮件主题样本数
  private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)  // 十六进制编码查找表

  /// 将核心审阅结论等级映射为界面展示语义档位。
  public static func verdictTone(for kind: AIReviewVerdictKind) -> AIVerdictTone {
    switch kind {
    case .safeToProceed: .safe
    case .reviewCarefully: .caution
    case .recommendKeep: .keep
    case .suspicious: .suspicious
    case .uncertain: .uncertain
    }
  }

  /// 生成用于横幅与详情卡片展示的模型提供商与模型名组合标签。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 生成扁平云端文件（大文件/陈旧文件）条目的稳定 AI 缓存标识。
  public static func remoteFileItemID(for file: RemoteCloudFile) -> String {
    "remote:file:\(file.id)"
  }

  /// 生成云端重复文件分组头的稳定 AI 缓存标识。
  public static func remoteDuplicateGroupItemID(for group: RemoteCloudDuplicateGroup) -> String {
    "remote:dupgroup:\(group.id)"
  }

  /// 生成云端重复分组内单条副本成员的稳定 AI 缓存标识。
  public static func remoteDuplicateMemberItemID(
    groupID: String,
    file: RemoteCloudFile
  ) -> String {
    "remote:dup:\(groupID):\(file.id)"
  }

  /// 生成本地 FileProvider 与 iCloud 文件条目的脱敏稳定 AI 缓存标识。
  public static func localCloudItemID(for item: CloudStorageItem) -> String {
    let digest = SHA256.hash(data: Data(item.id.utf8))
    var utf8: [UInt8] = []
    utf8.reserveCapacity(43)
    utf8.append(contentsOf: "localcloud:".utf8)
    for byte in digest.prefix(16) {
      utf8.append(hexDigits[Int(byte >> 4)])
      utf8.append(hexDigits[Int(byte & 0x0F)])
    }
    return String(decoding: utf8, as: UTF8.self)
  }

  /// 生成邮箱清理发件人分组行的稳定 AI 缓存标识。
  public static func mailSenderGroupItemID(for row: MailSenderGroupRowModel) -> String {
    "mail:sender:\(row.id)"
  }

  /// 生成邮箱清理单封邮件条目的稳定 AI 缓存标识。
  public static func mailMessageItemID(accountID: String, messageID: String) -> String {
    "mail:msg:\(accountID)::\(messageID)"
  }

  /// 从单条第三方云盘大文件或陈旧文件构造严格纯元数据 AI 复核输入。
  public static func makeRemoteFileInput(_ file: RemoteCloudFile) -> AIReviewItemInput {
    let riskLabel = file.isTrashed ? "trash read-only" : "caution large stale review"
    var metadata: [String: String] = [
      "provider": file.provider.rawValue,
      "pathDisplay": file.pathDisplay,
      "sizeBytes": "\(file.sizeBytes)",
      "ageDays": "\(file.ageDays)",
      "isTrashed": file.isTrashed ? "true" : "false",
      "hasContentHash": (file.contentHash?.isEmpty == false) ? "true" : "false",
    ]
    if let mimeType = file.mimeType, !mimeType.isEmpty {
      metadata["mimeType"] = mimeType
    }
    return AIReviewItemInput(
      id: remoteFileItemID(for: file),
      title: file.name,
      subtitle: "\(file.provider.displayName) · \(file.pathDisplay)",
      path: file.pathDisplay,
      sizeBytes: file.sizeBytes,
      categoryLabel: "remote_cloud_file",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Assess whether moving this remote cloud file to cloud trash is safe",
      metadata: metadata
    )
  }

  /// 从云端重复文件分组构造元数据 AI 复核输入，重点标注内容哈希与同名同大小匹配差异。
  public static func makeRemoteDuplicateGroupInput(
    _ group: RemoteCloudDuplicateGroup
  ) -> AIReviewItemInput {
    let isNameSize = group.matchKind == .nameAndSize
    let riskLabel =
      isNameSize
      ? "caution review name_and_size_match_only"
      : "safe duplicate content_hash_verified"
    let primaryName = group.primaryFile?.name ?? group.groupID
    let metadata: [String: String] = [
      "provider": group.provider.rawValue,
      "matchKind": group.matchKind.rawValue,
      "fileCount": "\(group.files.count)",
      "sizeBytes": "\(group.sizeBytes)",
      "reclaimableBytes": "\(group.reclaimableBytes)",
      "primaryPath": group.primaryFile?.pathDisplay ?? "",
      "confidenceWarning": isNameSize ? "name_and_size_not_hash_verified" : "content_hash_verified",
    ]
    return AIReviewItemInput(
      id: remoteDuplicateGroupItemID(for: group),
      title: primaryName,
      subtitle:
        "\(group.provider.displayName) · \(group.files.count) copies (\(group.matchKind.rawValue))",
      path: group.primaryFile?.pathDisplay,
      sizeBytes: group.reclaimableBytes,
      categoryLabel: "remote_cloud_duplicate_group",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Verify duplicate confidence and keep primary index-0 copy untouched",
      metadata: metadata
    )
  }

  /// 从云端重复分组内单条成员文件构造元数据 AI 复核输入并显式标注首位主副本标志。
  public static func makeRemoteDuplicateMemberInput(
    _ file: RemoteCloudFile,
    group: RemoteCloudDuplicateGroup,
    isPrimary: Bool
  ) -> AIReviewItemInput {
    let riskLabel = duplicateMemberRiskLabel(matchKind: group.matchKind, isPrimary: isPrimary)
    var metadata: [String: String] = [
      "provider": file.provider.rawValue,
      "pathDisplay": file.pathDisplay,
      "sizeBytes": "\(file.sizeBytes)",
      "ageDays": "\(file.ageDays)",
      "matchKind": group.matchKind.rawValue,
      "isPrimary": isPrimary ? "true" : "false",
      "copyRole": isPrimary ? "primary_keep_newest" : "redundant_copy",
    ]
    if let mimeType = file.mimeType, !mimeType.isEmpty {
      metadata["mimeType"] = mimeType
    }
    return AIReviewItemInput(
      id: remoteDuplicateMemberItemID(groupID: group.id, file: file),
      title: file.name,
      subtitle:
        "\(file.provider.displayName) · \(isPrimary ? "Primary (index 0)" : "Duplicate copy")",
      path: file.pathDisplay,
      sizeBytes: file.sizeBytes,
      categoryLabel: "remote_cloud_duplicate_member",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: isPrimary
        ? "Primary newest copy: always keep untouched"
        : "Redundant duplicate copy: verify match confidence before moving to cloud trash",
      metadata: metadata
    )
  }

  /// 按当前云端直连标签页构造批量 AI 审核的纯元数据输入数组与对应缓存 ID 列表。
  public static func makeRemoteBatchInputs(
    tab: RemoteCloudFindingsTab,
    largeFiles: [RemoteCloudFile],
    staleFiles: [RemoteCloudFile],
    duplicateGroups: [RemoteCloudDuplicateGroup]
  ) -> [AIReviewItemInput] {
    switch tab {
    case .largeFiles:
      return Array(largeFiles.prefix(maxBatchItems)).map(makeRemoteFileInput(_:))
    case .staleFiles:
      return Array(staleFiles.prefix(maxBatchItems)).map(makeRemoteFileInput(_:))
    case .duplicates:
      var inputs: [AIReviewItemInput] = []
      for group in duplicateGroups {
        guard inputs.count < maxBatchItems else { break }
        inputs.append(makeRemoteDuplicateGroupInput(group))
        for (index, file) in group.files.enumerated() where inputs.count < maxBatchItems {
          inputs.append(
            makeRemoteDuplicateMemberInput(file, group: group, isPrimary: index == 0)
          )
        }
      }
      return inputs
    case .cloudTrash:
      return []
    }
  }

  /// 返回当前云端直连标签页对应的全部已可见 AI 缓存标识列表。
  public static func remoteVisibleItemIDs(
    tab: RemoteCloudFindingsTab,
    largeFiles: [RemoteCloudFile],
    staleFiles: [RemoteCloudFile],
    duplicateGroups: [RemoteCloudDuplicateGroup]
  ) -> [String] {
    switch tab {
    case .largeFiles:
      return largeFiles.map(remoteFileItemID(for:))
    case .staleFiles:
      return staleFiles.map(remoteFileItemID(for:))
    case .duplicates:
      var ids: [String] = []
      for group in duplicateGroups {
        ids.append(remoteDuplicateGroupItemID(for: group))
        for file in group.files {
          ids.append(remoteDuplicateMemberItemID(groupID: group.id, file: file))
        }
      }
      return ids
    case .cloudTrash:
      return []
    }
  }

  /// 从本地云盘文件元数据及可选上传安全探测结果构造辅助“驱逐 vs 删除”决策的纯元数据输入。
  public static func makeLocalCloudItemInput(
    _ item: CloudStorageItem,
    safetyCheck: CloudEvictionSafetyCheck? = nil
  ) -> AIReviewItemInput {
    let riskLabel = localCloudRiskLabel(item: item, safetyCheck: safetyCheck)
    var metadata: [String: String] = [
      "provider": item.provider.rawValue,
      "relativePath": item.relativePath,
      "logicalBytes": "\(item.logicalBytes)",
      "physicalBytes": "\(item.physicalBytes)",
      "ageDays": "\(item.ageDays)",
      "supportsSafeEviction": item.supportsSafeEviction ? "true" : "false",
      "isDataless": item.isDataless ? "true" : "false",
    ]
    if let safetyCheck {
      metadata["evictionProbeCanEvict"] = safetyCheck.canEvict ? "true" : "false"
      if let reason = safetyCheck.blockReason {
        metadata["evictionBlockReason"] = reason.localizedDescription
      }
    }
    return AIReviewItemInput(
      id: localCloudItemID(for: item),
      title: item.displayName,
      subtitle: "\(item.provider.displayName) · \(item.relativePath)",
      path: item.relativePath,
      sizeBytes: item.isDataless ? item.logicalBytes : item.physicalBytes,
      categoryLabel: "local_cloud_item",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: item.supportsSafeEviction
        ? "Advise Safe Local Eviction (keep in iCloud) vs Delete Everywhere"
        : "FileProvider local copy: advise whether keeping or deleting everywhere is safer",
      metadata: metadata
    )
  }

  /// 从邮箱发件人聚合分组构造严格零正文纯元数据 AI 复核输入（绝不包含任何邮件正文）。
  public static func makeMailSenderGroupInput(
    _ row: MailSenderGroupRowModel,
    sampleAttachments: [MailAttachmentMeta] = []
  ) -> AIReviewItemInput {
    let sampleSubjects = row.visibleMessages
      .prefix(maxSampleSubjects)
      .map(\.subject)
      .filter { !$0.isEmpty }
    let mailboxes = Array(Set(row.visibleMessages.map(\.mailbox))).sorted()
    let riskLabel = mailRiskLabel(
      category: row.group.primaryCategory,
      subjects: sampleSubjects,
      senderEmail: row.group.senderEmail
    )
    var metadata: [String: String] = [
      "senderName": row.group.senderName,
      "senderEmail": row.group.senderEmail,
      "primaryCategory": row.group.primaryCategory.rawValue,
      "messageCount": "\(row.visibleMessages.count)",
      "totalBytes": "\(row.visibleTotalBytes)",
      "attachmentBytes": "\(row.visibleAttachmentBytes)",
      "oldestAgeDays": "\(row.oldestVisibleAgeDays)",
      "supportsOneClickUnsubscribe": row.group.supportsOneClickUnsubscribe ? "true" : "false",
      "mailboxes": mailboxes.joined(separator: ", "),
    ]
    if !sampleSubjects.isEmpty {
      metadata["sampleSubjects"] = sampleSubjects.joined(separator: " | ")
    }
    if !sampleAttachments.isEmpty {
      let summary = sampleAttachments.prefix(5).map { "\($0.filename) (\($0.mimeType))" }
      metadata["sampleAttachments"] = summary.joined(separator: "; ")
    }
    return AIReviewItemInput(
      id: mailSenderGroupItemID(for: row),
      title: row.group.senderName.isEmpty ? row.group.senderEmail : row.group.senderName,
      subtitle: "\(row.group.senderEmail) · \(row.group.primaryCategory.rawValue)",
      path: nil,
      sizeBytes: row.visibleTotalBytes,
      categoryLabel: "mail_sender_\(row.group.primaryCategory.rawValue)",
      riskOrConfidenceLabel: riskLabel,
      actionSummary:
        "Detect misclassified invoices, receipts, bills, security or personal mail before archiving/trashing",
      metadata: metadata
    )
  }

  /// 从单封已分类邮件构造严格零正文纯元数据 AI 复核输入（仅发件人、主题、类别与附件元数据）。
  public static func makeMailMessageInput(
    accountID: String,
    message: MailClassifiedMessage,
    attachments: [MailAttachmentMeta] = []
  ) -> AIReviewItemInput {
    let riskLabel = mailRiskLabel(
      category: message.category,
      subjects: [message.subject],
      senderEmail: message.senderEmail
    )
    var metadata: [String: String] = [
      "senderName": message.senderName,
      "senderEmail": message.senderEmail,
      "subject": message.subject,
      "mailbox": message.mailbox,
      "category": message.category.rawValue,
      "ageDays": "\(message.ageDays)",
      "sizeBytes": "\(message.sizeBytes)",
      "attachmentBytes": "\(message.attachmentBytes)",
      "isSeen": message.isSeen ? "true" : "false",
      "isInTrash": message.isInTrash ? "true" : "false",
    ]
    if !attachments.isEmpty {
      let summary = attachments.prefix(5).map { "\($0.filename) (\($0.mimeType))" }
      metadata["attachments"] = summary.joined(separator: "; ")
    }
    return AIReviewItemInput(
      id: mailMessageItemID(accountID: accountID, messageID: message.id),
      title: message.subject.isEmpty ? message.senderEmail : message.subject,
      subtitle: "\(message.senderName) <\(message.senderEmail)>",
      path: nil,
      sizeBytes: message.sizeBytes,
      categoryLabel: "mail_message_\(message.category.rawValue)",
      riskOrConfidenceLabel: riskLabel,
      actionSummary:
        "Verify email is not an invoice, receipt, tax, security or personal message before cleanup",
      metadata: metadata
    )
  }

  /// 为邮箱清理视图构造包含可见发件人分组与已展开子邮件的纯元数据批量复核输入。
  public static func makeMailBatchInputs(
    rows: [MailSenderGroupRowModel],
    expandedSenderKeys: Set<String>
  ) -> [AIReviewItemInput] {
    var inputs: [AIReviewItemInput] = []
    for row in rows {
      guard inputs.count < maxBatchItems else { break }
      inputs.append(makeMailSenderGroupInput(row))
      if expandedSenderKeys.contains(row.id) {
        for message in row.visibleMessages where inputs.count < maxBatchItems {
          inputs.append(makeMailMessageInput(accountID: row.accountID, message: message))
        }
      }
    }
    return inputs
  }

  /// 返回邮箱清理视图中全部发件人分组及可见邮件对应的 AI 缓存标识集合。
  public static func mailVisibleItemIDs(
    rows: [MailSenderGroupRowModel],
    expandedSenderKeys: Set<String>
  ) -> [String] {
    var ids: [String] = []
    for row in rows {
      ids.append(mailSenderGroupItemID(for: row))
      if expandedSenderKeys.contains(row.id) {
        for message in row.visibleMessages {
          ids.append(mailMessageItemID(accountID: row.accountID, messageID: message.id))
        }
      }
    }
    return ids
  }

  /// 根据云端重复成员是否为主副本及匹配方式生成语义风险标签。
  private static func duplicateMemberRiskLabel(
    matchKind: RemoteCloudDuplicateMatchKind,
    isPrimary: Bool
  ) -> String {
    if isPrimary {
      return "primary keep newest"
    }
    if matchKind == .nameAndSize {
      return "caution review name_and_size_only"
    }
    return "safe duplicate content_hash"
  }

  /// 根据本地云盘项是否占位及实时上传探测状态构造风险标签。
  private static func localCloudRiskLabel(
    item: CloudStorageItem,
    safetyCheck: CloudEvictionSafetyCheck?
  ) -> String {
    if item.isDataless {
      return "keep cloud_only_dataless"
    }
    if let safetyCheck, !safetyCheck.canEvict {
      return "protected keep upload_pending"
    }
    if item.supportsSafeEviction {
      return "safe cache evictable"
    }
    return "caution large review"
  }

  /// 根据邮件分类与主题元数据线索构造保守风险标签（绝不读取邮件正文）。
  private static func mailRiskLabel(
    category: MailCategory,
    subjects: [String],
    senderEmail: String
  ) -> String {
    let combined = (subjects + [senderEmail]).joined(separator: " ").lowercased()
    let keepSignals = [
      "invoice", "receipt", "billing", "statement", "tax", "security alert", "verification",
      "contract", "发票", "账单", "收据", "对账单", "安全告警", "合同",
    ]
    if keepSignals.contains(where: { combined.contains($0) }) {
      return "keep important receipt_or_security"
    }
    if category == .oldPromotions || category == .draftsAndTrash {
      return "safe low promotion_or_trash"
    }
    return "caution review mail"
  }
}
