// 定义统一 AI 复核业务域、审阅结论模型、批次结果、历史记录与全脱敏错误类型。

import Foundation

/// 标识应用内支持 AI 辅助复核的 13 个核心业务域。
public enum AIReviewDomain: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
  case deepCleanup = "deep_cleanup"
  case softwareLeftovers = "software_leftovers"
  case softwareSecurity = "software_security"
  case softwareExtensions = "software_extensions"
  case clutterSimilarImages = "clutter_similar_images"
  case clutterFiles = "clutter_files"
  case protectionMalware = "protection_malware"
  case protectionPermissions = "protection_permissions"
  case protectionPrivacy = "protection_privacy"
  case performanceStartupAndProcesses = "performance_startup_and_processes"
  case spaceLens = "space_lens"
  case cloudAndEmail = "cloud_and_email"
  case smartCareSummary = "smart_care_summary"

  public var id: String { rawValue }

  public var displayName: String {
    AIReviewLabels.domainDisplayName(self)
  }
}

/// 表示 AI 对单条清理或安全条目给出的结构化审阅结论等级。
public enum AIReviewVerdictKind: String, CaseIterable, Codable, Hashable, Sendable {
  case safeToProceed = "safe_to_proceed"
  case reviewCarefully = "review_carefully"
  case recommendKeep = "recommend_keep"
  case suspicious = "suspicious"
  case uncertain = "uncertain"

  public var displayName: String {
    AIReviewLabels.verdictDisplayName(self)
  }

  public var shortBadgeLabel: String {
    AIReviewLabels.verdictShortBadge(self)
  }

  public var systemImage: String {
    switch self {
    case .safeToProceed:
      return "checkmark.shield.fill"
    case .reviewCarefully:
      return "exclamationmark.triangle.fill"
    case .recommendKeep:
      return "lock.shield.fill"
    case .suspicious:
      return "xmark.shield.fill"
    case .uncertain:
      return "questionmark.circle.fill"
    }
  }

  public var isSafeForAutoSelection: Bool {
    self == .safeToProceed
  }
}

/// 封装提交给 AI 复核引擎的单条待评估元数据条目（仅元数据与可选已授权缩略图）。
public struct AIReviewItemInput: Identifiable, Hashable, Sendable {
  public let id: String
  public let title: String
  public let subtitle: String
  public let path: String?
  public let sizeBytes: UInt64?
  public let categoryLabel: String
  public let riskOrConfidenceLabel: String
  public let actionSummary: String
  public let metadata: [String: String]
  public let thumbnailJPEGData: Data?

  /// 初始化单条提交给 AI 复核的结构化输入对象。
  public init(
    id: String,
    title: String,
    subtitle: String = "",
    path: String? = nil,
    sizeBytes: UInt64? = nil,
    categoryLabel: String = "",
    riskOrConfidenceLabel: String = "",
    actionSummary: String = "",
    metadata: [String: String] = [:],
    thumbnailJPEGData: Data? = nil
  ) {
    self.id = id
    self.title = title
    self.subtitle = subtitle
    self.path = path
    self.sizeBytes = sizeBytes
    self.categoryLabel = categoryLabel
    self.riskOrConfidenceLabel = riskOrConfidenceLabel
    self.actionSummary = actionSummary
    self.metadata = metadata
    self.thumbnailJPEGData = thumbnailJPEGData
  }

  /// 返回剥离缩略图字节后的纯元数据副本，用于未授权缩略图或非图片域的纵深防御。
  public func strippingThumbnail() -> AIReviewItemInput {
    AIReviewItemInput(
      id: id,
      title: title,
      subtitle: subtitle,
      path: path,
      sizeBytes: sizeBytes,
      categoryLabel: categoryLabel,
      riskOrConfidenceLabel: riskOrConfidenceLabel,
      actionSummary: actionSummary,
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }
}

/// 保存单条业务记录经大模型分析后得到的结构化复核结论与建议动作。
public struct AIReviewVerdict: Identifiable, Codable, Equatable, Hashable, Sendable {
  public var id: String { itemID }

  public let itemID: String
  public let verdict: AIReviewVerdictKind
  public let confidence: Double
  public let summary: String
  public let rationale: String
  public let suggestedAction: String
  public let provider: AIProviderKind
  public let modelID: String
  public let reviewedAtEpochSecs: Int64

  public var confidencePercent: Int {
    Int((confidence * 100.0).rounded())
  }

  /// 初始化单条 AI 复核结论并将置信度规范钳制至 0...1 闭区间。
  public init(
    itemID: String,
    verdict: AIReviewVerdictKind,
    confidence: Double,
    summary: String,
    rationale: String,
    suggestedAction: String,
    provider: AIProviderKind,
    modelID: String,
    reviewedAtEpochSecs: Int64
  ) {
    self.itemID = itemID
    self.verdict = verdict
    self.confidence = Self.clampConfidence(confidence)
    self.summary = summary
    self.rationale = rationale
    self.suggestedAction = suggestedAction
    self.provider = provider
    self.modelID = modelID
    self.reviewedAtEpochSecs = reviewedAtEpochSecs
  }

  /// 从持久化或外部编码数据解码结论并保证置信度处于有效范围。
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let itemID = try container.decode(String.self, forKey: .itemID)
    let verdict = try container.decode(AIReviewVerdictKind.self, forKey: .verdict)
    let rawConfidence = try container.decode(Double.self, forKey: .confidence)
    let summary = try container.decode(String.self, forKey: .summary)
    let rationale = try container.decode(String.self, forKey: .rationale)
    let suggestedAction = try container.decode(String.self, forKey: .suggestedAction)
    let provider = try container.decode(AIProviderKind.self, forKey: .provider)
    let modelID = try container.decode(String.self, forKey: .modelID)
    let reviewedAtEpochSecs = try container.decode(Int64.self, forKey: .reviewedAtEpochSecs)
    self.init(
      itemID: itemID,
      verdict: verdict,
      confidence: rawConfidence,
      summary: summary,
      rationale: rationale,
      suggestedAction: suggestedAction,
      provider: provider,
      modelID: modelID,
      reviewedAtEpochSecs: reviewedAtEpochSecs
    )
  }

  /// 将原始置信度安全归一至 0...1（兼容模型返回百分制置信度，非有限浮点数回退 0.5）。
  public static func clampConfidence(_ value: Double) -> Double {
    guard value.isFinite else { return 0.5 }
    if value > 2.0 && value <= 100.0 {
      return min(max(value / 100.0, 0.0), 1.0)
    }
    return min(max(value, 0.0), 1.0)
  }
}

/// 汇总单次批量 AI 复核调用返回的全部条目结论与元信息。
public struct AIReviewBatchResult: Equatable, Sendable {
  public let domain: AIReviewDomain
  public let verdicts: [AIReviewVerdict]
  public let batchSummary: String?
  public let provider: AIProviderKind
  public let modelID: String
  public let usedThumbnails: Bool
  public let reviewedAtEpochSecs: Int64

  /// 初始化单次批量 AI 复核结果。
  public init(
    domain: AIReviewDomain,
    verdicts: [AIReviewVerdict],
    batchSummary: String?,
    provider: AIProviderKind,
    modelID: String,
    usedThumbnails: Bool,
    reviewedAtEpochSecs: Int64
  ) {
    self.domain = domain
    self.verdicts = verdicts
    self.batchSummary = batchSummary
    self.provider = provider
    self.modelID = modelID
    self.usedThumbnails = usedThumbnails
    self.reviewedAtEpochSecs = reviewedAtEpochSecs
  }
}

/// 记录最近一次 AI 复核会话的统计分布摘要以便在 AI 助手中心回溯查看。
public struct AIReviewSessionRecord: Identifiable, Equatable, Sendable {
  public let id: String
  public let domain: AIReviewDomain
  public let itemCount: Int
  public let safeCount: Int
  public let cautionCount: Int
  public let keepCount: Int
  public let suspiciousCount: Int
  public let provider: AIProviderKind
  public let modelID: String
  public let summary: String?
  public let reviewedAtEpochSecs: Int64

  /// 初始化单条 AI 复核历史会话记录。
  public init(
    id: String = UUID().uuidString,
    domain: AIReviewDomain,
    itemCount: Int,
    safeCount: Int,
    cautionCount: Int,
    keepCount: Int,
    suspiciousCount: Int,
    provider: AIProviderKind,
    modelID: String,
    summary: String?,
    reviewedAtEpochSecs: Int64
  ) {
    self.id = id
    self.domain = domain
    self.itemCount = itemCount
    self.safeCount = safeCount
    self.cautionCount = cautionCount
    self.keepCount = keepCount
    self.suspiciousCount = suspiciousCount
    self.provider = provider
    self.modelID = modelID
    self.summary = summary
    self.reviewedAtEpochSecs = reviewedAtEpochSecs
  }
}

/// 统一表示 AI 提供商鉴权、网络传输、OAuth、解析与限流异常，所有输出严格脱敏。
public enum AIReviewError:
  Error, LocalizedError, CustomStringConvertible, CustomDebugStringConvertible, Equatable, Sendable
{
  case notConfigured(AIProviderKind)
  case invalidEndpoint(String)
  case invalidAPIKey
  case oauthFailed(String)
  case oauthCancelled
  case oauthPortInUse(UInt16)
  case codexAuthImportFailed(String)
  case httpError(statusCode: Int, message: String)
  case networkFailure(String)
  case invalidResponse(String)
  case responseTooLarge(Int)
  case redirectBlocked(String)
  case rateLimited(String)

  public var errorDescription: String? {
    AIReviewLabels.errorDescription(for: self)
  }

  public var description: String {
    AIReviewLabels.errorDescription(for: self)
  }

  public var debugDescription: String {
    AITokenRedactor.redact("AIReviewError(\(AIReviewLabels.errorDescription(for: self)))")
  }
}
