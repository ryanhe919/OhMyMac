// 提供统一 AI 复核服务协议、按提供商路由与分批执行引擎，以及零网络确定性离线模拟服务。

import Foundation

/// 抽象统一的多提供商 AI 复核、模型发现与连通性测试服务边界。
public protocol AIReviewServicing: Sendable {
  /// 对指定业务域的一批元数据条目执行 AI 复核并返回聚合结论。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult

  /// 查询指定提供商当前可用的模型标识列表。
  func fetchModels(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async throws -> [String]

  /// 测试指定提供商的凭证与模型连通性并返回耗时和脱敏诊断信息。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult
}

/// 生产级 AI 复核路由服务，按激活提供商分发至对应客户端并自动按 `maxBatchSize` 切分大批量输入。
public final class LiveAIReviewService: AIReviewServicing, Sendable {
  private let openAIAPIClient: OpenAIAPIClient
  private let openAICodexClient: OpenAICodexClient
  private let googleAIStudioClient: GoogleAIStudioClient
  private let nowProvider: @Sendable () -> Int64

  /// 使用三个提供商客户端初始化生产级 AI 复核服务。
  public init(
    openAIAPIClient: OpenAIAPIClient,
    openAICodexClient: OpenAICodexClient,
    googleAIStudioClient: GoogleAIStudioClient,
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.openAIAPIClient = openAIAPIClient
    self.openAICodexClient = openAICodexClient
    self.googleAIStudioClient = googleAIStudioClient
    self.nowProvider = nowProvider
  }

  /// 按 `maxBatchSize` 自动分片调用激活提供商并在未授权缩略图时主动剥离图片数据。
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String? = nil
  ) async throws -> AIReviewBatchResult {
    let normalized = config.normalized()
    let modelID = normalized.selectedModel(for: normalized.activeProvider)
    guard !items.isEmpty else {
      return AIReviewBatchResult(
        domain: domain,
        verdicts: [],
        batchSummary: nil,
        provider: normalized.activeProvider,
        modelID: modelID,
        usedThumbnails: false,
        reviewedAtEpochSecs: nowProvider()
      )
    }
    let allowThumbs = domain == .clutterSimilarImages && normalized.allowSimilarImageThumbnails
    let preparedItems = allowThumbs ? items : items.map { $0.strippingThumbnail() }
    let chunks = Self.chunkItems(preparedItems, batchSize: normalized.maxBatchSize)
    var aggregatedVerdicts: [AIReviewVerdict] = []
    var summaries: [String] = []
    var usedAnyThumbnails = false
    var latestTimestamp = nowProvider()

    for chunk in chunks {
      try Task.checkCancellation()
      let batchResult = try await reviewSingleChunk(
        domain: domain,
        items: chunk,
        config: normalized,
        contextHint: contextHint
      )
      aggregatedVerdicts.append(contentsOf: batchResult.verdicts)
      if let summary = batchResult.batchSummary, !summary.isEmpty {
        summaries.append(summary)
      }
      usedAnyThumbnails = usedAnyThumbnails || batchResult.usedThumbnails
      latestTimestamp = batchResult.reviewedAtEpochSecs
    }

    let combinedSummary = summaries.isEmpty ? nil : summaries.joined(separator: " ")
    return AIReviewBatchResult(
      domain: domain,
      verdicts: aggregatedVerdicts,
      batchSummary: combinedSummary,
      provider: normalized.activeProvider,
      modelID: modelID,
      usedThumbnails: usedAnyThumbnails,
      reviewedAtEpochSecs: latestTimestamp
    )
  }

  /// 按目标提供商拉取远程模型列表（Codex OAuth 直接返回官方精选模型目录）。
  public func fetchModels(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async throws -> [String] {
    let normalized = config.normalized()
    switch provider {
    case .openAIAPI:
      return try await openAIAPIClient.fetchModels(baseURL: normalized.openAIAPIBaseURL)
    case .openAICodexOAuth:
      return AIProviderKind.openAICodexOAuth.presetModels.map(\.id)
    case .googleAIStudio:
      return try await googleAIStudioClient.fetchModels()
    }
  }

  /// 按目标提供商执行对应客户端的轻量连通性测试。
  public func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    let normalized = config.normalized()
    switch provider {
    case .openAIAPI:
      return await openAIAPIClient.testConnection(config: normalized)
    case .openAICodexOAuth:
      return await openAICodexClient.testConnection(config: normalized)
    case .googleAIStudio:
      return await googleAIStudioClient.testConnection(config: normalized)
    }
  }

  /// 将单个已切分批次路由至当前激活的提供商客户端。
  private func reviewSingleChunk(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    switch config.activeProvider {
    case .openAIAPI:
      return try await openAIAPIClient.review(
        domain: domain,
        items: items,
        config: config,
        contextHint: contextHint
      )
    case .openAICodexOAuth:
      return try await openAICodexClient.review(
        domain: domain,
        items: items,
        config: config,
        contextHint: contextHint
      )
    case .googleAIStudio:
      return try await googleAIStudioClient.review(
        domain: domain,
        items: items,
        config: config,
        contextHint: contextHint
      )
    }
  }

  /// 按最大批大小将输入数组顺序切分为非空分片。
  private static func chunkItems(
    _ items: [AIReviewItemInput],
    batchSize: Int
  ) -> [[AIReviewItemInput]] {
    let safeSize = max(1, batchSize)
    var chunks: [[AIReviewItemInput]] = []
    var start = 0
    while start < items.count {
      let end = min(start + safeSize, items.count)
      chunks.append(Array(items[start..<end]))
      start = end
    }
    return chunks
  }
}

/// 纯本地确定性离线 AI 复核模拟服务，不触发任何网络请求与 Keychain 访问。
public final class MockAIReviewService: AIReviewServicing, Sendable {
  private static let syntheticLatencyMillis = 42  // 模拟连接测试返回的固定耗时毫秒数
  private static let suspiciousKeywords = [  // 触发可疑威胁结论的启发式关键词集合
    "malware",
    "trojan",
    "adware",
    "unsigned",
    "quarantine",
    "critical",
    "high risk",
    "suspicious",
    "恶意",
    "木马",
    "未签名",
    "高危",
    "可疑",
  ]
  private static let keepKeywords = [  // 触发建议保留结论的启发式关键词集合
    "primary",
    "best",
    "keep",
    "protected",
    "system",
    "active",
    "essential",
    "apple",
    "主图",
    "最佳",
    "保留",
    "系统",
    "核心",
    "保护",
  ]
  private static let safeKeywords = [  // 触发可安全处理结论的启发式关键词集合
    "cache",
    "log",
    "temp",
    "tmp",
    "leftover",
    "orphan",
    "duplicate",
    "trash",
    "safe",
    "low",
    "deriveddata",
    "缓存",
    "日志",
    "残留",
    "重复",
    "安全",
    "低风险",
  ]
  private static let cautionKeywords = [  // 触发谨慎复核结论的启发式关键词集合
    "medium",
    "caution",
    "review",
    "large",
    "archive",
    "permission",
    "cookie",
    "startup",
    "中等",
    "谨慎",
    "确认",
    "大文件",
    "权限",
    "启动项",
  ]

  private let nowProvider: @Sendable () -> Int64

  /// 初始化离线确定性 AI 复核模拟服务。
  public init(
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.nowProvider = nowProvider
  }

  /// 基于条目风险标签、分类、标题与元数据执行纯离线启发式评估并输出双语结论。
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String? = nil
  ) async throws -> AIReviewBatchResult {
    let normalized = config.normalized()
    let provider = normalized.activeProvider
    let modelID = normalized.selectedModel(for: provider)
    let language = normalized.responseLanguageMode.resolvedAppLanguage
    let now = nowProvider()
    let usedThumbs = AIReviewPromptBuilder.shouldAttachThumbnails(
      domain: domain,
      config: normalized,
      items: items
    )

    var verdicts: [AIReviewVerdict] = []
    var safeCount = 0
    var keepCount = 0
    var suspiciousCount = 0

    for item in items {
      let (kind, confidence) = Self.classify(item: item, domain: domain)
      let copy = AIReviewLabels.mockVerdictCopy(
        verdict: kind,
        title: item.title,
        language: language
      )
      switch kind {
      case .safeToProceed:
        safeCount += 1
      case .recommendKeep:
        keepCount += 1
      case .suspicious:
        suspiciousCount += 1
      case .reviewCarefully, .uncertain:
        break
      }
      verdicts.append(
        AIReviewVerdict(
          itemID: item.id,
          verdict: kind,
          confidence: confidence,
          summary: copy.summary,
          rationale: copy.rationale,
          suggestedAction: copy.suggestedAction,
          provider: provider,
          modelID: modelID,
          reviewedAtEpochSecs: now
        )
      )
    }

    let summary =
      items.isEmpty
      ? nil
      : AIReviewLabels.mockBatchSummary(
        itemCount: items.count,
        safeCount: safeCount,
        keepCount: keepCount,
        suspiciousCount: suspiciousCount,
        language: language
      )
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: summary,
      provider: provider,
      modelID: modelID,
      usedThumbnails: usedThumbs,
      reviewedAtEpochSecs: now
    )
  }

  /// 直接返回指定提供商的预置模型标识列表而不访问网络。
  public func fetchModels(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async throws -> [String] {
    provider.presetModels.map(\.id)
  }

  /// 返回确定性的离线连通性测试成功结果。
  public func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    let modelID = config.normalized().selectedModel(for: provider)
    return AIConnectionTestResult(
      provider: provider,
      modelID: modelID,
      succeeded: true,
      latencyMillis: Self.syntheticLatencyMillis,
      message: AIReviewLabels.connectionTestSucceeded(
        modelID: modelID,
        latencyMillis: Self.syntheticLatencyMillis
      ),
      testedAtEpochSecs: nowProvider()
    )
  }

  /// 根据单条输入的风险标签、分类、元数据与业务域输出确定性结论与置信度。
  private static func classify(
    item: AIReviewItemInput,
    domain: AIReviewDomain
  ) -> (AIReviewVerdictKind, Double) {
    let metaJoined = item.metadata.values.joined(separator: " ")
    let corpus = [
      item.riskOrConfidenceLabel,
      item.categoryLabel,
      item.title,
      item.subtitle,
      item.actionSummary,
      metaJoined,
    ].joined(separator: " ").lowercased()

    if containsAny(corpus, keywords: suspiciousKeywords) {
      return (.suspicious, 0.91)
    }
    if containsAny(corpus, keywords: keepKeywords) {
      return (.recommendKeep, 0.89)
    }
    if containsAny(corpus, keywords: safeKeywords) {
      return (.safeToProceed, 0.92)
    }
    if containsAny(corpus, keywords: cautionKeywords) {
      return (.reviewCarefully, 0.78)
    }
    if domain == .protectionMalware || domain == .softwareSecurity {
      return (.reviewCarefully, 0.72)
    }
    return (.uncertain, 0.60)
  }

  /// 检查文本语料是否命中任一关键词。
  private static func containsAny(_ corpus: String, keywords: [String]) -> Bool {
    keywords.contains { corpus.contains($0) }
  }
}
