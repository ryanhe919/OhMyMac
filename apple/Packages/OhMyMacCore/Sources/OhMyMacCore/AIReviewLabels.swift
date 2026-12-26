// 集中提供 AI 复核助手、模型提供商、审阅结论、隐私提示与错误文案的统一双语本地化入口。

import Foundation

/// 提供跨界面与业务模块共享的 AI 复核本地化文案集合，确保中英文键值零遗漏零冗余。
public enum AIReviewLabels {
  public static var reviewButton: String { L10n.tr("ai.action.review") }
  public static var reviewingButton: String { L10n.tr("ai.action.reviewing") }
  public static var reReviewButton: String { L10n.tr("ai.action.reReview") }
  public static var selectSafeItemsButton: String { L10n.tr("ai.action.selectSafeItems") }
  public static var configureAIButton: String { L10n.tr("ai.action.configureAI") }
  public static var quickSetupButton: String { L10n.tr("ai.action.quickSetup") }
  public static var openModelSettingsButton: String { L10n.tr("ai.action.openModelSettings") }
  public static var testConnectionButton: String { L10n.tr("ai.action.testConnection") }
  public static var testingConnectionButton: String { L10n.tr("ai.action.testingConnection") }
  public static var refreshModelsButton: String { L10n.tr("ai.action.refreshModels") }
  public static var signInCodexButton: String { L10n.tr("ai.action.signInCodex") }
  public static var importCodexCLIButton: String { L10n.tr("ai.action.importCodexCLI") }
  public static var disconnectButton: String { L10n.tr("ai.action.disconnect") }
  public static var saveAPIKeyButton: String { L10n.tr("ai.action.saveAPIKey") }
  public static var clearCredentialButton: String { L10n.tr("ai.action.clearCredential") }
  public static var clearVerdictsButton: String { L10n.tr("ai.action.clearVerdicts") }

  public static var hubTitle: String { L10n.tr("ai.hub.title") }
  public static var hubSubtitle: String { L10n.tr("ai.hub.subtitle") }
  public static var statusReady: String { L10n.tr("ai.status.ready") }
  public static var statusUnconfigured: String { L10n.tr("ai.status.unconfigured") }
  public static var statusExpired: String { L10n.tr("ai.status.expired") }
  public static var statusConnected: String { L10n.tr("ai.status.connected") }
  public static var privacyMetadataOnlyNotice: String { L10n.tr("ai.privacy.metadataOnly") }
  public static var privacyThumbnailOptInNotice: String { L10n.tr("ai.privacy.thumbnailOptIn") }
  public static var safetyAdvisoryNotice: String { L10n.tr("ai.safety.advisoryNotice") }
  public static var unconfiguredBannerTitle: String { L10n.tr("ai.banner.unconfigured.title") }
  public static var unconfiguredBannerMessage: String { L10n.tr("ai.banner.unconfigured.message") }
  public static var batchSummaryTitle: String { L10n.tr("ai.review.batchSummaryTitle") }
  public static var verdictDetailTitle: String { L10n.tr("ai.review.verdictDetailTitle") }
  public static var confidenceTitle: String { L10n.tr("ai.review.confidenceTitle") }
  public static var rationaleTitle: String { L10n.tr("ai.review.rationaleTitle") }
  public static var suggestedActionTitle: String { L10n.tr("ai.review.suggestedActionTitle") }
  public static var providerLabel: String { L10n.tr("ai.config.provider") }
  public static var modelLabel: String { L10n.tr("ai.config.model") }
  public static var baseURLLabel: String { L10n.tr("ai.config.baseURL") }
  public static var apiKeyLabel: String { L10n.tr("ai.config.apiKey") }
  public static var languageModeLabel: String { L10n.tr("ai.config.languageMode") }
  public static var allowThumbnailsLabel: String { L10n.tr("ai.config.allowThumbnails") }
  public static var recentSessionsTitle: String { L10n.tr("ai.sessions.title") }
  public static var noRecentSessionsMessage: String { L10n.tr("ai.sessions.empty") }

  /// 返回指定 AI 提供商的本地化名称。
  public static func providerDisplayName(_ provider: AIProviderKind) -> String {
    switch provider {
    case .openAIAPI:
      return L10n.tr("ai.provider.openAIAPI.name")
    case .openAICodexOAuth:
      return L10n.tr("ai.provider.openAICodexOAuth.name")
    case .googleAIStudio:
      return L10n.tr("ai.provider.googleAIStudio.name")
    }
  }

  /// 返回指定 AI 提供商的本地化副标题说明。
  public static func providerSubtitle(_ provider: AIProviderKind) -> String {
    switch provider {
    case .openAIAPI:
      return L10n.tr("ai.provider.openAIAPI.subtitle")
    case .openAICodexOAuth:
      return L10n.tr("ai.provider.openAICodexOAuth.subtitle")
    case .googleAIStudio:
      return L10n.tr("ai.provider.googleAIStudio.subtitle")
    }
  }

  /// 返回预置模型能力特点的本地化简要描述。
  public static func presetModelDetail(for modelID: String) -> String {
    switch modelID {
    case "gpt-5.4-mini":
      return L10n.tr("ai.model.detail.gpt54Mini")
    case "gpt-5.4":
      return L10n.tr("ai.model.detail.gpt54")
    case "gpt-4.1-mini":
      return L10n.tr("ai.model.detail.gpt41Mini")
    case "gpt-4.1":
      return L10n.tr("ai.model.detail.gpt41")
    case "o4-mini":
      return L10n.tr("ai.model.detail.o4Mini")
    case "gpt-5.3-codex":
      return L10n.tr("ai.model.detail.gpt53Codex")
    case "gpt-5.2-codex":
      return L10n.tr("ai.model.detail.gpt52Codex")
    case "gpt-5.1-codex-mini":
      return L10n.tr("ai.model.detail.gpt51CodexMini")
    case "gemini-2.5-flash":
      return L10n.tr("ai.model.detail.gemini25Flash")
    case "gemini-2.5-pro":
      return L10n.tr("ai.model.detail.gemini25Pro")
    case "gemini-2.5-flash-lite":
      return L10n.tr("ai.model.detail.gemini25FlashLite")
    default:
      return L10n.tr("ai.model.detail.custom")
    }
  }

  /// 返回 AI 回答语言模式的本地化名称。
  public static func languageModeDisplayName(_ mode: AIResponseLanguageMode) -> String {
    switch mode {
    case .followApp:
      return L10n.tr("ai.languageMode.followApp")
    case .chinese:
      return L10n.tr("ai.languageMode.chinese")
    case .english:
      return L10n.tr("ai.languageMode.english")
    }
  }

  /// 返回指定 AI 复核业务域的本地化名称。
  public static func domainDisplayName(_ domain: AIReviewDomain) -> String {
    switch domain {
    case .deepCleanup:
      return L10n.tr("ai.domain.deepCleanup")
    case .softwareLeftovers:
      return L10n.tr("ai.domain.softwareLeftovers")
    case .softwareSecurity:
      return L10n.tr("ai.domain.softwareSecurity")
    case .softwareExtensions:
      return L10n.tr("ai.domain.softwareExtensions")
    case .clutterSimilarImages:
      return L10n.tr("ai.domain.clutterSimilarImages")
    case .clutterFiles:
      return L10n.tr("ai.domain.clutterFiles")
    case .protectionMalware:
      return L10n.tr("ai.domain.protectionMalware")
    case .protectionPermissions:
      return L10n.tr("ai.domain.protectionPermissions")
    case .protectionPrivacy:
      return L10n.tr("ai.domain.protectionPrivacy")
    case .performanceStartupAndProcesses:
      return L10n.tr("ai.domain.performanceStartupAndProcesses")
    case .spaceLens:
      return L10n.tr("ai.domain.spaceLens")
    case .cloudAndEmail:
      return L10n.tr("ai.domain.cloudAndEmail")
    case .smartCareSummary:
      return L10n.tr("ai.domain.smartCareSummary")
    }
  }

  /// 返回 AI 审阅结论等级的完整本地化名称。
  public static func verdictDisplayName(_ verdict: AIReviewVerdictKind) -> String {
    switch verdict {
    case .safeToProceed:
      return L10n.tr("ai.verdict.safeToProceed.name")
    case .reviewCarefully:
      return L10n.tr("ai.verdict.reviewCarefully.name")
    case .recommendKeep:
      return L10n.tr("ai.verdict.recommendKeep.name")
    case .suspicious:
      return L10n.tr("ai.verdict.suspicious.name")
    case .uncertain:
      return L10n.tr("ai.verdict.uncertain.name")
    }
  }

  /// 返回适合列表徽章展示的紧凑 AI 结论短标签。
  public static func verdictShortBadge(_ verdict: AIReviewVerdictKind) -> String {
    switch verdict {
    case .safeToProceed:
      return L10n.tr("ai.verdict.safeToProceed.badge")
    case .reviewCarefully:
      return L10n.tr("ai.verdict.reviewCarefully.badge")
    case .recommendKeep:
      return L10n.tr("ai.verdict.recommendKeep.badge")
    case .suspicious:
      return L10n.tr("ai.verdict.suspicious.badge")
    case .uncertain:
      return L10n.tr("ai.verdict.uncertain.badge")
    }
  }

  /// 格式化连接测试成功结果提示文本。
  public static func connectionTestSucceeded(modelID: String, latencyMillis: Int) -> String {
    L10n.tr("ai.connection.succeeded", modelID, Int64(latencyMillis))
  }

  /// 格式化连接测试失败结果提示文本。
  public static func connectionTestFailed(reason: String) -> String {
    L10n.tr("ai.connection.failed", AITokenRedactor.redact(reason))
  }

  /// 格式化本地化后的 AI 复核错误提示文本并强制对动态详情脱敏。
  public static func errorDescription(for error: AIReviewError) -> String {
    let raw: String
    switch error {
    case .notConfigured(let provider):
      raw = L10n.tr("ai.error.notConfigured", providerDisplayName(provider))
    case .invalidEndpoint(let detail):
      raw = L10n.tr("ai.error.invalidEndpoint", detail)
    case .invalidAPIKey:
      raw = L10n.tr("ai.error.invalidAPIKey")
    case .oauthFailed(let detail):
      raw = L10n.tr("ai.error.oauthFailed", detail)
    case .oauthCancelled:
      raw = L10n.tr("ai.error.oauthCancelled")
    case .oauthPortInUse(let port):
      raw = L10n.tr("ai.error.oauthPortInUse", Int64(port))
    case .codexAuthImportFailed(let detail):
      raw = L10n.tr("ai.error.codexAuthImportFailed", detail)
    case .httpError(let statusCode, let message):
      raw = L10n.tr("ai.error.httpError", Int64(statusCode), message)
    case .networkFailure(let detail):
      raw = L10n.tr("ai.error.networkFailure", detail)
    case .invalidResponse(let detail):
      raw = L10n.tr("ai.error.invalidResponse", detail)
    case .responseTooLarge(let limitBytes):
      raw = L10n.tr("ai.error.responseTooLarge", Int64(limitBytes))
    case .redirectBlocked(let detail):
      raw = L10n.tr("ai.error.redirectBlocked", detail)
    case .rateLimited(let detail):
      raw = L10n.tr("ai.error.rateLimited", detail)
    }
    return AITokenRedactor.redact(raw)
  }

  /// 返回离线模拟服务用于各结论等级的摘要、依据与建议操作三元组。
  public static func mockVerdictCopy(
    verdict: AIReviewVerdictKind,
    title: String,
    language: AppLanguage
  ) -> (summary: String, rationale: String, suggestedAction: String) {
    switch verdict {
    case .safeToProceed:
      return (
        L10n.string("ai.mock.safe.summary", language: language, arguments: [title]),
        L10n.string("ai.mock.safe.rationale", language: language),
        L10n.string("ai.mock.safe.action", language: language)
      )
    case .reviewCarefully:
      return (
        L10n.string("ai.mock.caution.summary", language: language, arguments: [title]),
        L10n.string("ai.mock.caution.rationale", language: language),
        L10n.string("ai.mock.caution.action", language: language)
      )
    case .recommendKeep:
      return (
        L10n.string("ai.mock.keep.summary", language: language, arguments: [title]),
        L10n.string("ai.mock.keep.rationale", language: language),
        L10n.string("ai.mock.keep.action", language: language)
      )
    case .suspicious:
      return (
        L10n.string("ai.mock.suspicious.summary", language: language, arguments: [title]),
        L10n.string("ai.mock.suspicious.rationale", language: language),
        L10n.string("ai.mock.suspicious.action", language: language)
      )
    case .uncertain:
      return (
        L10n.string("ai.mock.uncertain.summary", language: language, arguments: [title]),
        L10n.string("ai.mock.uncertain.rationale", language: language),
        L10n.string("ai.mock.uncertain.action", language: language)
      )
    }
  }

  /// 返回离线模拟服务生成的批次汇总说明。
  public static func mockBatchSummary(
    itemCount: Int,
    safeCount: Int,
    keepCount: Int,
    suspiciousCount: Int,
    language: AppLanguage
  ) -> String {
    L10n.string(
      "ai.mock.batchSummary",
      language: language,
      arguments: [Int64(itemCount), Int64(safeCount), Int64(keepCount), Int64(suspiciousCount)]
    )
  }
}
