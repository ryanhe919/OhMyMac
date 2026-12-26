// 定义 AI 大模型提供商枚举、预置模型目录、非敏感配置模型与认证/连接状态类型。

import Foundation

/// 描述单个可供用户快速选择的预置大模型元数据。
public struct AIModelPreset: Identifiable, Hashable, Sendable, Codable {
  public let id: String
  public let displayName: String
  public let detail: String
  public let supportsVision: Bool

  /// 初始化单个预置大模型条目。
  public init(
    id: String,
    displayName: String,
    detail: String,
    supportsVision: Bool
  ) {
    self.id = id
    self.displayName = displayName
    self.detail = detail
    self.supportsVision = supportsVision
  }
}

/// 标识 OhMyMac 支持的三类大模型接入提供商。
public enum AIProviderKind: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
  case openAIAPI = "openai_api"
  case openAICodexOAuth = "openai_codex_oauth"
  case googleAIStudio = "google_ai_studio"

  public var id: String { rawValue }

  public var displayName: String {
    AIReviewLabels.providerDisplayName(self)
  }

  public var subtitle: String {
    AIReviewLabels.providerSubtitle(self)
  }

  public var defaultModelID: String {
    switch self {
    case .openAIAPI:
      return "gpt-5.4-mini"
    case .openAICodexOAuth:
      return "gpt-5.4"
    case .googleAIStudio:
      return "gemini-2.5-flash"
    }
  }

  public var supportsVisionThumbnails: Bool {
    switch self {
    case .openAIAPI, .openAICodexOAuth, .googleAIStudio:
      return true
    }
  }

  public var presetModels: [AIModelPreset] {
    switch self {
    case .openAIAPI:
      return [
        AIModelPreset(
          id: "gpt-5.4-mini",
          displayName: "GPT-5.4 Mini",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-5.4-mini"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gpt-5.4",
          displayName: "GPT-5.4",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-5.4"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gpt-4.1-mini",
          displayName: "GPT-4.1 Mini",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-4.1-mini"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gpt-4.1",
          displayName: "GPT-4.1",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-4.1"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "o4-mini",
          displayName: "o4-mini",
          detail: AIReviewLabels.presetModelDetail(for: "o4-mini"),
          supportsVision: true
        ),
      ]
    case .openAICodexOAuth:
      return [
        AIModelPreset(
          id: "gpt-5.4",
          displayName: "GPT-5.4",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-5.4"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gpt-5.3-codex",
          displayName: "GPT-5.3 Codex",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-5.3-codex"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gpt-5.2-codex",
          displayName: "GPT-5.2 Codex",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-5.2-codex"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gpt-5.1-codex-mini",
          displayName: "GPT-5.1 Codex Mini",
          detail: AIReviewLabels.presetModelDetail(for: "gpt-5.1-codex-mini"),
          supportsVision: true
        ),
      ]
    case .googleAIStudio:
      return [
        AIModelPreset(
          id: "gemini-2.5-flash",
          displayName: "Gemini 2.5 Flash",
          detail: AIReviewLabels.presetModelDetail(for: "gemini-2.5-flash"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gemini-2.5-pro",
          displayName: "Gemini 2.5 Pro",
          detail: AIReviewLabels.presetModelDetail(for: "gemini-2.5-pro"),
          supportsVision: true
        ),
        AIModelPreset(
          id: "gemini-2.5-flash-lite",
          displayName: "Gemini 2.5 Flash-Lite",
          detail: AIReviewLabels.presetModelDetail(for: "gemini-2.5-flash-lite"),
          supportsVision: true
        ),
      ]
    }
  }
}

/// 控制 AI 复核结论与解释文本所遵循的输出语言策略。
public enum AIResponseLanguageMode: String, CaseIterable, Identifiable, Codable, Hashable, Sendable
{
  case followApp = "follow_app"
  case chinese = "chinese"
  case english = "english"

  public var id: String { rawValue }

  public var displayName: String {
    AIReviewLabels.languageModeDisplayName(self)
  }

  public var resolvedLanguageCode: String {
    switch self {
    case .followApp:
      return LocalizationStore.shared.resolvedLanguageCode
    case .chinese:
      return "zh-Hans"
    case .english:
      return "en"
    }
  }

  public var resolvedAppLanguage: AppLanguage {
    resolvedLanguageCode == "zh-Hans" ? .chineseSimplified : .english
  }
}

/// 保存 AI 提供商选择、模型 ID、自定义端点与隐私选项的非敏感配置模型（严禁存放密钥或令牌）。
public struct AIProviderConfig: Codable, Equatable, Sendable {
  public static let defaultOpenAIAPIBaseURL = "https://api.openai.com"  // OpenAI API 默认官方基础地址
  public static let defaultBatchSize = 12  // 单次批量提交给大模型的默认条目数量
  public static let minBatchSize = 1  // 单次批量复核允许的最小条目数量
  public static let maxAllowedBatchSize = 30  // 单次批量复核允许的最大条目数量

  public var activeProvider: AIProviderKind
  public var openAIAPIBaseURL: String
  public var openAIAPIModel: String
  public var openAICodexModel: String
  public var googleAIStudioModel: String
  public var allowSimilarImageThumbnails: Bool
  public var responseLanguageMode: AIResponseLanguageMode
  public var maxBatchSize: Int

  /// 使用全部非敏感配置字段及推荐默认值初始化提供商配置。
  public init(
    activeProvider: AIProviderKind = .openAIAPI,
    openAIAPIBaseURL: String = AIProviderConfig.defaultOpenAIAPIBaseURL,
    openAIAPIModel: String = AIProviderKind.openAIAPI.defaultModelID,
    openAICodexModel: String = AIProviderKind.openAICodexOAuth.defaultModelID,
    googleAIStudioModel: String = AIProviderKind.googleAIStudio.defaultModelID,
    allowSimilarImageThumbnails: Bool = false,
    responseLanguageMode: AIResponseLanguageMode = .followApp,
    maxBatchSize: Int = AIProviderConfig.defaultBatchSize
  ) {
    self.activeProvider = activeProvider
    self.openAIAPIBaseURL = openAIAPIBaseURL
    self.openAIAPIModel = openAIAPIModel
    self.openAICodexModel = openAICodexModel
    self.googleAIStudioModel = googleAIStudioModel
    self.allowSimilarImageThumbnails = allowSimilarImageThumbnails
    self.responseLanguageMode = responseLanguageMode
    self.maxBatchSize = maxBatchSize
  }

  /// 返回指定提供商当前选中的有效模型标识（若为空则回退至默认模型）。
  public func selectedModel(for provider: AIProviderKind) -> String {
    let raw: String
    switch provider {
    case .openAIAPI:
      raw = openAIAPIModel
    case .openAICodexOAuth:
      raw = openAICodexModel
    case .googleAIStudio:
      raw = googleAIStudioModel
    }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? provider.defaultModelID : trimmed
  }

  /// 更新指定提供商的选中模型标识并自动清理首尾空白字符。
  public mutating func setSelectedModel(_ modelID: String, for provider: AIProviderKind) {
    let trimmed = modelID.trimmingCharacters(in: .whitespacesAndNewlines)
    let resolved = trimmed.isEmpty ? provider.defaultModelID : trimmed
    switch provider {
    case .openAIAPI:
      openAIAPIModel = resolved
    case .openAICodexOAuth:
      openAICodexModel = resolved
    case .googleAIStudio:
      googleAIStudioModel = resolved
    }
  }

  /// 规整所有非敏感配置字段（裁剪空白、去除末尾斜杠、回退默认模型并限制批大小范围）。
  public func normalized() -> AIProviderConfig {
    var trimmedBaseURL = openAIAPIBaseURL.trimmingCharacters(in: .whitespacesAndNewlines)
    while trimmedBaseURL.hasSuffix("/") {
      trimmedBaseURL.removeLast()
    }
    let safeBaseURL = trimmedBaseURL.isEmpty ? Self.defaultOpenAIAPIBaseURL : trimmedBaseURL
    let safeBatch = min(max(maxBatchSize, Self.minBatchSize), Self.maxAllowedBatchSize)
    return AIProviderConfig(
      activeProvider: activeProvider,
      openAIAPIBaseURL: safeBaseURL,
      openAIAPIModel: selectedModel(for: .openAIAPI),
      openAICodexModel: selectedModel(for: .openAICodexOAuth),
      googleAIStudioModel: selectedModel(for: .googleAIStudio),
      allowSimilarImageThumbnails: allowSimilarImageThumbnails,
      responseLanguageMode: responseLanguageMode,
      maxBatchSize: safeBatch
    )
  }
}

/// 抽象 AI 非敏感提供商配置的持久化存储边界。
public protocol AIProviderConfigStoring: Sendable {
  /// 读取并规整已持久化的 AI 提供商配置，未保存时返回默认配置。
  func load() -> AIProviderConfig
  /// 规整并持久化保存 AI 提供商非敏感配置。
  func save(_ config: AIProviderConfig)
}

/// 基于 UserDefaults 的非敏感 AI 提供商配置持久化存储实现（仅存模型与开关，绝不存密钥）。
public final class UserDefaultsAIProviderConfigStore: AIProviderConfigStoring, @unchecked Sendable {
  public static let defaultsKey = "dev.ohmymac.ai.providerConfig.v1"  // AI 提供商配置持久化键名

  private let userDefaults: UserDefaults
  private let storageKey: String
  private let lock = NSLock()

  /// 初始化基于指定 UserDefaults 与存储键的 AI 配置存储。
  public init(
    userDefaults: UserDefaults = .standard,
    storageKey: String = UserDefaultsAIProviderConfigStore.defaultsKey
  ) {
    self.userDefaults = userDefaults
    self.storageKey = storageKey
  }

  /// 从 UserDefaults 解码并规整 AI 提供商配置，失败时安全回退默认值。
  public func load() -> AIProviderConfig {
    lock.withLock {
      guard let data = userDefaults.data(forKey: storageKey),
        let decoded = try? JSONDecoder().decode(AIProviderConfig.self, from: data)
      else {
        return AIProviderConfig()
      }
      return decoded.normalized()
    }
  }

  /// 将规整后的 AI 非敏感配置编码写入 UserDefaults。
  public func save(_ config: AIProviderConfig) {
    let normalized = config.normalized()
    guard let encoded = try? JSONEncoder().encode(normalized) else { return }
    lock.withLock {
      userDefaults.set(encoded, forKey: storageKey)
    }
  }
}

/// 面向单元测试与离线预览的线程安全内存态 AI 配置存储实现。
public final class InMemoryAIProviderConfigStore: AIProviderConfigStoring, @unchecked Sendable {
  private let lock = NSLock()
  private var current: AIProviderConfig

  /// 使用可选初始配置初始化内存态存储。
  public init(initialConfig: AIProviderConfig = AIProviderConfig()) {
    self.current = initialConfig.normalized()
  }

  /// 返回内存中的当前规整配置。
  public func load() -> AIProviderConfig {
    lock.withLock { current }
  }

  /// 更新并规整内存中的当前配置。
  public func save(_ config: AIProviderConfig) {
    lock.withLock { current = config.normalized() }
  }
}

/// 表示单个 AI 提供商当前的凭证认证与就绪状态（绝不携带原始密钥明文）。
public enum AIProviderAuthStatus: Equatable, Sendable {
  case unconfigured
  case apiKeyConfigured(maskedHint: String, updatedAtEpochSecs: Int64)
  case oauthConnected(accountEmail: String?, accountID: String?, expiresAtEpochSecs: Int64)
  case oauthExpired(accountEmail: String?)

  public var isReady: Bool {
    switch self {
    case .apiKeyConfigured, .oauthConnected:
      return true
    case .unconfigured, .oauthExpired:
      return false
    }
  }
}

/// 记录单次 AI 提供商连通性测试的结果、耗时与脱敏提示信息。
public struct AIConnectionTestResult: Equatable, Sendable {
  public let provider: AIProviderKind
  public let modelID: String
  public let succeeded: Bool
  public let latencyMillis: Int
  public let message: String
  public let testedAtEpochSecs: Int64

  /// 初始化单次提供商连接测试结果。
  public init(
    provider: AIProviderKind,
    modelID: String,
    succeeded: Bool,
    latencyMillis: Int,
    message: String,
    testedAtEpochSecs: Int64
  ) {
    self.provider = provider
    self.modelID = modelID
    self.succeeded = succeeded
    self.latencyMillis = max(0, latencyMillis)
    self.message = AITokenRedactor.redact(message)
    self.testedAtEpochSecs = testedAtEpochSecs
  }
}
