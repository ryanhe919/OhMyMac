// 提供主线程可观测的全局 AI 复核状态协调器，统一管理凭证状态、模型发现、批次结论与会话历史。

import Foundation
import Observation

/// 跨全应用共享的主线程可观测 AI 复核协调器，协调配置、认证状态、结果缓存与历史会话。
@Observable
@MainActor
public final class AIReviewCoordinator {
  public static let maxRecentSessions = 50  // 内存中保留的最近 AI 复核历史会话上限
  public static let minimumSafeAutoSelectionConfidence = 0.75  // 允许 AI 自动勾选安全项的最低置信度门槛
  private static let minAPIKeyLength = 8  // 保存 API Key 时校验的最小字符长度

  public private(set) var config: AIProviderConfig
  public private(set) var openAIAPIStatus: AIProviderAuthStatus = .unconfigured
  public private(set) var openAICodexStatus: AIProviderAuthStatus = .unconfigured
  public private(set) var googleAIStudioStatus: AIProviderAuthStatus = .unconfigured
  public private(set) var availableModels: [AIProviderKind: [String]]
  public private(set) var isFetchingModels = false
  public private(set) var isTestingConnection = false
  public private(set) var lastConnectionTest: AIConnectionTestResult?
  public private(set) var isSigningInCodex = false
  public private(set) var authErrorMessage: String?
  public private(set) var activeReviewDomains: Set<AIReviewDomain> = []
  public private(set) var verdictsByKey: [String: AIReviewVerdict] = [:]
  public private(set) var domainBatchSummaries: [AIReviewDomain: String] = [:]
  public private(set) var domainErrors: [AIReviewDomain: String] = [:]
  public private(set) var recentSessions: [AIReviewSessionRecord] = []

  private let configStore: any AIProviderConfigStoring
  private let credentialStore: any AICredentialStoring
  private let codexOAuthClient: OpenAICodexOAuthClient
  private let service: any AIReviewServicing
  private let nowProvider: @Sendable () -> Int64

  /// 使用可注入的配置存储、凭证存储、Codex OAuth 客户端与复核服务初始化协调器。
  public init(
    configStore: any AIProviderConfigStoring,
    credentialStore: any AICredentialStoring,
    codexOAuthClient: OpenAICodexOAuthClient,
    service: any AIReviewServicing,
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.configStore = configStore
    self.credentialStore = credentialStore
    self.codexOAuthClient = codexOAuthClient
    self.service = service
    self.nowProvider = nowProvider
    self.config = configStore.load().normalized()
    var defaultsByProvider: [AIProviderKind: [String]] = [:]
    for provider in AIProviderKind.allCases {
      defaultsByProvider[provider] = provider.presetModels.map(\.id)
    }
    self.availableModels = defaultsByProvider
    refreshAuthStatuses()
  }

  /// 创建连接真实 Keychain、安全 HTTPS 传输与三家官方提供商的生产级协调器实例。
  public static func makeLive() -> AIReviewCoordinator {
    let configStore = UserDefaultsAIProviderConfigStore()
    let credentialStore = KeychainAICredentialStore()
    let transport = RedirectBlockingAIHTTPTransport()
    let codexOAuth = OpenAICodexOAuthClient(
      credentialStore: credentialStore,
      transport: transport
    )
    let openAIClient = OpenAIAPIClient(
      credentialStore: credentialStore,
      transport: transport
    )
    let codexClient = OpenAICodexClient(
      oauthClient: codexOAuth,
      transport: transport
    )
    let googleClient = GoogleAIStudioClient(
      credentialStore: credentialStore,
      transport: transport
    )
    let liveService = LiveAIReviewService(
      openAIAPIClient: openAIClient,
      openAICodexClient: codexClient,
      googleAIStudioClient: googleClient
    )
    return AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credentialStore,
      codexOAuthClient: codexOAuth,
      service: liveService
    )
  }

  /// 创建零网络、零 Keychain 的离线演示与测试用协调器实例。
  public static func makeMock(configured: Bool = true) -> AIReviewCoordinator {
    let configStore = InMemoryAIProviderConfigStore()
    let now = Int64(Date().timeIntervalSince1970)
    let initialKeys: [AIProviderKind: AIAPIKeyCredential] =
      configured
      ? [.openAIAPI: AIAPIKeyCredential(apiKey: "sk-mock-preview-123456", updatedAtEpochSecs: now)]
      : [:]
    let credentialStore = InMemoryAICredentialStore(apiKeys: initialKeys)
    let codexOAuth = OpenAICodexOAuthClient(credentialStore: credentialStore)
    let mockService = MockAIReviewService()
    return AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credentialStore,
      codexOAuthClient: codexOAuth,
      service: mockService
    )
  }

  /// 构造业务域与条目 ID 的唯一缓存复合键。
  public static func verdictKey(domain: AIReviewDomain, itemID: String) -> String {
    "\(domain.rawValue)::\(itemID)"
  }

  /// 判断当前激活提供商是否已完成认证配置且处于可用状态。
  public var isActiveProviderConfigured: Bool {
    status(for: config.activeProvider).isReady
  }

  /// 查询指定提供商当前的认证状态（未配置/已配置/已连接/已过期）。
  public func status(for provider: AIProviderKind) -> AIProviderAuthStatus {
    switch provider {
    case .openAIAPI:
      return openAIAPIStatus
    case .openAICodexOAuth:
      return openAICodexStatus
    case .googleAIStudio:
      return googleAIStudioStatus
    }
  }

  /// 返回当前激活提供商实际生效的模型标识。
  public func activeModelID() -> String {
    config.selectedModel(for: config.activeProvider)
  }

  /// 以闭包形式更新非敏感配置、执行规整并持久化至配置存储。
  public func updateConfig(_ mutate: (inout AIProviderConfig) -> Void) {
    var draft = config
    mutate(&draft)
    let normalized = draft.normalized()
    config = normalized
    configStore.save(normalized)
  }

  /// 校验并安全保存 OpenAI API 或 Google AI Studio 的 API Key 至加密凭证存储。
  public func saveAPIKey(_ rawKey: String, for provider: AIProviderKind) throws {
    guard provider != .openAICodexOAuth else {
      throw AIReviewError.invalidAPIKey
    }
    let trimmed = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.count >= Self.minAPIKeyLength,
      !trimmed.contains(where: { $0.isWhitespace || $0.isNewline })
    else {
      throw AIReviewError.invalidAPIKey
    }
    let credential = AIAPIKeyCredential(apiKey: trimmed, updatedAtEpochSecs: nowProvider())
    try credentialStore.saveAPIKey(credential, for: provider)
    authErrorMessage = nil
    refreshAuthStatuses()
  }

  /// 清除指定提供商保存在本地加密存储中的凭证并刷新状态。
  public func clearCredential(for provider: AIProviderKind) throws {
    try credentialStore.deleteCredential(for: provider)
    authErrorMessage = nil
    refreshAuthStatuses()
  }

  /// 发起 OpenAI Codex OAuth 2.0 PKCE 浏览器登录流程并在完成后刷新状态。
  public func signInWithCodexOAuth() async throws {
    isSigningInCodex = true
    authErrorMessage = nil
    defer { isSigningInCodex = false }
    do {
      _ = try await codexOAuthClient.signIn()
      refreshAuthStatuses()
    } catch {
      authErrorMessage = AITokenRedactor.redactedError(error)
      refreshAuthStatuses()
      throw error
    }
  }

  /// 响应用户显式操作从本地 `~/.codex/auth.json`（或指定路径）导入 Codex 令牌。
  public func importCodexAuthFromLocalCLI(fileURL: URL? = nil) async throws {
    isSigningInCodex = true
    authErrorMessage = nil
    defer { isSigningInCodex = false }
    do {
      _ = try codexOAuthClient.importFromLocalCodexAuth(fileURL: fileURL)
      refreshAuthStatuses()
    } catch {
      authErrorMessage = AITokenRedactor.redactedError(error)
      refreshAuthStatuses()
      throw error
    }
  }

  /// 主动强制刷新当前已登录的 OpenAI Codex OAuth 凭证并更新到期状态。
  public func refreshCodexOAuth() async throws {
    isSigningInCodex = true
    authErrorMessage = nil
    defer { isSigningInCodex = false }
    do {
      _ = try await codexOAuthClient.validCredential(forceRefresh: true)
      refreshAuthStatuses()
    } catch {
      authErrorMessage = AITokenRedactor.redactedError(error)
      refreshAuthStatuses()
      throw error
    }
  }

  /// 拉取指定提供商可用模型列表并在失败时回退至既有列表或官方预置目录。
  @discardableResult
  public func fetchModels(for provider: AIProviderKind) async -> [String] {
    isFetchingModels = true
    defer { isFetchingModels = false }
    do {
      let models = try await service.fetchModels(for: provider, config: config)
      if !models.isEmpty {
        availableModels[provider] = models
        return models
      }
    } catch {
      authErrorMessage = AITokenRedactor.redactedError(error)
    }
    return availableModels[provider] ?? provider.presetModels.map(\.id)
  }

  /// 执行指定提供商连通性测试并记录最新测试结果供设置与助手中心展示。
  @discardableResult
  public func testConnection(for provider: AIProviderKind) async -> AIConnectionTestResult {
    isTestingConnection = true
    defer { isTestingConnection = false }
    let result = await service.testConnection(for: provider, config: config)
    lastConnectionTest = result
    if !result.succeeded {
      authErrorMessage = result.message
    } else {
      authErrorMessage = nil
    }
    refreshAuthStatuses()
    return result
  }

  /// 对指定业务域的一批元数据条目发起 AI 复核，更新结论缓存与最近会话历史。
  @discardableResult
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    contextHint: String? = nil
  ) async -> AIReviewBatchResult? {
    guard !items.isEmpty else { return nil }
    let activeStatus = status(for: config.activeProvider)
    if case .unconfigured = activeStatus {
      domainErrors[domain] = AIReviewError.notConfigured(config.activeProvider).localizedDescription
      return nil
    }
    activeReviewDomains.insert(domain)
    domainErrors[domain] = nil
    defer { activeReviewDomains.remove(domain) }
    do {
      let result = try await service.review(
        domain: domain,
        items: items,
        config: config,
        contextHint: contextHint
      )
      refreshAuthStatuses()
      applyBatchResult(result)
      return result
    } catch {
      refreshAuthStatuses()
      domainErrors[domain] = AITokenRedactor.redactedError(error)
      return nil
    }
  }

  /// 查询指定业务域中某一条目已缓存的 AI 复核结论。
  public func verdict(for itemID: String, in domain: AIReviewDomain) -> AIReviewVerdict? {
    verdictsByKey[Self.verdictKey(domain: domain, itemID: itemID)]
  }

  /// 返回指定业务域下全部已缓存的条目结论映射（键为条目原始 itemID）。
  public func verdicts(in domain: AIReviewDomain) -> [String: AIReviewVerdict] {
    let prefix = "\(domain.rawValue)::"
    var result: [String: AIReviewVerdict] = [:]
    for (key, value) in verdictsByKey where key.hasPrefix(prefix) {
      result[value.itemID] = value
    }
    return result
  }

  /// 从给定条目 ID 列表中严格筛选被 AI 以高置信度判定为 `safeToProceed` 的可勾选安全项集合。
  public func safeItemIDs(among itemIDs: [String], in domain: AIReviewDomain) -> Set<String> {
    var safe: Set<String> = []
    for itemID in itemIDs {
      if let verdict = verdict(for: itemID, in: domain),
        verdict.verdict.isSafeForAutoSelection,
        verdict.confidence >= Self.minimumSafeAutoSelectionConfidence
      {
        safe.insert(itemID)
      }
    }
    return safe
  }

  /// 判断指定业务域当前是否正在执行异步 AI 复核。
  public func isReviewing(domain: AIReviewDomain) -> Bool {
    activeReviewDomains.contains(domain)
  }

  /// 清空指定业务域或全应用已缓存的 AI 复核结论、摘要与错误提示。
  public func clearVerdicts(in domain: AIReviewDomain? = nil) {
    guard let domain else {
      verdictsByKey.removeAll()
      domainBatchSummaries.removeAll()
      domainErrors.removeAll()
      return
    }
    let prefix = "\(domain.rawValue)::"
    verdictsByKey = verdictsByKey.filter { !$0.key.hasPrefix(prefix) }
    domainBatchSummaries.removeValue(forKey: domain)
    domainErrors.removeValue(forKey: domain)
  }

  /// 重新读取凭证存储并同步更新三类提供商的脱敏认证状态。
  public func refreshAuthStatuses() {
    openAIAPIStatus = computeAPIKeyStatus(for: .openAIAPI)
    googleAIStudioStatus = computeAPIKeyStatus(for: .googleAIStudio)
    openAICodexStatus = computeCodexOAuthStatus()
  }

  /// 将单次批量复核结果写入条目缓存、域摘要及有界历史会话队列。
  private func applyBatchResult(_ result: AIReviewBatchResult) {
    var safeCount = 0
    var cautionCount = 0
    var keepCount = 0
    var suspiciousCount = 0
    for item in result.verdicts {
      verdictsByKey[Self.verdictKey(domain: result.domain, itemID: item.itemID)] = item
      switch item.verdict {
      case .safeToProceed:
        safeCount += 1
      case .reviewCarefully:
        cautionCount += 1
      case .recommendKeep:
        keepCount += 1
      case .suspicious:
        suspiciousCount += 1
      case .uncertain:
        break
      }
    }
    if let summary = result.batchSummary, !summary.isEmpty {
      domainBatchSummaries[result.domain] = summary
    }
    let session = AIReviewSessionRecord(
      domain: result.domain,
      itemCount: result.verdicts.count,
      safeCount: safeCount,
      cautionCount: cautionCount,
      keepCount: keepCount,
      suspiciousCount: suspiciousCount,
      provider: result.provider,
      modelID: result.modelID,
      summary: result.batchSummary,
      reviewedAtEpochSecs: result.reviewedAtEpochSecs
    )
    recentSessions.insert(session, at: 0)
    if recentSessions.count > Self.maxRecentSessions {
      recentSessions = Array(recentSessions.prefix(Self.maxRecentSessions))
    }
  }

  /// 计算指定 API Key 提供商的当前认证状态（仅暴露脱敏掩码提示）。
  private func computeAPIKeyStatus(for provider: AIProviderKind) -> AIProviderAuthStatus {
    guard let cred = try? credentialStore.loadAPIKey(for: provider), !cred.apiKey.isEmpty else {
      return .unconfigured
    }
    return .apiKeyConfigured(
      maskedHint: cred.maskedHint,
      updatedAtEpochSecs: cred.updatedAtEpochSecs
    )
  }

  /// 计算 OpenAI Codex OAuth 的当前连接或过期状态。
  private func computeCodexOAuthStatus() -> AIProviderAuthStatus {
    guard let cred = try? credentialStore.loadCodexOAuth(), !cred.accessToken.isEmpty else {
      return .unconfigured
    }
    if cred.expiresAtEpochSecs <= nowProvider() {
      return .oauthExpired(accountEmail: cred.accountEmail)
    }
    return .oauthConnected(
      accountEmail: cred.accountEmail,
      accountID: cred.accountID,
      expiresAtEpochSecs: cred.expiresAtEpochSecs
    )
  }
}
