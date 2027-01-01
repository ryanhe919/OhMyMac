// 提供主线程可观测的全局 AI 复核状态协调器，统一管理凭证状态、模型发现、作用域隔离结论与会话历史。

import Foundation
import Observation

/// 跨全应用共享的主线程可观测 AI 复核协调器，协调配置、认证状态、作用域隔离结果缓存与历史会话。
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
  public private(set) var activeReviewCountsByScope: [String: Int] = [:]
  public internal(set) var verdictsByKey: [String: AIReviewVerdict] = [:]
  public internal(set) var domainBatchSummaries: [AIReviewDomain: String] = [:]
  public internal(set) var scopedBatchSummaries: [String: String] = [:]
  public internal(set) var domainErrors: [AIReviewDomain: String] = [:]
  public internal(set) var scopedErrors: [String: String] = [:]
  public internal(set) var recentSessions: [AIReviewSessionRecord] = []

  let mutationBus: WorkspaceMutationBus
  var verdictPathsByKey: [String: String] = [:]
  var invalidationGenerationByScope: [String: UInt64] = [:]
  var globalInvalidationGeneration: UInt64 = 0

  private let configStore: any AIProviderConfigStoring
  private let credentialStore: any AICredentialStoring
  private let codexOAuthClient: OpenAICodexOAuthClient
  private let service: any AIReviewServicing
  private let nowProvider: @Sendable () -> Int64

  /// 使用可注入的配置存储、凭证存储、Codex OAuth 客户端、复核服务与跨模块变更总线初始化协调器。
  public init(
    configStore: any AIProviderConfigStoring,
    credentialStore: any AICredentialStoring,
    codexOAuthClient: OpenAICodexOAuthClient,
    service: any AIReviewServicing,
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) },
    mutationBus: WorkspaceMutationBus = .shared
  ) {
    self.configStore = configStore
    self.credentialStore = credentialStore
    self.codexOAuthClient = codexOAuthClient
    self.service = service
    self.nowProvider = nowProvider
    self.mutationBus = mutationBus
    self.config = configStore.load().normalized()
    var defaultsByProvider: [AIProviderKind: [String]] = [:]
    for provider in AIProviderKind.allCases {
      defaultsByProvider[provider] = provider.presetModels.map(\.id)
    }
    self.availableModels = defaultsByProvider
    refreshAuthStatuses()
    subscribeToWorkspaceMutations()
  }

  /// 创建连接真实 Keychain、安全 HTTPS 传输与三家官方提供商的生产级协调器实例。
  public static func makeLive(
    mutationBus: WorkspaceMutationBus = .shared
  ) -> AIReviewCoordinator {
    makeLive(
      configStore: UserDefaultsAIProviderConfigStore(),
      credentialStore: KeychainAICredentialStore(),
      mutationBus: mutationBus
    )
  }

  /// 内部测试工厂方法，允许注入内存态配置与凭证存储组装真实多提供商客户端链路且零触碰宿主机 Keychain。
  static func makeLive(
    configStore: any AIProviderConfigStoring,
    credentialStore: any AICredentialStoring,
    mutationBus: WorkspaceMutationBus = .shared
  ) -> AIReviewCoordinator {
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
      service: liveService,
      mutationBus: mutationBus
    )
  }

  /// 创建零网络、零 Keychain 的离线演示与测试用协调器实例。
  public static func makeMock(
    configured: Bool = true,
    mutationBus: WorkspaceMutationBus = .shared
  ) -> AIReviewCoordinator {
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
      service: mockService,
      mutationBus: mutationBus
    )
  }

  /// 规范化业务域与可选子作用域组合键（未提供子作用域时默认回落为域原始标识）。
  public static func resolvedScopeKey(
    domain: AIReviewDomain,
    scopeKey: String? = nil
  ) -> String {
    guard let raw = scopeKey?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
      return domain.rawValue
    }
    if raw == domain.rawValue || raw.hasPrefix("\(domain.rawValue)#") {
      return raw
    }
    return "\(domain.rawValue)#\(raw)"
  }

  /// 构造业务域、可选子作用域与条目 ID 的唯一缓存复合键。
  public static func verdictKey(
    domain: AIReviewDomain,
    itemID: String,
    scopeKey: String? = nil
  ) -> String {
    "\(resolvedScopeKey(domain: domain, scopeKey: scopeKey))::\(itemID)"
  }

  /// 判断当前激活提供商是否已完成认证配置且处于可用状态。
  public var isActiveProviderConfigured: Bool {
    status(for: config.activeProvider).isReady
  }

  /// 指示当前是否存在任何可清空的复核结论、批次摘要、域错误或最近历史会话。
  public var hasClearableReviewState: Bool {
    !verdictsByKey.isEmpty
      || !scopedBatchSummaries.isEmpty
      || !scopedErrors.isEmpty
      || !recentSessions.isEmpty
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

  /// 清除顶部认证或请求相关的内联错误提示文案。
  public func clearAuthError() {
    authErrorMessage = nil
  }

  /// 仅清空最近 AI 复核历史会话列表。
  public func clearRecentSessions() {
    recentSessions.removeAll()
  }

  /// 清空全应用所有缓存复核结论、批次摘要、域错误与最近会话历史。
  public func clearAllReviewHistory() {
    invalidateAllCachedVerdicts()
    recentSessions.removeAll()
  }

  /// 以闭包形式更新非敏感配置、持久化保存，并在语言、提供商或激活模型变化时失效旧复核缓存。
  public func updateConfig(_ mutate: (inout AIProviderConfig) -> Void) {
    let previous = config
    var draft = config
    mutate(&draft)
    let normalized = draft.normalized()
    config = normalized
    configStore.save(normalized)
    let languageChanged = previous.responseLanguageMode != normalized.responseLanguageMode
    let providerChanged = previous.activeProvider != normalized.activeProvider
    let activeModelChanged =
      previous.selectedModel(for: previous.activeProvider)
      != normalized.selectedModel(for: normalized.activeProvider)
    if languageChanged || providerChanged || activeModelChanged {
      invalidateAllCachedVerdicts()
    }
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

  /// 对指定业务域与可选子作用域的一批元数据条目发起 AI 复核，以引用计数追踪并发加载态并缓存结论。
  @discardableResult
  public func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    contextHint: String? = nil,
    scopeKey: String? = nil
  ) async -> AIReviewBatchResult? {
    guard !items.isEmpty else { return nil }
    let resolvedScope = Self.resolvedScopeKey(domain: domain, scopeKey: scopeKey)
    let activeStatus = status(for: config.activeProvider)
    if case .unconfigured = activeStatus {
      setScopedError(
        AIReviewError.notConfigured(config.activeProvider).localizedDescription,
        for: domain,
        resolvedScope: resolvedScope
      )
      return nil
    }
    let startGlobalGen = globalInvalidationGeneration
    let startScopeGen = invalidationGenerationByScope[resolvedScope, default: 0]
    beginReview(resolvedScope: resolvedScope)
    setScopedError(nil, for: domain, resolvedScope: resolvedScope)
    defer { endReview(resolvedScope: resolvedScope) }
    do {
      let result = try await service.review(
        domain: domain,
        items: items,
        config: config,
        contextHint: contextHint
      )
      refreshAuthStatuses()
      let stillFresh =
        globalInvalidationGeneration == startGlobalGen
        && invalidationGenerationByScope[resolvedScope, default: 0] == startScopeGen
      if stillFresh {
        applyBatchResult(result, items: items, resolvedScope: resolvedScope)
      }
      return result
    } catch {
      refreshAuthStatuses()
      setScopedError(
        AITokenRedactor.redactedError(error),
        for: domain,
        resolvedScope: resolvedScope
      )
      return nil
    }
  }

  /// 查询指定业务域及可选子作用域中某一条目已缓存的 AI 复核结论。
  public func verdict(
    for itemID: String,
    in domain: AIReviewDomain,
    scopeKey: String? = nil
  ) -> AIReviewVerdict? {
    verdictsByKey[Self.verdictKey(domain: domain, itemID: itemID, scopeKey: scopeKey)]
  }

  /// 返回指定业务域及可选子作用域下全部已缓存的条目结论映射（键为条目原始 itemID）。
  public func verdicts(
    in domain: AIReviewDomain,
    scopeKey: String? = nil
  ) -> [String: AIReviewVerdict] {
    let prefix = "\(Self.resolvedScopeKey(domain: domain, scopeKey: scopeKey))::"
    var result: [String: AIReviewVerdict] = [:]
    for (key, value) in verdictsByKey where key.hasPrefix(prefix) {
      result[value.itemID] = value
    }
    return result
  }

  /// 从给定条目 ID 列表中严格筛选被 AI 以高置信度判定为 `safeToProceed` 的可勾选安全项集合。
  public func safeItemIDs(
    among itemIDs: [String],
    in domain: AIReviewDomain,
    scopeKey: String? = nil
  ) -> Set<String> {
    var safe: Set<String> = []
    for itemID in itemIDs {
      if let verdict = verdict(for: itemID, in: domain, scopeKey: scopeKey),
        verdict.verdict.isSafeForAutoSelection,
        verdict.confidence >= Self.minimumSafeAutoSelectionConfidence
      {
        safe.insert(itemID)
      }
    }
    return safe
  }

  /// 判断指定业务域（或指定子作用域）当前是否正在执行异步 AI 复核。
  public func isReviewing(domain: AIReviewDomain, scopeKey: String? = nil) -> Bool {
    if let scopeKey, !scopeKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      let resolved = Self.resolvedScopeKey(domain: domain, scopeKey: scopeKey)
      return activeReviewCountsByScope[resolved, default: 0] > 0
    }
    return activeReviewDomains.contains(domain)
  }

  /// 读取指定业务域及可选子作用域最近一次批次复核摘要。
  public func batchSummary(for domain: AIReviewDomain, scopeKey: String? = nil) -> String? {
    scopedBatchSummaries[Self.resolvedScopeKey(domain: domain, scopeKey: scopeKey)]
  }

  /// 读取指定业务域及可选子作用域最近一次脱敏复核错误文案。
  public func domainError(for domain: AIReviewDomain, scopeKey: String? = nil) -> String? {
    scopedErrors[Self.resolvedScopeKey(domain: domain, scopeKey: scopeKey)]
  }

  /// 清空指定业务域/子作用域或全应用已缓存的 AI 复核结论、摘要、错误与全局历史会话。
  public func clearVerdicts(in domain: AIReviewDomain? = nil, scopeKey: String? = nil) {
    guard let domain else {
      clearAllReviewHistory()
      return
    }
    if let scopeKey, !scopeKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      let resolved = Self.resolvedScopeKey(domain: domain, scopeKey: scopeKey)
      invalidateScope(resolved)
      return
    }
    invalidateDomain(domain)
  }

  /// 重新读取凭证存储并同步更新三类提供商的脱敏认证状态。
  public func refreshAuthStatuses() {
    openAIAPIStatus = computeAPIKeyStatus(for: .openAIAPI)
    googleAIStudioStatus = computeAPIKeyStatus(for: .googleAIStudio)
    openAICodexStatus = computeCodexOAuthStatus()
  }

  /// 将单次批量复核结果写入作用域隔离缓存、条目路径索引、域摘要及有界历史会话队列。
  private func applyBatchResult(
    _ result: AIReviewBatchResult,
    items: [AIReviewItemInput],
    resolvedScope: String
  ) {
    var pathByItemID: [String: String] = [:]
    for input in items {
      if let rawPath = input.path {
        let normalized = WorkspacePathMatcher.normalize(rawPath)
        if !normalized.isEmpty {
          pathByItemID[input.id] = normalized
        }
      }
    }
    var safeCount = 0
    var cautionCount = 0
    var keepCount = 0
    var suspiciousCount = 0
    for item in result.verdicts {
      let key = "\(resolvedScope)::\(item.itemID)"
      verdictsByKey[key] = item
      if let normalizedPath = pathByItemID[item.itemID] {
        verdictPathsByKey[key] = normalizedPath
      } else {
        verdictPathsByKey.removeValue(forKey: key)
      }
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
      setScopedBatchSummary(summary, for: result.domain, resolvedScope: resolvedScope)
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

  /// 递增指定作用域的并发复核引用计数并同步派生活跃复核域集合。
  private func beginReview(resolvedScope: String) {
    activeReviewCountsByScope[resolvedScope, default: 0] += 1
    syncActiveReviewDomains()
  }

  /// 递减指定作用域的并发复核引用计数并在归零时释放活跃复核域状态。
  private func endReview(resolvedScope: String) {
    let next = (activeReviewCountsByScope[resolvedScope] ?? 0) - 1
    if next > 0 {
      activeReviewCountsByScope[resolvedScope] = next
    } else {
      activeReviewCountsByScope.removeValue(forKey: resolvedScope)
    }
    syncActiveReviewDomains()
  }

  /// 根据当前非零作用域引用计数重建公开的活跃复核业务域集合。
  private func syncActiveReviewDomains() {
    var domains = Set<AIReviewDomain>()
    for (scopeKey, count) in activeReviewCountsByScope where count > 0 {
      if let domain = Self.domain(fromResolvedScope: scopeKey) {
        domains.insert(domain)
      }
    }
    activeReviewDomains = domains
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
