// 覆盖 AIReviewCoordinator 生命周期、认证管理、模型拉取、历史上限及全部跨模块总线失效路径测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 面向协调器测试的可编程 AI 复核服务替身（支持成功、空模型列表、异常与全结论分布）。
private final class CoordinatorCovStubService: AIReviewServicing, @unchecked Sendable {
  private let lock = NSLock()
  var shouldFailReview = false
  var shouldFailFetchModels = false
  var returnEmptyModels = false
  var connectionSucceeded = true

  /// 执行可控 AI 复核，覆盖全部 5 种结论分布或抛出模拟错误。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    if lock.withLock({ shouldFailReview }) {
      throw AIReviewError.httpError(statusCode: 500, message: "sk-proj-CoordinatorLeak998877")
    }
    let kinds: [AIReviewVerdictKind] = [
      .safeToProceed, .reviewCarefully, .recommendKeep, .suspicious, .uncertain,
    ]
    let verdicts = items.enumerated().map { idx, item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: kinds[idx % kinds.count],
        confidence: 0.9,
        summary: "s-\(idx)",
        rationale: "r-\(idx)",
        suggestedAction: "a-\(idx)",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_760_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "summary-\(domain.rawValue)",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_760_000_000
    )
  }

  /// 按预设返回自定义模型列表、空列表或抛出拉取异常。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    if lock.withLock({ shouldFailFetchModels }) {
      throw AIReviewError.networkFailure("offline sk-proj-FetchLeak998877")
    }
    if lock.withLock({ returnEmptyModels }) {
      return []
    }
    return ["custom-model-a", "custom-model-b"]
  }

  /// 按预设返回成功或失败的连接测试结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    let ok = lock.withLock { connectionSucceeded }
    return AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: ok,
      latencyMillis: 15,
      message: ok ? "connected" : "failed",
      testedAtEpochSecs: 1_760_000_000
    )
  }
}

/// 面向协调器 OAuth 流程测试的可控回环与打开器替身。
private final class CoordinatorOAuthHarness:
  AILoopbackOAuthListening,
  AILoopbackOAuthSession,
  AIExternalURLOpening,
  @unchecked Sendable
{
  let redirectURI = "http://localhost:1455/auth/callback"
  private let lock = NSLock()
  private var lastState = ""

  /// 返回自身作为模拟回环会话。
  func startSession(port: UInt16, callbackPath: String, timeoutSeconds: TimeInterval) throws
    -> any AILoopbackOAuthSession
  {
    self
  }

  /// 捕获授权 URL 中的 state 并模拟浏览器打开成功。
  @MainActor
  func open(_ url: URL) -> Bool {
    let st =
      URLComponents(url: url, resolvingAgainstBaseURL: false)?
      .queryItems?.first(where: { $0.name == "state" })?.value ?? ""
    lock.withLock { lastState = st }
    return true
  }

  /// 返回携带匹配 state 的模拟回调 URL。
  func waitForCallbackURL() async throws -> URL {
    let st = lock.withLock { lastState }
    return try #require(URL(string: "http://localhost:1455/auth/callback?code=c_ok&state=\(st)"))
  }

  /// 空实现释放方法。
  func close() {}
}

/// 面向协调器 OAuth 令牌请求的可编程 HTTP 传输替身。
private final class CoordinatorOAuthTransport: AIHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  var shouldFail = false

  /// 返回成功令牌载荷或抛出模拟网络失败。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    if lock.withLock({ shouldFail }) {
      throw AIReviewError.oauthFailed("refresh denied")
    }
    let url = try #require(request.url)
    let json =
      "{\"access_token\":\"coord_acc_1\",\"refresh_token\":\"coord_ref_1\",\"expires_in\":3600}"
    let http = try #require(
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
    )
    return (Data(json.utf8), http)
  }
}

/// 为指定协调器批量预置跨全部核心业务域与云盘/邮件子作用域的测试结论缓存。
@MainActor
private func seedAllCoordinatorDomains(_ coord: AIReviewCoordinator) async {
  let domainInputs: [(AIReviewDomain, [AIReviewItemInput], String?)] = [
    (
      .deepCleanup,
      [
        AIReviewItemInput(id: "dc-path", title: "Cache", path: "/tmp/dc/file1"),
        AIReviewItemInput(id: "dc-nopath", title: "Cache2"),
      ], nil
    ),
    (.spaceLens, [AIReviewItemInput(id: "sl-dir", title: "Dir", path: "/tmp/sl/parent")], nil),
    (.clutterFiles, [AIReviewItemInput(id: "cl-1", title: "Dup", path: "/tmp/cl/dup.zip")], nil),
    (
      .softwareLeftovers, [AIReviewItemInput(id: "sw-1", title: "Leftover", path: "/tmp/sw/left")],
      nil
    ),
    (.softwareSecurity, [AIReviewItemInput(id: "ss-1", title: "App")], nil),
    (.softwareExtensions, [AIReviewItemInput(id: "se-1", title: "Ext")], nil),
    (.protectionMalware, [AIReviewItemInput(id: "mw-1", title: "Threat")], nil),
    (.protectionPrivacy, [AIReviewItemInput(id: "pr-1", title: "Cookie")], nil),
    (.performanceStartupAndProcesses, [AIReviewItemInput(id: "pf-1", title: "Agent")], nil),
    (
      .cloudAndEmail, [AIReviewItemInput(id: "ic-1", title: "iCloud", path: "/tmp/icloud/doc.pdf")],
      "icloud"
    ),
    (.cloudAndEmail, [AIReviewItemInput(id: "ic-nopath", title: "iCloudNoPath")], "localCloud"),
    (.cloudAndEmail, [AIReviewItemInput(id: "mail-1", title: "Mail")], "mail"),
    (.smartCareSummary, [AIReviewItemInput(id: "sc-1", title: "Summary")], nil),
  ]
  for (domain, items, scope) in domainInputs {
    _ = await coord.review(domain: domain, items: items, scopeKey: scope)
  }
}

/// 覆盖 AIReviewCoordinator 与 AIReviewCoordinator+Sync 全部核心与同步分支的测试套件。
@Suite("CoreCov: AIReviewCoordinator & WorkspaceMutationBus Sync", .serialized)
@MainActor
struct CoreCovAICoordinatorTests {
  /// 验证 makeLive 构造、API Key 校验与清除、Codex OAuth 登录/刷新/导入及过期状态检测。
  @Test("AIReviewCoordinator covers makeLive, API key validation, and Codex OAuth lifecycle")
  func coordinatorAuthAndCodexOAuthFlows() async throws {
    let liveCoord = AIReviewCoordinator.makeLive(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: InMemoryAICredentialStore(),
      mutationBus: WorkspaceMutationBus()
    )
    #expect(liveCoord.availableModels.count == AIProviderKind.allCases.count)
    #expect(!liveCoord.activeModelID().isEmpty)
    #expect(
      AIReviewCoordinator.resolvedScopeKey(domain: .cloudAndEmail, scopeKey: "cloud_and_email#mail")
        == "cloud_and_email#mail"
    )

    let credStore = InMemoryAICredentialStore()
    let oauthTransport = CoordinatorOAuthTransport()
    let oauthHarness = CoordinatorOAuthHarness()
    let oauthClient = OpenAICodexOAuthClient(
      credentialStore: credStore, transport: oauthTransport,
      loopbackListener: oauthHarness, externalURLOpener: oauthHarness,
      nowProvider: { 1_760_000_000 }
    )
    let coord = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: oauthClient,
      service: CoordinatorCovStubService(),
      nowProvider: { 1_760_000_000 },
      mutationBus: WorkspaceMutationBus()
    )

    #expect(coord.status(for: .openAIAPI) == .unconfigured)
    #expect(coord.status(for: .googleAIStudio) == .unconfigured)
    #expect(coord.status(for: .openAICodexOAuth) == .unconfigured)

    #expect(throws: AIReviewError.invalidAPIKey) {
      try coord.saveAPIKey("sk-12345678", for: .openAICodexOAuth)
    }
    #expect(throws: AIReviewError.invalidAPIKey) { try coord.saveAPIKey("short", for: .openAIAPI) }
    #expect(throws: AIReviewError.invalidAPIKey) {
      try coord.saveAPIKey("sk-has space", for: .openAIAPI)
    }

    try coord.saveAPIKey("sk-proj-ValidKey123456", for: .openAIAPI)
    #expect(coord.status(for: .openAIAPI).isReady)
    try coord.clearCredential(for: .openAIAPI)
    #expect(coord.status(for: .openAIAPI) == .unconfigured)

    try await coord.signInWithCodexOAuth()
    #expect(coord.status(for: .openAICodexOAuth).isReady)
    try await coord.refreshCodexOAuth()

    oauthTransport.shouldFail = true
    await #expect(throws: (any Error).self) { try await coord.signInWithCodexOAuth() }
    #expect(coord.authErrorMessage != nil)
    await #expect(throws: (any Error).self) { try await coord.refreshCodexOAuth() }

    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-coord-cli-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let authFile = tmpDir.appendingPathComponent("auth.json")
    try Data("{\"tokens\":{\"access_token\":\"cli_a\",\"refresh_token\":\"cli_r\"}}".utf8).write(
      to: authFile)
    try await coord.importCodexAuthFromLocalCLI(fileURL: authFile)
    await #expect(throws: (any Error).self) {
      try await coord.importCodexAuthFromLocalCLI(
        fileURL: tmpDir.appendingPathComponent("missing.json"))
    }

    try credStore.saveCodexOAuth(
      AICodexOAuthCredential(
        accessToken: "exp_a", refreshToken: "exp_r", accountEmail: "e@test.com",
        expiresAtEpochSecs: 100, updatedAtEpochSecs: 50
      )
    )
    coord.refreshAuthStatuses()
    #expect(coord.status(for: .openAICodexOAuth) == .oauthExpired(accountEmail: "e@test.com"))
  }

  /// 验证模型拉取成功/空回退/报错脱敏、连通测试、未配置/服务异常复核及 50 条历史会话上限。
  @Test("AIReviewCoordinator covers model fetch fallbacks, review errors, and 50-session cap")
  func coordinatorFetchModelsReviewAndSessionCap() async throws {
    let credStore = InMemoryAICredentialStore()
    let stubService = CoordinatorCovStubService()
    let coord = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: stubService,
      nowProvider: { 1_760_000_000 },
      mutationBus: WorkspaceMutationBus()
    )

    #expect(await coord.review(domain: .deepCleanup, items: []) == nil)
    #expect(
      await coord.review(domain: .deepCleanup, items: [AIReviewItemInput(id: "x", title: "X")])
        == nil
    )
    #expect(coord.domainError(for: .deepCleanup) != nil)

    let fetched = await coord.fetchModels(for: .openAIAPI)
    #expect(fetched == ["custom-model-a", "custom-model-b"])
    stubService.returnEmptyModels = true
    #expect(await coord.fetchModels(for: .openAIAPI) == ["custom-model-a", "custom-model-b"])
    stubService.returnEmptyModels = false
    stubService.shouldFailFetchModels = true
    _ = await coord.fetchModels(for: .openAIAPI)
    #expect(
      coord.authErrorMessage != nil && !(coord.authErrorMessage ?? "").contains("FetchLeak998877"))

    stubService.connectionSucceeded = true
    #expect(
      (await coord.testConnection(for: .openAIAPI)).succeeded && coord.authErrorMessage == nil)

    try coord.saveAPIKey("sk-proj-ValidKey123456", for: .openAIAPI)
    stubService.shouldFailReview = true
    #expect(
      await coord.review(domain: .deepCleanup, items: [AIReviewItemInput(id: "e1", title: "E")])
        == nil
    )
    #expect(!(coord.domainError(for: .deepCleanup) ?? "").contains("CoordinatorLeak998877"))

    stubService.shouldFailReview = false
    let fiveItems = (1...5).map { AIReviewItemInput(id: "i\($0)", title: "T\($0)") }
    for _ in 0..<(AIReviewCoordinator.maxRecentSessions + 2) {
      _ = await coord.review(domain: .deepCleanup, items: fiveItems)
    }
    #expect(coord.recentSessions.count == AIReviewCoordinator.maxRecentSessions)
    coord.clearRecentSessions()
    #expect(coord.recentSessions.isEmpty)
  }

  /// 验证总线的文件删除（全来源与祖先目录）、iCloud 驱逐、废纸篓清空与外置卷弹出同步分支。
  @Test(
    "AIReviewCoordinator+Sync handles filesRemoved, cloudFilesEvicted, trashEmptied, and volumeEjected"
  )
  func coordinatorSyncFileAndCloudEvents() async {
    let bus = WorkspaceMutationBus()
    let coord = AIReviewCoordinator.makeMock(configured: true, mutationBus: bus)

    await seedAllCoordinatorDomains(coord)
    bus.publish(
      .filesRemoved(
        source: .spaceLens, itemIDs: [], paths: ["/tmp/sl/parent/child.mov"], movedToTrash: true
      )
    )
    #expect(coord.verdict(for: "sl-dir", in: .spaceLens) == nil)

    for source in [
      WorkspaceMutationSource.clutter, .software, .daemon, .malware, .privacy, .cloud,
      .smartCare, .shredder, .protection, .performance, .menuBar, .settings,
    ] {
      bus.publish(.filesRemoved(source: source, itemIDs: [], paths: [], movedToTrash: true))
    }

    await seedAllCoordinatorDomains(coord)
    bus.publish(.cloudFilesEvicted(paths: ["/tmp/icloud/doc.pdf"]))
    #expect(coord.verdict(for: "ic-1", in: .cloudAndEmail, scopeKey: "icloud") == nil)
    #expect(coord.verdict(for: "ic-nopath", in: .cloudAndEmail, scopeKey: "localCloud") == nil)
    #expect(coord.verdict(for: "mail-1", in: .cloudAndEmail, scopeKey: "mail") != nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.trashEmptied(source: .deepCleanup, volumePaths: ["/tmp/cl"]))
    #expect(coord.verdict(for: "dc-path", in: .deepCleanup) == nil)
    #expect(coord.verdict(for: "cl-1", in: .clutterFiles) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.volumeEjected(source: .menuBar, mountPaths: []))
    #expect(coord.verdict(for: "sl-dir", in: .spaceLens) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.activityRecorded(source: .deepCleanup))
    #expect(coord.verdict(for: "sc-1", in: .smartCareSummary) != nil)

    coord.clearVerdicts(in: .cloudAndEmail)
    #expect(coord.verdict(for: "mail-1", in: .cloudAndEmail, scopeKey: "mail") == nil)
  }

  /// 验证总线的软件、维护、恶意软件、隐私、浏览器、后台扫描与全作用域忽略规则失效分支。
  @Test(
    "AIReviewCoordinator+Sync handles software, maintenance, protection, browser, and ignore events"
  )
  func coordinatorSyncSoftwareProtectionAndIgnoreEvents() async {
    let bus = WorkspaceMutationBus()
    let coord = AIReviewCoordinator.makeMock(configured: true, mutationBus: bus)

    await seedAllCoordinatorDomains(coord)
    bus.publish(
      .softwareChanged(
        uninstalledBundleIDs: [], removedPaths: ["/tmp/dc/file1"], resolvedUpdateCount: 0
      )
    )
    #expect(coord.verdict(for: "sw-1", in: .softwareLeftovers) == nil)
    #expect(coord.verdict(for: "dc-path", in: .deepCleanup) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.softwareUpdatesSynced(installedCount: 10, outdatedCount: 1))
    #expect(coord.verdict(for: "sc-1", in: .smartCareSummary) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.launchItemsChanged(source: .performance, plistPaths: []))
    #expect(coord.verdict(for: "pf-1", in: .performanceStartupAndProcesses) == nil)
    #expect(coord.verdict(for: "se-1", in: .softwareExtensions) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.maintenanceCompleted(source: .performance))
    #expect(coord.verdict(for: "dc-path", in: .deepCleanup) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.malwareStateChanged(source: .malware, removedPaths: ["/tmp/sw/left"]))
    #expect(coord.verdict(for: "mw-1", in: .protectionMalware) == nil)
    #expect(coord.verdict(for: "sw-1", in: .softwareLeftovers) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.privacyCleaned(source: .privacy))
    #expect(coord.verdict(for: "pr-1", in: .protectionPrivacy) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.browserCareChanged(source: .performance))
    #expect(coord.verdict(for: "pr-1", in: .protectionPrivacy) == nil)
    #expect(coord.verdict(for: "se-1", in: .softwareExtensions) == nil)

    await seedAllCoordinatorDomains(coord)
    bus.publish(.ignoreRulesChanged(addedTargets: ["/tmp/dc/file1"]))
    #expect(coord.verdict(for: "dc-path", in: .deepCleanup) == nil)

    for scope in [
      IgnoreScope.cleanup, .applications, .clutter, .protection, .performance, .global,
    ] {
      await seedAllCoordinatorDomains(coord)
      bus.publish(
        .ignoreRulesUpdated(
          source: .settings, scope: scope, addedTargets: [], removedTargets: ["/tmp/any"]
        )
      )
      #expect(coord.verdict(for: "sc-1", in: .smartCareSummary) == nil)
    }

    await seedAllCoordinatorDomains(coord)
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(coord.verdict(for: "sc-1", in: .smartCareSummary) == nil)
  }
}
