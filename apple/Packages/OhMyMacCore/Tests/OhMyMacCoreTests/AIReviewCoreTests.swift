// 验证 AI 提供商配置持久化、三家大模型客户端协议格式、Codex OAuth 单飞刷新/SSE 解析及协调器状态流转。

import CoreGraphics
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers

@testable import OhMyMacCore

/// 面向核心单元测试的可控异步 HTTP 传输替身并记录全部出站请求。
private final class StubAIHTTPTransport: AIHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var requests: [URLRequest] = []
  private let handler: @Sendable (URLRequest, Int) async throws -> (Data, HTTPURLResponse)

  /// 使用按调用序号派发的异步处理器初始化传输替身。
  init(handler: @escaping @Sendable (URLRequest, Int) async throws -> (Data, HTTPURLResponse)) {
    self.handler = handler
  }

  /// 记录请求并执行测试桩返回模拟响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let index: Int = lock.withLock {
      requests.append(request)
      return requests.count
    }
    return try await handler(request, index)
  }

  /// 返回已捕获的全部出站请求快照。
  func capturedRequests() -> [URLRequest] {
    lock.withLock { requests }
  }
}

/// 用于验证 Codex OAuth 并发刷新严格合并为单次网络请求的可挂起传输替身。
private final class CodexCoalesceHTTPTransport: AIHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var count = 0
  private var arrivedCont: CheckedContinuation<Void, Never>?
  private var releaseCont: CheckedContinuation<Void, Never>?
  private var released = false

  /// 等待首次刷新请求抵达传输层边界。
  func waitForFirstRequest() async {
    await withCheckedContinuation { cont in
      lock.withLock {
        if count > 0 {
          cont.resume()
        } else {
          arrivedCont = cont
        }
      }
    }
  }

  /// 放行挂起的令牌刷新响应。
  func release() {
    let cont: CheckedContinuation<Void, Never>? = lock.withLock {
      released = true
      let pending = releaseCont
      releaseCont = nil
      return pending
    }
    cont?.resume()
  }

  /// 返回累计发出的刷新 HTTP 请求数。
  func totalRequests() -> Int {
    lock.withLock { count }
  }

  /// 挂起首次请求并在放行后返回轮换后的新令牌载荷。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let wake: CheckedContinuation<Void, Never>? = lock.withLock {
      count += 1
      let pending = arrivedCont
      arrivedCont = nil
      return pending
    }
    wake?.resume()
    await withCheckedContinuation { cont in
      let immediate: Bool = lock.withLock {
        if released { return true }
        releaseCont = cont
        return false
      }
      if immediate { cont.resume() }
    }
    let url = try #require(request.url)
    let json =
      "{\"access_token\":\"codex_refreshed_access_99\",\"refresh_token\":\"codex_rotated_refresh_99\",\"expires_in\":3600}"
    let http = try #require(
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
    )
    return (Data(json.utf8), http)
  }
}

/// 面向单元测试的确定性本地回环 OAuth 会话与监听器替身。
private final class StubLoopbackListener: AILoopbackOAuthListening, AILoopbackOAuthSession,
  @unchecked Sendable
{
  let redirectURI: String
  private let callbackURLProvider: @Sendable () -> URL

  /// 初始化固定回调 URI 与回调生成闭包。
  init(redirectURI: String, callbackURLProvider: @escaping @Sendable () -> URL) {
    self.redirectURI = redirectURI
    self.callbackURLProvider = callbackURLProvider
  }

  /// 返回自身作为当前测试的可控模拟回环会话。
  func startSession(port: UInt16, callbackPath: String, timeoutSeconds: TimeInterval) throws
    -> any AILoopbackOAuthSession
  {
    self
  }

  /// 立即返回预设的模拟 OAuth 回调地址。
  func waitForCallbackURL() async throws -> URL { callbackURLProvider() }

  /// 测试替身空实现释放动作。
  func close() {}
}

/// 捕获外部浏览器打开 URL 的线程安全打开器替身。
private final class RecordingURLOpener: AIExternalURLOpening, @unchecked Sendable {
  private let lock = NSLock()
  private var urls: [URL] = []

  /// 记录授权地址并模拟浏览器成功打开。
  @MainActor
  func open(_ url: URL) -> Bool {
    lock.withLock { urls.append(url) }
    return true
  }

  /// 返回记录到的首个授权 URL。
  func firstOpenedURL() -> URL? {
    lock.withLock { urls.first }
  }
}

/// 构造仅用于单元测试的合成三段式 JWT 字符串。
private func makeTestJWT(payload: [String: Any]) throws -> String {
  let headerData = try JSONSerialization.data(withJSONObject: ["alg": "RS256", "typ": "JWT"])
  let payloadData = try JSONSerialization.data(withJSONObject: payload)
  let encode: (Data) -> String = { data in
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
  return "\(encode(headerData)).\(encode(payloadData)).test_signature_segment"
}

/// 构造指定状态码与字符串载荷的模拟 HTTPURLResponse 元组。
private func makeHTTPJSON(
  url: URL,
  statusCode: Int = 200,
  body: String
) throws -> (Data, HTTPURLResponse) {
  let http = try #require(
    HTTPURLResponse(url: url, statusCode: statusCode, httpVersion: "HTTP/1.1", headerFields: nil)
  )
  return (Data(body.utf8), http)
}

/// 覆盖 AI 提供商配置、三家客户端协议、Codex OAuth/SSE、批量路由与协调器核心行为的单元测试套件。
@Suite("AI Review Core & Providers", .serialized)
struct AIReviewCoreTests {
  /// 验证提供商预设目录、配置规整持久化、模型选择与 AppNavigationTarget.aiAssistant 路由。
  @Test("Provider presets, config persistence, normalization, and navigation target")
  func providerConfigPersistenceAndPresets() throws {
    #expect(AIProviderKind.openAIAPI.defaultModelID == "gpt-5.4-mini")
    #expect(AIProviderKind.openAICodexOAuth.defaultModelID == "gpt-5.4")
    #expect(AIProviderKind.googleAIStudio.defaultModelID == "gemini-2.5-flash")
    #expect(AIProviderKind.openAIAPI.presetModels.map(\.id).contains("o4-mini"))
    #expect(AIProviderKind.openAICodexOAuth.presetModels.map(\.id).contains("gpt-5.3-codex"))
    #expect(AIProviderKind.googleAIStudio.presetModels.map(\.id).contains("gemini-2.5-pro"))
    #expect(AppNavigationTarget(rawTarget: "ai_assistant") == .aiAssistant)

    let suiteName = "dev.ohmymac.tests.aiconfig.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let store = UserDefaultsAIProviderConfigStore(userDefaults: defaults)
    var config = AIProviderConfig(
      activeProvider: .googleAIStudio,
      openAIAPIBaseURL: "  https://proxy.example.com///  ",
      openAIAPIModel: "   ",
      openAICodexModel: "gpt-5.3-codex",
      googleAIStudioModel: "gemini-2.5-pro",
      allowSimilarImageThumbnails: true,
      responseLanguageMode: .english,
      maxBatchSize: 999
    )
    config.setSelectedModel("gpt-5.4", for: .openAIAPI)
    store.save(config)

    let reloaded = store.load()
    #expect(reloaded.activeProvider == .googleAIStudio)
    #expect(reloaded.openAIAPIBaseURL == "https://proxy.example.com")
    #expect(reloaded.selectedModel(for: .openAIAPI) == "gpt-5.4")
    #expect(reloaded.selectedModel(for: .openAICodexOAuth) == "gpt-5.3-codex")
    #expect(reloaded.selectedModel(for: .googleAIStudio) == "gemini-2.5-pro")
    #expect(reloaded.maxBatchSize == AIProviderConfig.maxAllowedBatchSize)
    #expect(reloaded.allowSimilarImageThumbnails == true)
    #expect(reloaded.responseLanguageMode == .english)
  }

  /// 验证 OpenAI API 请求体（store=false、严格 JSON Schema、可选缩略图）、响应解析与模型筛选。
  @Test("OpenAI API client formats Responses API payload, parses verdicts, and lists models")
  func openAIAPIClientReviewAndModels() async throws {
    let credStore = InMemoryAICredentialStore(
      apiKeys: [
        .openAIAPI: AIAPIKeyCredential(
          apiKey: "sk-proj-testkey1234567890",
          updatedAtEpochSecs: 1_700_000_000
        )
      ]
    )
    let transport = StubAIHTTPTransport { req, _ in
      let url = try #require(req.url)
      if url.path.hasSuffix("/v1/models") {
        let body =
          "{\"data\":[{\"id\":\"text-embedding-3-large\"},{\"id\":\"gpt-5.4-mini\"},{\"id\":\"gpt-5.4\"},{\"id\":\"whisper-1\"}]}"
        return try makeHTTPJSON(url: url, body: body)
      }
      let verdictPayload =
        "```json\n{\"batchSummary\":\"1 safe item\",\"verdicts\":[{\"itemID\":\"item-1\",\"verdict\":\"safe_to_proceed\",\"confidence\":1.4,\"summary\":\"Blurry burst\",\"rationale\":\"Lower sharpness\",\"suggestedAction\":\"Trash\"},{\"itemID\":\"hallucinated-9\",\"verdict\":\"safe_to_proceed\",\"confidence\":0.9,\"summary\":\"Ghost\",\"rationale\":\"Fake\",\"suggestedAction\":\"None\"},{\"itemID\":\"item-2\",\"verdict\":\"unknown_label\",\"confidence\":-0.2,\"summary\":\"Unsure\",\"rationale\":\"Unclear\",\"suggestedAction\":\"Keep\"}]}\n```"
      let escaped = try JSONEncoder().encode(verdictPayload)
      let escapedLiteral = try #require(String(data: escaped, encoding: .utf8))
      let responseBody =
        "{\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":\(escapedLiteral)}]}]}"
      return try makeHTTPJSON(url: url, body: responseBody)
    }

    let client = OpenAIAPIClient(
      credentialStore: credStore,
      transport: transport,
      nowProvider: { 1_750_000_000 }
    )
    let config = AIProviderConfig(
      activeProvider: .openAIAPI,
      openAIAPIModel: "gpt-5.4-mini",
      allowSimilarImageThumbnails: true,
      responseLanguageMode: .english
    )
    let items = [
      AIReviewItemInput(
        id: "img-1",
        title: "IMG_001.JPG",
        thumbnailJPEGData: Data([0xFF, 0xD8, 0xFF, 0xD9])
      ),
      AIReviewItemInput(id: "img-2", title: "IMG_002.JPG"),
    ]
    let result = try await client.review(
      domain: .clutterSimilarImages,
      items: items,
      config: config
    )
    #expect(result.usedThumbnails == true)
    #expect(result.batchSummary == "1 safe item")
    #expect(result.verdicts.count == 2)
    #expect(result.verdicts[0].itemID == "img-1")
    #expect(result.verdicts[0].verdict == .safeToProceed)
    #expect(result.verdicts[0].confidence == 1.0)
    #expect(result.verdicts[1].itemID == "img-2")
    #expect(result.verdicts[1].verdict == .uncertain)
    #expect(result.verdicts[1].confidence == 0.0)

    let reviewReq = try #require(transport.capturedRequests().first)
    #expect(
      reviewReq.value(forHTTPHeaderField: "Authorization") == "Bearer sk-proj-testkey1234567890")
    let bodyJSON =
      try JSONSerialization.jsonObject(with: try #require(reviewReq.httpBody)) as? [String: Any]
    #expect(bodyJSON?["store"] as? Bool == false)
    let textDict = bodyJSON?["text"] as? [String: Any]
    let formatDict = textDict?["format"] as? [String: Any]
    #expect(formatDict?["type"] as? String == "json_schema")
    #expect(formatDict?["strict"] as? Bool == true)
    let rawBodyStr = String(data: try #require(reviewReq.httpBody), encoding: .utf8) ?? ""
    #expect(rawBodyStr.contains("input_image"))
    #expect(rawBodyStr.contains("data:image/jpeg;base64,"))
    #expect(rawBodyStr.contains("item-1"))
    #expect(!rawBodyStr.contains("img-1"))

    let models = try await client.fetchModels()
    #expect(models == ["gpt-5.4-mini", "gpt-5.4"])
  }

  /// 验证 Codex OAuth 授权链接参数、登录交换、JWT 账号提取、单飞并发刷新与本地 auth.json 导入。
  @Test("Codex OAuth PKCE sign-in, JWT claims, coalesced refresh, and local CLI import")
  func openAICodexOAuthSignInRefreshAndImport() async throws {
    let jwt = try makeTestJWT(payload: [
      "email": "dev@ohmymac.test",
      "exp": 1_800_000_000,
      "https://api.openai.com/auth": ["chatgpt_account_id": "acct_codex_007"],
    ])
    let claims = OpenAICodexOAuthClient.parseJWTClaims(jwt)
    #expect(claims.email == "dev@ohmymac.test")
    #expect(claims.accountID == "acct_codex_007")
    #expect(claims.expiresAtEpochSecs == 1_800_000_000)

    let credStore = InMemoryAICredentialStore()
    let opener = RecordingURLOpener()
    let listener = StubLoopbackListener(redirectURI: "http://localhost:1455/auth/callback") {
      let state =
        opener.firstOpenedURL()
        .flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems }?
        .first(where: { $0.name == "state" })?.value ?? ""
      return URL(string: "http://localhost:1455/auth/callback?code=codex_code_123&state=\(state)")
        ?? URL(fileURLWithPath: "/")
    }
    let signInTransport = StubAIHTTPTransport { req, _ in
      let url = try #require(req.url)
      let json =
        "{\"access_token\":\"codex_access_01\",\"refresh_token\":\"codex_refresh_01\",\"id_token\":\"\(jwt)\",\"expires_in\":3600}"
      return try makeHTTPJSON(url: url, body: json)
    }
    let oauthClient = OpenAICodexOAuthClient(
      credentialStore: credStore,
      transport: signInTransport,
      loopbackListener: listener,
      externalURLOpener: opener,
      nowProvider: { 1_750_000_000 }
    )

    let cred = try await oauthClient.signIn()
    #expect(cred.accountID == "acct_codex_007")
    #expect(cred.accountEmail == "dev@ohmymac.test")
    #expect(cred.refreshToken == "codex_refresh_01")

    let authURL = try #require(opener.firstOpenedURL())
    let items = try #require(
      URLComponents(url: authURL, resolvingAgainstBaseURL: false)?.queryItems)
    let paramMap = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
    #expect(paramMap["client_id"] == OpenAICodexOAuthClient.clientID)
    #expect(paramMap["redirect_uri"] == "http://localhost:1455/auth/callback")
    #expect(paramMap["code_challenge_method"] == "S256")
    #expect(paramMap["id_token_add_organizations"] == "true")
    #expect(paramMap["codex_cli_simplified_flow"] == "true")
    #expect(paramMap["originator"] == "codex_cli_rs")

    try credStore.saveCodexOAuth(
      AICodexOAuthCredential(
        accessToken: "expired_access",
        refreshToken: "rot_refresh_01",
        accountID: "acct_codex_007",
        accountEmail: "dev@ohmymac.test",
        expiresAtEpochSecs: 1_750_000_010,
        updatedAtEpochSecs: 1_749_999_000
      )
    )
    let coalesceTransport = CodexCoalesceHTTPTransport()
    let refreshClient = OpenAICodexOAuthClient(
      credentialStore: credStore,
      transport: coalesceTransport,
      nowProvider: { 1_750_000_000 }
    )
    let firstTask = Task { try await refreshClient.validCredential() }
    await coalesceTransport.waitForFirstRequest()
    let secondTask = Task { try await refreshClient.validCredential() }
    await Task.yield()
    coalesceTransport.release()
    let refreshedA = try await firstTask.value
    let refreshedB = try await secondTask.value
    #expect(refreshedA.accessToken == "codex_refreshed_access_99")
    #expect(refreshedB.accessToken == "codex_refreshed_access_99")
    #expect(refreshedA.refreshToken == "codex_rotated_refresh_99")
    #expect(coalesceTransport.totalRequests() == 1)

    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-codex-auth-\(UUID().uuidString)",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let authFile = tempDir.appendingPathComponent("auth.json")
    let authJSON =
      "{\"tokens\":{\"access_token\":\"cli_access_77\",\"refresh_token\":\"cli_refresh_77\",\"id_token\":\"\(jwt)\",\"account_id\":\"acct_cli_override\"}}"
    try Data(authJSON.utf8).write(to: authFile)
    let imported = try oauthClient.importFromLocalCodexAuth(fileURL: authFile)
    #expect(imported.accessToken == "cli_access_77")
    #expect(imported.accountID == "acct_cli_override")
    #expect(imported.accountEmail == "dev@ohmymac.test")
  }

  /// 验证 Codex SSE 事件流解析及遇到 HTTP 401 时强制刷新令牌并精确重试一次。
  @Test("Codex client parses SSE stream and retries once after 401 token refresh")
  func openAICodexSSEParsingAnd401Retry() async throws {
    let credStore = InMemoryAICredentialStore(
      codexOAuth: AICodexOAuthCredential(
        accessToken: "stale_access_token",
        refreshToken: "valid_refresh_token",
        accountID: "acct_sse_01",
        accountEmail: "sse@ohmymac.test",
        expiresAtEpochSecs: 1_900_000_000,
        updatedAtEpochSecs: 1_750_000_000
      )
    )
    let sseStream = [
      "data: {\"type\":\"response.output_text.delta\",\"delta\":\"{\\\"batchSummary\\\":\\\"SSE ok\\\",\"}\n",
      "data: {\"type\":\"response.output_text.delta\",\"delta\":\"\\\"verdicts\\\":[{\\\"itemID\\\":\\\"item-1\\\",\\\"verdict\\\":\\\"recommend_keep\\\",\\\"confidence\\\":0.88,\\\"summary\\\":\\\"Keep app\\\",\\\"rationale\\\":\\\"In active use\\\",\\\"suggestedAction\\\":\\\"Keep\\\"}]}\"}\n",
      "data: [DONE]\n",
    ].joined()

    let transport = StubAIHTTPTransport { req, _ in
      let url = try #require(req.url)
      if url.host == "auth.openai.com" {
        return try makeHTTPJSON(
          url: url,
          body:
            "{\"access_token\":\"fresh_access_token\",\"refresh_token\":\"rotated_refresh_2\",\"expires_in\":3600}"
        )
      }
      if req.value(forHTTPHeaderField: "Authorization") == "Bearer stale_access_token" {
        return try makeHTTPJSON(url: url, statusCode: 401, body: "{\"error\":\"expired\"}")
      }
      return try makeHTTPJSON(url: url, statusCode: 200, body: sseStream)
    }

    let oauthClient = OpenAICodexOAuthClient(
      credentialStore: credStore,
      transport: transport,
      nowProvider: { 1_750_000_000 }
    )
    let codexClient = OpenAICodexClient(
      oauthClient: oauthClient,
      transport: transport,
      nowProvider: { 1_750_000_000 }
    )
    let config = AIProviderConfig(activeProvider: .openAICodexOAuth, openAICodexModel: "gpt-5.4")
    let result = try await codexClient.review(
      domain: .softwareLeftovers,
      items: [AIReviewItemInput(id: "c1", title: "Active Suite Data")],
      config: config
    )
    #expect(result.batchSummary == "SSE ok")
    #expect(result.verdicts.count == 1)
    #expect(result.verdicts[0].verdict == .recommendKeep)

    let captured = transport.capturedRequests()
    #expect(captured.count == 3)
    let retryReq = captured[2]
    #expect(retryReq.value(forHTTPHeaderField: "Authorization") == "Bearer fresh_access_token")
    #expect(retryReq.value(forHTTPHeaderField: "ChatGPT-Account-ID") == "acct_sse_01")
    #expect(retryReq.value(forHTTPHeaderField: "originator") == "codex_cli_rs")
    #expect(retryReq.value(forHTTPHeaderField: "Accept") == "text/event-stream")

    let completedSSE =
      "data: {\"type\":\"response.completed\",\"response\":{\"output_text\":\"completed_ok\"}}\n"
    #expect(try AICodexSSEParser.extractText(from: Data(completedSSE.utf8)) == "completed_ok")
  }

  /// 验证 Google AI Studio 仅通过请求头鉴权、URL 无密钥、Schema 正确且可拉取并过滤模型列表。
  @Test("Google AI Studio sends x-goog-api-key header only, lists models, and parses verdicts")
  func googleAIStudioClientReviewAndModels() async throws {
    let credStore = InMemoryAICredentialStore(
      apiKeys: [
        .googleAIStudio: AIAPIKeyCredential(
          apiKey: "AIzaSyTestGoogleKey1234567890abcd",
          updatedAtEpochSecs: 1_750_000_000
        )
      ]
    )
    let transport = StubAIHTTPTransport { req, _ in
      let url = try #require(req.url)
      if req.httpMethod == "GET" {
        let body =
          "{\"models\":[{\"name\":\"models/gemini-2.5-flash\",\"supportedGenerationMethods\":[\"generateContent\"]},{\"name\":\"models/embedding-001\",\"supportedGenerationMethods\":[\"embedContent\"]},{\"name\":\"models/gemini-2.5-pro\",\"supportedGenerationMethods\":[\"generateContent\"]}]}"
        return try makeHTTPJSON(url: url, body: body)
      }
      let inner =
        "{\"batchSummary\":\"Gemini ok\",\"verdicts\":[{\"itemID\":\"item-1\",\"verdict\":\"suspicious\",\"confidence\":0.94,\"summary\":\"Unsigned daemon\",\"rationale\":\"Unknown launch agent\",\"suggestedAction\":\"Quarantine\"}]}"
      let encodedInner = try JSONEncoder().encode(inner)
      let innerLiteral = try #require(String(data: encodedInner, encoding: .utf8))
      let geminiBody =
        "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\(innerLiteral)}]}}]}"
      return try makeHTTPJSON(url: url, body: geminiBody)
    }

    let client = GoogleAIStudioClient(
      credentialStore: credStore,
      transport: transport,
      nowProvider: { 1_750_000_000 }
    )
    let config = AIProviderConfig(
      activeProvider: .googleAIStudio,
      googleAIStudioModel: "gemini-2.5-flash",
      responseLanguageMode: .english
    )
    let result = try await client.review(
      domain: .protectionMalware,
      items: [AIReviewItemInput(id: "g1", title: "com.unknown.agent.plist")],
      config: config
    )
    #expect(result.verdicts.count == 1)
    #expect(result.verdicts[0].verdict == .suspicious)
    #expect(result.verdicts[0].confidencePercent == 94)

    let postReq = try #require(transport.capturedRequests().first)
    #expect(
      postReq.value(forHTTPHeaderField: "x-goog-api-key") == "AIzaSyTestGoogleKey1234567890abcd"
    )
    let urlString = postReq.url?.absoluteString ?? ""
    #expect(!urlString.contains("AIzaSyTestGoogleKey"))
    #expect(!urlString.contains("key="))
    let bodyObj =
      try JSONSerialization.jsonObject(with: try #require(postReq.httpBody)) as? [String: Any]
    let genConfig = bodyObj?["generationConfig"] as? [String: Any]
    #expect(genConfig?["responseMimeType"] as? String == "application/json")
    let schema = genConfig?["responseSchema"] as? [String: Any]
    #expect(schema?["type"] as? String == "OBJECT")

    let models = try await client.fetchModels()
    #expect(models == ["gemini-2.5-flash", "gemini-2.5-pro"])
  }

  /// 验证离线模拟服务、协调器结果缓存、仅安全项筛选、历史会话上限及缩略图编码器。
  @Test("Coordinator review caching, safeItemIDs filtering, session cap, and thumbnail encoder")
  @MainActor
  func coordinatorReviewWorkflowAndThumbnailEncoder() async throws {
    let coordinator = AIReviewCoordinator.makeMock(configured: true)
    #expect(coordinator.isActiveProviderConfigured == true)

    let items = [
      AIReviewItemInput(
        id: "safe-cache", title: "Xcode DerivedData Cache", riskOrConfidenceLabel: "Safe"),
      AIReviewItemInput(id: "keep-doc", title: "Primary Best Photo", riskOrConfidenceLabel: "Keep"),
      AIReviewItemInput(
        id: "bad-bin", title: "Unsigned Trojan Helper", riskOrConfidenceLabel: "Critical"),
    ]
    #expect(await coordinator.review(domain: .deepCleanup, items: items) != nil)
    #expect(coordinator.verdict(for: "safe-cache", in: .deepCleanup)?.verdict == .safeToProceed)
    #expect(coordinator.verdict(for: "keep-doc", in: .deepCleanup)?.verdict == .recommendKeep)
    #expect(coordinator.verdict(for: "bad-bin", in: .deepCleanup)?.verdict == .suspicious)
    #expect(
      coordinator.safeItemIDs(among: ["safe-cache", "keep-doc", "bad-bin"], in: .deepCleanup)
        == Set(["safe-cache"])
    )
    #expect(coordinator.verdicts(in: .deepCleanup).count == 3)
    #expect(coordinator.recentSessions.count == 1)

    coordinator.clearVerdicts(in: .deepCleanup)
    #expect(coordinator.verdicts(in: .deepCleanup).isEmpty)

    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-thumb-\(UUID().uuidString)",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let pngURL = tempDir.appendingPathComponent("sample.png")
    try writeTestPNG(to: pngURL, width: 640, height: 480)
    let jpegData = try #require(AIImageThumbnailEncoder.encodeThumbnailJPEG(at: pngURL))
    #expect(!jpegData.isEmpty && jpegData.count <= AIImageThumbnailEncoder.maxOutputJPEGBytes)
  }

  /// 生成用于缩略图编码单元测试的最小有效 PNG 图片文件。
  private func writeTestPNG(to url: URL, width: Int, height: Int) throws {
    guard
      let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
      ),
      let image = ctx.makeImage(),
      let dest = CGImageDestinationCreateWithURL(
        url as CFURL, UTType.png.identifier as CFString, 1, nil)
    else {
      throw AIReviewError.invalidResponse("Failed to create synthetic test PNG")
    }
    CGImageDestinationAddImage(dest, image, nil)
    guard CGImageDestinationFinalize(dest) else {
      throw AIReviewError.invalidResponse("Failed to write synthetic test PNG")
    }
  }
}
