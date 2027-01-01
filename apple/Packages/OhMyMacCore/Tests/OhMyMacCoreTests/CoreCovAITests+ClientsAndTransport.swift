// 覆盖 OpenAI/Codex/Gemini 客户端与 OpenAICodexOAuthClient 全部正负与边界路径测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 面向 AI 客户端测试的可控异步 HTTP 传输替身。
final class CovAIStubTransport: AIHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var requests: [URLRequest] = []
  private let handler: @Sendable (URLRequest, Int) async throws -> (Int, Data)

  /// 使用按调用序号分发的异步处理闭包初始化传输替身。
  init(handler: @escaping @Sendable (URLRequest, Int) async throws -> (Int, Data)) {
    self.handler = handler
  }

  /// 记录请求并返回模拟 HTTP 状态与数据。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let idx = lock.withLock { () -> Int in
      requests.append(request)
      return requests.count
    }
    let (status, data) = try await handler(request, idx)
    let url = try #require(request.url)
    let http = try #require(
      HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)
    )
    return (data, http)
  }

  /// 返回累计捕获的请求列表。
  func captured() -> [URLRequest] {
    lock.withLock { requests }
  }
}

/// 模拟打开默认浏览器失败的 AI 外部链接打开器替身。
private final class FailingAIBrowserOpener: AIExternalURLOpening, @unchecked Sendable {
  /// 返回浏览器启动失败。
  @MainActor
  func open(_ url: URL) -> Bool { false }
}

/// 模拟可控回环监听会话以测试浏览器失败与回调错误路径。
private final class StubAIOAuthLoopback: AILoopbackOAuthListening, AILoopbackOAuthSession,
  @unchecked Sendable
{
  let redirectURI = "http://localhost:1455/auth/callback"
  let callbackURL: URL

  /// 使用固定回调地址初始化回环会话替身。
  init(callbackURL: URL) {
    self.callbackURL = callbackURL
  }

  /// 返回自身作为当前测试会话。
  func startSession(port: UInt16, callbackPath: String, timeoutSeconds: TimeInterval) throws
    -> any AILoopbackOAuthSession
  {
    self
  }

  /// 返回预设回调地址。
  func waitForCallbackURL() async throws -> URL { callbackURL }

  /// 空实现释放方法。
  func close() {}
}

/// 覆盖三家大模型客户端与 Codex OAuth 异常边界的测试套件。
@Suite("CoreCov: AI Provider Clients & Codex OAuth", .serialized)
struct CoreCovAIClientsAndTransportTests {
  /// 验证 AICodexSSEParser 全部事件分支及 OpenAICodexClient 连通测试、缩略图、401/429/500 错误路径。
  @Test(
    "OpenAICodexClient and AICodexSSEParser cover SSE events, thumbnails, testConnection, and HTTP errors"
  )
  func openAICodexClientAndSSEParserEdges() async throws {
    #expect(throws: AIReviewError.self) {
      _ = try AICodexSSEParser.extractText(from: Data([0xFF, 0xFE]))
    }
    #expect(throws: AIReviewError.self) {
      _ = try AICodexSSEParser.extractText(from: Data("   \n".utf8))
    }
    #expect(
      try AICodexSSEParser.extractText(from: Data("{\"output_text\":\"plain_ok\"}".utf8))
        == "plain_ok")
    let doneSSE =
      "data: not-json\ndata: {\"type\":\"response.output_text.done\",\"text\":\"done_ok\"}\n"
    #expect(try AICodexSSEParser.extractText(from: Data(doneSSE.utf8)) == "done_ok")
    #expect(throws: AIReviewError.self) {
      _ = try AICodexSSEParser.extractText(
        from: Data("data: {\"type\":\"error\",\"error\":{\"message\":\"boom\"}}\n".utf8)
      )
    }
    #expect(throws: AIReviewError.self) {
      _ = try AICodexSSEParser.extractText(
        from: Data(
          "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"fail\"}}}\n"
            .utf8)
      )
    }
    #expect(throws: AIReviewError.self) {
      _ = try AICodexSSEParser.extractText(from: Data("data: {\"type\":\"error\"}\n".utf8))
    }
    #expect(throws: AIReviewError.self) {
      _ = try AICodexSSEParser.extractText(from: Data("data: [DONE]\n".utf8))
    }

    let credStore = InMemoryAICredentialStore(
      codexOAuth: AICodexOAuthCredential(
        accessToken: "acc_tok_secret_1", refreshToken: "ref_tok_secret_1", accountID: "acct_1",
        expiresAtEpochSecs: 2_000_000_000, updatedAtEpochSecs: 1_750_000_000
      )
    )
    let okTransport = CovAIStubTransport { _, _ in
      let body =
        "data: {\"type\":\"response.output_text.done\",\"text\":\"{\\\"batchSummary\\\":\\\"ok\\\",\\\"verdicts\\\":[{\\\"itemID\\\":\\\"item-1\\\",\\\"verdict\\\":\\\"safe_to_proceed\\\",\\\"confidence\\\":0.9,\\\"summary\\\":\\\"s\\\",\\\"rationale\\\":\\\"r\\\",\\\"suggestedAction\\\":\\\"a\\\"}]}\"}\n"
      return (200, Data(body.utf8))
    }
    let oauth = OpenAICodexOAuthClient(
      credentialStore: credStore, transport: okTransport, nowProvider: { 1_750_000_000 }
    )
    let client = OpenAICodexClient(
      oauthClient: oauth, transport: okTransport, nowProvider: { 1_750_000_000 }
    )
    let cfg = AIProviderConfig(activeProvider: .openAICodexOAuth, allowSimilarImageThumbnails: true)
    let reviewRes = try await client.review(
      domain: .clutterSimilarImages,
      items: [
        AIReviewItemInput(
          id: "img1", title: "A.jpg", thumbnailJPEGData: Data([0xFF, 0xD8, 0xFF, 0xD9])),
        AIReviewItemInput(id: "img2", title: "B.jpg"),
      ],
      config: cfg
    )
    #expect(reviewRes.usedThumbnails && reviewRes.verdicts.count == 1)
    #expect((await client.testConnection(config: cfg)).succeeded)

    let errTransport = CovAIStubTransport { req, idx in
      if req.url?.host == "auth.openai.com" {
        return (
          200,
          Data(
            "{\"access_token\":\"acc_new\",\"refresh_token\":\"ref_new\",\"expires_in\":3600}".utf8)
        )
      }
      if idx <= 3 { return (401, Data("unauthorized acc_new".utf8)) }
      if idx == 4 { return (429, Data("rate limit".utf8)) }
      return (503, Data("service unavailable".utf8))
    }
    let errClient = OpenAICodexClient(
      oauthClient: OpenAICodexOAuthClient(
        credentialStore: credStore, transport: errTransport, nowProvider: { 1_750_000_000 }
      ),
      transport: errTransport, nowProvider: { 1_750_000_000 }
    )
    let connFail = await errClient.testConnection(config: cfg)
    #expect(!connFail.succeeded && !connFail.message.contains("acc_new"))
    await #expect(throws: AIReviewError.self) {
      _ = try await errClient.review(
        domain: .deepCleanup, items: [AIReviewItemInput(id: "1", title: "a")], config: cfg)
    }
    await #expect(throws: AIReviewError.self) {
      _ = try await errClient.review(
        domain: .deepCleanup, items: [AIReviewItemInput(id: "1", title: "a")], config: cfg)
    }
  }

  /// 验证 OpenAIAPIClient 连通性测试、自定义端点 DNS 校验、凭证缺失与 401/429/500/畸形 JSON 路径。
  @Test(
    "OpenAIAPIClient covers testConnection, custom DNS guard, missing keys, and HTTP/JSON errors")
  func openAIAPIClientAllErrorAndConnectionPaths() async throws {
    let emptyStore = InMemoryAICredentialStore()
    let emptyClient = OpenAIAPIClient(
      credentialStore: emptyStore, transport: CovAIStubTransport { _, _ in (200, Data()) }
    )
    #expect(!(await emptyClient.testConnection(config: AIProviderConfig())).succeeded)
    try emptyStore.saveAPIKey(
      AIAPIKeyCredential(apiKey: "   ", updatedAtEpochSecs: 1), for: .openAIAPI)
    await #expect(throws: AIReviewError.invalidAPIKey) { _ = try await emptyClient.fetchModels() }

    let keyStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-proj-TestKey9988776655", updatedAtEpochSecs: 1)
    ])
    let multiTransport = CovAIStubTransport { _, idx in
      switch idx {
      case 1: return (200, Data("{\"output_text\":\"OK\"}".utf8))
      case 2: return (200, Data("not-json".utf8))
      case 3: return (401, Data("bad key".utf8))
      case 4: return (429, Data("too many".utf8))
      default: return (500, Data("boom sk-proj-TestKey9988776655".utf8))
      }
    }
    let client = OpenAIAPIClient(
      credentialStore: keyStore, transport: multiTransport,
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]), nowProvider: { 1_750_000_000 }
    )
    let customCfg = AIProviderConfig(openAIAPIBaseURL: "https://gateway.example.com/v1")
    #expect((await client.testConnection(config: customCfg)).succeeded)

    await #expect(throws: AIReviewError.self) { _ = try await client.fetchModels() }
    await #expect(throws: AIReviewError.invalidAPIKey) { _ = try await client.fetchModels() }
    await #expect(throws: AIReviewError.self) { _ = try await client.fetchModels() }
    await #expect(throws: AIReviewError.self) { _ = try await client.fetchModels() }

    let privateDNSClient = OpenAIAPIClient(
      credentialStore: keyStore, transport: multiTransport,
      dnsResolver: StubMailDNSResolver(ips: ["10.0.0.1"])
    )
    #expect(!(await privateDNSClient.testConnection(config: customCfg)).succeeded)

    #expect(throws: AIReviewError.self) {
      _ = try OpenAIAPIClient.extractResponseText(from: Data("bad".utf8))
    }
    #expect(throws: AIReviewError.self) {
      _ = try OpenAIAPIClient.extractResponseText(from: Data("{\"output\":[]}".utf8))
    }
  }

  /// 验证 GoogleAIStudioClient 缩略图内联、思考分片过滤、连通测试、非法模型名与 401/429/500/畸形载荷。
  @Test("GoogleAIStudioClient covers thumbnails, thinking filter, testConnection, and error paths")
  func googleAIStudioClientAllPaths() async throws {
    let emptyStore = InMemoryAICredentialStore()
    let emptyClient = GoogleAIStudioClient(
      credentialStore: emptyStore, transport: CovAIStubTransport { _, _ in (200, Data()) }
    )
    #expect(!(await emptyClient.testConnection(config: AIProviderConfig())).succeeded)
    try emptyStore.saveAPIKey(
      AIAPIKeyCredential(apiKey: "  ", updatedAtEpochSecs: 1), for: .googleAIStudio)
    await #expect(throws: AIReviewError.invalidAPIKey) { _ = try await emptyClient.fetchModels() }

    let keyStore = InMemoryAICredentialStore(apiKeys: [
      .googleAIStudio: AIAPIKeyCredential(
        apiKey: "AIzaSyTestGeminiKey1234567890abcd", updatedAtEpochSecs: 1
      )
    ])
    let okTransport = CovAIStubTransport { _, idx in
      if idx == 1 {
        let inner =
          "{\"batchSummary\":\"ok\",\"verdicts\":[{\"itemID\":\"item-1\",\"verdict\":\"safe_to_proceed\",\"confidence\":0.95,\"summary\":\"ok\",\"rationale\":\"r\",\"suggestedAction\":\"a\"}]}"
        let lit = String(data: try JSONEncoder().encode(inner), encoding: .utf8) ?? "\"\""
        let body =
          "{\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"internal reasoning\"},{\"text\":\(lit)}]}}]}"
        return (200, Data(body.utf8))
      }
      if idx == 2 {
        return (200, Data("{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"OK\"}]}}]}".utf8))
      }
      if idx == 3 { return (200, Data("not-json".utf8)) }
      if idx == 4 { return (403, Data("forbidden".utf8)) }
      if idx == 5 { return (429, Data("quota".utf8)) }
      return (502, Data("gateway error AIzaSyTestGeminiKey1234567890abcd".utf8))
    }
    let client = GoogleAIStudioClient(
      credentialStore: keyStore, transport: okTransport, nowProvider: { 1_750_000_000 }
    )
    let cfg = AIProviderConfig(
      activeProvider: .googleAIStudio, googleAIStudioModel: "models/gemini-2.5-flash",
      allowSimilarImageThumbnails: true
    )
    let res = try await client.review(
      domain: .clutterSimilarImages,
      items: [
        AIReviewItemInput(
          id: "i1", title: "a.jpg", thumbnailJPEGData: Data([0xFF, 0xD8, 0xFF, 0xD9])),
        AIReviewItemInput(id: "i2", title: "b.jpg"),
      ],
      config: cfg
    )
    #expect(res.usedThumbnails && res.verdicts.count == 1)
    #expect((await client.testConnection(config: cfg)).succeeded)

    await #expect(throws: AIReviewError.self) { _ = try await client.fetchModels() }
    await #expect(throws: AIReviewError.invalidAPIKey) { _ = try await client.fetchModels() }
    await #expect(throws: AIReviewError.self) { _ = try await client.fetchModels() }
    await #expect(throws: AIReviewError.self) { _ = try await client.fetchModels() }

    #expect(
      !(await client.testConnection(
        config: AIProviderConfig(googleAIStudioModel: "gemini?key=inject"))).succeeded)
    #expect(throws: AIReviewError.self) {
      _ = try GoogleAIStudioClient.extractResponseText(from: Data("{}".utf8))
    }
    #expect(throws: AIReviewError.self) {
      _ = try GoogleAIStudioClient.extractResponseText(
        from: Data(
          "{\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"only\"}]}}]}".utf8
        )
      )
    }
  }

  /// 验证 OpenAICodexOAuthClient 常数时间比对、JWT 解析、令牌刷新异常与本地 auth.json 校验边界。
  @Test(
    "OpenAICodexOAuthClient covers constant-time equals, token errors, and local auth.json guards")
  func openAICodexOAuthClientErrorPaths() async throws {
    #expect(!OpenAICodexOAuthClient.constantTimeEquals("", ""))
    #expect(!OpenAICodexOAuthClient.constantTimeEquals("abc", "ab"))
    #expect(!OpenAICodexOAuthClient.constantTimeEquals("abc", "abd"))
    #expect(OpenAICodexOAuthClient.parseJWTClaims("invalid.jwt").email == nil)

    let emptyStore = InMemoryAICredentialStore()
    let failOAuth = OpenAICodexOAuthClient(
      credentialStore: emptyStore,
      transport: CovAIStubTransport { _, idx in
        if idx == 1 { return (429, Data("rate".utf8)) }
        if idx == 2 { return (400, Data("bad".utf8)) }
        if idx == 3 { return (200, Data("{\"access_token\":\"\"}".utf8)) }
        return (200, Data("bad-json".utf8))
      },
      loopbackListener: StubAIOAuthLoopback(
        callbackURL: try #require(
          URL(
            string:
              "http://localhost:1455/auth/callback?error=denied&error_description=nope&state=s")
        )
      ),
      externalURLOpener: FailingAIBrowserOpener(),
      nowProvider: { 1_750_000_000 }
    )
    await #expect(throws: AIReviewError.self) { _ = try await failOAuth.signIn() }
    await #expect(throws: AIReviewError.notConfigured(.openAICodexOAuth)) {
      _ = try await failOAuth.validCredential()
    }
    try emptyStore.saveCodexOAuth(
      AICodexOAuthCredential(
        accessToken: "a", refreshToken: "", expiresAtEpochSecs: 1, updatedAtEpochSecs: 1)
    )
    await #expect(throws: AIReviewError.self) { _ = try await failOAuth.validCredential() }

    try emptyStore.saveCodexOAuth(
      AICodexOAuthCredential(
        accessToken: "a", refreshToken: "r", expiresAtEpochSecs: 1, updatedAtEpochSecs: 1)
    )
    for _ in 0..<4 {
      await #expect(throws: AIReviewError.self) { _ = try await failOAuth.validCredential() }
    }

    let errCb = try #require(
      URL(
        string:
          "http://localhost:1455/auth/callback?error=access_denied&error_description=nope&state=st")
    )
    #expect(throws: AIReviewError.self) {
      _ = try failOAuth.extractValidatedAuthorizationCode(from: errCb, expectedState: "st")
    }

    let tmp = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-codex-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmp) }
    #expect(throws: AIReviewError.self) {
      _ = try failOAuth.importFromLocalCodexAuth(
        fileURL: tmp.appendingPathComponent("missing.json"))
    }
    for (name, body) in [
      ("bad.json", "not-json"),
      ("notok.json", "{}"),
      ("emptytok.json", "{\"tokens\":{\"access_token\":\"\",\"refresh_token\":\"\"}}"),
    ] {
      let file = tmp.appendingPathComponent(name)
      try Data(body.utf8).write(to: file)
      #expect(throws: AIReviewError.self) {
        _ = try failOAuth.importFromLocalCodexAuth(fileURL: file)
      }
    }
  }
}
