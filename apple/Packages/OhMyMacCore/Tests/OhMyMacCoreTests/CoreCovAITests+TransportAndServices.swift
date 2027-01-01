// 覆盖 AIHTTPTransport、AILoopbackOAuthListener、AIReviewPromptBuilder 与 Live/Mock AIReviewService 测试。

import Darwin
import Foundation
import Testing

@testable import OhMyMacCore

/// 保护 AI 边缘传输 URLProtocol 测试桩状态的线程安全容器。
private final class AIEdgeProtocolState: @unchecked Sendable {
  let lock = NSLock()
  var mode: AIEdgeURLProtocol.Mode = .nonHTTP
}

/// 模拟非 HTTP 响应、超长 Content-Length、无 Location 重定向、网络失败与挂起取消的 AI URLProtocol。
private final class AIEdgeURLProtocol: URLProtocol {
  private static let state = AIEdgeProtocolState()  // 保护静态测试模式状态的线程安全容器

  /// 描述 AI 边缘传输测试模拟的响应行为。
  enum Mode: Sendable {
    case nonHTTP
    case oversizedContentLength
    case redirectWithoutLocation
    case networkFailure
    case hangUntilStopped
  }

  /// 设定当前用例期望模拟的网络响应模式。
  static func setMode(_ mode: Mode) {
    state.lock.withLock { state.mode = mode }
  }

  /// 拦截当前会话内全部测试请求。
  override class func canInit(with request: URLRequest) -> Bool { true }

  /// 原样返回规范化请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 按模式回调 URLSession。
  override func startLoading() {
    guard let url = request.url else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    let mode = Self.state.lock.withLock { Self.state.mode }
    switch mode {
    case .nonHTTP:
      let resp = URLResponse(
        url: url, mimeType: "text/plain", expectedContentLength: 0, textEncodingName: nil
      )
      client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
      client?.urlProtocolDidFinishLoading(self)
    case .oversizedContentLength:
      if let http = HTTPURLResponse(
        url: url, statusCode: 200, httpVersion: "HTTP/1.1",
        headerFields: ["Content-Length": "99999999"]
      ) {
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
      }
    case .redirectWithoutLocation:
      if let http = HTTPURLResponse(
        url: url, statusCode: 308, httpVersion: "HTTP/1.1", headerFields: [:]
      ) {
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
      }
    case .networkFailure:
      client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
    case .hangUntilStopped:
      break
    }
  }

  /// 响应任务取消。
  override func stopLoading() {}
}

/// 通过本地 TCP 套接字向 AI 回环端口发送原始字节并读取响应。
private func sendRawAILoopback(port: UInt16, payload: Data) throws -> String {
  let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
  guard fd >= 0 else { throw AIReviewError.networkFailure("socket failed") }
  defer { Darwin.close(fd) }
  var addr = sockaddr_in()
  addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
  addr.sin_family = sa_family_t(AF_INET)
  addr.sin_port = port.bigEndian
  addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
  let ok = withUnsafePointer(to: &addr) { ptr in
    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
      Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
  }
  guard ok == 0 else { throw AIReviewError.networkFailure("connect failed") }
  payload.withUnsafeBytes { rawBuf in
    guard let base = rawBuf.baseAddress else { return }
    var sent = 0
    while sent < payload.count {
      let n = Darwin.send(fd, base.advanced(by: sent), payload.count - sent, 0)
      if n <= 0 { break }
      sent += n
    }
  }
  var reply = Data()
  var buf = [UInt8](repeating: 0, count: 1_024)
  while true {
    let n = Darwin.recv(fd, &buf, buf.count, 0)
    if n <= 0 { break }
    reply.append(contentsOf: buf[0..<n])
  }
  return String(decoding: reply, as: UTF8.self)
}

/// 覆盖 AIHTTPTransport、AILoopbackOAuthListener、PromptBuilder 与复核服务的测试套件。
@Suite("CoreCov: AI Transport, Loopback, PromptBuilder & Services", .serialized)
struct CoreCovAITransportAndServicesTests {
  /// 验证 AIEndpointValidator、RedirectBlockingAIHTTPTransport 与 AILoopbackOAuthListener 全部边界。
  @Test("AIEndpointValidator, RedirectBlockingAIHTTPTransport, and AILoopbackOAuthListener edges")
  func aiTransportAndLoopbackEdges() async throws {
    #expect(
      AIEndpointValidator.isOfficialAIHTTPSURL(
        try #require(URL(string: "https://api.openai.com/v1"))))
    #expect(
      !AIEndpointValidator.isOfficialAIHTTPSURL(
        try #require(URL(string: "http://api.openai.com/v1"))))
    #expect(
      !AIEndpointValidator.isOfficialAIHTTPSURL(
        try #require(URL(string: "https://api.openai.com:8443/v1"))))
    #expect(
      try AIEndpointValidator.buildOpenAIAPIURL(
        baseURL: "https://gateway.example.com/v1", endpointPath: "/v1/responses"
      ).absoluteString == "https://gateway.example.com/v1/responses"
    )
    #expect(
      try AIEndpointValidator.buildOpenAIAPIURL(
        baseURL: "https://gateway.example.com", endpointPath: "v1/models"
      ).absoluteString == "https://gateway.example.com/v1/models"
    )
    #expect(throws: AIReviewError.self) {
      _ = try AIEndpointValidator.validateCustomOpenAIBaseURL("https://gateway.example.com?a=1")
    }
    _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
      "https://gateway.example.com", resolver: StubMailDNSResolver(ips: ["93.184.216.34"])
    )
    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://gateway.example.com", resolver: StubMailDNSResolver(ips: ["127.0.0.1"])
      )
    }

    let edgeTransport = RedirectBlockingAIHTTPTransport(
      timeoutInterval: 5, maxResponseBytes: 1_024,
      protocolClasses: [AIEdgeURLProtocol.self],
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"])
    )
    let apiReq = URLRequest(
      url: try #require(URL(string: "https://gateway.example.com/v1/responses")))
    AIEdgeURLProtocol.setMode(.nonHTTP)
    await #expect(throws: AIReviewError.self) { _ = try await edgeTransport.send(apiReq) }
    AIEdgeURLProtocol.setMode(.oversizedContentLength)
    await #expect(throws: AIReviewError.responseTooLarge(1_024)) {
      _ = try await edgeTransport.send(apiReq)
    }
    AIEdgeURLProtocol.setMode(.redirectWithoutLocation)
    await #expect(throws: AIReviewError.redirectBlocked("HTTP 308 -> unknown")) {
      _ = try await edgeTransport.send(apiReq)
    }
    AIEdgeURLProtocol.setMode(.networkFailure)
    await #expect(throws: AIReviewError.self) { _ = try await edgeTransport.send(apiReq) }
    AIEdgeURLProtocol.setMode(.hangUntilStopped)
    let cancelSend = Task { try await edgeTransport.send(apiReq) }
    try await Task.sleep(for: .milliseconds(60))
    cancelSend.cancel()
    await #expect(throws: CancellationError.self) { _ = try await cancelSend.value }

    let aiListener = AILoopbackOAuthListener()
    let aiSession = try aiListener.startSession(
      port: 0, callbackPath: "auth/callback", timeoutSeconds: 5)
    defer { aiSession.close() }
    let aiPort = UInt16(try #require(URLComponents(string: aiSession.redirectURI)?.port))
    let waitAI = Task { try await aiSession.waitForCallbackURL() }
    let badUTF8 = try sendRawAILoopback(
      port: aiPort, payload: Data([0xFF, 0xFE, 0x0D, 0x0A, 0x0D, 0x0A]))
    #expect(badUTF8.contains("400 Bad Request"))
    waitAI.cancel()
    await #expect(throws: AIReviewError.oauthCancelled) { _ = try await waitAI.value }
    let timeoutAI = try aiListener.startSession(
      port: 0, callbackPath: "/auth/callback", timeoutSeconds: 1)
    defer { timeoutAI.close() }
    await #expect(throws: AIReviewError.self) { _ = try await timeoutAI.waitForCallbackURL() }
  }

  /// 验证 AIReviewPromptBuilder 全部 13 个业务域指令、字段截断与直接非别名解析。
  @Test("AIReviewPromptBuilder covers all 13 domains, truncation, and direct ID parsing")
  func promptBuilderAllDomainsAndDirectParsing() throws {
    for domain in AIReviewDomain.allCases {
      let zh = AIReviewPromptBuilder.systemInstructions(
        for: domain, languageMode: .chinese, includeThumbnails: true
      )
      let en = AIReviewPromptBuilder.systemInstructions(
        for: domain, languageMode: .english, includeThumbnails: false
      )
      #expect(zh.contains("简体中文") && en.contains("English"))
    }
    let long = AIReviewPromptBuilder.sanitizeText(String(repeating: "x", count: 500), maxLength: 20)
    #expect(long.hasSuffix("…") && long.count == 21)

    let directJSON =
      "{\"batchSummary\":\"  \",\"verdicts\":[{\"itemID\":\"id-1\",\"verdict\":\"uncertain\",\"confidence\":0.5,\"summary\":\"s\",\"rationale\":\"r\",\"suggestedAction\":\"a\"},{\"itemID\":\"id-1\",\"verdict\":\"safe_to_proceed\",\"confidence\":0.9,\"summary\":\"dup\",\"rationale\":\"dup\",\"suggestedAction\":\"dup\"}]}"
    let parsed = try AIReviewPromptBuilder.parseStructuredVerdicts(
      jsonText: directJSON, requestedItemIDs: ["id-1"], provider: .openAIAPI, modelID: "gpt-5.4",
      nowEpochSecs: 10
    )
    #expect(parsed.batchSummary == nil && parsed.verdicts.count == 1)
    #expect(throws: AIReviewError.self) {
      _ = try AIReviewPromptBuilder.parseStructuredVerdicts(
        jsonText: "not-json", requestedItemIDs: ["id-1"], provider: .openAIAPI, modelID: "gpt-5.4",
        nowEpochSecs: 10
      )
    }
  }

  /// 验证 LiveAIReviewService 空输入、分批汇总、全提供商路由及 MockAIReviewService 全分类规则。
  @Test("LiveAIReviewService and MockAIReviewService cover routing, chunking, and all heuristics")
  func liveAndMockAIReviewServices() async throws {
    let credStore = InMemoryAICredentialStore(
      apiKeys: [
        .openAIAPI: AIAPIKeyCredential(apiKey: "sk-proj-ServiceTest123456", updatedAtEpochSecs: 1),
        .googleAIStudio: AIAPIKeyCredential(
          apiKey: "AIzaSyServiceTest1234567890ab", updatedAtEpochSecs: 1),
      ],
      codexOAuth: AICodexOAuthCredential(
        accessToken: "codex_svc_tok", refreshToken: "codex_svc_ref",
        expiresAtEpochSecs: 2_000_000_000, updatedAtEpochSecs: 1
      )
    )
    let svcTransport = CovAIStubTransport { req, _ in
      let url = try #require(req.url)
      if req.httpMethod == "GET" && url.host == "api.openai.com" {
        return (200, Data("{\"data\":[{\"id\":\"gpt-5.4\"}]}".utf8))
      }
      if req.httpMethod == "GET" && url.host == "generativelanguage.googleapis.com" {
        return (
          200,
          Data(
            "{\"models\":[{\"name\":\"models/gemini-2.5-flash\",\"supportedGenerationMethods\":[\"generateContent\"]}]}"
              .utf8)
        )
      }
      if url.host == "chatgpt.com" {
        let sse =
          "data: {\"type\":\"response.output_text.done\",\"text\":\"{\\\"batchSummary\\\":\\\"codex\\\",\\\"verdicts\\\":[{\\\"itemID\\\":\\\"item-1\\\",\\\"verdict\\\":\\\"safe_to_proceed\\\",\\\"confidence\\\":0.9,\\\"summary\\\":\\\"s\\\",\\\"rationale\\\":\\\"r\\\",\\\"suggestedAction\\\":\\\"a\\\"}]}\"}\n"
        return (200, Data(sse.utf8))
      }
      if url.host == "generativelanguage.googleapis.com" {
        return (200, Data("{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"OK\"}]}}]}".utf8))
      }
      let inner =
        "{\"batchSummary\":\"chunk\",\"verdicts\":[{\"itemID\":\"item-1\",\"verdict\":\"safe_to_proceed\",\"confidence\":0.9,\"summary\":\"s\",\"rationale\":\"r\",\"suggestedAction\":\"a\"}]}"
      let lit = String(data: try JSONEncoder().encode(inner), encoding: .utf8) ?? "\"\""
      return (200, Data("{\"output_text\":\(lit)}".utf8))
    }
    let live = LiveAIReviewService(
      openAIAPIClient: OpenAIAPIClient(credentialStore: credStore, transport: svcTransport),
      openAICodexClient: OpenAICodexClient(
        oauthClient: OpenAICodexOAuthClient(credentialStore: credStore, transport: svcTransport),
        transport: svcTransport
      ),
      googleAIStudioClient: GoogleAIStudioClient(
        credentialStore: credStore, transport: svcTransport),
      nowProvider: { 1_750_000_000 }
    )

    let emptyRes = try await live.review(
      domain: .deepCleanup, items: [], config: AIProviderConfig())
    #expect(emptyRes.verdicts.isEmpty && emptyRes.batchSummary == nil)

    let chunkedRes = try await live.review(
      domain: .deepCleanup,
      items: [AIReviewItemInput(id: "a", title: "A"), AIReviewItemInput(id: "b", title: "B")],
      config: AIProviderConfig(activeProvider: .openAIAPI, maxBatchSize: 1)
    )
    #expect(chunkedRes.verdicts.count == 2 && chunkedRes.batchSummary == "chunk chunk")

    let codexRes = try await live.review(
      domain: .deepCleanup,
      items: [AIReviewItemInput(id: "c", title: "C")],
      config: AIProviderConfig(activeProvider: .openAICodexOAuth)
    )
    #expect(codexRes.verdicts.count == 1)

    for prov in AIProviderKind.allCases {
      #expect(!(try await live.fetchModels(for: prov, config: AIProviderConfig())).isEmpty)
      #expect((await live.testConnection(for: prov, config: AIProviderConfig())).succeeded)
    }

    let mock = MockAIReviewService(nowProvider: { 1_750_000_000 })
    #expect(!(try await mock.fetchModels(for: .openAIAPI, config: AIProviderConfig())).isEmpty)
    #expect((await mock.testConnection(for: .openAIAPI, config: AIProviderConfig())).succeeded)
    let mockRes = try await mock.review(
      domain: .protectionMalware,
      items: [
        AIReviewItemInput(id: "1", title: "Medium cookie item"),
        AIReviewItemInput(id: "2", title: "Neutral binary"),
      ],
      config: AIProviderConfig()
    )
    #expect(mockRes.verdicts.allSatisfy { $0.verdict == .reviewCarefully })
    let uncertainRes = try await mock.review(
      domain: .spaceLens, items: [AIReviewItemInput(id: "3", title: "Opaque blob")],
      config: AIProviderConfig()
    )
    #expect(uncertainRes.verdicts.first?.verdict == .uncertain)
  }
}
