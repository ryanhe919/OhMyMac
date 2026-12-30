// 验证 AI 模块密钥脱敏、Keychain 本机不可同步属性、SSRF 阻断、重定向与 16MiB 拦截、回环与隐私防线。

import Darwin
import Foundation
import Security
import Testing

@testable import OhMyMacCore

/// 保护 AI URLProtocol 安全测试桩状态的线程安全容器。
private final class AIMockProtocolState: @unchecked Sendable {
  let lock = NSLock()
  var recordedURLs: [String] = []
  var handler: (@Sendable (URLRequest) -> AIMockURLProtocol.Reply)?
}

/// 拦截真实 RedirectBlockingAIHTTPTransport 底层 URLSession 请求的测试 URLProtocol。
private final class AIMockURLProtocol: URLProtocol {
  private static let state = AIMockProtocolState()  // 保护静态测试桩状态与记录列表的线程安全容器

  /// 描述单次模拟网络应答的 HTTP 状态码、响应头与流式字节分片。
  struct Reply: Sendable {
    let statusCode: Int
    let headers: [String: String]
    let chunks: [Data]
  }

  /// 安装本次安全测试专用的模拟应答处理器并清空历史出站记录。
  static func install(handler: @escaping @Sendable (URLRequest) -> Reply) {
    state.lock.withLock {
      state.recordedURLs.removeAll()
      state.handler = handler
    }
  }

  /// 清理测试桩处理器并返回本次捕获到的全部出站 URL 列表。
  static func resetAndTakeURLs() -> [String] {
    state.lock.withLock {
      let copy = state.recordedURLs
      state.recordedURLs.removeAll()
      state.handler = nil
      return copy
    }
  }

  /// 拦截所有测试出站请求。
  override class func canInit(with request: URLRequest) -> Bool {
    true
  }

  /// 原样返回规范化请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest {
    request
  }

  /// 向真实 URLSession 回调模拟 3xx 重定向或流式响应体分片。
  override func startLoading() {
    guard let url = request.url else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    let handler: (@Sendable (URLRequest) -> Reply)? = Self.state.lock.withLock {
      Self.state.recordedURLs.append(url.absoluteString)
      return Self.state.handler
    }
    guard let handler else {
      client?.urlProtocol(self, didFailWithError: URLError(.cancelled))
      return
    }
    let reply = handler(request)
    guard
      let http = HTTPURLResponse(
        url: url,
        statusCode: reply.statusCode,
        httpVersion: "HTTP/1.1",
        headerFields: reply.headers
      )
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.cannotParseResponse))
      return
    }
    if (300..<400).contains(reply.statusCode),
      let location = reply.headers["Location"],
      let nextURL = URL(string: location)
    {
      var redirected = URLRequest(url: nextURL)
      redirected.httpMethod = "GET"
      client?.urlProtocol(self, wasRedirectedTo: redirected, redirectResponse: http)
      client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
      client?.urlProtocolDidFinishLoading(self)
      return
    }
    client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
    for chunk in reply.chunks {
      client?.urlProtocol(self, didLoad: chunk)
    }
    client?.urlProtocolDidFinishLoading(self)
  }

  /// 响应 URLSession 取消回调。
  override func stopLoading() {}
}

/// 捕获模拟 Keychain 属性字典并支持模拟重复冲突重试的间谍记录器。
private final class AIKeychainSpy: @unchecked Sendable {
  private let lock = NSLock()
  var storage: [String: Data] = [:]
  var lastAddQuery: [String: Any] = [:]
  var lastUpdateAttrs: [String: Any] = [:]
  var simulateDuplicateOnce = false
  var addCount = 0
  var updateCount = 0

  /// 构造对接该记录器的 AIKeychainOperations 替身。
  func makeOperations() -> AIKeychainOperations {
    AIKeychainOperations(
      add: { [self] query in
        lock.withLock {
          addCount += 1
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          lastAddQuery = dict
          let account = dict[kSecAttrAccount as String] as? String ?? ""
          if simulateDuplicateOnce {
            simulateDuplicateOnce = false
            return errSecDuplicateItem
          }
          if storage[account] != nil { return errSecDuplicateItem }
          storage[account] = dict[kSecValueData as String] as? Data
          return errSecSuccess
        }
      },
      copyMatching: { [self] query, result in
        lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let account = dict[kSecAttrAccount as String] as? String ?? ""
          guard let data = storage[account] else { return errSecItemNotFound }
          result?.pointee = data as CFData
          return errSecSuccess
        }
      },
      update: { [self] query, attrs in
        lock.withLock {
          updateCount += 1
          let qDict = (query as NSDictionary) as? [String: Any] ?? [:]
          let aDict = (attrs as NSDictionary) as? [String: Any] ?? [:]
          lastUpdateAttrs = aDict
          let account = qDict[kSecAttrAccount as String] as? String ?? ""
          if storage[account] == nil && addCount == 0 {
            return errSecItemNotFound
          }
          storage[account] = aDict[kSecValueData as String] as? Data
          return errSecSuccess
        }
      },
      delete: { [self] query in
        lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let account = dict[kSecAttrAccount as String] as? String ?? ""
          return storage.removeValue(forKey: account) != nil ? errSecSuccess : errSecItemNotFound
        }
      }
    )
  }
}

/// 记录出站请求体并直接返回最小合法结构化空响应的传输替身。
private final class CapturingNoOpTransport: AIHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var bodies: [String] = []

  /// 记录请求体并返回空结论列表响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let bodyStr = String(data: request.httpBody ?? Data(), encoding: .utf8) ?? ""
    lock.withLock { bodies.append(bodyStr) }
    let url = try #require(request.url)
    let json: String
    if url.host == "generativelanguage.googleapis.com" {
      json =
        "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"{\\\"batchSummary\\\":\\\"ok\\\",\\\"verdicts\\\":[]}\"}]}}]}"
    } else {
      json = "{\"output_text\":\"{\\\"batchSummary\\\":\\\"ok\\\",\\\"verdicts\\\":[]}\"}"
    }
    let http = try #require(
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
    )
    return (Data(json.utf8), http)
  }

  /// 返回已捕获的全部出站请求体文本。
  func capturedBodies() -> [String] {
    lock.withLock { bodies }
  }
}

/// 通过本地 TCP 套接字向指定回环端口发送原始 HTTP 报文并返回完整响应文本。
private func sendRawLoopbackHTTP(port: UInt16, rawPayload: Data) throws -> String {
  let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
  guard fd >= 0 else { throw AIReviewError.networkFailure("socket failed") }
  defer { Darwin.close(fd) }
  var addr = sockaddr_in()
  addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
  addr.sin_family = sa_family_t(AF_INET)
  addr.sin_port = port.bigEndian
  addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
  let connectRes = withUnsafePointer(to: &addr) { ptr in
    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
      Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
  }
  guard connectRes == 0 else { throw AIReviewError.networkFailure("connect failed") }
  rawPayload.withUnsafeBytes { rawBuf in
    guard let base = rawBuf.baseAddress else { return }
    var sentTotal = 0
    while sentTotal < rawPayload.count {
      let sent = Darwin.send(fd, base.advanced(by: sentTotal), rawPayload.count - sentTotal, 0)
      if sent <= 0 { break }
      sentTotal += sent
    }
  }
  var reply = Data()
  var chunk = [UInt8](repeating: 0, count: 1024)
  while true {
    let n = Darwin.recv(fd, &chunk, chunk.count, 0)
    if n <= 0 { break }
    reply.append(contentsOf: chunk[0..<n])
  }
  return String(data: reply, encoding: .utf8) ?? ""
}

/// 覆盖 AI 密钥脱敏、Keychain 属性、防 SSRF、传输限流、OAuth/回环防线与隐私边界的安全测试套件。
@Suite("Security: AI Review Providers, Credentials, Transport & Privacy", .serialized)
struct AIReviewSecurityTests {
  /// 验证 AITokenRedactor、凭证描述及 AIReviewError 跨全部字符串面彻底擦除敏感密钥与 JWT。
  @Test(
    "AITokenRedactor and AIReviewError scrub OpenAI, Google, Bearer, and JWT secrets everywhere")
  func tokenRedactorAndErrorSurfacesScrubSecrets() {
    let openAIProj = "sk-proj-secretProjectKey9988776655"
    let openAILegacy = "sk-legacySecretKey1234567890"
    let googleKey = "AIzaSySecretGoogleAPIKey123456789012"
    let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6InVzZXJAdGVzdC5jb20ifQ.sigPayload99887766"
    let raw =
      "Authorization: Bearer \(openAIProj) x-goog-api-key: \(googleKey) legacy=\(openAILegacy) jwt=\(jwt) ?key=secret_q1&code=auth_c1&access_token=tok_a1"

    let scrubbed = AITokenRedactor.redact(raw)
    for secret in [openAIProj, openAILegacy, googleKey, jwt, "secret_q1", "auth_c1", "tok_a1"] {
      #expect(!scrubbed.contains(secret))
    }

    let err = AIReviewError.httpError(statusCode: 500, message: raw)
    for surface in [err.localizedDescription, String(describing: err), String(reflecting: err)] {
      for secret in [openAIProj, openAILegacy, googleKey, jwt, "secret_q1", "auth_c1"] {
        #expect(!surface.contains(secret))
      }
    }

    let keyCred = AIAPIKeyCredential(apiKey: openAIProj, updatedAtEpochSecs: 1_750_000_000)
    #expect(!String(describing: keyCred).contains(openAIProj))
    #expect(!String(reflecting: keyCred).contains(openAIProj))
    #expect(keyCred.maskedHint == "sk-proj-...6655")
    #expect(AIAPIKeyCredential(apiKey: "short", updatedAtEpochSecs: 1).maskedHint == "••••")

    let oauthCred = AICodexOAuthCredential(
      accessToken: jwt,
      refreshToken: "refresh_secret_value_01",
      expiresAtEpochSecs: 1_800_000_000,
      updatedAtEpochSecs: 1_750_000_000
    )
    #expect(!String(describing: oauthCred).contains(jwt))
    #expect(!String(reflecting: oauthCred).contains("refresh_secret_value_01"))
  }

  /// 验证 KeychainAICredentialStore 强制设置不可同步、仅本机解锁属性，且 UserDefaults 零密钥明文。
  @Test(
    "KeychainAICredentialStore enforces device-only attributes and UserDefaults holds zero secrets")
  @MainActor
  func keychainAttributesAndZeroSecretsInUserDefaults() throws {
    let spy = AIKeychainSpy()
    spy.simulateDuplicateOnce = true
    let keyStore = KeychainAICredentialStore(
      serviceName: "dev.ohmymac.tests.ai.keychain",
      operations: spy.makeOperations()
    )
    let apiKeySecret = "sk-proj-superSecretKeychainCheck1234"
    try keyStore.saveAPIKey(
      AIAPIKeyCredential(apiKey: apiKeySecret, updatedAtEpochSecs: 1_750_000_000),
      for: .openAIAPI
    )
    #expect(spy.addCount == 1)
    #expect(spy.updateCount == 2)
    #expect((spy.lastAddQuery[kSecAttrSynchronizable as String] as? Bool) == false)
    #expect(
      (spy.lastAddQuery[kSecAttrAccessible as String] as? String)
        == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    )
    #expect(spy.lastUpdateAttrs[kSecAttrSynchronizable as String] == nil)
    #expect(spy.lastUpdateAttrs[kSecValueData as String] != nil)
    #expect(try keyStore.loadAPIKey(for: .openAIAPI)?.apiKey == apiKeySecret)

    let suiteName = "dev.ohmymac.tests.ai.defaults.audit.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }
    let configStore = UserDefaultsAIProviderConfigStore(userDefaults: defaults)
    let coordinator = AIReviewCoordinator(
      configStore: configStore,
      credentialStore: keyStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: keyStore),
      service: MockAIReviewService(), mutationBus: WorkspaceMutationBus()
    )
    try coordinator.saveAPIKey("AIzaSyZeroDefaultsLeakSecret987654321", for: .googleAIStudio)
    coordinator.updateConfig { $0.activeProvider = .googleAIStudio }

    let persistedDict = defaults.persistentDomain(forName: suiteName) ?? [:]
    let serialized = String(describing: persistedDict)
    let rawDataBytes = (persistedDict.values.compactMap { $0 as? Data })
      .compactMap { String(data: $0, encoding: .utf8) }
      .joined(separator: " ")
    #expect(!serialized.contains("AIzaSyZeroDefaultsLeakSecret"))
    #expect(!rawDataBytes.contains("AIzaSyZeroDefaultsLeakSecret"))
    #expect(!rawDataBytes.contains(apiKeySecret))
  }

  /// 验证 AIEndpointValidator 严格拦截 HTTP、回环、元数据、私网 IP、凭据段、片段与非常规端口。
  @Test("AIEndpointValidator blocks SSRF targets, HTTP, userinfo, fragments, and non-443 ports")
  func endpointValidatorBlocksSSRFAndMalformedURLs() throws {
    let forbidden = [
      "http://api.openai.com/v1/responses",
      "https://localhost/v1/responses",
      "https://127.0.0.1/v1/responses",
      "https://[::1]/v1/responses",
      "https://169.254.169.254/latest/meta-data",
      "https://10.0.0.5/v1/responses",
      "https://172.16.4.1/v1/responses",
      "https://192.168.1.10/v1/responses",
      "https://100.64.0.1/v1/responses",
      "https://[::ffff:127.0.0.1]/v1/responses",
      "https://2130706433/v1/responses",
      "https://0x7f000001/v1/responses",
      "https://user:pass@api.openai.com/v1/responses",
      "https://api.openai.com/v1/responses#frag",
      "https://api.openai.com\\evil.test/v1/responses",
      "https://api.openai.com:8443/v1/responses",
      "https://api.测试.example/v1/responses",
      "https:///v1/responses",
    ]
    for raw in forbidden {
      #expect(throws: (any Error).self, "Expected endpoint to be blocked: \(raw)") {
        _ = try AIEndpointValidator.validateHTTPSURL(raw)
      }
    }
    let allowed = try AIEndpointValidator.validateCustomOpenAIBaseURL(
      "https://gateway.example.com:443/"
    )
    #expect(allowed.host == "gateway.example.com")
    #expect(throws: (any Error).self) {
      _ = try AIEndpointValidator.validateHTTPSURL(
        "https://evil.example.com/v1",
        allowedHosts: [AIEndpointValidator.googleAIStudioHost]
      )
    }
  }

  /// 验证真实 RedirectBlockingAIHTTPTransport 阻断 3xx 重定向（脱敏 Location）与超 16 MiB 响应体。
  @Test("RedirectBlockingAIHTTPTransport blocks 3xx redirects and >16 MiB streaming responses")
  func transportBlocksRedirectsAndOversizedBodies() async throws {
    let transport = RedirectBlockingAIHTTPTransport(
      timeoutInterval: 10,
      protocolClasses: [AIMockURLProtocol.self]
    )
    let evilLocation =
      "https://evil.test/steal?key=AIzaSyRedirectLeakSecret1234567890&code=leak_code_77"
    AIMockURLProtocol.install { _ in
      AIMockURLProtocol.Reply(statusCode: 302, headers: ["Location": evilLocation], chunks: [])
    }

    let req = URLRequest(
      url: try #require(URL(string: "https://api.openai.com/v1/responses"))
    )
    var caughtRedirect: AIReviewError?
    do {
      _ = try await transport.send(req)
    } catch let err as AIReviewError {
      caughtRedirect = err
    }
    let visited = AIMockURLProtocol.resetAndTakeURLs()
    #expect(visited.count == 1)
    #expect(!visited.contains { $0.contains("evil.test") })

    let redirectErr = try #require(caughtRedirect)
    if case .redirectBlocked = redirectErr {
    } else {
      Issue.record("Expected redirectBlocked, got \(redirectErr)")
    }
    for surface in [
      redirectErr.localizedDescription,
      String(describing: redirectErr),
      String(reflecting: redirectErr),
    ] {
      #expect(!surface.contains("AIzaSyRedirectLeakSecret"))
      #expect(!surface.contains("leak_code_77"))
    }

    let oneMiB = Data(repeating: 0x42, count: 1_048_576)
    AIMockURLProtocol.install { _ in
      AIMockURLProtocol.Reply(
        statusCode: 200,
        headers: ["Content-Type": "application/json"],
        chunks: Array(repeating: oneMiB, count: 17)
      )
    }
    var caughtTooLarge = false
    do {
      _ = try await transport.send(req)
    } catch let err as AIReviewError {
      caughtTooLarge = (err == .responseTooLarge(RedirectBlockingAIHTTPTransport.maxResponseBytes))
    }
    _ = AIMockURLProtocol.resetAndTakeURLs()
    #expect(caughtTooLarge)
  }

  /// 验证 Codex OAuth 拒绝篡改回调，且真实 POSIX 回环监听器拦截非 GET、错路径、超大请求并返回 CSP 头。
  @Test("Codex OAuth rejects tampered callbacks and POSIX loopback enforces strict HTTP rules")
  func codexOAuthCallbackAndPOSIXLoopbackSecurity() async throws {
    let oauthClient = OpenAICodexOAuthClient(credentialStore: InMemoryAICredentialStore())
    let badCallbacks = [
      "http://localhost:1455/auth/callback?code=c1&state=wrong_state",
      "http://localhost:1455/auth/callback?state=good_state",
      "http://localhost:1455/auth/callback?code=c1&state=good_state#frag_secret",
      "http://user:pass@localhost:1455/auth/callback?code=c1&state=good_state",
      "http://localhost:1455/auth/callback?code=c1&code=c2&state=good_state",
      "http://localhost:1455/wrong?code=c1&state=good_state",
    ]
    for raw in badCallbacks {
      let url = try #require(URL(string: raw))
      #expect(throws: (any Error).self, "Expected callback rejection: \(raw)") {
        _ = try oauthClient.extractValidatedAuthorizationCode(
          from: url,
          expectedState: "good_state",
          expectedRedirectURI: "http://localhost:1455/auth/callback"
        )
      }
    }

    let listener = AILoopbackOAuthListener()
    let session = try listener.startSession(
      port: 0, callbackPath: "/auth/callback", timeoutSeconds: 5)
    defer { session.close() }
    let comps = try #require(URLComponents(string: session.redirectURI))
    let boundPort = UInt16(try #require(comps.port))

    #expect(throws: AIReviewError.oauthPortInUse(boundPort)) {
      _ = try listener.startSession(
        port: boundPort,
        callbackPath: "/auth/callback",
        timeoutSeconds: 2
      )
    }

    let waitTask = Task { try await session.waitForCallbackURL() }
    let postResp = try sendRawLoopbackHTTP(
      port: boundPort,
      rawPayload: Data("POST /auth/callback HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8)
    )
    #expect(postResp.contains("405 Method Not Allowed"))

    let wrongPathResp = try sendRawLoopbackHTTP(
      port: boundPort,
      rawPayload: Data("GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8)
    )
    #expect(wrongPathResp.contains("404 Not Found"))

    let oversized = Data(("GET /auth/callback?x=" + String(repeating: "A", count: 9_000)).utf8)
    let bigResp = try sendRawLoopbackHTTP(port: boundPort, rawPayload: oversized)
    #expect(bigResp.contains("413 Payload Too Large"))

    let okResp = try sendRawLoopbackHTTP(
      port: boundPort,
      rawPayload: Data(
        "GET /auth/callback?code=ok_code_1&state=st_1 HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8
      )
    )
    #expect(okResp.contains("200 OK"))
    #expect(okResp.contains("Content-Security-Policy: default-src 'none'"))
    #expect(okResp.contains("Cache-Control: no-store"))
    let receivedURL = try await waitTask.value
    #expect(receivedURL.absoluteString.contains("code=ok_code_1"))
  }

  /// 验证隐私脱敏擦除用户路径与密钥、缩略图开关关闭或非相似图域绝不附带图片且编码器拒绝符号链接。
  @Test(
    "Privacy sanitizer scrubs user paths/secrets, thumbnails respect opt-in, encoder blocks symlinks"
  )
  func privacySanitizationThumbnailOptInAndSymlinkBlock() async throws {
    let rawItem = AIReviewItemInput(
      id: "priv-1",
      title: "Config sk-proj-leakInsideTitle998877",
      subtitle: "User file in /Users/alice/Documents/Private.pdf",
      path: "/Users/alice/Library/Caches/com.example/AIzaSyLeakInPath12345678901234",
      metadata: ["note": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sigTokenPayload99"],
      thumbnailJPEGData: Data([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10])
    )
    let promptJSON = try AIReviewPromptBuilder.userPromptJSON(
      domain: .deepCleanup,
      items: [rawItem],
      contextHint: "Scanned /Users/alice/Desktop",
      homeDirectoryPath: "/Users/alice"
    )
    #expect(!promptJSON.contains("/Users/alice"))
    #expect(promptJSON.contains("~/Library/Caches"))
    #expect(!promptJSON.contains("sk-proj-leakInsideTitle"))
    #expect(!promptJSON.contains("AIzaSyLeakInPath"))
    #expect(!promptJSON.contains("eyJhbGciOiJIUzI1NiJ9"))

    let credStore = InMemoryAICredentialStore(
      apiKeys: [
        .openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-thumbcheck-123456", updatedAtEpochSecs: 1),
        .googleAIStudio: AIAPIKeyCredential(
          apiKey: "AIzaSyThumbCheckKey1234567890123",
          updatedAtEpochSecs: 1
        ),
      ]
    )
    let capture = CapturingNoOpTransport()
    let service = LiveAIReviewService(
      openAIAPIClient: OpenAIAPIClient(credentialStore: credStore, transport: capture),
      openAICodexClient: OpenAICodexClient(
        oauthClient: OpenAICodexOAuthClient(credentialStore: credStore, transport: capture),
        transport: capture
      ),
      googleAIStudioClient: GoogleAIStudioClient(credentialStore: credStore, transport: capture)
    )

    let optOutConfig = AIProviderConfig(
      activeProvider: .openAIAPI,
      allowSimilarImageThumbnails: false
    )
    let resOptOut = try await service.review(
      domain: .clutterSimilarImages,
      items: [rawItem],
      config: optOutConfig
    )
    #expect(resOptOut.usedThumbnails == false)

    let wrongDomainConfig = AIProviderConfig(
      activeProvider: .googleAIStudio,
      allowSimilarImageThumbnails: true
    )
    let resWrongDomain = try await service.review(
      domain: .deepCleanup,
      items: [rawItem],
      config: wrongDomainConfig
    )
    #expect(resWrongDomain.usedThumbnails == false)
    for body in capture.capturedBodies() {
      #expect(!body.contains("input_image"))
      #expect(!body.contains("inlineData"))
    }

    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-symlink-thumb-\(UUID().uuidString)",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let realTarget = tempDir.appendingPathComponent("real.jpg")
    try Data([0xFF, 0xD8, 0xFF, 0xD9]).write(to: realTarget)
    let symlinkURL = tempDir.appendingPathComponent("link.jpg")
    try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: realTarget)
    #expect(AIImageThumbnailEncoder.encodeThumbnailJPEG(at: symlinkURL) == nil)
  }
}
