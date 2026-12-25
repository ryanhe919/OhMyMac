// 验证第三方云盘 OAuth 2.0 PKCE 安全不变量：零明文泄露、断连即刻抹除、防重定向与可逆回收站边界。

import CryptoKit
import Foundation
import Testing

@testable import OhMyMacCore

/// 可记录全部出站请求并按路径返回定制响应的安全测试 HTTP 传输替身。
private final class SecurityStubHTTPTransport: CloudHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var recordedRequests: [URLRequest] = []
  private var handler: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

  /// 使用自定义请求处理器初始化安全测试 HTTP 传输替身。
  init(handler: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)) {
    self.handler = handler
  }

  /// 记录请求并委托给测试处理器返回响应或模拟故障。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    lock.withLock { recordedRequests.append(request) }
    return try await handler(request)
  }

  /// 返回累计记录的全部出站 HTTP 请求列表。
  func requests() -> [URLRequest] {
    lock.withLock { recordedRequests }
  }
}

/// 可返回预置或篡改回调链接的 OAuth 浏览器授权会话替身。
private final class SecurityStubWebAuth: CloudOAuthWebAuthenticating, @unchecked Sendable {
  private let callbackBuilder: @Sendable (URL) throws -> URL

  /// 使用回调 URL 构造器初始化 OAuth 浏览器会话替身。
  init(callbackBuilder: @escaping @Sendable (URL) throws -> URL) {
    self.callbackBuilder = callbackBuilder
  }

  /// 模拟系统浏览器授权并返回测试指定的回调 URL。
  func authenticate(url: URL, callbackScheme: String) async throws -> URL {
    try callbackBuilder(url)
  }
}

/// 构造指定状态码与可选响应头的测试 HTTP 响应对象。
private func makeSecurityHTTPResponse(
  url: URL,
  statusCode: Int,
  headers: [String: String]? = nil
) throws -> HTTPURLResponse {
  try #require(
    HTTPURLResponse(
      url: url,
      statusCode: statusCode,
      httpVersion: "HTTP/1.1",
      headerFields: headers
    )
  )
}

/// 覆盖 OAuth 2.0 PKCE、令牌脱敏、Keychain 断连擦除、SSRF 与可逆回收站护栏的安全测试套件。
@Suite("Security: Remote Cloud OAuth 2.0 PKCE & Reversible Trash")
struct RemoteCloudOAuthSecurityTests {
  /// 验证令牌绝不出现在字符串打印、调试描述、错误消息、UserDefaults 或 SQLite 活动历史表中。
  @Test("Tokens never leak to descriptions, errors, UserDefaults, or SQLite activity storage")
  func tokensNeverLeakToAnyPersistenceOrDiagnosticSurface() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suiteName = "dev.ohmymac.tests.remoteCloud.sec.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let accessSecret = "ya29.fake_access_token_never_leak_9911"
    let refreshSecret = "1//0g_fake_refresh_token_never_leak_8822"
    let record = CloudOAuthCredentialRecord(
      accessToken: accessSecret,
      refreshToken: refreshSecret,
      expiresAtEpochSecs: 2_000_000_000,
      accountEmail: "sec@example.com",
      accountDisplayName: "Sec Tester",
      authMode: .byo,
      clientID: "12345678-byo-public-client.apps.googleusercontent.com"
    )

    #expect(String(describing: record) == CloudOAuthCredentialRecord.redactedDescription)
    #expect(String(reflecting: record) == CloudOAuthCredentialRecord.redactedDescription)
    #expect(!String(describing: record).contains(accessSecret))
    #expect(!String(reflecting: record).contains(refreshSecret))

    let jwtToken =
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEyMzQ1In0.signature_segment_secret_99"
    let leakyError = RemoteCloudError.httpFailure(
      401,
      "Authorization: Bearer \(accessSecret) {\"refresh_token\":\"\(refreshSecret)\",\"code\":\"auth_code_55\",\"token\":\"tok_66\"} ?token=qry_77&state=st_88#access_token=frag_99 \(jwtToken)"
    )
    let errText = leakyError.localizedDescription
    #expect(!errText.contains(accessSecret))
    #expect(!errText.contains(refreshSecret))
    #expect(!errText.contains("auth_code_55"))
    #expect(!errText.contains("tok_66"))
    #expect(!errText.contains("qry_77"))
    #expect(!errText.contains("st_88"))
    #expect(!errText.contains("frag_99"))
    #expect(!errText.contains(jwtToken))
    #expect(errText.contains("[REDACTED]"))
    #expect(!String(describing: leakyError).contains(accessSecret))
    #expect(!String(reflecting: leakyError).contains(refreshSecret))

    let callbackURL = try #require(
      URL(
        string:
          "ohmymac://oauth/callback/onedrive?code=secret_code_7733&state=csrf_9944#access_token=frag_secret_11"
      )
    )
    let redactedCallback = CloudTokenRedactor.redactedURL(callbackURL)
    #expect(!redactedCallback.contains("secret_code_7733"))
    #expect(!redactedCallback.contains("csrf_9944"))
    #expect(!redactedCallback.contains("frag_secret_11"))

    let credStore = InMemoryCloudOAuthCredentialStore(initialRecords: [.googleDrive: record])
    let configStore = CloudOAuthClientConfigStore(
      engine: engine,
      userDefaults: defaults,
      infoDictionary: [:]
    )
    _ = try configStore.saveBYOClientID(
      "12345678-byo-public-client.apps.googleusercontent.com",
      for: .googleDrive
    )
    let transport = SecurityStubHTTPTransport { req in
      let url = try #require(req.url)
      return (Data("{}".utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
    }
    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: configStore,
      transport: transport
    )
    let file = RemoteCloudFile(
      remoteID: "gd_safe_01",
      provider: .googleDrive,
      name: "Report.pdf",
      pathDisplay: "My Drive/Report.pdf",
      sizeBytes: 2048,
      modifiedEpochSecs: 1_760_000_000
    )
    _ = try await client.trashItems([file], provider: .googleDrive)

    let defaultsDump = String(describing: defaults.dictionaryRepresentation())
    #expect(!defaultsDump.contains(accessSecret))
    #expect(!defaultsDump.contains(refreshSecret))

    let activities = try engine.listActivities(limit: 50, module: .cloud)
    #expect(!activities.isEmpty)
    for event in activities {
      let combined = "\(event.title) \(event.detail ?? "") \(event.action)"
      #expect(!combined.contains(accessSecret))
      #expect(!combined.contains(refreshSecret))
      #expect(!combined.contains("Bearer"))
    }
  }

  /// 验证断连吊销即使在远端吊销端点离线报错时，也无条件即刻删除 Keychain 凭证并清空全部内存缓存。
  @Test(
    "Disconnect unconditionally wipes Keychain credentials and memory cache even on revoke error")
  func disconnectWipesKeychainAndCacheEvenWhenRevokeFails() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .googleDrive: CloudOAuthCredentialRecord(
          accessToken: "ya29.revoke_target_token_111",
          refreshToken: "1//0g_revoke_refresh_222",
          expiresAtEpochSecs: 2_000_000_000,
          accountEmail: "wipe@example.com",
          accountDisplayName: "Wipe User",
          authMode: .official,
          clientID: "official-client-12345"
        )
      ]
    )
    let transport = SecurityStubHTTPTransport { req in
      let url = try #require(req.url)
      if url.absoluteString.contains("/revoke") {
        return (Data("server error".utf8), try makeSecurityHTTPResponse(url: url, statusCode: 503))
      }
      if url.absoluteString.contains("/about") {
        let quotaJSON =
          #"{"user":{"emailAddress":"wipe@example.com","displayName":"Wipe User"},"storageQuota":{"usage":"1000","limit":"5000","usageInDriveTrash":"0"}}"#
        return (Data(quotaJSON.utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
      }
      let filesJSON =
        #"{"files":[{"id":"gd1","name":"Big.mov","size":"200000000","modifiedTime":"2024-01-01T00:00:00Z"}]}"#
      return (Data(filesJSON.utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
    }
    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )

    _ = try await client.scanProvider(.googleDrive, config: RemoteCloudScanConfig())
    #expect(client.cachedReport(for: .googleDrive) != nil)
    #expect(try credStore.load(for: .googleDrive) != nil)

    let afterDisconnect = try await client.disconnectAndRevoke(provider: .googleDrive)
    #expect(!afterDisconnect.isConnected)
    #expect(afterDisconnect.quota == nil)
    #expect(try credStore.load(for: .googleDrive) == nil)
    #expect(client.cachedReport(for: .googleDrive) == nil)
    #expect(transport.requests().contains { $0.url?.absoluteString.contains("/revoke") == true })
  }

  /// 验证 PKCE S256 哈希严格匹配 RFC 7636，且伪造 CSRF state 回调被常数时间校验直接拦截。
  @Test("PKCE S256 challenge matches SHA-256 and forged CSRF state is rejected")
  func pkceChallengeAndCsrfStateVerification() async throws {
    let verifier = try CloudOAuthPKCEClient.generateCodeVerifier()
    #expect(verifier.count == 43)
    let challenge = CloudOAuthPKCEClient.codeChallengeS256(for: verifier)
    let expectedDigest = Data(SHA256.hash(data: Data(verifier.utf8)))
      .base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
    #expect(challenge == expectedDigest)
    #expect(CloudOAuthPKCEClient.constantTimeEquals("state_abc", "state_abc"))
    #expect(!CloudOAuthPKCEClient.constantTimeEquals("state_abc", "state_abd"))

    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore()
    let configStore = CloudOAuthClientConfigStore(
      engine: engine,
      infoDictionary: [
        RemoteCloudProvider.dropbox.officialClientIDPlistKey: "dbx_official_123456"
      ]
    )
    let forgedWebAuth = SecurityStubWebAuth { _ in
      try #require(
        URL(string: "ohmymac://oauth/callback/dropbox?code=valid_code&state=forged_state"))
    }
    let oauthClient = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credStore,
      configStore: configStore,
      transport: SecurityStubHTTPTransport { req in
        let url = try #require(req.url)
        return (Data(), try makeSecurityHTTPResponse(url: url, statusCode: 500))
      },
      webAuthenticator: forgedWebAuth
    )

    var rejectedForState = false
    do {
      _ = try await oauthClient.connect(provider: .dropbox)
    } catch let err as RemoteCloudError {
      rejectedForState = (err == .invalidCallbackState)
    }
    #expect(rejectedForState)
    #expect(try credStore.load(for: .dropbox) == nil)
  }

  /// 验证过期访问令牌自动使用 refresh_token 刷新并将轮换后的新刷新令牌原子写回 Keychain。
  @Test("Expired access token auto-refreshes and rotates refresh token atomically in Keychain")
  func expiredTokenAutoRefreshesAndRotatesRefreshToken() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .oneDrive: CloudOAuthCredentialRecord(
          accessToken: "eyJ_expired_access_token_001",
          refreshToken: "old_refresh_token_001",
          expiresAtEpochSecs: 1_700_000_010,
          accountEmail: "rot@outlook.com",
          accountDisplayName: "Rot User",
          authMode: .byo,
          clientID: "12345678-1234-1234-1234-1234567890ab"
        )
      ]
    )
    let transport = SecurityStubHTTPTransport { req in
      let url = try #require(req.url)
      let body =
        #"{"access_token":"eyJ_fresh_access_token_002","refresh_token":"rotated_refresh_token_002","expires_in":3600,"token_type":"Bearer"}"#
      return (Data(body.utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
    }
    let oauthClient = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_700_000_000 }
    )

    let freshToken = try await oauthClient.validAccessToken(for: .oneDrive)
    #expect(freshToken == "eyJ_fresh_access_token_002")
    let persisted = try #require(try credStore.load(for: .oneDrive))
    #expect(persisted.accessToken == "eyJ_fresh_access_token_002")
    #expect(persisted.refreshToken == "rotated_refresh_token_002")
    #expect(persisted.expiresAtEpochSecs == 1_700_003_600)
  }

  /// 构造包含三大云盘测试令牌的内存凭证存储以复用于多提供方路径穿越与可逆端点测试。
  private func makeAllProviderCredStore() -> InMemoryCloudOAuthCredentialStore {
    InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .googleDrive: CloudOAuthCredentialRecord(
          accessToken: "ya29.gd_tok_111",
          refreshToken: "1//0g_gd_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .byo,
          clientID: "gd-client-123456"
        ),
        .oneDrive: CloudOAuthCredentialRecord(
          accessToken: "eyJ_od_tok_222",
          refreshToken: "od_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .byo,
          clientID: "12345678-1234-1234-1234-1234567890ab"
        ),
        .dropbox: CloudOAuthCredentialRecord(
          accessToken: "sl.dbx_tok_333",
          refreshToken: "dbx_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .byo,
          clientID: "dbxclient123456"
        ),
      ]
    )
  }

  /// 构造单条紧凑测试云端文件元数据模型。
  private func makeRemoteFile(
    _ remoteID: String,
    provider: RemoteCloudProvider,
    name: String,
    size: UInt64
  ) -> RemoteCloudFile {
    RemoteCloudFile(
      remoteID: remoteID,
      provider: provider,
      name: name,
      pathDisplay: "/\(name)",
      sizeBytes: size,
      modifiedEpochSecs: 1_760_000_000
    )
  }

  /// 验证路径穿越与单点远端文件 ID 在发网前被三大云盘拦截，且清理动作严格只调用可逆回收站端点。
  @Test(
    "Path traversal remote IDs are blocked and trash mutations strictly call reversible endpoints")
  func pathTraversalBlockedAndTrashStrictlyReversible() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let transport = SecurityStubHTTPTransport { req in
      let url = try #require(req.url)
      return (Data("{}".utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
    }
    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: makeAllProviderCredStore(),
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport
    )

    let gdReport = try await client.trashItems(
      [
        makeRemoteFile(".", provider: .googleDrive, name: "Dot.bin", size: 50),
        makeRemoteFile(
          "../permanent?force=true", provider: .googleDrive, name: "Bad.bin", size: 99),
        makeRemoteFile("gd_file_ok_1", provider: .googleDrive, name: "GoodGD.mov", size: 500),
      ],
      provider: .googleDrive
    )
    #expect(gdReport.trashedCount == 1)
    #expect(gdReport.failedCount == 2)

    let odReport = try await client.trashItems(
      [
        makeRemoteFile(".", provider: .oneDrive, name: "DotOD.bin", size: 50),
        makeRemoteFile("item/permanentDelete", provider: .oneDrive, name: "BadOD.bin", size: 99),
        makeRemoteFile("OD_ITEM_001", provider: .oneDrive, name: "GoodOD.pptx", size: 600),
      ],
      provider: .oneDrive
    )
    #expect(odReport.trashedCount == 1)
    #expect(odReport.failedCount == 2)

    let dbxReport = try await client.trashItems(
      [
        makeRemoteFile(".", provider: .dropbox, name: "DotDBX.bin", size: 50),
        makeRemoteFile("/folder/../secret.txt", provider: .dropbox, name: "Bad1.bin", size: 99),
        makeRemoteFile("/folder/./secret.txt", provider: .dropbox, name: "Bad2.bin", size: 99),
        makeRemoteFile("id:dbx_item_001", provider: .dropbox, name: "GoodDBX.wav", size: 700),
      ],
      provider: .dropbox
    )
    #expect(dbxReport.trashedCount == 1)
    #expect(dbxReport.failedCount == 3)

    let sent = transport.requests()
    #expect(sent.count == 3)
    #expect(sent[0].httpMethod == "PATCH")
    #expect(sent[0].url?.absoluteString == "https://www.googleapis.com/drive/v3/files/gd_file_ok_1")
    #expect(String(data: sent[0].httpBody ?? Data(), encoding: .utf8) == #"{"trashed":true}"#)
    #expect(sent[1].httpMethod == "DELETE")
    #expect(
      sent[1].url?.absoluteString == "https://graph.microsoft.com/v1.0/me/drive/items/OD_ITEM_001"
    )
    #expect(!(sent[1].url?.absoluteString.contains("permanentDelete") ?? true))
    #expect(sent[2].httpMethod == "POST")
    #expect(sent[2].url?.absoluteString == "https://api.dropboxapi.com/2/files/delete_v2")
    #expect(!(sent[2].url?.absoluteString.contains("permanently_delete") ?? true))
  }

  /// 验证恶意 OneDrive `@odata.nextLink` 与 HTTP 3xx 重定向均在发送令牌前被强制阻断。
  @Test("Malicious OneDrive nextLink and HTTP 3xx redirects are blocked fail-closed")
  func maliciousNextLinkAndRedirectsAreBlocked() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .oneDrive: CloudOAuthCredentialRecord(
          accessToken: "eyJ_od_ssrf_tok",
          refreshToken: "od_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .byo,
          clientID: "12345678-1234-1234-1234-1234567890ab"
        )
      ]
    )
    let transport = SecurityStubHTTPTransport { req in
      let url = try #require(req.url)
      if url.absoluteString.contains("/me/drive?") {
        let quotaJSON =
          #"{"owner":{"user":{"email":"u@contoso.com","displayName":"U"}},"quota":{"used":100,"total":1000,"deleted":0}}"#
        return (Data(quotaJSON.utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
      }
      let evilNextLinkPage =
        "{\"@odata.nextLink\":\"https://graph.microsoft.com.evil.test/steal\",\"value\":[]}"
      return (Data(evilNextLinkPage.utf8), try makeSecurityHTTPResponse(url: url, statusCode: 200))
    }
    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )

    var ssrfRejected = false
    do {
      _ = try await client.scanProvider(.oneDrive, config: RemoteCloudScanConfig())
    } catch {
      ssrfRejected = true
    }
    #expect(ssrfRejected)
    #expect(transport.requests().allSatisfy { $0.url?.host == "graph.microsoft.com" })

    let redirectTransport = SecurityStubHTTPTransport { _ in
      throw RemoteCloudError.redirectBlocked("HTTP 302 -> https://evil.test")
    }
    let redirectedClient = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: redirectTransport
    )
    var redirectRejected = false
    do {
      _ = try await redirectedClient.scanProvider(.oneDrive, config: RemoteCloudScanConfig())
    } catch let err as RemoteCloudError {
      if case .redirectBlocked = err {
        redirectRejected = true
      }
    }
    #expect(redirectRejected)
  }
}
