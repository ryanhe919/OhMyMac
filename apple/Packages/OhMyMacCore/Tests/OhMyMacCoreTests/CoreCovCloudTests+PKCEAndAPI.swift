// 覆盖 CloudOAuthPKCEClient 授权/刷新/吊销异常与 RemoteCloudAPIClient 分页/兜底路径测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 模拟打开系统默认浏览器失败的外部链接打开器替身。
private final class FailingPKCEURLOpener: CloudOAuthExternalURLOpening, @unchecked Sendable {
  /// 返回浏览器打开失败结果。
  @MainActor
  func open(_ url: URL) -> Bool { false }
}

/// 覆盖 CloudOAuthPKCEClient 与 RemoteCloudAPIClient 边缘与错误路径的测试套件。
@Suite("CoreCov: Cloud PKCE Client & RemoteCloud API", .serialized)
struct CoreCovCloudPKCEAndAPITests {
  /// 验证 CloudOAuthPKCEClient 未配置、打开浏览器失败、令牌空/畸形 JSON 与 HTTP 400 错误路径。
  @Test("CloudOAuthPKCEClient handles unconfigured, browser failure, and token endpoint errors")
  func cloudOAuthPKCEConnectAndTokenErrors() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suite = "dev.ohmymac.tests.cov.pkce1.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let cfgStore = CloudOAuthClientConfigStore(
      engine: engine, userDefaults: defaults, infoDictionary: [:]
    )
    let credStore = InMemoryCloudOAuthCredentialStore()

    let badTokenTransport = HardeningStubTransport { req in
      let url = try #require(req.url)
      let body = String(decoding: req.httpBody ?? Data(), as: UTF8.self)
      if body.contains("code=empty_tok") {
        let http = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        )
        return (Data("{\"access_token\":\"\"}".utf8), http)
      }
      if body.contains("refresh_token=bad_json") {
        let http = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        )
        return (Data("not-json".utf8), http)
      }
      let http = try #require(
        HTTPURLResponse(url: url, statusCode: 400, httpVersion: "HTTP/1.1", headerFields: nil)
      )
      return (Data("{\"error\":\"invalid_grant\"}".utf8), http)
    }

    let client = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credStore,
      configStore: cfgStore,
      transport: badTokenTransport,
      webAuthenticator: HardeningStubWebAuth { authURL in
        let state =
          URLComponents(url: authURL, resolvingAgainstBaseURL: false)?
          .queryItems?.first(where: { $0.name == "state" })?.value ?? ""
        return try #require(
          URL(string: "ohmymac://oauth/callback/dropbox?code=empty_tok&state=\(state)")
        )
      },
      loopbackListener: POSIXLoopbackOAuthListener(),
      externalURLOpener: FailingPKCEURLOpener(),
      nowProvider: { 1_766_550_000 }
    )

    await #expect(throws: RemoteCloudError.clientIDNotConfigured(.googleDrive)) {
      _ = try await client.connect(provider: .googleDrive)
    }
    _ = try cfgStore.saveBYOClientID("google_client_12345", for: .googleDrive)
    await #expect(throws: RemoteCloudError.self) {
      _ = try await client.connect(provider: .googleDrive)
    }

    let dbxAuth = try client.buildAuthorizationURL(
      provider: .dropbox, clientID: "dbx_client_12345", codeChallenge: "ch", state: "st"
    )
    #expect(dbxAuth.absoluteString.contains("token_access_type=offline"))

    _ = try cfgStore.saveBYOClientID("dbx_client_12345", for: .dropbox)
    await #expect(throws: RemoteCloudError.self) {
      _ = try await client.connect(provider: .dropbox)
    }

    try credStore.save(
      CloudOAuthCredentialRecord(
        accessToken: "exp", refreshToken: "bad_json", expiresAtEpochSecs: 100, authMode: .byo,
        clientID: "dbx_client_12345"
      ),
      for: .dropbox
    )
    await #expect(throws: RemoteCloudError.self) {
      _ = try await client.validAccessToken(for: .dropbox)
    }
    try credStore.save(
      CloudOAuthCredentialRecord(
        accessToken: "exp", refreshToken: "http_400", expiresAtEpochSecs: 100, authMode: .byo,
        clientID: "dbx_client_12345"
      ),
      for: .dropbox
    )
    await #expect(throws: RemoteCloudError.self) {
      _ = try await client.validAccessToken(for: .dropbox)
    }
  }

  /// 验证 CloudOAuthPKCEClient 未连接、缺失刷新令牌、Dropbox/OneDrive 吊销及异常回调解析。
  @Test("CloudOAuthPKCEClient handles missing refresh, revoke paths, and malformed callbacks")
  func cloudOAuthPKCERefreshRevokeAndCallbacks() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore()
    let transport = HardeningStubTransport { req in
      let url = try #require(req.url)
      let http = try #require(
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
      )
      return (Data("{}".utf8), http)
    }
    let client = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credStore,
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )

    await #expect(throws: RemoteCloudError.notConnected(.oneDrive)) {
      _ = try await client.validAccessToken(for: .oneDrive)
    }
    try credStore.save(
      CloudOAuthCredentialRecord(
        accessToken: "exp", refreshToken: nil, expiresAtEpochSecs: 100, authMode: .byo,
        clientID: "od_client_12345"
      ),
      for: .oneDrive
    )
    await #expect(throws: RemoteCloudError.tokenRefreshUnavailable(.oneDrive)) {
      _ = try await client.validAccessToken(for: .oneDrive)
    }

    try credStore.save(
      CloudOAuthCredentialRecord(
        accessToken: "dbx_tok", refreshToken: "dbx_ref", expiresAtEpochSecs: 2_000_000_000,
        authMode: .byo, clientID: "dbx_client_12345"
      ),
      for: .dropbox
    )
    try await client.disconnectAndRevoke(provider: .dropbox)
    #expect(try credStore.load(for: .dropbox) == nil)
    try await client.disconnectAndRevoke(provider: .oneDrive)
    #expect(try credStore.load(for: .oneDrive) == nil)

    let errCb = try #require(
      URL(
        string: "ohmymac://oauth/callback/dropbox?error=access_denied&error_description=no&state=s1"
      )
    )
    #expect(throws: RemoteCloudError.self) {
      _ = try client.extractValidatedAuthorizationCode(
        from: errCb, expectedState: "s1", expectedRedirectURI: "ohmymac://oauth/callback/dropbox"
      )
    }
    let dupCodeCb = try #require(
      URL(string: "ohmymac://oauth/callback/dropbox?code=a&code=b&state=s1")
    )
    #expect(throws: RemoteCloudError.self) {
      _ = try client.extractValidatedAuthorizationCode(
        from: dupCodeCb, expectedState: "s1",
        expectedRedirectURI: "ohmymac://oauth/callback/dropbox"
      )
    }
  }

  /// 验证 RemoteCloudAPIClient 覆盖分页截断、OneDrive `/v1.0/me` 档案补全、Dropbox 畸形 JSON 及回收站异常。
  @Test(
    "RemoteCloudAPIClient covers pagination cap, OneDrive /me fallback, Dropbox errors, and config")
  func remoteCloudAPIClientPaginationAndFallbacks() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suite = "dev.ohmymac.tests.cov.rcapi.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let cfgStore = CloudOAuthClientConfigStore(
      engine: engine, userDefaults: defaults, infoDictionary: [:]
    )
    let credStore = InMemoryCloudOAuthCredentialStore(initialRecords: [
      .oneDrive: CloudOAuthCredentialRecord(
        accessToken: "od_tok_123", refreshToken: "od_ref", expiresAtEpochSecs: 2_000_000_000,
        authMode: .byo, clientID: "od_client_12345"
      ),
      .dropbox: CloudOAuthCredentialRecord(
        accessToken: "dbx_tok_123", refreshToken: "dbx_ref", expiresAtEpochSecs: 2_000_000_000,
        authMode: .byo, clientID: "dbx_client_12345"
      ),
    ])

    let transport = HardeningStubTransport { req in
      let url = try #require(req.url)
      let abs = url.absoluteString
      if abs.contains("/v1.0/me/drive?$select=") {
        let json = "{\"quota\":{\"used\":100,\"total\":1000,\"deleted\":10}}"
        let http = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        )
        return (Data(json.utf8), http)
      }
      if abs.contains("/v1.0/me?$select=") {
        let json =
          "{\"userPrincipalName\":\"fallback@outlook.com\",\"displayName\":\"Fallback User\"}"
        let http = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        )
        return (Data(json.utf8), http)
      }
      if abs.contains("/root/delta") {
        let json = """
          {"value":[{"id":"f1","name":"Big.zip","size":200000000,"lastModifiedDateTime":"2024-01-01T00:00:00Z","file":{"hashes":{"sha256Hash":"h1"}}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/me/drive/root/delta?token=p2"}
          """
        let http = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        )
        return (Data(json.utf8), http)
      }
      if abs.contains("/2/users/get_space_usage") {
        let http = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        )
        return (Data("not-json".utf8), http)
      }
      let http = try #require(
        HTTPURLResponse(url: url, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: nil)
      )
      return (Data("server error od_tok_123".utf8), http)
    }

    let api = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: cfgStore,
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )
    #expect(api.oauthClientStatus(for: .oneDrive).effectiveMode == .unconfigured)
    _ = try api.saveBYOClientID("od_client_12345", for: .oneDrive)
    #expect(api.oauthClientStatus(for: .oneDrive).effectiveMode == .byo)
    _ = api.clearBYOClientID(for: .oneDrive)

    let report = try await api.scanProvider(
      .oneDrive,
      config: RemoteCloudScanConfig(maxItems: 1, nowEpochSecs: 1_766_550_000)
    )
    #expect(report.quota.accountEmail == "fallback@outlook.com")
    #expect(report.quota.accountDisplayName == "Fallback User")
    #expect(report.truncated)

    await #expect(throws: RemoteCloudError.self) {
      _ = try await api.scanProvider(.dropbox, config: RemoteCloudScanConfig())
    }

    let failTrash = try await api.trashItems(
      [
        RemoteCloudFile(
          remoteID: "f1", provider: .oneDrive, name: "Big.zip", pathDisplay: "/Big.zip",
          sizeBytes: 100, modifiedEpochSecs: 10
        )
      ],
      provider: .oneDrive
    )
    #expect(failTrash.failedCount == 1)
    #expect(!(failTrash.outcomes[0].error ?? "").contains("od_tok_123"))
  }
}
