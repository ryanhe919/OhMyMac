// 验证 Keychain 属性契约、真实 URLProtocol 重定向/16MiB 上限、Google 回环监听、刷新合并与 SQLite 全表审计。

import Foundation
import Security
import Testing

@testable import OhMyMacCore

/// 覆盖 Keychain 属性边界、真实 URLProtocol 传输安全、Google 本地回环、并发刷新与真库 SQLite 审计。
@Suite("Security: Remote Cloud Keychain, Transport, Loopback & SQLite Audit", .serialized)
struct RemoteCloudHardeningSecurityTests {
  /// 验证 KeychainCloudOAuthStore 的 updateAttributes 不含主键属性、addQuery 含本机不可同步属性且处理重复冲突。
  @Test("KeychainCloudOAuthStore enforces Security.framework attribute contracts and retry")
  func keychainStoreSaveAttributeContractAndDuplicateRetry() throws {
    let spy = KeychainSpyRecorder()
    spy.simulateDuplicateOnFirstAdd = true
    let store = KeychainCloudOAuthStore(
      serviceName: "dev.ohmymac.tests.keychain",
      operations: spy.makeOperations()
    )
    let record = CloudOAuthCredentialRecord(
      accessToken: "ya29.kc_unit_tok_001",
      refreshToken: "1//0g_kc_ref_001",
      expiresAtEpochSecs: 2_000_000_000,
      accountEmail: "kc@example.com",
      accountDisplayName: "KC",
      authMode: .byo,
      clientID: "kc-client-123456"
    )

    try store.save(record, for: .googleDrive)
    #expect(spy.addCount == 1)
    #expect(spy.updateCount == 2)
    #expect(spy.lastUpdateAttributes[kSecAttrSynchronizable as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecClass as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecAttrService as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecAttrAccount as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecValueData as String] != nil)
    #expect(
      (spy.lastAddQuery[kSecAttrAccessible as String] as? String)
        == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    )
    #expect((spy.lastAddQuery[kSecAttrSynchronizable as String] as? Bool) == false)

    let loaded = try store.load(for: .googleDrive)
    #expect(loaded == record)
    try store.delete(for: .googleDrive)
    #expect(try store.load(for: .googleDrive) == nil)
  }

  /// 验证真实 RedirectBlockingCloudHTTPTransport 阻断 302、脱敏 Location 且流式拦截超 16 MiB 响应体。
  @Test("Real RedirectBlockingCloudHTTPTransport blocks 302 leaks and >16 MiB streaming bodies")
  func realRedirectBlockingTransportBlocksRedirectAndCapsOversizedBody() async throws {
    let transport = RedirectBlockingCloudHTTPTransport(
      timeoutInterval: 10,
      protocolClasses: [HardeningMockURLProtocol.self]
    )
    let evilLocation =
      "https://evil.test/steal?code=leak_code_99&access_token=ya29.secret_redirect_tok#token=frag_tok_88"
    HardeningMockURLProtocol.install { _ in
      HardeningMockURLProtocol.MockProtocolReply(
        statusCode: 302,
        headers: ["Location": evilLocation],
        chunks: []
      )
    }

    var req = URLRequest(
      url: try #require(URL(string: "https://www.googleapis.com/drive/v3/about")))
    req.setValue("Bearer ya29.outbound_auth_secret", forHTTPHeaderField: "Authorization")

    var caughtRedirect: RemoteCloudError?
    do {
      _ = try await transport.send(req)
    } catch let err as RemoteCloudError {
      caughtRedirect = err
    }
    let recorded = HardeningMockURLProtocol.resetAndTakeRecordedURLs()
    #expect(recorded.count == 1)
    #expect(!recorded.contains { $0.contains("evil.test") })

    let redirectErr = try #require(caughtRedirect)
    if case .redirectBlocked = redirectErr {
    } else {
      Issue.record("Expected redirectBlocked error, got \(redirectErr)")
    }
    let surfaces = [
      redirectErr.localizedDescription,
      String(describing: redirectErr),
      String(reflecting: redirectErr),
    ]
    for text in surfaces {
      #expect(!text.contains("leak_code_99"))
      #expect(!text.contains("ya29.secret_redirect_tok"))
      #expect(!text.contains("frag_tok_88"))
    }

    let oneMiB = Data(repeating: 0x41, count: 1024 * 1024)
    let seventeenChunks = Array(repeating: oneMiB, count: 17)
    HardeningMockURLProtocol.install { _ in
      HardeningMockURLProtocol.MockProtocolReply(
        statusCode: 200,
        headers: ["Content-Type": "application/json"],
        chunks: seventeenChunks
      )
    }
    var caughtTooLarge = false
    do {
      _ = try await transport.send(req)
    } catch let err as RemoteCloudError {
      caughtTooLarge =
        (err == .responseTooLarge(RedirectBlockingCloudHTTPTransport.maxResponseBytes))
    }
    _ = HardeningMockURLProtocol.resetAndTakeRecordedURLs()
    #expect(caughtTooLarge)
  }

  /// 验证 Google Drive 真实 POSIX 127.0.0.1:0 回环授权流程、CSP 响应头与严格回调 URI 校验。
  @Test("Google Drive POSIX loopback OAuth flow succeeds and strict callback validation holds")
  func googleDriveLoopbackOAuthFlowAndCallbackValidation() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore()
    let configStore = CloudOAuthClientConfigStore(
      engine: engine,
      infoDictionary: [
        RemoteCloudProvider.googleDrive.officialClientIDPlistKey:
          "gd-desktop-12345.apps.googleusercontent.com"
      ]
    )
    let opener = LoopbackTriggerURLOpener()
    let capturedTokenBody = LockedStringBox()
    let transport = HardeningStubTransport { req in
      let url = try #require(req.url)
      let bodyText = String(data: req.httpBody ?? Data(), encoding: .utf8) ?? ""
      capturedTokenBody.set(bodyText)
      let payload =
        "{\"access_token\":\"ya29.gd_loopback_access\",\"refresh_token\":\"1//0g_gd_loopback_ref\",\"expires_in\":3600,\"token_type\":\"Bearer\"}"
      let http = try #require(
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
      )
      return (Data(payload.utf8), http)
    }

    let oauthClient = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credStore,
      configStore: configStore,
      transport: transport,
      loopbackListener: POSIXLoopbackOAuthListener(),
      externalURLOpener: opener
    )

    let record = try await oauthClient.connect(provider: .googleDrive)
    #expect(record.accessToken == "ya29.gd_loopback_access")
    #expect(record.refreshToken == "1//0g_gd_loopback_ref")
    let snap = await opener.waitForBrowserResponse()
    #expect(snap.urls.count == 1)
    #expect(snap.csp == "default-src 'none'")
    let bodySnapshot = capturedTokenBody.get()
    #expect(bodySnapshot.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A"))

    let expectedURI = "ohmymac://oauth/callback/onedrive"
    let badCallbacks = [
      "https://evil.test/oauth/callback/onedrive?code=abc&state=s1",
      "ohmymac://oauth/callback/dropbox?code=abc&state=s1",
      "ohmymac://oauth/callback/onedrive?code=abc&state=s1&state=s1",
      "ohmymac://oauth/callback/onedrive?code=abc&code=def&state=s1",
      "ohmymac://oauth/callback/onedrive?code=abc&state=s1#fragment_leak",
    ]
    for raw in badCallbacks {
      let url = try #require(URL(string: raw))
      #expect(throws: (any Error).self) {
        _ = try oauthClient.extractValidatedAuthorizationCode(
          from: url,
          expectedState: "s1",
          expectedRedirectURI: expectedURI
        )
      }
    }
  }

  /// 验证并发请求同一过期提供方令牌时严格合并为单次 refresh_token 网络请求。
  @Test("Concurrent validAccessToken calls coalesce into a single refresh HTTP request")
  func concurrentTokenRefreshCoalescesSingleNetworkCall() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .oneDrive: CloudOAuthCredentialRecord(
          accessToken: "eyJ_expired_01",
          refreshToken: "rot_ref_01",
          expiresAtEpochSecs: 1_700_000_010,
          authMode: .byo,
          clientID: "12345678-1234-1234-1234-1234567890ab"
        )
      ]
    )
    let transport = CoalesceTestHTTPTransport()
    let oauthClient = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_700_000_000 }
    )

    let firstTask = Task { try await oauthClient.validAccessToken(for: .oneDrive) }
    await transport.waitForFirstRequest()
    let secondTask = Task { try await oauthClient.validAccessToken(for: .oneDrive) }
    await Task.yield()
    transport.releaseResponse()

    let tok1 = try await firstTask.value
    let tok2 = try await secondTask.value
    #expect(tok1 == "eyJ_coalesced_new_tok")
    #expect(tok2 == "eyJ_coalesced_new_tok")
    #expect(transport.totalRequests() == 1)
  }

  /// 验证完整 connect + scan + trash 后，真实文件 SQLite 数据库全部 5 张表及磁盘文件字节均零令牌明文。
  @Test("File-backed SQLite ohmymac.db contains zero OAuth secrets across all tables and raw bytes")
  func fileBackedSQLiteDatabaseContainsZeroOAuthSecretsAcrossAllTables() async throws {
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-remote-cloud-db-audit-\(UUID().uuidString)",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let dbURL = tempDir.appendingPathComponent("ohmymac.db")
    let engine = try RustOhMyMacEngine(databasePath: dbURL.path)
    let credStore = InMemoryCloudOAuthCredentialStore()
    let configStore = CloudOAuthClientConfigStore(
      engine: engine,
      infoDictionary: [
        RemoteCloudProvider.dropbox.officialClientIDPlistKey: "dbx_sqlite_audit_12345"
      ]
    )

    let secrets = [
      "sl.sqlite_audit_access_secret_991",
      "dbx_sqlite_audit_refresh_secret_882",
      "dbx_sqlite_audit_auth_code_773",
    ]
    let webAuth = HardeningStubWebAuth { authURL in
      let comps = try #require(URLComponents(url: authURL, resolvingAgainstBaseURL: false))
      let state = try #require(comps.queryItems?.first(where: { $0.name == "state" })?.value)
      return try #require(
        URL(string: "ohmymac://oauth/callback/dropbox?code=\(secrets[2])&state=\(state)")
      )
    }
    let transport = HardeningStubTransport { req in
      let url = try #require(req.url)
      let path = url.path
      let body: String
      if path.hasSuffix("/oauth2/token") {
        body =
          "{\"access_token\":\"\(secrets[0])\",\"refresh_token\":\"\(secrets[1])\",\"expires_in\":3600}"
      } else if path.hasSuffix("/get_space_usage") {
        body = "{\"used\":2048,\"allocation\":{\"allocated\":10000}}"
      } else if path.hasSuffix("/get_current_account") {
        body = "{\"email\":\"audit@dropbox.test\",\"name\":{\"display_name\":\"Audit\"}}"
      } else if path.hasSuffix("/list_folder") {
        body =
          "{\"entries\":[{\".tag\":\"file\",\"id\":\"id:audit_01\",\"name\":\"Deck.zip\",\"path_display\":\"/Deck.zip\",\"size\":150000000,\"server_modified\":\"2024-01-01T00:00:00Z\"}],\"has_more\":false}"
      } else {
        body = "{}"
      }
      let http = try #require(
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
      )
      return (Data(body.utf8), http)
    }

    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: configStore,
      transport: transport,
      webAuthenticator: webAuth,
      nowProvider: { 1_766_550_000 }
    )
    _ = try await client.connect(provider: .dropbox)
    let report = try await client.scanProvider(.dropbox, config: RemoteCloudScanConfig())
    _ = try await client.trashItems(report.largeFiles, provider: .dropbox)

    let tables = [
      "activity_events",
      "ignore_rules",
      "smart_care_preferences",
      "scan_snapshots",
      "privacy_cookie_whitelist",
    ]
    let dump = try dumpSQLiteTables(dbPath: dbURL.path, tables: tables)
    #expect(dump.contains("remote_cloud_trash"))
    for secret in secrets {
      #expect(!dump.contains(secret))
    }
    #expect(!dump.contains("Bearer"))

    for suffix in ["", "-wal", "-shm"] {
      let fileURL = URL(fileURLWithPath: dbURL.path + suffix)
      if let rawBytes = try? Data(contentsOf: fileURL) {
        for secret in secrets {
          #expect(rawBytes.range(of: Data(secret.utf8)) == nil)
        }
      }
    }
  }
}
