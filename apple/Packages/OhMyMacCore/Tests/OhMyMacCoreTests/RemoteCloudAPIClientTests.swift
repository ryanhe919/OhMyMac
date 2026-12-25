// 验证 RemoteCloudAPIClient 与真实 Rust UniFFI 引擎在三大云盘的 BYO 配置、分页扫描、缓存同步与截断传播契约。

import Foundation
import Testing

@testable import OhMyMacCore

/// 支持记录全部出站请求并按路由返回模拟数据的单元测试 HTTP 传输替身。
private final class APITestHTTPTransport: CloudHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var recordedRequests: [URLRequest] = []
  private let handler: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

  /// 初始化按请求路由的模拟 HTTP 传输。
  init(handler: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)) {
    self.handler = handler
  }

  /// 记录请求并转发给路由处理器返回模拟响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    lock.withLock { recordedRequests.append(request) }
    return try await handler(request)
  }

  /// 返回已捕获的全部出站 HTTP 请求列表。
  func requests() -> [URLRequest] {
    lock.withLock { recordedRequests }
  }
}

/// 构造单元测试专用的标准 HTTP 响应对象。
private func makeTestHTTPResponse(url: URL, statusCode: Int) throws -> HTTPURLResponse {
  try #require(
    HTTPURLResponse(
      url: url,
      statusCode: statusCode,
      httpVersion: "HTTP/1.1",
      headerFields: nil
    )
  )
}

/// 覆盖官方/BYO Client ID 优先级及 Google Drive、OneDrive、Dropbox 全链路解析分析的单元测试套件。
@Suite("Unit: RemoteCloudAPIClient & Official/BYO Config")
struct RemoteCloudAPIClientTests {
  /// 验证官方预留槽位、用户自备 BYO 覆盖优先级、清除回退及密钥误填拦截逻辑。
  @Test("Client config prioritizes BYO over official slot and rejects secrets in Client ID")
  func officialSlotAndBYOClientIDPriority() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suiteName = "dev.ohmymac.tests.remoteCloud.cfg.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let store = CloudOAuthClientConfigStore(
      engine: engine,
      userDefaults: defaults,
      infoDictionary: [
        RemoteCloudProvider.googleDrive.officialClientIDPlistKey:
          "official-gdrive-01.apps.googleusercontent.com"
      ]
    )

    let initialGD = store.status(for: .googleDrive)
    #expect(initialGD.effectiveMode == .official)
    #expect(initialGD.effectiveClientID == "official-gdrive-01.apps.googleusercontent.com")
    #expect(initialGD.redirectURI == "http://127.0.0.1/oauth/callback")

    let initialOD = store.status(for: .oneDrive)
    #expect(initialOD.effectiveMode == .unconfigured)
    #expect(initialOD.effectiveClientID == nil)

    let savedGD = try store.saveBYOClientID(
      "custom-byo-gdrive.apps.googleusercontent.com",
      for: .googleDrive
    )
    #expect(savedGD.effectiveMode == .byo)
    #expect(savedGD.effectiveClientID == "custom-byo-gdrive.apps.googleusercontent.com")

    let clearedGD = store.clearBYOClientID(for: .googleDrive)
    #expect(clearedGD.effectiveMode == .official)

    var rejectedSecret = false
    do {
      _ = try store.saveBYOClientID("GOCSPX-secret_must_never_be_saved", for: .googleDrive)
    } catch {
      rejectedSecret = true
    }
    #expect(rejectedSecret)
  }

  /// 验证 Google Drive 扫描携带所有者过滤与 1000 分页，且 trashItems 立即同步更新内存报告与配额缓存。
  @Test(
    "Google Drive scan uses owner filter and trashItems immediately updates cachedReport and quota"
  )
  func googleDriveScanThenTrashUpdatesCachedReportImmediately() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .googleDrive: CloudOAuthCredentialRecord(
          accessToken: "ya29.unit_gdrive_tok",
          refreshToken: "1//0g_unit_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .official,
          clientID: "official-gdrive-01.apps.googleusercontent.com"
        )
      ]
    )
    let transport = APITestHTTPTransport { req in
      let url = try #require(req.url)
      let abs = url.absoluteString
      if req.httpMethod == "PATCH" {
        return (Data("{}".utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      if abs.contains("/drive/v3/about") {
        let json =
          #"{"user":{"emailAddress":"drive@example.com","displayName":"Drive Owner"},"storageQuota":{"usage":"900000000","limit":"15000000000","usageInDriveTrash":"50000000"}}"#
        return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      if abs.contains("pageToken=tok_page_2") {
        let page2 =
          #"{"files":[{"id":"gd_2","name":"Deck_New.key","size":"150000000","modifiedTime":"2025-12-10T00:00:00Z","md5Checksum":"dup_md5_01","trashed":false},{"id":"gd_t","name":"OldTrash.zip","size":"50000000","modifiedTime":"2024-01-01T00:00:00Z","trashed":true}]}"#
        return (Data(page2.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      let page1 =
        #"{"nextPageToken":"tok_page_2","files":[{"id":"gd_1","name":"Deck_Old.key","size":"150000000","modifiedTime":"2024-02-01T00:00:00Z","md5Checksum":"dup_md5_01","trashed":false}]}"#
      return (Data(page1.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
    }

    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )

    let report = try await client.scanProvider(.googleDrive, config: RemoteCloudScanConfig())
    #expect(report.quota.accountEmail == "drive@example.com")
    #expect(report.totalScannedFiles == 3)
    #expect(report.largeFiles.count == 2)
    #expect(report.staleFiles.count == 1)
    #expect(report.duplicateGroups.count == 1)
    #expect(report.duplicateGroups[0].files.first?.remoteID == "gd_2")
    #expect(report.trashedFiles.count == 1)

    let listReq = try #require(
      transport.requests().first { $0.url?.path.contains("/drive/v3/files") == true }
    )
    let queryItems =
      URLComponents(url: try #require(listReq.url), resolvingAgainstBaseURL: false)?.queryItems
      ?? []
    #expect(queryItems.first(where: { $0.name == "q" })?.value == "'me' in owners")
    #expect(queryItems.first(where: { $0.name == "pageSize" })?.value == "1000")

    let oldDup = try #require(report.duplicateGroups[0].redundantFiles.first)
    let trashResult = try await client.trashItems([oldDup], provider: .googleDrive)
    #expect(trashResult.trashedCount == 1)
    #expect(trashResult.failedCount == 0)

    let updatedCache = try #require(client.cachedReport(for: .googleDrive))
    #expect(!updatedCache.largeFiles.contains { $0.remoteID == oldDup.remoteID })
    #expect(!updatedCache.staleFiles.contains { $0.remoteID == oldDup.remoteID })
    #expect(updatedCache.duplicateGroups.isEmpty)
    #expect(updatedCache.trashedFiles.contains { $0.remoteID == oldDup.remoteID && $0.isTrashed })
    #expect(updatedCache.trashBytes == 200_000_000)
    #expect(updatedCache.quota.trashBytes == 200_000_000)
  }

  /// 验证 OneDrive 缺失邮箱自动回退 /v1.0/me 补全，且命中分页上限时准确传播 truncated 标记与告警。
  @Test("OneDrive falls back to /v1.0/me for missing email and propagates pagination truncation")
  func oneDriveFallbackProfileAndPaginationTruncation() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .oneDrive: CloudOAuthCredentialRecord(
          accessToken: "eyJ_unit_od_tok",
          refreshToken: "od_unit_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .byo,
          clientID: "12345678-1234-1234-1234-1234567890ab"
        )
      ]
    )
    let transport = APITestHTTPTransport { req in
      let url = try #require(req.url)
      let abs = url.absoluteString
      if abs.contains("/v1.0/me/drive?") {
        let json =
          #"{"owner":{"user":{"displayName":"Consumer Owner"}},"quota":{"used":500,"total":1000,"deleted":0}}"#
        return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      if abs.contains("/v1.0/me?") {
        let json = #"{"mail":"consumer@outlook.com","displayName":"Consumer Owner"}"#
        return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      let page =
        "{\"@odata.nextLink\":\"https://graph.microsoft.com/v1.0/me/drive/root/delta?token=more\",\"value\":[{\"id\":\"od_1\",\"name\":\"A.zip\",\"size\":120000000,\"lastModifiedDateTime\":\"2024-01-01T00:00:00Z\",\"file\":{\"hashes\":{\"quickXorHash\":\"CaseSens==\"}}}]}"
      return (Data(page.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
    }
    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )
    let config = RemoteCloudScanConfig(maxItems: 1)
    let report = try await client.scanProvider(.oneDrive, config: config)
    #expect(report.quota.accountEmail == "consumer@outlook.com")
    #expect(report.truncated)
    #expect(!report.warnings.isEmpty)
    #expect(
      transport.requests().contains {
        $0.url?.absoluteString.contains("$top=500") == true
      }
    )
  }

  /// 验证 Dropbox 发送 include_deleted 与 limit=500、结构化组合配额并正确解析无 id 的已删条目。
  @Test("Dropbox sends include_deleted, parses DeletedMetadata, and structures quota envelope")
  func dropboxQuotaAndPaginatedScan() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let credStore = InMemoryCloudOAuthCredentialStore(
      initialRecords: [
        .dropbox: CloudOAuthCredentialRecord(
          accessToken: "sl.unit_dbx_tok",
          refreshToken: "dbx_unit_ref",
          expiresAtEpochSecs: 2_000_000_000,
          authMode: .byo,
          clientID: "dbxbyoclient12345"
        )
      ]
    )
    let transport = APITestHTTPTransport { req in
      let url = try #require(req.url)
      let abs = url.absoluteString
      if abs.hasSuffix("/get_space_usage") {
        let json = #"{"used":400000000,"allocation":{"allocated":2000000000}}"#
        return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      if abs.hasSuffix("/get_current_account") {
        let json = #"{"email":"dbx@studio.io","name":{"display_name":"DBX Studio"}}"#
        return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      if abs.hasSuffix("/list_folder/continue") {
        let json =
          #"{"entries":[{".tag":"file","id":"id:dbx_2","name":"Stem_B.wav","path_display":"/Mix/Stem_B.wav","size":120000000,"server_modified":"2025-11-01T00:00:00Z","content_hash":"dbx_h1"},{".tag":"deleted","name":"Removed.zip","path_display":"/Archive/Removed.zip","path_lower":"/archive/removed.zip"}],"has_more":false}"#
        return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
      }
      let json =
        #"{"entries":[{".tag":"file","id":"id:dbx_1","name":"Stem_A.wav","path_display":"/Mix/Stem_A.wav","size":120000000,"server_modified":"2024-03-01T00:00:00Z","content_hash":"dbx_h1"}],"cursor":"cur_2","has_more":true}"#
      return (Data(json.utf8), try makeTestHTTPResponse(url: url, statusCode: 200))
    }

    let client = RemoteCloudAPIClient(
      engine: engine,
      credentialStore: credStore,
      configStore: CloudOAuthClientConfigStore(engine: engine, infoDictionary: [:]),
      transport: transport,
      nowProvider: { 1_766_550_000 }
    )
    let report = try await client.scanProvider(.dropbox, config: RemoteCloudScanConfig())
    #expect(report.quota.accountEmail == "dbx@studio.io")
    #expect(report.quota.totalBytes == 2_000_000_000)
    #expect(report.duplicateGroups.count == 1)
    #expect(report.duplicateGroups[0].matchKind == .contentHash)
    #expect(report.duplicateGroups[0].files.first?.remoteID == "id:dbx_2")
    #expect(report.trashedFiles.count == 1)
    #expect(report.trashedFiles[0].remoteID == "/Archive/Removed.zip")

    let listReq = try #require(
      transport.requests().first { $0.url?.path.hasSuffix("/list_folder") == true }
    )
    let reqBody = String(data: listReq.httpBody ?? Data(), encoding: .utf8) ?? ""
    #expect(reqBody.contains("\"include_deleted\":true"))
    #expect(reqBody.contains("\"limit\":500"))
  }
}
