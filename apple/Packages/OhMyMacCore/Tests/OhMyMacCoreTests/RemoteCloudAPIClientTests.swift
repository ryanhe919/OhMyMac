// 验证 RemoteCloudAPIClient 与真实 Rust UniFFI 引擎在三大云盘的 BYO 配置、分页扫描与可逆清理契约。

import Foundation
import Testing

@testable import OhMyMacCore

/// 支持按路由响应队列返回多页模拟数据的单元测试 HTTP 传输替身。
private final class APITestHTTPTransport: CloudHTTPTransporting, @unchecked Sendable {
  private let handler: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

  /// 初始化按请求路由的模拟 HTTP 传输。
  init(handler: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)) {
    self.handler = handler
  }

  /// 转发请求给路由处理器并返回模拟响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    try await handler(request)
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

  /// 验证 Google Drive 多页拉取经由真实 Rust 核心解析并准确输出大旧、重复与回收站分组报告。
  @Test("Google Drive multi-page scan parses via Rust engine and orders duplicates newest-first")
  func googleDriveMultiPageScanViaRustEngine() async throws {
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
    #expect(client.cachedReport(for: .googleDrive)?.totalScannedFiles == 3)
  }

  /// 验证 Dropbox 双配额接口聚合与 list_folder/continue 翻页扫描经由真实 Rust 核心正确分析。
  @Test("Dropbox dual quota endpoints and paginated list_folder parse cleanly via Rust engine")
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
          #"{"entries":[{"tag_ignored":true,".tag":"file","id":"id:dbx_2","name":"Stem_B.wav","path_display":"/Mix/Stem_B.wav","size":120000000,"server_modified":"2025-11-01T00:00:00Z","content_hash":"dbx_h1"}],"has_more":false}"#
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
  }
}
