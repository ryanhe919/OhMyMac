// 实现 Google Drive、OneDrive 与 Dropbox 直连配额拉取、分页扫描分析及可逆移入云端回收站服务。

import Foundation

/// 抽象第三方云盘 OAuth 直连账号配置、授权、云端扫描与可逆移入回收站的服务协议。
public protocol RemoteCloudServicing: Sendable {
  /// 读取三大第三方云盘的实时连接状态、配额快照与 Client ID 配置。
  func accountSnapshots() async -> [RemoteCloudAccountSnapshot]
  /// 查询指定提供方的官方槽位与用户 BYO Client ID 配置状态。
  func oauthClientStatus(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus
  /// 校验并持久化保存指定提供方的公开 BYO Client ID。
  func saveBYOClientID(
    _ clientID: String,
    for provider: RemoteCloudProvider
  ) throws -> RemoteCloudClientConfigStatus
  /// 清除指定提供方的用户 BYO Client ID 配置。
  func clearBYOClientID(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus
  /// 发起指定提供方的 OAuth 2.0 PKCE 授权连接并返回更新后的账号快照。
  func connect(provider: RemoteCloudProvider) async throws -> RemoteCloudAccountSnapshot
  /// 吊销令牌、立即删除本地 Keychain 凭证并清空全部内存缓存快照。
  func disconnectAndRevoke(provider: RemoteCloudProvider) async throws -> RemoteCloudAccountSnapshot
  /// 分页拉取并经由 Rust 核心分析指定提供方的云端大文件、陈旧文件、重复分组与回收站。
  func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport
  /// 将选定远端文件移入对应云盘提供方的可逆回收站并记录脱敏操作审计事件。
  func trashItems(
    _ items: [RemoteCloudFile],
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudTrashReport
  /// 返回内存中缓存的指定提供方最近一次分析报告（断连后恒返回 nil）。
  func cachedReport(for provider: RemoteCloudProvider) -> RemoteCloudAnalysisReport?
}

/// 生产级第三方云盘 REST API 客户端，强制白名单 URL 校验、零重定向与可逆回收站清理。
public final class RemoteCloudAPIClient: RemoteCloudServicing, @unchecked Sendable {
  private static let maxPaginationPages = 25  // 单次云端扫描允许拉取的最大分页次数上限
  private static let googleFieldsQuery =  // Google Drive 文件分页字段白名单
    "nextPageToken,files(id,name,size,modifiedTime,md5Checksum,sha256Checksum,mimeType,trashed,webViewLink)"
  private static let oneDriveSelectQuery =  // OneDrive 文件列表查询字段白名单
    "id,name,size,lastModifiedDateTime,file,folder,deleted,parentReference,webUrl"

  private let engine: any OhMyMacEngineProtocol
  private let credentialStore: any CloudOAuthCredentialStoring
  private let configStore: CloudOAuthClientConfigStore
  private let oauthClient: CloudOAuthPKCEClient
  private let transport: any CloudHTTPTransporting
  private let nowProvider: @Sendable () -> Int64
  private let cacheLock = NSLock()
  private var cachedReports: [RemoteCloudProvider: RemoteCloudAnalysisReport] = [:]
  private var cachedQuotas: [RemoteCloudProvider: RemoteCloudQuota] = [:]
  private var lastScannedEpochs: [RemoteCloudProvider: Int64] = [:]

  /// 初始化生产级第三方云盘直连服务客户端并支持测试注入传输与凭证存储。
  public init(
    engine: any OhMyMacEngineProtocol,
    credentialStore: any CloudOAuthCredentialStoring = KeychainCloudOAuthStore(),
    configStore: CloudOAuthClientConfigStore? = nil,
    transport: any CloudHTTPTransporting = RedirectBlockingCloudHTTPTransport(),
    webAuthenticator: any CloudOAuthWebAuthenticating = ASWebAuthenticationSessionLauncher(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    let resolvedConfig = configStore ?? CloudOAuthClientConfigStore(engine: engine)
    self.engine = engine
    self.credentialStore = credentialStore
    self.configStore = resolvedConfig
    self.transport = transport
    self.nowProvider = nowProvider
    self.oauthClient = CloudOAuthPKCEClient(
      engine: engine,
      credentialStore: credentialStore,
      configStore: resolvedConfig,
      transport: transport,
      webAuthenticator: webAuthenticator,
      nowProvider: nowProvider
    )
  }

  /// 汇总返回三大第三方云盘当前的连接状态、配额缓存与 OAuth Client ID 配置快照。
  public func accountSnapshots() async -> [RemoteCloudAccountSnapshot] {
    RemoteCloudProvider.allCases.map { buildSnapshot(for: $0) }
  }

  /// 查询指定提供方的官方槽位与用户自备 BYO Client ID 状态。
  public func oauthClientStatus(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    configStore.status(for: provider)
  }

  /// 校验并持久化保存指定提供方的公开 BYO Client ID。
  public func saveBYOClientID(
    _ clientID: String,
    for provider: RemoteCloudProvider
  ) throws -> RemoteCloudClientConfigStatus {
    try configStore.saveBYOClientID(clientID, for: provider)
  }

  /// 清除指定提供方的用户 BYO Client ID 配置。
  public func clearBYOClientID(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    configStore.clearBYOClientID(for: provider)
  }

  /// 完成指定提供方的 OAuth 2.0 PKCE 授权并在成功时预取一次账号配额元数据。
  public func connect(provider: RemoteCloudProvider) async throws -> RemoteCloudAccountSnapshot {
    let record = try await oauthClient.connect(provider: provider)
    if let quota = try? await fetchQuota(provider: provider, accessToken: record.accessToken) {
      cacheLock.withLock { cachedQuotas[provider] = quota }
      let updated = record.withAccountInfo(
        email: quota.accountEmail,
        displayName: quota.accountDisplayName
      )
      try? credentialStore.save(updated, for: provider)
    }
    return buildSnapshot(for: provider)
  }

  /// 吊销远端令牌、强制删除本地 Keychain 凭证并立即清空该提供方的全部内存缓存数据。
  public func disconnectAndRevoke(
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudAccountSnapshot {
    defer { clearInMemoryCache(for: provider) }
    try await oauthClient.disconnectAndRevoke(provider: provider)
    clearInMemoryCache(for: provider)
    return buildSnapshot(for: provider)
  }

  /// 拉取账号配额与有界分页文件列表，经由 Rust 核心解析分析后缓存并返回完整报告。
  public func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport {
    let token = try await oauthClient.validAccessToken(for: provider)
    let nowSecs = config.nowEpochSecs > 0 ? config.nowEpochSecs : nowProvider()
    let quota = try await fetchQuota(provider: provider, accessToken: token)
    if let existing = try? credentialStore.load(for: provider) {
      let updated = existing.withAccountInfo(
        email: quota.accountEmail,
        displayName: quota.accountDisplayName
      )
      try? credentialStore.save(updated, for: provider)
    }

    let maxItems = Int(
      config.maxItems == 0
        ? RemoteCloudScanConfig.defaultMaxItems
        : min(config.maxItems, RemoteCloudScanConfig.hardMaxItems)
    )
    let collectedFiles = try await fetchAllPages(
      provider: provider,
      accessToken: token,
      nowEpochSecs: nowSecs,
      maxItems: maxItems
    )
    let effectiveConfig = RemoteCloudScanConfig(
      largeFileMinBytes: config.largeFileMinBytes,
      staleMinAgeDays: config.staleMinAgeDays,
      maxItems: UInt32(maxItems),
      nowEpochSecs: nowSecs
    )
    let report = try await engine.analyzeRemoteCloudFiles(
      provider: provider,
      quota: quota,
      files: collectedFiles,
      config: effectiveConfig
    )
    cacheLock.withLock {
      cachedQuotas[provider] = quota
      cachedReports[provider] = report
      lastScannedEpochs[provider] = nowSecs
    }
    return report
  }

  /// 将选定远端文件逐项校验后移入对应云盘的可逆回收站，绝不调用任何永久删除接口。
  public func trashItems(
    _ items: [RemoteCloudFile],
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudTrashReport {
    let token = try await oauthClient.validAccessToken(for: provider)
    var outcomes: [RemoteCloudTrashItemOutcome] = []
    var trashedCount: UInt32 = 0
    var failedCount: UInt32 = 0
    var totalReclaimedBytes: UInt64 = 0

    for item in items {
      do {
        let safeID = try validateRemoteFileID(provider: provider, remoteID: item.remoteID)
        try await sendReversibleTrashRequest(
          provider: provider,
          remoteID: safeID,
          accessToken: token
        )
        trashedCount &+= 1
        totalReclaimedBytes = totalReclaimedBytes &+ item.sizeBytes
        outcomes.append(
          RemoteCloudTrashItemOutcome(
            remoteID: item.remoteID,
            name: item.name,
            succeeded: true,
            reclaimedBytes: item.sizeBytes
          )
        )
      } catch {
        failedCount &+= 1
        outcomes.append(
          RemoteCloudTrashItemOutcome(
            remoteID: item.remoteID,
            name: item.name,
            succeeded: false,
            reclaimedBytes: 0,
            error: CloudTokenRedactor.redactedError(error, extraSecrets: [token])
          )
        )
      }
    }

    let report = RemoteCloudTrashReport(
      provider: provider,
      outcomes: outcomes,
      trashedCount: trashedCount,
      failedCount: failedCount,
      totalReclaimedBytes: totalReclaimedBytes
    )
    recordSanitizedTrashActivity(report: report)
    return report
  }

  /// 读取内存中缓存的指定提供方最近一次分析报告。
  public func cachedReport(for provider: RemoteCloudProvider) -> RemoteCloudAnalysisReport? {
    cacheLock.withLock { cachedReports[provider] }
  }

  /// 立即清空指定提供方在内存中的报告、配额与扫描时间戳缓存。
  private func clearInMemoryCache(for provider: RemoteCloudProvider) {
    cacheLock.withLock {
      cachedReports.removeValue(forKey: provider)
      cachedQuotas.removeValue(forKey: provider)
      lastScannedEpochs.removeValue(forKey: provider)
    }
  }

  /// 基于当前 Keychain 凭证、配置槽位与内存缓存组装账号状态快照。
  private func buildSnapshot(for provider: RemoteCloudProvider) -> RemoteCloudAccountSnapshot {
    let config = configStore.status(for: provider)
    let record = try? credentialStore.load(for: provider)
    let cached = cacheLock.withLock { (cachedQuotas[provider], lastScannedEpochs[provider]) }
    return RemoteCloudAccountSnapshot(
      provider: provider,
      isConnected: record != nil,
      authMode: record?.authMode ?? config.effectiveMode,
      accountEmail: record?.accountEmail ?? cached.0?.accountEmail ?? "",
      accountDisplayName: record?.accountDisplayName ?? cached.0?.accountDisplayName ?? "",
      quota: record != nil ? cached.0 : nil,
      clientConfig: config,
      lastScannedEpochSecs: record != nil ? cached.1 : nil
    )
  }

  /// 拉取指定提供方官方配额接口并交由 Rust 解析器校验与构造标准配额模型。
  private func fetchQuota(
    provider: RemoteCloudProvider,
    accessToken: String
  ) async throws -> RemoteCloudQuota {
    switch provider {
    case .googleDrive:
      let url =
        "https://www.googleapis.com/drive/v3/about?fields=user(emailAddress,displayName),storageQuota(usage,usageInDrive,limit,usageInDriveTrash)"
      let raw = try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )
      return try parseQuotaViaEngine(provider: provider, rawJSON: raw, token: accessToken)

    case .oneDrive:
      let url = "https://graph.microsoft.com/v1.0/me/drive?$select=owner,quota"
      let raw = try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )
      return try parseQuotaViaEngine(provider: provider, rawJSON: raw, token: accessToken)

    case .dropbox:
      let usageRaw = try await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/users/get_space_usage",
        accessToken: accessToken,
        body: nil
      )
      let accountRaw = try? await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/users/get_current_account",
        accessToken: accessToken,
        body: nil
      )
      let combined = combineDropboxQuotaEnvelope(usageRaw: usageRaw, accountRaw: accountRaw)
      return try parseQuotaViaEngine(provider: provider, rawJSON: combined, token: accessToken)
    }
  }

  /// 在有界页数与文件条数上限内分页拉取并解析云端文件清单。
  private func fetchAllPages(
    provider: RemoteCloudProvider,
    accessToken: String,
    nowEpochSecs: Int64,
    maxItems: Int
  ) async throws -> [RemoteCloudFile] {
    var collected: [RemoteCloudFile] = []
    var cursor: String?
    for _ in 0..<Self.maxPaginationPages {
      let rawPage = try await fetchSinglePageRawJSON(
        provider: provider,
        cursor: cursor,
        accessToken: accessToken
      )
      let parsed: RemoteCloudPageParseResult
      do {
        parsed = try engine.parseRemoteCloudFilesPageJSON(
          provider: provider,
          rawJSON: rawPage,
          nowEpochSecs: nowEpochSecs
        )
      } catch {
        throw RemoteCloudError.invalidResponse(
          CloudTokenRedactor.redactedError(error, extraSecrets: [accessToken])
        )
      }
      collected.append(contentsOf: parsed.files)
      if collected.count >= maxItems || !parsed.hasMore {
        break
      }
      guard let nextCursor = parsed.nextCursor, !nextCursor.isEmpty else {
        break
      }
      cursor = nextCursor
    }
    return collected
  }

  /// 根据提供方与当前分页游标请求单页原始 JSON 文件列表。
  private func fetchSinglePageRawJSON(
    provider: RemoteCloudProvider,
    cursor: String?,
    accessToken: String
  ) async throws -> String {
    switch provider {
    case .googleDrive:
      var components = URLComponents(string: "https://www.googleapis.com/drive/v3/files")
      var items = [
        URLQueryItem(name: "pageSize", value: "200"),
        URLQueryItem(name: "fields", value: Self.googleFieldsQuery),
      ]
      if let cursor, !cursor.isEmpty {
        items.append(URLQueryItem(name: "pageToken", value: cursor))
      }
      components?.queryItems = items
      let url = components?.url?.absoluteString ?? "https://www.googleapis.com/drive/v3/files"
      return try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )

    case .oneDrive:
      let url: String
      if let cursor, !cursor.isEmpty {
        url = cursor
      } else {
        url =
          "https://graph.microsoft.com/v1.0/me/drive/root/delta?$top=200&$select=\(Self.oneDriveSelectQuery)"
      }
      return try await sendAuthorizedJSON(
        provider: provider, method: "GET", rawURL: url, accessToken: accessToken, body: nil
      )

    case .dropbox:
      if let cursor, !cursor.isEmpty {
        let body = try JSONSerialization.data(withJSONObject: ["cursor": cursor])
        return try await sendAuthorizedJSON(
          provider: provider,
          method: "POST",
          rawURL: "https://api.dropboxapi.com/2/files/list_folder/continue",
          accessToken: accessToken,
          body: body
        )
      }
      let initialBody = try JSONSerialization.data(
        withJSONObject: [
          "path": "",
          "recursive": true,
          "include_deleted": false,
          "limit": 200,
        ] as [String: Any]
      )
      return try await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/files/list_folder",
        accessToken: accessToken,
        body: initialBody
      )
    }
  }

  /// 发送严格受限为可逆移入云端回收站的官方 API 请求（严禁永久删除）。
  private func sendReversibleTrashRequest(
    provider: RemoteCloudProvider,
    remoteID: String,
    accessToken: String
  ) async throws {
    switch provider {
    case .googleDrive:
      let encoded = percentEncodePathSegment(remoteID)
      let url = "https://www.googleapis.com/drive/v3/files/\(encoded)"
      let body = Data(#"{"trashed":true}"#.utf8)
      _ = try await sendAuthorizedJSON(
        provider: provider, method: "PATCH", rawURL: url, accessToken: accessToken, body: body
      )

    case .oneDrive:
      let encoded = percentEncodePathSegment(remoteID)
      let url = "https://graph.microsoft.com/v1.0/me/drive/items/\(encoded)"
      _ = try await sendAuthorizedJSON(
        provider: provider, method: "DELETE", rawURL: url, accessToken: accessToken, body: nil
      )

    case .dropbox:
      let body = try JSONSerialization.data(withJSONObject: ["path": remoteID])
      _ = try await sendAuthorizedJSON(
        provider: provider,
        method: "POST",
        rawURL: "https://api.dropboxapi.com/2/files/delete_v2",
        accessToken: accessToken,
        body: body
      )
    }
  }

  /// 强制经过 Rust SSRF 白名单校验后发送携带 Bearer 认证头的安全 HTTPS JSON 请求。
  private func sendAuthorizedJSON(
    provider: RemoteCloudProvider,
    method: String,
    rawURL: String,
    accessToken: String,
    body: Data?
  ) async throws -> String {
    let validatedURL: String
    do {
      validatedURL = try engine.validateRemoteCloudURL(provider: provider, rawURL: rawURL)
    } catch {
      throw RemoteCloudError.invalidEndpointURL(
        CloudTokenRedactor.redactedError(error, extraSecrets: [accessToken])
      )
    }
    guard let url = URL(string: validatedURL) else {
      throw RemoteCloudError.invalidEndpointURL("Invalid validated endpoint URL")
    }
    var request = URLRequest(url: url)
    request.httpMethod = method
    request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    if let body {
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
      request.httpBody = body
    }

    let (data, http) = try await transport.send(request)
    let rawText = String(data: data, encoding: .utf8) ?? ""
    guard (200..<300).contains(http.statusCode) else {
      throw RemoteCloudError.httpFailure(
        http.statusCode,
        CloudTokenRedactor.redact(rawText, extraSecrets: [accessToken])
      )
    }
    return rawText
  }

  /// 调用 Rust 核心校验远端文件标识并在非法时抛出脱敏错误。
  private func validateRemoteFileID(
    provider: RemoteCloudProvider,
    remoteID: String
  ) throws -> String {
    do {
      return try engine.validateRemoteCloudFileID(provider: provider, remoteID: remoteID)
    } catch {
      throw RemoteCloudError.invalidRemoteFileID(CloudTokenRedactor.redactedError(error))
    }
  }

  /// 调用 Rust 核心解析配额 JSON 并在失败时剥离任何敏感令牌。
  private func parseQuotaViaEngine(
    provider: RemoteCloudProvider,
    rawJSON: String,
    token: String
  ) throws -> RemoteCloudQuota {
    do {
      return try engine.parseRemoteCloudQuotaJSON(provider: provider, rawJSON: rawJSON)
    } catch {
      throw RemoteCloudError.invalidResponse(
        CloudTokenRedactor.redactedError(error, extraSecrets: [token])
      )
    }
  }

  /// 将 Dropbox 空间配额与当前账号响应组合为单个标准 JSON 封装对象。
  private func combineDropboxQuotaEnvelope(usageRaw: String, accountRaw: String?) -> String {
    if let accountRaw, !accountRaw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      return #"{"space_usage":\#(usageRaw),"account":\#(accountRaw)}"#
    }
    return #"{"space_usage":\#(usageRaw)}"#
  }

  /// 对 REST 路径单段参数执行严格百分号编码，防止路径分隔符逃逸。
  private func percentEncodePathSegment(_ value: String) -> String {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
  }

  /// 写入严格脱敏的云端回收站清理审计事件（仅记录提供方名称、条数与释放体积，绝不写入令牌或链接）。
  private func recordSanitizedTrashActivity(report: RemoteCloudTrashReport) {
    let status: ActivityStatus =
      if report.trashedCount > 0 && report.failedCount == 0 {
        .succeeded
      } else if report.trashedCount > 0 {
        .partial
      } else {
        .failed
      }
    let event = NewActivityEvent(
      module: .cloud,
      action: "remote_cloud_trash",
      title: L10n.tr(
        "cloud.direct.activity.trashTitle",
        report.provider.displayName,
        Int64(report.trashedCount)
      ),
      detail: L10n.tr(
        "cloud.direct.activity.trashDetail",
        report.provider.displayName,
        Int64(report.trashedCount),
        Int64(report.failedCount)
      ),
      reclaimedBytes: report.totalReclaimedBytes,
      itemCount: report.trashedCount &+ report.failedCount,
      status: status
    )
    _ = try? engine.recordActivity(event)
  }
}
