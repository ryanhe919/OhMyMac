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
  static let maxPaginationPages = 25  // 单次云端扫描允许拉取的最大分页次数上限
  static let googlePageSize = "1000"  // Google Drive 单页拉取条目上限
  static let oneDrivePageSize = 500  // OneDrive 单页拉取条目上限
  static let dropboxPageLimit = 500  // Dropbox 单页拉取条目上限
  static let googleFieldsQuery =  // Google Drive 文件分页字段白名单
    "nextPageToken,files(id,name,size,modifiedTime,md5Checksum,sha256Checksum,mimeType,trashed,webViewLink)"
  static let oneDriveSelectQuery =  // OneDrive 文件列表查询字段白名单
    "id,name,size,lastModifiedDateTime,file,folder,deleted,parentReference,webUrl"

  let engine: any OhMyMacEngineProtocol
  let credentialStore: any CloudOAuthCredentialStoring
  let configStore: CloudOAuthClientConfigStore
  let oauthClient: CloudOAuthPKCEClient
  let transport: any CloudHTTPTransporting
  let nowProvider: @Sendable () -> Int64
  private let cacheLock = NSLock()
  private var cachedReports: [RemoteCloudProvider: RemoteCloudAnalysisReport] = [:]
  private var cachedQuotas: [RemoteCloudProvider: RemoteCloudQuota] = [:]
  private var lastScannedEpochs: [RemoteCloudProvider: Int64] = [:]

  /// 初始化生产级第三方云盘直连服务客户端并支持测试注入传输、凭证存储与回环监听器。
  public init(
    engine: any OhMyMacEngineProtocol,
    credentialStore: any CloudOAuthCredentialStoring = KeychainCloudOAuthStore(),
    configStore: CloudOAuthClientConfigStore? = nil,
    transport: any CloudHTTPTransporting = RedirectBlockingCloudHTTPTransport(),
    webAuthenticator: any CloudOAuthWebAuthenticating = ASWebAuthenticationSessionLauncher(),
    loopbackListener: any CloudOAuthLoopbackListening = POSIXLoopbackOAuthListener(),
    externalURLOpener: any CloudOAuthExternalURLOpening = WorkspaceExternalURLOpener(),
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
      loopbackListener: loopbackListener,
      externalURLOpener: externalURLOpener,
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
    let fetched = try await fetchAllPages(
      provider: provider,
      accessToken: token,
      nowEpochSecs: nowSecs,
      maxItems: maxItems
    )
    let effectiveConfig = RemoteCloudScanConfig(
      largeFileMinBytes: config.largeFileMinBytes,
      staleMinAgeDays: config.staleMinAgeDays,
      maxItems: UInt32(clamping: maxItems),
      nowEpochSecs: nowSecs
    )
    var report = try await engine.analyzeRemoteCloudFiles(
      provider: provider,
      quota: quota,
      files: fetched.files,
      config: effectiveConfig
    )
    if fetched.hitPaginationCap && !report.truncated {
      report = report.withTruncationWarning(
        "Pagination limit reached; analyzed first \(fetched.files.count) remote items."
      )
    }
    cacheLock.withLock {
      cachedQuotas[provider] = report.quota
      cachedReports[provider] = report
      lastScannedEpochs[provider] = nowSecs
    }
    return report
  }

  /// 将选定远端文件逐项校验后移入对应云盘的可逆回收站，并同步投影至内存报告与配额缓存。
  public func trashItems(
    _ items: [RemoteCloudFile],
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudTrashReport {
    let token = try await oauthClient.validAccessToken(for: provider)
    var outcomes: [RemoteCloudTrashItemOutcome] = []
    var succeededRemoteIDs: Set<String> = []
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
        trashedCount = RemoteCloudMath.saturatingAdd(trashedCount, 1)
        totalReclaimedBytes = RemoteCloudMath.saturatingAdd(totalReclaimedBytes, item.sizeBytes)
        succeededRemoteIDs.insert(item.remoteID)
        outcomes.append(
          RemoteCloudTrashItemOutcome(
            remoteID: item.remoteID,
            name: item.name,
            succeeded: true,
            reclaimedBytes: item.sizeBytes
          )
        )
      } catch {
        failedCount = RemoteCloudMath.saturatingAdd(failedCount, 1)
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

    if !succeededRemoteIDs.isEmpty {
      cacheLock.withLock {
        if let existing = cachedReports[provider] {
          let updated = existing.applyingTrashedRemoteIDs(succeededRemoteIDs)
          cachedReports[provider] = updated
          cachedQuotas[provider] = updated.quota
        }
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
      itemCount: RemoteCloudMath.saturatingAdd(report.trashedCount, report.failedCount),
      status: status
    )
    _ = try? engine.recordActivity(event)
  }
}
