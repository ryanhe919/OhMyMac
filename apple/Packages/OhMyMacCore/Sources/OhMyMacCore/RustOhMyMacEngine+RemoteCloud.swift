// 通过 UniFFI 桥接第三方云盘 OAuth 2.0 校验、JSON 解析、脱敏与云端分析 Rust 核心能力。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 使用指定路径的真实文件 SQLite 数据库初始化核心引擎实例（便于持久化隔离审计）。
  public convenience init(databasePath: String) throws {
    do {
      let dbHandle = try OhMyMacCoreHandle.newWithDbPath(dbPath: databasePath)
      self.init(handle: dbHandle)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 返回 Rust 核心维护的第三方云盘官方 OAuth 2.0 PKCE 端点描述符。
  public func remoteCloudOAuthDescriptor(
    provider: RemoteCloudProvider
  ) -> OAuthProviderDescriptor {
    let raw = handle.getRemoteCloudOauthDescriptor(
      provider: Self.toFfiRemoteCloudProvider(provider)
    )
    return Self.mapOAuthProviderDescriptor(raw)
  }

  /// 经由 Rust 核心执行第三方云盘 HTTPS 与精确主机白名单 SSRF 校验。
  public func validateRemoteCloudURL(
    provider: RemoteCloudProvider,
    rawURL: String
  ) throws -> String {
    do {
      return try handle.validateRemoteCloudUrl(
        provider: Self.toFfiRemoteCloudProvider(provider),
        rawUrl: rawURL
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心校验用户配置的第三方云盘公开 OAuth Client ID。
  public func validateRemoteCloudClientID(
    provider: RemoteCloudProvider,
    clientID: String
  ) throws -> String {
    do {
      return try handle.validateRemoteCloudClientId(
        provider: Self.toFfiRemoteCloudProvider(provider),
        clientId: clientID
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心校验远端云盘文件标识不含路径穿越或查询参数注入。
  public func validateRemoteCloudFileID(
    provider: RemoteCloudProvider,
    remoteID: String
  ) throws -> String {
    do {
      return try handle.validateRemoteCloudFileId(
        provider: Self.toFfiRemoteCloudProvider(provider),
        remoteId: remoteID
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心校验第三方云盘桌面端 OAuth 回调地址。
  public func validateRemoteCloudRedirectURI(
    provider: RemoteCloudProvider,
    rawURI: String
  ) throws -> String {
    do {
      return try handle.validateRemoteCloudRedirectUri(
        provider: Self.toFfiRemoteCloudProvider(provider),
        rawUri: rawURI
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心校验 PKCE code_verifier 是否满足 RFC 7636 约束。
  public func validateRemoteCloudPKCEVerifier(_ verifier: String) throws -> Bool {
    do {
      return try handle.validateRemoteCloudPkceVerifier(verifier: verifier)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心对文本中的敏感 OAuth 令牌与额外密钥执行全量脱敏。
  public func redactRemoteCloudText(_ input: String, extraSecrets: [String]) -> String {
    handle.redactRemoteCloudText(input: input, extraSecrets: extraSecrets)
  }

  /// 经由 Rust 核心解析第三方云盘账号存储配额 JSON 响应。
  public func parseRemoteCloudQuotaJSON(
    provider: RemoteCloudProvider,
    rawJSON: String
  ) throws -> RemoteCloudQuota {
    do {
      let raw = try handle.parseRemoteCloudQuotaJson(
        provider: Self.toFfiRemoteCloudProvider(provider),
        rawJson: rawJSON
      )
      return Self.mapRemoteCloudQuota(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心解析第三方云盘单页文件列表 JSON 并校验下一页游标安全性。
  public func parseRemoteCloudFilesPageJSON(
    provider: RemoteCloudProvider,
    rawJSON: String,
    nowEpochSecs: Int64
  ) throws -> RemoteCloudPageParseResult {
    do {
      let raw = try handle.parseRemoteCloudFilesPageJson(
        provider: Self.toFfiRemoteCloudProvider(provider),
        rawJson: rawJSON,
        nowEpochSecs: nowEpochSecs
      )
      return Self.mapRemoteCloudPageParseResult(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心异步执行云端大文件、陈旧文件、重复分组与回收站分离分析。
  public func analyzeRemoteCloudFiles(
    provider: RemoteCloudProvider,
    quota: RemoteCloudQuota,
    files: [RemoteCloudFile],
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport {
    do {
      let raw = try await handle.analyzeRemoteCloudFiles(
        provider: Self.toFfiRemoteCloudProvider(provider),
        quota: Self.toFfiRemoteCloudQuota(quota),
        files: files.map(Self.toFfiRemoteCloudFile),
        config: Self.toFfiRemoteCloudScanConfig(config)
      )
      return Self.mapRemoteCloudAnalysisReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 第三方云盘提供方枚举转换为 FFI 枚举。
  static func toFfiRemoteCloudProvider(
    _ provider: RemoteCloudProvider
  ) -> FfiRemoteCloudProvider {
    switch provider {
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    }
  }

  /// 将 FFI 第三方云盘提供方枚举转换为 Swift 领域枚举。
  static func mapRemoteCloudProvider(_ raw: FfiRemoteCloudProvider) -> RemoteCloudProvider {
    switch raw {
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    }
  }

  /// 将 FFI 重复匹配模式枚举转换为 Swift 领域枚举。
  static func mapRemoteCloudDuplicateMatchKind(
    _ raw: FfiRemoteCloudDuplicateMatchKind
  ) -> RemoteCloudDuplicateMatchKind {
    switch raw {
    case .contentHash: .contentHash
    case .nameAndSize: .nameAndSize
    }
  }

  /// 将 FFI OAuth 提供方描述符转换为 Swift 领域模型。
  static func mapOAuthProviderDescriptor(
    _ raw: FfiOAuthProviderDescriptor
  ) -> OAuthProviderDescriptor {
    OAuthProviderDescriptor(
      provider: mapRemoteCloudProvider(raw.provider),
      authorizeEndpoint: raw.authorizeEndpoint,
      tokenEndpoint: raw.tokenEndpoint,
      revokeEndpoint: raw.revokeEndpoint,
      apiBaseURL: raw.apiBaseUrl,
      defaultScopes: raw.defaultScopes,
      allowedHosts: raw.allowedHosts,
      redirectURI: raw.redirectUri,
      pkceRequired: raw.pkceRequired
    )
  }

  /// 将 Swift 云端配额模型转换为 FFI 配额结构。
  static func toFfiRemoteCloudQuota(_ quota: RemoteCloudQuota) -> FfiRemoteCloudQuota {
    FfiRemoteCloudQuota(
      provider: toFfiRemoteCloudProvider(quota.provider),
      accountEmail: quota.accountEmail,
      accountDisplayName: quota.accountDisplayName,
      usedBytes: quota.usedBytes,
      totalBytes: quota.totalBytes,
      trashBytes: quota.trashBytes
    )
  }

  /// 将 FFI 云端配额结构转换为 Swift 领域模型。
  static func mapRemoteCloudQuota(_ raw: FfiRemoteCloudQuota) -> RemoteCloudQuota {
    RemoteCloudQuota(
      provider: mapRemoteCloudProvider(raw.provider),
      accountEmail: raw.accountEmail,
      accountDisplayName: raw.accountDisplayName,
      usedBytes: raw.usedBytes,
      totalBytes: raw.totalBytes,
      trashBytes: raw.trashBytes
    )
  }

  /// 将 Swift 单条云端文件元数据转换为 FFI 结构。
  static func toFfiRemoteCloudFile(_ file: RemoteCloudFile) -> FfiRemoteCloudFile {
    FfiRemoteCloudFile(
      remoteId: file.remoteID,
      provider: toFfiRemoteCloudProvider(file.provider),
      name: file.name,
      pathDisplay: file.pathDisplay,
      sizeBytes: file.sizeBytes,
      modifiedEpochSecs: file.modifiedEpochSecs,
      ageDays: file.ageDays,
      contentHash: file.contentHash,
      mimeType: file.mimeType,
      isTrashed: file.isTrashed,
      webUrl: file.webURL
    )
  }

  /// 将 FFI 单条云端文件结构转换为 Swift 领域模型。
  static func mapRemoteCloudFile(_ raw: FfiRemoteCloudFile) -> RemoteCloudFile {
    RemoteCloudFile(
      remoteID: raw.remoteId,
      provider: mapRemoteCloudProvider(raw.provider),
      name: raw.name,
      pathDisplay: raw.pathDisplay,
      sizeBytes: raw.sizeBytes,
      modifiedEpochSecs: raw.modifiedEpochSecs,
      ageDays: raw.ageDays,
      contentHash: raw.contentHash,
      mimeType: raw.mimeType,
      isTrashed: raw.isTrashed,
      webURL: raw.webUrl
    )
  }

  /// 将 FFI 云端重复分组结构转换为 Swift 领域模型。
  static func mapRemoteCloudDuplicateGroup(
    _ raw: FfiRemoteCloudDuplicateGroup
  ) -> RemoteCloudDuplicateGroup {
    RemoteCloudDuplicateGroup(
      groupID: raw.groupId,
      provider: mapRemoteCloudProvider(raw.provider),
      matchKind: mapRemoteCloudDuplicateMatchKind(raw.matchKind),
      matchKey: raw.matchKey,
      sizeBytes: raw.sizeBytes,
      reclaimableBytes: raw.reclaimableBytes,
      files: raw.files.map(mapRemoteCloudFile)
    )
  }

  /// 将 Swift 云端分析配置转换为 FFI 配置结构。
  static func toFfiRemoteCloudScanConfig(
    _ config: RemoteCloudScanConfig
  ) -> FfiRemoteCloudScanConfig {
    FfiRemoteCloudScanConfig(
      largeFileMinBytes: config.largeFileMinBytes,
      staleMinAgeDays: config.staleMinAgeDays,
      maxItems: config.maxItems,
      nowEpochSecs: config.nowEpochSecs
    )
  }

  /// 将 FFI 单页解析结果转换为 Swift 领域模型。
  static func mapRemoteCloudPageParseResult(
    _ raw: FfiRemoteCloudPageParseResult
  ) -> RemoteCloudPageParseResult {
    RemoteCloudPageParseResult(
      files: raw.files.map(mapRemoteCloudFile),
      nextCursor: raw.nextCursor,
      hasMore: raw.hasMore,
      warnings: raw.warnings
    )
  }

  /// 将 FFI 云端分析汇总报告转换为 Swift 领域报告模型。
  static func mapRemoteCloudAnalysisReport(
    _ raw: FfiRemoteCloudAnalysisReport
  ) -> RemoteCloudAnalysisReport {
    RemoteCloudAnalysisReport(
      provider: mapRemoteCloudProvider(raw.provider),
      quota: mapRemoteCloudQuota(raw.quota),
      totalScannedFiles: raw.totalScannedFiles,
      totalScannedBytes: raw.totalScannedBytes,
      largeFiles: raw.largeFiles.map(mapRemoteCloudFile),
      staleFiles: raw.staleFiles.map(mapRemoteCloudFile),
      duplicateGroups: raw.duplicateGroups.map(mapRemoteCloudDuplicateGroup),
      trashedFiles: raw.trashedFiles.map(mapRemoteCloudFile),
      reclaimableLargeBytes: raw.reclaimableLargeBytes,
      reclaimableStaleBytes: raw.reclaimableStaleBytes,
      reclaimableDuplicateBytes: raw.reclaimableDuplicateBytes,
      trashBytes: raw.trashBytes,
      truncated: raw.truncated,
      warnings: raw.warnings,
      durationMs: raw.durationMs
    )
  }
}
