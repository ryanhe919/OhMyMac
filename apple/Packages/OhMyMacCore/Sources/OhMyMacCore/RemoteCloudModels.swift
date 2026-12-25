// 定义第三方云盘 OAuth 2.0 PKCE 直连清理的 Swift 领域模型、状态快照与错误类型。

import Foundation

/// 标识支持客户端 OAuth 2.0 PKCE 直连清理的第三方云盘提供方。
public enum RemoteCloudProvider: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case googleDrive = "google_drive"
  case oneDrive = "onedrive"
  case dropbox = "dropbox"

  public var id: String { rawValue }

  /// 返回提供方用于自定义回调 URI 与命令行的短横线标识。
  public var slug: String {
    switch self {
    case .googleDrive: "google-drive"
    case .oneDrive: "onedrive"
    case .dropbox: "dropbox"
    }
  }

  /// 返回提供方的标准本地化展示名称。
  public var displayName: String {
    switch self {
    case .googleDrive: L10n.tr("cloud.provider.googleDrive")
    case .oneDrive: L10n.tr("cloud.provider.oneDrive")
    case .dropbox: L10n.tr("cloud.provider.dropbox")
    }
  }

  /// 返回提供方对应的 SF Symbols 图标名称。
  public var systemImage: String {
    switch self {
    case .googleDrive: "externaldrive.connected.to.line.below.fill"
    case .oneDrive: "cloud.fill"
    case .dropbox: "shippingbox.fill"
    }
  }

  /// 返回主应用 Info.plist 中预留的官方 OAuth Client ID 槽位键名。
  public var officialClientIDPlistKey: String {
    switch self {
    case .googleDrive: "OhMyMacGoogleDriveOAuthClientID"
    case .oneDrive: "OhMyMacOneDriveOAuthClientID"
    case .dropbox: "OhMyMacDropboxOAuthClientID"
    }
  }

  /// 指示该云盘提供方是否提供官方 HTTPS 令牌吊销端点。
  public var supportsServerRevocation: Bool {
    self != .oneDrive
  }
}

/// 标识第三方云盘当前生效的 OAuth Client ID 来源模式。
public enum RemoteCloudAuthMode: String, Sendable, Equatable, Hashable, Codable {
  case official
  case byo
  case unconfigured

  /// 返回认证模式的本地化简短徽章标签。
  public var badgeTitle: String {
    switch self {
    case .official: L10n.tr("cloud.direct.authMode.official")
    case .byo: L10n.tr("cloud.direct.authMode.byo")
    case .unconfigured: L10n.tr("cloud.direct.authMode.unconfigured")
    }
  }
}

/// 描述单个第三方云盘提供方的官方 OAuth 2.0 PKCE 端点与主机白名单元数据。
public struct OAuthProviderDescriptor: Sendable, Equatable, Hashable, Codable {
  public let provider: RemoteCloudProvider
  public let authorizeEndpoint: String
  public let tokenEndpoint: String
  public let revokeEndpoint: String?
  public let apiBaseURL: String
  public let defaultScopes: [String]
  public let allowedHosts: [String]
  public let redirectURI: String
  public let pkceRequired: Bool

  /// 初始化官方 OAuth 提供方端点描述符。
  public init(
    provider: RemoteCloudProvider,
    authorizeEndpoint: String,
    tokenEndpoint: String,
    revokeEndpoint: String?,
    apiBaseURL: String,
    defaultScopes: [String],
    allowedHosts: [String],
    redirectURI: String,
    pkceRequired: Bool = true
  ) {
    self.provider = provider
    self.authorizeEndpoint = authorizeEndpoint
    self.tokenEndpoint = tokenEndpoint
    self.revokeEndpoint = revokeEndpoint
    self.apiBaseURL = apiBaseURL
    self.defaultScopes = defaultScopes
    self.allowedHosts = allowedHosts
    self.redirectURI = redirectURI
    self.pkceRequired = pkceRequired
  }
}

/// 描述指定提供方官方槽位与用户自备 BYO OAuth Client ID 的生效配置状态。
public struct RemoteCloudClientConfigStatus: Sendable, Equatable, Hashable, Codable {
  public let provider: RemoteCloudProvider
  public let officialClientID: String?
  public let byoClientID: String?
  public let effectiveMode: RemoteCloudAuthMode
  public let effectiveClientID: String?
  public let redirectURI: String

  /// 初始化第三方云盘 OAuth Client ID 配置状态。
  public init(
    provider: RemoteCloudProvider,
    officialClientID: String?,
    byoClientID: String?,
    redirectURI: String
  ) {
    self.provider = provider
    self.officialClientID = officialClientID
    self.byoClientID = byoClientID
    self.redirectURI = redirectURI
    if let byo = byoClientID, !byo.isEmpty {
      self.effectiveMode = .byo
      self.effectiveClientID = byo
    } else if let official = officialClientID, !official.isEmpty {
      self.effectiveMode = .official
      self.effectiveClientID = official
    } else {
      self.effectiveMode = .unconfigured
      self.effectiveClientID = nil
    }
  }
}

/// 描述第三方云盘账号的云端总容量、已用容量与回收站占用配额信息。
public struct RemoteCloudQuota: Sendable, Equatable, Hashable, Codable {
  public let provider: RemoteCloudProvider
  public let accountEmail: String
  public let accountDisplayName: String
  public let usedBytes: UInt64
  public let totalBytes: UInt64
  public let trashBytes: UInt64

  /// 初始化云端存储配额模型。
  public init(
    provider: RemoteCloudProvider,
    accountEmail: String = "",
    accountDisplayName: String = "",
    usedBytes: UInt64 = 0,
    totalBytes: UInt64 = 0,
    trashBytes: UInt64 = 0
  ) {
    self.provider = provider
    self.accountEmail = accountEmail
    self.accountDisplayName = accountDisplayName
    self.usedBytes = usedBytes
    self.totalBytes = totalBytes
    self.trashBytes = trashBytes
  }

  /// 计算当前云端已用配额占比（0.0 到 1.0）。
  public var usageFraction: Double {
    guard totalBytes > 0 else { return 0 }
    return min(max(Double(usedBytes) / Double(totalBytes), 0), 1)
  }
}

/// 标识云端重复文件的匹配依据类型。
public enum RemoteCloudDuplicateMatchKind: String, Sendable, Equatable, Hashable, Codable {
  case contentHash = "content_hash"
  case nameAndSize = "name_and_size"

  /// 返回重复匹配依据的本地化徽章文案。
  public var badgeTitle: String {
    switch self {
    case .contentHash: L10n.tr("cloud.direct.dup.matchHash")
    case .nameAndSize: L10n.tr("cloud.direct.dup.matchNameSize")
    }
  }
}

/// 描述单条第三方云盘文件的只读元数据模型。
public struct RemoteCloudFile: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let remoteID: String
  public let provider: RemoteCloudProvider
  public let name: String
  public let pathDisplay: String
  public let sizeBytes: UInt64
  public let modifiedEpochSecs: Int64
  public let ageDays: UInt32
  public let contentHash: String?
  public let mimeType: String?
  public let isTrashed: Bool
  public let webURL: String?

  public var id: String { "\(provider.rawValue):\(remoteID)" }

  /// 初始化单条云端文件元数据模型。
  public init(
    remoteID: String,
    provider: RemoteCloudProvider,
    name: String,
    pathDisplay: String,
    sizeBytes: UInt64,
    modifiedEpochSecs: Int64,
    ageDays: UInt32 = 0,
    contentHash: String? = nil,
    mimeType: String? = nil,
    isTrashed: Bool = false,
    webURL: String? = nil
  ) {
    self.remoteID = remoteID
    self.provider = provider
    self.name = name
    self.pathDisplay = pathDisplay
    self.sizeBytes = sizeBytes
    self.modifiedEpochSecs = modifiedEpochSecs
    self.ageDays = ageDays
    self.contentHash = contentHash
    self.mimeType = mimeType
    self.isTrashed = isTrashed
    self.webURL = webURL
  }
}

/// 描述按内容哈希或同名同大小归并的一组云端重复文件（首位为保留的最新副本）。
public struct RemoteCloudDuplicateGroup: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let groupID: String
  public let provider: RemoteCloudProvider
  public let matchKind: RemoteCloudDuplicateMatchKind
  public let matchKey: String
  public let sizeBytes: UInt64
  public let reclaimableBytes: UInt64
  public let files: [RemoteCloudFile]

  public var id: String { groupID }
  public var primaryFile: RemoteCloudFile? { files.first }
  public var redundantFiles: [RemoteCloudFile] { Array(files.dropFirst()) }

  /// 初始化云端重复文件分组模型。
  public init(
    groupID: String,
    provider: RemoteCloudProvider,
    matchKind: RemoteCloudDuplicateMatchKind,
    matchKey: String,
    sizeBytes: UInt64,
    reclaimableBytes: UInt64,
    files: [RemoteCloudFile]
  ) {
    self.groupID = groupID
    self.provider = provider
    self.matchKind = matchKind
    self.matchKey = matchKey
    self.sizeBytes = sizeBytes
    self.reclaimableBytes = reclaimableBytes
    self.files = files
  }
}

/// 描述云端文件扫描与分析的阈值及条数上限配置。
public struct RemoteCloudScanConfig: Sendable, Equatable, Hashable, Codable {
  public static let defaultLargeFileMinBytes: UInt64 = 100_000_000  // 默认云端大文件阈值（100 MB）
  public static let defaultStaleMinAgeDays: UInt32 = 180  // 默认云端陈旧文件未修改天数阈值
  public static let defaultMaxItems: UInt32 = 5_000  // 默认云端单次分析最大文件条目数
  public static let hardMaxItems: UInt32 = 10_000  // 云端单次分析硬上限文件条目数

  public let largeFileMinBytes: UInt64
  public let staleMinAgeDays: UInt32
  public let maxItems: UInt32
  public let nowEpochSecs: Int64

  /// 初始化云端文件分析配置模型。
  public init(
    largeFileMinBytes: UInt64 = defaultLargeFileMinBytes,
    staleMinAgeDays: UInt32 = defaultStaleMinAgeDays,
    maxItems: UInt32 = defaultMaxItems,
    nowEpochSecs: Int64 = 0
  ) {
    self.largeFileMinBytes = largeFileMinBytes
    self.staleMinAgeDays = staleMinAgeDays
    self.maxItems = maxItems
    self.nowEpochSecs = nowEpochSecs
  }
}

/// 描述单页第三方云盘文件列表 JSON 解析后的分页结果。
public struct RemoteCloudPageParseResult: Sendable, Equatable, Hashable, Codable {
  public let files: [RemoteCloudFile]
  public let nextCursor: String?
  public let hasMore: Bool
  public let warnings: [String]

  /// 初始化云端文件分页解析结果。
  public init(
    files: [RemoteCloudFile] = [],
    nextCursor: String? = nil,
    hasMore: Bool = false,
    warnings: [String] = []
  ) {
    self.files = files
    self.nextCursor = nextCursor
    self.hasMore = hasMore
    self.warnings = warnings
  }
}

/// 描述一次第三方云盘元数据解析与分类分析的完整汇总报告。
public struct RemoteCloudAnalysisReport: Sendable, Equatable, Hashable, Codable {
  public let provider: RemoteCloudProvider
  public let quota: RemoteCloudQuota
  public let totalScannedFiles: UInt64
  public let totalScannedBytes: UInt64
  public let largeFiles: [RemoteCloudFile]
  public let staleFiles: [RemoteCloudFile]
  public let duplicateGroups: [RemoteCloudDuplicateGroup]
  public let trashedFiles: [RemoteCloudFile]
  public let reclaimableLargeBytes: UInt64
  public let reclaimableStaleBytes: UInt64
  public let reclaimableDuplicateBytes: UInt64
  public let trashBytes: UInt64
  public let truncated: Bool
  public let warnings: [String]
  public let durationMs: UInt64

  /// 初始化第三方云盘文件分析汇总报告。
  public init(
    provider: RemoteCloudProvider,
    quota: RemoteCloudQuota,
    totalScannedFiles: UInt64 = 0,
    totalScannedBytes: UInt64 = 0,
    largeFiles: [RemoteCloudFile] = [],
    staleFiles: [RemoteCloudFile] = [],
    duplicateGroups: [RemoteCloudDuplicateGroup] = [],
    trashedFiles: [RemoteCloudFile] = [],
    reclaimableLargeBytes: UInt64 = 0,
    reclaimableStaleBytes: UInt64 = 0,
    reclaimableDuplicateBytes: UInt64 = 0,
    trashBytes: UInt64 = 0,
    truncated: Bool = false,
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.provider = provider
    self.quota = quota
    self.totalScannedFiles = totalScannedFiles
    self.totalScannedBytes = totalScannedBytes
    self.largeFiles = largeFiles
    self.staleFiles = staleFiles
    self.duplicateGroups = duplicateGroups
    self.trashedFiles = trashedFiles
    self.reclaimableLargeBytes = reclaimableLargeBytes
    self.reclaimableStaleBytes = reclaimableStaleBytes
    self.reclaimableDuplicateBytes = reclaimableDuplicateBytes
    self.trashBytes = trashBytes
    self.truncated = truncated
    self.warnings = warnings
    self.durationMs = durationMs
  }
}

/// 描述单个第三方云盘账号在界面卡片上的实时连接状态、配额与认证配置快照。
public struct RemoteCloudAccountSnapshot: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let provider: RemoteCloudProvider
  public let isConnected: Bool
  public let authMode: RemoteCloudAuthMode
  public let accountEmail: String
  public let accountDisplayName: String
  public let quota: RemoteCloudQuota?
  public let clientConfig: RemoteCloudClientConfigStatus
  public let lastScannedEpochSecs: Int64?

  public var id: String { provider.rawValue }

  /// 初始化第三方云盘账号卡片状态快照。
  public init(
    provider: RemoteCloudProvider,
    isConnected: Bool,
    authMode: RemoteCloudAuthMode,
    accountEmail: String = "",
    accountDisplayName: String = "",
    quota: RemoteCloudQuota? = nil,
    clientConfig: RemoteCloudClientConfigStatus,
    lastScannedEpochSecs: Int64? = nil
  ) {
    self.provider = provider
    self.isConnected = isConnected
    self.authMode = authMode
    self.accountEmail = accountEmail
    self.accountDisplayName = accountDisplayName
    self.quota = quota
    self.clientConfig = clientConfig
    self.lastScannedEpochSecs = lastScannedEpochSecs
  }
}

/// 描述单条云端文件移入云端回收站（可逆）操作的执行回执。
public struct RemoteCloudTrashItemOutcome: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let remoteID: String
  public let name: String
  public let succeeded: Bool
  public let reclaimedBytes: UInt64
  public let error: String?

  public var id: String { remoteID }

  /// 初始化单条云端文件移入云端回收站的执行回执。
  public init(
    remoteID: String,
    name: String,
    succeeded: Bool,
    reclaimedBytes: UInt64 = 0,
    error: String? = nil
  ) {
    self.remoteID = remoteID
    self.name = name
    self.succeeded = succeeded
    self.reclaimedBytes = reclaimedBytes
    self.error = error
  }
}

/// 描述批量云端文件移入云端回收站（可逆）操作的汇总报告。
public struct RemoteCloudTrashReport: Sendable, Equatable, Hashable, Codable {
  public let provider: RemoteCloudProvider
  public let outcomes: [RemoteCloudTrashItemOutcome]
  public let trashedCount: UInt32
  public let failedCount: UInt32
  public let totalReclaimedBytes: UInt64

  /// 初始化批量移入云端回收站汇总报告。
  public init(
    provider: RemoteCloudProvider,
    outcomes: [RemoteCloudTrashItemOutcome] = [],
    trashedCount: UInt32 = 0,
    failedCount: UInt32 = 0,
    totalReclaimedBytes: UInt64 = 0
  ) {
    self.provider = provider
    self.outcomes = outcomes
    self.trashedCount = trashedCount
    self.failedCount = failedCount
    self.totalReclaimedBytes = totalReclaimedBytes
  }
}

/// 枚举第三方云盘 OAuth 2.0 授权、Keychain 存取、SSRF 校验与远端 API 操作的脱敏错误类型。
public enum RemoteCloudError:
  LocalizedError, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible
{
  case clientIDNotConfigured(RemoteCloudProvider)
  case invalidClientID(String)
  case invalidEndpointURL(String)
  case invalidRemoteFileID(String)
  case invalidCallbackState
  case authorizationDenied(String)
  case authorizationCancelled
  case notConnected(RemoteCloudProvider)
  case tokenRefreshUnavailable(RemoteCloudProvider)
  case redirectBlocked(String)
  case responseTooLarge(Int)
  case loopbackListenerFailed(String)
  case httpFailure(Int, String)
  case keychainFailure(Int32)
  case networkFailure(String)
  case invalidResponse(String)

  public var description: String {
    errorDescription ?? "[REDACTED RemoteCloudError]"
  }

  public var debugDescription: String {
    errorDescription ?? "[REDACTED RemoteCloudError]"
  }

  public var errorDescription: String? {
    switch self {
    case .clientIDNotConfigured(let provider):
      L10n.tr("cloud.direct.error.clientIDMissing", provider.displayName)
    case .invalidClientID(let detail):
      CloudTokenRedactor.redact(detail)
    case .invalidEndpointURL(let detail):
      CloudTokenRedactor.redact(detail)
    case .invalidRemoteFileID(let detail):
      CloudTokenRedactor.redact(detail)
    case .invalidCallbackState:
      L10n.tr("cloud.direct.error.invalidState")
    case .authorizationDenied(let reason):
      L10n.tr("cloud.direct.error.authDenied", CloudTokenRedactor.redact(reason))
    case .authorizationCancelled:
      L10n.tr("cloud.direct.error.authCancelled")
    case .notConnected(let provider):
      L10n.tr("cloud.direct.error.notConnected", provider.displayName)
    case .tokenRefreshUnavailable(let provider):
      L10n.tr("cloud.direct.error.refreshUnavailable", provider.displayName)
    case .redirectBlocked(let detail):
      L10n.tr("cloud.direct.error.redirectBlocked", CloudTokenRedactor.redact(detail))
    case .responseTooLarge(let limitBytes):
      L10n.tr("cloud.direct.error.responseTooLarge", Int64(limitBytes / (1024 * 1024)))
    case .loopbackListenerFailed(let detail):
      L10n.tr("cloud.direct.error.loopbackFailed", CloudTokenRedactor.redact(detail))
    case .httpFailure(let status, let detail):
      L10n.tr("cloud.direct.error.httpFailure", Int64(status), CloudTokenRedactor.redact(detail))
    case .keychainFailure(let status):
      L10n.tr("cloud.direct.error.keychainFailure", Int64(status))
    case .networkFailure(let detail):
      CloudTokenRedactor.redact(detail)
    case .invalidResponse(let detail):
      CloudTokenRedactor.redact(detail)
    }
  }
}
