// 定义 iCloud Drive 安全驱逐与本地 FileProvider 云盘元数据扫描的 Swift 领域模型。

import Foundation

/// 标识本机检测到的云盘存储提供方类别。
public enum CloudProviderKind: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case iCloudDrive = "icloud_drive"
  case googleDrive = "google_drive"
  case oneDrive = "onedrive"
  case dropbox = "dropbox"
  case box = "box"
  case otherFileProvider = "other_file_provider"

  public var id: String { rawValue }

  /// 返回云盘提供方的标准本地化展示名称。
  public var displayName: String {
    switch self {
    case .iCloudDrive: L10n.tr("cloud.provider.iCloudDrive")
    case .googleDrive: L10n.tr("cloud.provider.googleDrive")
    case .oneDrive: L10n.tr("cloud.provider.oneDrive")
    case .dropbox: L10n.tr("cloud.provider.dropbox")
    case .box: L10n.tr("cloud.provider.box")
    case .otherFileProvider: L10n.tr("cloud.provider.other")
    }
  }

  /// 返回云盘提供方对应的 SF Symbols 图标名称。
  public var systemImage: String {
    switch self {
    case .iCloudDrive: "icloud.fill"
    case .googleDrive: "externaldrive.connected.to.line.below.fill"
    case .oneDrive: "cloud.fill"
    case .dropbox: "shippingbox.fill"
    case .box: "archivebox.fill"
    case .otherFileProvider: "folder.badge.gearshape"
    }
  }

  /// 指示该云盘提供方是否支持安全的本地副本驱逐操作。
  public var supportsSafeEviction: Bool {
    self == .iCloudDrive
  }
}

/// 描述云盘本地零回拉只读元数据扫描的请求参数。
public struct CloudScanRequest: Sendable, Equatable, Hashable, Codable {
  public let providerFilter: CloudProviderKind?
  public let minSizeBytes: UInt64
  public let minAgeDays: UInt32
  public let includeDataless: Bool
  public let maxItems: UInt32

  /// 初始化云盘本地只读元数据扫描请求。
  public init(
    providerFilter: CloudProviderKind? = nil,
    minSizeBytes: UInt64 = 0,
    minAgeDays: UInt32 = 0,
    includeDataless: Bool = true,
    maxItems: UInt32 = 500
  ) {
    self.providerFilter = providerFilter
    self.minSizeBytes = minSizeBytes
    self.minAgeDays = minAgeDays
    self.includeDataless = includeDataless
    self.maxItems = maxItems
  }
}

/// 描述单个已发现云盘挂载卷的本地物理块与云端占位统计汇总。
public struct CloudProviderSummary: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let provider: CloudProviderKind
  public let displayName: String
  public let mountPath: String
  public let downloadedFileCount: UInt64
  public let datalessFileCount: UInt64
  public let localPhysicalBytes: UInt64
  public let cloudOnlyLogicalBytes: UInt64
  public let totalLogicalBytes: UInt64
  public let supportsSafeEviction: Bool

  public var id: String { mountPath }

  /// 初始化单个云盘挂载卷的汇总统计模型。
  public init(
    provider: CloudProviderKind,
    displayName: String,
    mountPath: String,
    downloadedFileCount: UInt64 = 0,
    datalessFileCount: UInt64 = 0,
    localPhysicalBytes: UInt64 = 0,
    cloudOnlyLogicalBytes: UInt64 = 0,
    totalLogicalBytes: UInt64 = 0,
    supportsSafeEviction: Bool = false
  ) {
    self.provider = provider
    self.displayName = displayName
    self.mountPath = mountPath
    self.downloadedFileCount = downloadedFileCount
    self.datalessFileCount = datalessFileCount
    self.localPhysicalBytes = localPhysicalBytes
    self.cloudOnlyLogicalBytes = cloudOnlyLogicalBytes
    self.totalLogicalBytes = totalLogicalBytes
    self.supportsSafeEviction = supportsSafeEviction
  }
}

/// 描述单条云盘文件的零回拉只读元数据快照。
public struct CloudStorageItem: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let provider: CloudProviderKind
  public let displayName: String
  public let path: String
  public let relativePath: String
  public let logicalBytes: UInt64
  public let physicalBytes: UInt64
  public let isDataless: Bool
  public let lastAccessedEpochSecs: Int64
  public let modifiedEpochSecs: Int64
  public let ageDays: UInt32
  public let supportsSafeEviction: Bool

  /// 初始化单条云盘文件元数据模型。
  public init(
    id: String,
    provider: CloudProviderKind,
    displayName: String,
    path: String,
    relativePath: String,
    logicalBytes: UInt64,
    physicalBytes: UInt64,
    isDataless: Bool,
    lastAccessedEpochSecs: Int64 = 0,
    modifiedEpochSecs: Int64 = 0,
    ageDays: UInt32 = 0,
    supportsSafeEviction: Bool = false
  ) {
    self.id = id
    self.provider = provider
    self.displayName = displayName
    self.path = path
    self.relativePath = relativePath
    self.logicalBytes = logicalBytes
    self.physicalBytes = physicalBytes
    self.isDataless = isDataless
    self.lastAccessedEpochSecs = lastAccessedEpochSecs
    self.modifiedEpochSecs = modifiedEpochSecs
    self.ageDays = ageDays
    self.supportsSafeEviction = supportsSafeEviction
  }

  /// 指示该云盘条目是否支持安全本地驱逐且当前仍存在本地已下载实体副本。
  public var canSafelyEvict: Bool {
    supportsSafeEviction && !isDataless
  }
}

/// 描述一次云盘本地零回拉元数据扫描的完整聚合报告。
public struct CloudScanReport: Sendable, Equatable, Hashable, Codable {
  public let providers: [CloudProviderSummary]
  public let items: [CloudStorageItem]
  public let totalLocalPhysicalBytes: UInt64
  public let totalCloudOnlyLogicalBytes: UInt64
  public let totalDownloadedFiles: UInt64
  public let totalDatalessFiles: UInt64
  public let restrictedDirCount: UInt32
  public let warnings: [String]
  public let durationMs: UInt64

  /// 初始化云盘本地只读元数据扫描报告。
  public init(
    providers: [CloudProviderSummary] = [],
    items: [CloudStorageItem] = [],
    totalLocalPhysicalBytes: UInt64 = 0,
    totalCloudOnlyLogicalBytes: UInt64 = 0,
    totalDownloadedFiles: UInt64 = 0,
    totalDatalessFiles: UInt64 = 0,
    restrictedDirCount: UInt32 = 0,
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.providers = providers
    self.items = items
    self.totalLocalPhysicalBytes = totalLocalPhysicalBytes
    self.totalCloudOnlyLogicalBytes = totalCloudOnlyLogicalBytes
    self.totalDownloadedFiles = totalDownloadedFiles
    self.totalDatalessFiles = totalDatalessFiles
    self.restrictedDirCount = restrictedDirCount
    self.warnings = warnings
    self.durationMs = durationMs
  }
}

/// 标识 iCloud 文件在本地的下载同步状态。
public enum UbiquitousDownloadState: String, Sendable, Equatable, Hashable {
  case current
  case downloaded
  case notDownloaded
  case unknown
}

/// 封装从 macOS 文件资源属性实时探测得到的 iCloud 上传、下载与同步冲突状态。
public struct UbiquitousItemStatus: Sendable, Equatable, Hashable {
  public let isUbiquitousItem: Bool?
  public let isUploaded: Bool?
  public let isUploading: Bool?
  public let isDownloading: Bool?
  public let hasUnresolvedConflicts: Bool?
  public let uploadingErrorDescription: String?
  public let downloadState: UbiquitousDownloadState

  /// 初始化 iCloud 文件实时同步资源状态模型。
  public init(
    isUbiquitousItem: Bool?,
    isUploaded: Bool?,
    isUploading: Bool? = false,
    isDownloading: Bool? = false,
    hasUnresolvedConflicts: Bool?,
    uploadingErrorDescription: String?,
    downloadState: UbiquitousDownloadState
  ) {
    self.isUbiquitousItem = isUbiquitousItem
    self.isUploaded = isUploaded
    self.isUploading = isUploading
    self.isDownloading = isDownloading
    self.hasUnresolvedConflicts = hasUnresolvedConflicts
    self.uploadingErrorDescription = uploadingErrorDescription
    self.downloadState = downloadState
  }
}

/// 枚举安全驱逐护栏拒绝移除本地副本的具体阻断原因。
public enum CloudEvictBlockReason: Sendable, Equatable, Hashable {
  case invalidPath
  case protectedPath
  case outsideICloudDrive
  case symlinkDetected
  case missingFile
  case notRegularFile
  case notUbiquitousItem
  case notUploaded
  case currentlyUploading
  case currentlyDownloading
  case unresolvedConflicts
  case uploadingError(String)
  case alreadyEvicted
  case statusProbeFailed(String)

  /// 返回面向用户界面展示的本地化安全阻断说明文案。
  public var localizedDescription: String {
    switch self {
    case .invalidPath: L10n.tr("cloud.evict.block.invalidPath")
    case .protectedPath: L10n.tr("cloud.evict.block.protectedPath")
    case .outsideICloudDrive: L10n.tr("cloud.evict.block.outsideICloud")
    case .symlinkDetected: L10n.tr("cloud.evict.block.symlink")
    case .missingFile: L10n.tr("cloud.evict.block.missing")
    case .notRegularFile: L10n.tr("cloud.evict.block.notRegularFile")
    case .notUbiquitousItem: L10n.tr("cloud.evict.block.notUbiquitous")
    case .notUploaded: L10n.tr("cloud.evict.block.notUploaded")
    case .currentlyUploading: L10n.tr("cloud.evict.block.uploading")
    case .currentlyDownloading: L10n.tr("cloud.evict.block.downloading")
    case .unresolvedConflicts: L10n.tr("cloud.evict.block.conflicts")
    case .uploadingError(let msg): L10n.tr("cloud.evict.block.uploadError", msg)
    case .alreadyEvicted: L10n.tr("cloud.evict.block.alreadyEvicted")
    case .statusProbeFailed(let msg): L10n.tr("cloud.evict.block.probeFailed", msg)
    }
  }
}

/// 描述单个 iCloud 文件执行安全驱逐前的实时前置校验结果。
public struct CloudEvictionSafetyCheck: Identifiable, Sendable, Equatable, Hashable {
  public let path: String
  public let canEvict: Bool
  public let blockReason: CloudEvictBlockReason?
  public let physicalBytes: UInt64

  public var id: String { path }

  /// 初始化单条 iCloud 安全驱逐前置校验结果。
  public init(
    path: String,
    canEvict: Bool,
    blockReason: CloudEvictBlockReason? = nil,
    physicalBytes: UInt64 = 0
  ) {
    self.path = path
    self.canEvict = canEvict
    self.blockReason = blockReason
    self.physicalBytes = physicalBytes
  }
}

/// 描述单条 iCloud 文件本地副本安全驱逐的执行回执。
public struct CloudEvictItemOutcome: Identifiable, Sendable, Equatable, Hashable {
  public let path: String
  public let succeeded: Bool
  public let bytesReclaimed: UInt64
  public let blockedReason: CloudEvictBlockReason?
  public let error: String?

  public var id: String { path }

  /// 初始化单条 iCloud 文件本地驱逐执行回执。
  public init(
    path: String,
    succeeded: Bool,
    bytesReclaimed: UInt64 = 0,
    blockedReason: CloudEvictBlockReason? = nil,
    error: String? = nil
  ) {
    self.path = path
    self.succeeded = succeeded
    self.bytesReclaimed = bytesReclaimed
    self.blockedReason = blockedReason
    self.error = error
  }
}

/// 描述批量 iCloud 本地副本安全驱逐的汇总执行报告。
public struct CloudEvictReport: Sendable, Equatable, Hashable {
  public let outcomes: [CloudEvictItemOutcome]
  public let evictedCount: UInt32
  public let blockedCount: UInt32
  public let failedCount: UInt32
  public let alreadyGoneCount: UInt32
  public let totalReclaimedBytes: UInt64

  /// 初始化批量 iCloud 本地副本驱逐汇总报告。
  public init(
    outcomes: [CloudEvictItemOutcome] = [],
    evictedCount: UInt32 = 0,
    blockedCount: UInt32 = 0,
    failedCount: UInt32 = 0,
    alreadyGoneCount: UInt32 = 0,
    totalReclaimedBytes: UInt64 = 0
  ) {
    self.outcomes = outcomes
    self.evictedCount = evictedCount
    self.blockedCount = blockedCount
    self.failedCount = failedCount
    self.alreadyGoneCount = alreadyGoneCount
    self.totalReclaimedBytes = totalReclaimedBytes
  }
}

/// 描述单条云盘文件移入废纸篓（本地与云端同步删除）的执行回执。
public struct CloudTrashItemOutcome: Identifiable, Sendable, Equatable, Hashable {
  public let path: String
  public let succeeded: Bool
  public let alreadyGone: Bool
  public let bytesReclaimed: UInt64
  public let trashedURL: URL?
  public let error: String?

  public var id: String { path }

  /// 初始化单条云盘文件移入废纸篓执行回执。
  public init(
    path: String,
    succeeded: Bool,
    alreadyGone: Bool = false,
    bytesReclaimed: UInt64 = 0,
    trashedURL: URL? = nil,
    error: String? = nil
  ) {
    self.path = path
    self.succeeded = succeeded
    self.alreadyGone = alreadyGone
    self.bytesReclaimed = bytesReclaimed
    self.trashedURL = trashedURL
    self.error = error
  }
}

/// 描述批量云盘文件移入废纸篓（彻底删除本地与云端）的汇总执行报告。
public struct CloudTrashReport: Sendable, Equatable, Hashable {
  public let outcomes: [CloudTrashItemOutcome]
  public let trashedCount: UInt32
  public let failedCount: UInt32
  public let alreadyGoneCount: UInt32
  public let totalReclaimedBytes: UInt64

  /// 初始化批量云盘文件移入废纸篓汇总报告。
  public init(
    outcomes: [CloudTrashItemOutcome] = [],
    trashedCount: UInt32 = 0,
    failedCount: UInt32 = 0,
    alreadyGoneCount: UInt32 = 0,
    totalReclaimedBytes: UInt64 = 0
  ) {
    self.outcomes = outcomes
    self.trashedCount = trashedCount
    self.failedCount = failedCount
    self.alreadyGoneCount = alreadyGoneCount
    self.totalReclaimedBytes = totalReclaimedBytes
  }
}
