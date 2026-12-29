// 定义应用存储分析、关联产物、全局空间报告、废纸篓结果、后台启动项与隐私权限模型
import Foundation

/// 关联文件或孤立残留的匹配置信度等级
public enum ConfidenceLevel: String, Sendable, Hashable, CaseIterable {
  case exact
  case heuristic

  public var displayName: String {
    switch self {
    case .exact: L10n.tr("confidence.exact")
    case .heuristic: L10n.tr("confidence.heuristic")
    }
  }
}

/// 应用关联文件、缓存、容器与后台组件的功能分类
public enum ArtifactCategory: String, Sendable, Hashable, CaseIterable {
  case appBinary
  case cache
  case logs
  case userData
  case preferences
  case container
  case groupContainer
  case launchAgent
  case privilegedHelper
  case shipItUpdater
  case homebrewCache

  public var isSafeCache: Bool {
    switch self {
    case .cache, .logs, .shipItUpdater, .homebrewCache: true
    default: false
    }
  }

  public var groupTitle: String {
    switch self {
    case .cache, .logs, .shipItUpdater, .homebrewCache: L10n.tr("artifact.group.cache")
    case .userData, .preferences, .container, .groupContainer: L10n.tr("artifact.group.userData")
    case .launchAgent, .privilegedHelper: L10n.tr("artifact.group.background")
    case .appBinary: L10n.tr("artifact.group.binary")
    }
  }

  public var displayName: String {
    switch self {
    case .appBinary: L10n.tr("artifact.appBinary")
    case .cache: L10n.tr("artifact.cache")
    case .logs: L10n.tr("artifact.logs")
    case .userData: L10n.tr("artifact.userData")
    case .preferences: L10n.tr("artifact.preferences")
    case .container: L10n.tr("artifact.container")
    case .groupContainer: L10n.tr("artifact.groupContainer")
    case .launchAgent: L10n.tr("artifact.launchAgent")
    case .privilegedHelper: L10n.tr("artifact.privilegedHelper")
    case .shipItUpdater: L10n.tr("artifact.shipItUpdater")
    case .homebrewCache: L10n.tr("artifact.homebrewCache")
    }
  }

  public var systemImage: String {
    switch self {
    case .appBinary: "app.badge"
    case .cache, .shipItUpdater, .homebrewCache: "folder.badge.minus"
    case .logs: "doc.text"
    case .userData, .container, .groupContainer: "folder"
    case .preferences: "slider.horizontal.3"
    case .launchAgent: "bolt.circle"
    case .privilegedHelper: "lock.shield"
    }
  }
}

/// 单个应用关联文件或全局缓存目录条目模型
public struct AssociatedArtifact: Identifiable, Hashable, Sendable {
  public let id: String
  public let path: String
  public let displayName: String
  public let sizeBytes: UInt64?
  public let confidence: ConfidenceLevel
  public let category: ArtifactCategory
  public let reason: String
  public let isProtected: Bool
  public let requiresAdmin: Bool
  public let safeToClean: Bool

  /// 创建关联文件条目实例
  public init(
    id: String,
    path: String,
    displayName: String,
    sizeBytes: UInt64?,
    confidence: ConfidenceLevel,
    category: ArtifactCategory,
    reason: String,
    isProtected: Bool = false,
    requiresAdmin: Bool = false,
    safeToClean: Bool = false
  ) {
    self.id = id
    self.path = path
    self.displayName = displayName
    self.sizeBytes = sizeBytes
    self.confidence = confidence
    self.category = category
    self.reason = reason
    self.isProtected = isProtected
    self.requiresAdmin = requiresAdmin
    self.safeToClean = safeToClean
  }

  public var isSelectableForRemoval: Bool {
    !isProtected && !requiresAdmin
  }

  /// 指示该关联产物是否可作为应用卸载残留被勾选并安全移除（排除受保护项、需提权项及应用本体）。
  public var isSelectableForLeftoverRemoval: Bool {
    isSelectableForRemoval && category != .appBinary
  }

  public var shortDisplayPath: String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if path.hasPrefix(home) {
      return "~" + path.dropFirst(home.count)
    }
    return path
  }
}

/// 单个应用程序的分类磁盘空间占比明细模型
public struct AppStorageBreakdown: Equatable, Sendable {
  public let appID: String
  public let binaryBytes: UInt64
  public let cacheBytes: UInt64
  public let userDataBytes: UInt64
  public let otherBytes: UInt64
  public let artifacts: [AssociatedArtifact]
  public let restrictedDirCount: UInt32

  /// 创建单应用存储空间明细实例
  public init(
    appID: String,
    binaryBytes: UInt64,
    cacheBytes: UInt64,
    userDataBytes: UInt64,
    otherBytes: UInt64,
    artifacts: [AssociatedArtifact],
    restrictedDirCount: UInt32 = 0
  ) {
    self.appID = appID
    self.binaryBytes = binaryBytes
    self.cacheBytes = cacheBytes
    self.userDataBytes = userDataBytes
    self.otherBytes = otherBytes
    self.artifacts = artifacts
    self.restrictedDirCount = restrictedDirCount
  }

  public var totalBytes: UInt64 {
    binaryBytes &+ cacheBytes &+ userDataBytes &+ otherBytes
  }
}

/// 单个应用可安全清理缓存的汇总条目模型
public struct AppCacheSummary: Identifiable, Hashable, Sendable {
  public var id: String { appID }
  public let appID: String
  public let appName: String
  public let source: InstallSource
  public let installPath: String
  public let isProtected: Bool
  public let cacheBytes: UInt64
  public let artifactCount: UInt32
  public let categoriesSummary: String
  public let artifacts: [AssociatedArtifact]

  /// 创建单应用缓存汇总条目实例
  public init(
    appID: String,
    appName: String,
    source: InstallSource,
    installPath: String,
    isProtected: Bool,
    cacheBytes: UInt64,
    artifactCount: UInt32,
    categoriesSummary: String,
    artifacts: [AssociatedArtifact]
  ) {
    self.appID = appID
    self.appName = appName
    self.source = source
    self.installPath = installPath
    self.isProtected = isProtected
    self.cacheBytes = cacheBytes
    self.artifactCount = artifactCount
    self.categoriesSummary = categoriesSummary
    self.artifacts = artifacts
  }
}

/// 已卸载应用遗留的孤立文件分组模型
public struct OrphanLeftoverGroup: Identifiable, Hashable, Sendable {
  public let id: String
  public let inferredName: String
  public let bundleID: String?
  public let confidence: ConfidenceLevel
  public let totalBytes: UInt64
  public let artifacts: [AssociatedArtifact]

  /// 创建孤立残留文件分组实例
  public init(
    id: String,
    inferredName: String,
    bundleID: String?,
    confidence: ConfidenceLevel,
    totalBytes: UInt64,
    artifacts: [AssociatedArtifact]
  ) {
    self.id = id
    self.inferredName = inferredName
    self.bundleID = bundleID
    self.confidence = confidence
    self.totalBytes = totalBytes
    self.artifacts = artifacts
  }
}

/// 全局磁盘空间回收扫描结果报告模型
public struct GlobalSpaceReport: Equatable, Sendable {
  public let totalCacheBytes: UInt64
  public let totalOrphanBytes: UInt64
  public let totalQuickCleanBytes: UInt64
  public let appCacheSummaries: [AppCacheSummary]
  public let orphanGroups: [OrphanLeftoverGroup]
  public let quickCleanItems: [AssociatedArtifact]
  public let restrictedDirCount: UInt32

  /// 创建全局空间回收扫描报告实例
  public init(
    totalCacheBytes: UInt64,
    totalOrphanBytes: UInt64,
    totalQuickCleanBytes: UInt64,
    appCacheSummaries: [AppCacheSummary],
    orphanGroups: [OrphanLeftoverGroup],
    quickCleanItems: [AssociatedArtifact],
    restrictedDirCount: UInt32 = 0
  ) {
    self.totalCacheBytes = totalCacheBytes
    self.totalOrphanBytes = totalOrphanBytes
    self.totalQuickCleanBytes = totalQuickCleanBytes
    self.appCacheSummaries = appCacheSummaries
    self.orphanGroups = orphanGroups
    self.quickCleanItems = quickCleanItems
    self.restrictedDirCount = restrictedDirCount
  }

  public var totalReclaimableBytes: UInt64 {
    totalCacheBytes &+ totalQuickCleanBytes &+ totalOrphanBytes
  }
}

/// 单项移入废纸篓操作失败记录
public struct TrashFailure: Identifiable, Equatable, Sendable {
  public let id = UUID()
  public let path: String
  public let reason: String

  /// 创建单条废纸篓迁移失败记录
  public init(path: String, reason: String) {
    self.path = path
    self.reason = reason
  }
}

/// 批量移入废纸篓操作的汇总执行报告
public struct TrashExecutionReport: Equatable, Sendable {
  public let movedCount: Int
  public let freedBytes: UInt64
  public let movedPaths: [String]
  public let failures: [TrashFailure]
  public let alreadyGoneCount: Int
  public let alreadyGonePaths: [String]

  /// 创建批量废纸篓迁移执行报告
  public init(
    movedCount: Int,
    freedBytes: UInt64,
    movedPaths: [String],
    failures: [TrashFailure],
    alreadyGoneCount: Int = 0,
    alreadyGonePaths: [String] = []
  ) {
    self.movedCount = movedCount
    self.freedBytes = freedBytes
    self.movedPaths = movedPaths
    self.failures = failures
    self.alreadyGoneCount = alreadyGoneCount
    self.alreadyGonePaths = alreadyGonePaths
  }
}

/// macOS 后台启动项所属作用域分类
public enum LaunchItemScope: String, Sendable, Hashable, CaseIterable {
  case userAgent
  case globalAgent
  case globalDaemon
  case loginItem

  public var displayName: String {
    switch self {
    case .userAgent: L10n.tr("launchScope.userAgent")
    case .globalAgent: L10n.tr("launchScope.globalAgent")
    case .globalDaemon: L10n.tr("launchScope.globalDaemon")
    case .loginItem: L10n.tr("launchScope.loginItem")
    }
  }

  public var requiresAdmin: Bool {
    self == .globalAgent || self == .globalDaemon
  }
}

/// 应用关联的 macOS 后台启动项记录模型
public struct LaunchItemRecord: Identifiable, Hashable, Sendable {
  public let id: String
  public let label: String
  public let plistPath: String
  public let scope: LaunchItemScope
  public let program: String?
  public let runAtLoad: Bool
  public let keepAlive: Bool
  public let isDisabled: Bool
  public let isLoaded: Bool
  public let requiresAdmin: Bool

  /// 创建后台启动项记录实例
  public init(
    id: String,
    label: String,
    plistPath: String,
    scope: LaunchItemScope,
    program: String? = nil,
    runAtLoad: Bool = false,
    keepAlive: Bool = false,
    isDisabled: Bool = false,
    isLoaded: Bool = false,
    requiresAdmin: Bool = false
  ) {
    self.id = id
    self.label = label
    self.plistPath = plistPath
    self.scope = scope
    self.program = program
    self.runAtLoad = runAtLoad
    self.keepAlive = keepAlive
    self.isDisabled = isDisabled
    self.isLoaded = isLoaded
    self.requiresAdmin = requiresAdmin
  }

  public var shortPlistPath: String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if plistPath.hasPrefix(home) {
      return "~" + plistPath.dropFirst(home.count)
    }
    return plistPath
  }
}

/// 启停后台启动项的请求参数
public struct LaunchItemToggleRequest: Sendable, Hashable {
  public let operationID: String
  public let label: String
  public let plistPath: String
  public let scope: LaunchItemScope
  public let enabled: Bool

  /// 创建启停启动项的请求参数
  public init(
    operationID: String,
    label: String,
    plistPath: String,
    scope: LaunchItemScope,
    enabled: Bool
  ) {
    self.operationID = operationID
    self.label = label
    self.plistPath = plistPath
    self.scope = scope
    self.enabled = enabled
  }
}

/// macOS 隐私数据库权限记录作用域
public enum TccPermissionScope: String, Sendable, Hashable, CaseIterable {
  case user
  case system

  public var displayName: String {
    self == .user ? L10n.tr("tcc.scope.user") : L10n.tr("tcc.scope.system")
  }
}

/// 单个应用的 macOS 隐私权限授权条目
public struct TccPermissionRecord: Identifiable, Hashable, Sendable {
  public var id: String { "\(scope.rawValue):\(service)" }
  public let service: String
  public let tccutilServiceName: String?
  public let displayName: String
  public let symbolName: String
  public let allowed: Bool
  public let scope: TccPermissionScope
  public let settingsURL: URL?

  /// 创建隐私权限授权条目实例
  public init(
    service: String,
    tccutilServiceName: String?,
    displayName: String,
    symbolName: String,
    allowed: Bool,
    scope: TccPermissionScope,
    settingsURL: URL?
  ) {
    self.service = service
    self.tccutilServiceName = tccutilServiceName
    self.displayName = displayName
    self.symbolName = symbolName
    self.allowed = allowed
    self.scope = scope
    self.settingsURL = settingsURL
  }
}

/// 单个应用隐私权限检查的汇总结果
public struct TccInspectionResult: Equatable, Sendable {
  public let permissions: [TccPermissionRecord]
  public let systemDBRestricted: Bool
  public let userDBRestricted: Bool

  /// 创建隐私权限检查汇总结果实例
  public init(
    permissions: [TccPermissionRecord],
    systemDBRestricted: Bool,
    userDBRestricted: Bool
  ) {
    self.permissions = permissions
    self.systemDBRestricted = systemDBRestricted
    self.userDBRestricted = userDBRestricted
  }

  public var isPartiallyRestricted: Bool {
    systemDBRestricted || userDBRestricted
  }
}
