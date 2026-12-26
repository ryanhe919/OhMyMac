// 定义应用内更新功能所需的配置、版本信息、状态机与错误模型。

import Foundation

/// 后台自动检查更新的执行周期。
public enum UpdateCheckInterval: String, CaseIterable, Identifiable, Codable, Sendable {
  case onLaunchOnly = "on_launch_only"
  case everySixHours = "every_six_hours"
  case daily = "daily"
  case weekly = "weekly"

  /// 周期选项的唯一标识。
  public var id: String { rawValue }

  /// 面向界面的本地化周期名称。
  public var displayName: String {
    switch self {
    case .onLaunchOnly: L10n.tr("updater.interval.onLaunchOnly")
    case .everySixHours: L10n.tr("updater.interval.everySixHours")
    case .daily: L10n.tr("updater.interval.daily")
    case .weekly: L10n.tr("updater.interval.weekly")
    }
  }

  /// 后台定时检查的间隔秒数，仅启动时检查模式返回空值。
  public var timeInterval: TimeInterval? {
    switch self {
    case .onLaunchOnly: nil
    case .everySixHours: 6 * 60 * 60
    case .daily: 24 * 60 * 60
    case .weekly: 7 * 24 * 60 * 60
    }
  }
}

/// 持久化保存的用户更新偏好设置。
public struct UpdatePreferences: Equatable, Codable, Sendable {
  public var automaticallyChecksForUpdates: Bool
  public var checkInterval: UpdateCheckInterval
  public var includePrereleases: Bool
  public var skippedVersion: String?
  public var lastCheckedAt: Date?

  /// 创建包含默认或自定义配置的更新偏好设置。
  public init(
    automaticallyChecksForUpdates: Bool = true,
    checkInterval: UpdateCheckInterval = .daily,
    includePrereleases: Bool = false,
    skippedVersion: String? = nil,
    lastCheckedAt: Date? = nil
  ) {
    self.automaticallyChecksForUpdates = automaticallyChecksForUpdates
    self.checkInterval = checkInterval
    self.includePrereleases = includePrereleases
    self.skippedVersion = skippedVersion
    self.lastCheckedAt = lastCheckedAt
  }
}

/// 发布版本附带的安装包或校验文件资产信息。
public struct UpdateReleaseAsset: Equatable, Hashable, Codable, Sendable {
  public let id: Int
  public let name: String
  public let downloadURL: URL
  public let sizeBytes: Int64
  public let contentType: String

  /// 创建发布资产元数据模型。
  public init(
    id: Int,
    name: String,
    downloadURL: URL,
    sizeBytes: Int64,
    contentType: String
  ) {
    self.id = id
    self.name = name
    self.downloadURL = downloadURL
    self.sizeBytes = sizeBytes
    self.contentType = contentType
  }

  /// 判断当前资产是否为磁盘映像安装包。
  public var isDMG: Bool {
    name.lowercased().hasSuffix(".dmg")
  }

  /// 判断当前资产是否为摘要校验文件。
  public var isSHA256Checksum: Bool {
    let lower = name.lowercased()
    return lower.hasSuffix(".sha256") || lower.hasSuffix(".sha256sum")
      || lower.contains("sha256sums")
  }
}

/// 标准化后的应用发布版本详情。
public struct UpdateReleaseInfo: Equatable, Hashable, Sendable {
  public let tagName: String
  public let version: SemanticVersion
  public let title: String
  public let releaseNotes: String
  public let publishedAt: Date?
  public let htmlURL: URL
  public let isPrerelease: Bool
  public let dmgAsset: UpdateReleaseAsset?
  public let sha256Asset: UpdateReleaseAsset?

  /// 创建标准化发布版本信息模型。
  public init(
    tagName: String,
    version: SemanticVersion,
    title: String,
    releaseNotes: String,
    publishedAt: Date?,
    htmlURL: URL,
    isPrerelease: Bool,
    dmgAsset: UpdateReleaseAsset?,
    sha256Asset: UpdateReleaseAsset?
  ) {
    self.tagName = tagName
    self.version = version
    self.title = title
    self.releaseNotes = releaseNotes
    self.publishedAt = publishedAt
    self.htmlURL = htmlURL
    self.isPrerelease = isPrerelease
    self.dmgAsset = dmgAsset
    self.sha256Asset = sha256Asset
  }
}

/// 已完成下载、解包与完整性校验的待安装应用更新载荷信息。
public struct PreparedAppUpdate: Equatable, Sendable {
  public let localDMGURL: URL
  public let stagedAppURL: URL
  public let stagingDirectoryURL: URL
  public let targetAppURL: URL
  public let sha256Verified: Bool
  public let canAutoInstall: Bool
  public let autoInstallUnavailableReason: String?

  /// 创建已完成预检与暂存的待安装应用更新载荷模型。
  public init(
    localDMGURL: URL,
    stagedAppURL: URL,
    stagingDirectoryURL: URL,
    targetAppURL: URL,
    sha256Verified: Bool,
    canAutoInstall: Bool,
    autoInstallUnavailableReason: String? = nil
  ) {
    self.localDMGURL = localDMGURL
    self.stagedAppURL = stagedAppURL
    self.stagingDirectoryURL = stagingDirectoryURL
    self.targetAppURL = targetAppURL
    self.sha256Verified = sha256Verified
    self.canAutoInstall = canAutoInstall
    self.autoInstallUnavailableReason = autoInstallUnavailableReason
  }
}

/// 持久化记录跨重启待对账的自更新替换上下文信息。
public struct PendingAppUpdateInstall: Equatable, Codable, Sendable {
  public let targetVersion: String
  public let fromVersion: String
  public let targetAppPath: String
  public let stagingDirectoryPath: String
  public let localDMGPath: String
  public let errorLogPath: String
  public let initiatedAt: Date

  /// 创建待跨进程重启后核验的自更新安装记录。
  public init(
    targetVersion: String,
    fromVersion: String,
    targetAppPath: String,
    stagingDirectoryPath: String,
    localDMGPath: String,
    errorLogPath: String,
    initiatedAt: Date
  ) {
    self.targetVersion = targetVersion
    self.fromVersion = fromVersion
    self.targetAppPath = targetAppPath
    self.stagingDirectoryPath = stagingDirectoryPath
    self.localDMGPath = localDMGPath
    self.errorLogPath = errorLogPath
    self.initiatedAt = initiatedAt
  }
}

/// 应用内更新检查、下载、校验、解包准备与自动替换安装的生命周期状态。
public enum AppUpdateStatus: Equatable, Sendable {
  case idle
  case checking
  case upToDate(currentVersion: SemanticVersion, checkedAt: Date)
  case updateAvailable(UpdateReleaseInfo)
  case downloading(
    release: UpdateReleaseInfo,
    progress: Double,
    receivedBytes: Int64,
    totalBytes: Int64
  )
  case verifying(release: UpdateReleaseInfo)
  case preparingInstall(release: UpdateReleaseInfo)
  case readyToInstall(release: UpdateReleaseInfo, prepared: PreparedAppUpdate)
  case installing(release: UpdateReleaseInfo)
  case failed(message: String)
}

/// 应用内更新流程可能返回的结构化错误类型。
public enum AppUpdateError: LocalizedError, Equatable, Sendable {
  case invalidRepository(String)
  case rateLimited(resetAt: Date?)
  case noPublishedReleases
  case networkFailure(String)
  case invalidResponse(Int)
  case missingInstallerAsset
  case checksumMismatch(expected: String, actual: String)
  case fileOperationFailed(String)
  case installPreparationFailed(String)
  case installIntegrityFailed(String)
  case installUnsupportedLocation(String)
  case installLaunchFailed(String)

  /// 提供面向用户的本地化错误提示文本。
  public var errorDescription: String? {
    switch self {
    case .invalidRepository(let repo):
      return L10n.tr("updater.error.invalidRepository", repo)
    case .rateLimited(let resetAt):
      if let resetAt {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return L10n.tr("updater.error.rateLimitedAt", formatter.string(from: resetAt))
      }
      return L10n.tr("updater.error.rateLimited")
    case .noPublishedReleases:
      return L10n.tr("updater.error.noReleases")
    case .networkFailure(let detail):
      return L10n.tr("updater.error.network", detail)
    case .invalidResponse(let statusCode):
      return L10n.tr("updater.error.httpStatus", statusCode)
    case .missingInstallerAsset:
      return L10n.tr("updater.error.missingDmg")
    case .checksumMismatch:
      return L10n.tr("updater.error.checksumMismatch")
    case .fileOperationFailed(let detail):
      return L10n.tr("updater.error.saveFailed", detail)
    case .installPreparationFailed(let detail):
      return L10n.tr("updater.error.prepareFailed", detail)
    case .installIntegrityFailed(let detail):
      return L10n.tr("updater.error.integrityFailed", detail)
    case .installUnsupportedLocation(let detail):
      return L10n.tr("updater.error.unsupportedLocation", detail)
    case .installLaunchFailed(let detail):
      return L10n.tr("updater.error.installLaunchFailed", detail)
    }
  }
}
