import Foundation

/// Frequency for scheduled automatic background update checks.
public enum UpdateCheckInterval: String, CaseIterable, Identifiable, Codable, Sendable {
  case onLaunchOnly = "on_launch_only"
  case everySixHours = "every_six_hours"
  case daily = "daily"
  case weekly = "weekly"

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .onLaunchOnly: "仅启动时检查"
    case .everySixHours: "每 6 小时"
    case .daily: "每天一次"
    case .weekly: "每周一次"
    }
  }

  /// Elapsed interval between automatic background checks, or `nil` for launch-only mode.
  public var timeInterval: TimeInterval? {
    switch self {
    case .onLaunchOnly: nil
    case .everySixHours: 6 * 60 * 60
    case .daily: 24 * 60 * 60
    case .weekly: 7 * 24 * 60 * 60
    }
  }
}

/// Persisted user preferences governing update checking behavior.
public struct UpdatePreferences: Equatable, Codable, Sendable {
  public var automaticallyChecksForUpdates: Bool
  public var checkInterval: UpdateCheckInterval
  public var includePrereleases: Bool
  public var skippedVersion: String?
  public var lastCheckedAt: Date?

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

/// Binary or checksum asset attached to a GitHub Release.
public struct UpdateReleaseAsset: Equatable, Hashable, Codable, Sendable {
  public let id: Int
  public let name: String
  public let downloadURL: URL
  public let apiURL: URL
  public let sizeBytes: Int64
  public let contentType: String

  public init(
    id: Int,
    name: String,
    downloadURL: URL,
    apiURL: URL,
    sizeBytes: Int64,
    contentType: String
  ) {
    self.id = id
    self.name = name
    self.downloadURL = downloadURL
    self.apiURL = apiURL
    self.sizeBytes = sizeBytes
    self.contentType = contentType
  }

  public var isDMG: Bool {
    name.lowercased().hasSuffix(".dmg")
  }

  public var isSHA256Checksum: Bool {
    let lower = name.lowercased()
    return lower.hasSuffix(".sha256") || lower.hasSuffix(".sha256sum")
      || lower.contains("sha256sums")
  }
}

/// Normalized release metadata returned from GitHub Releases.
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

/// Lifecycle state machine for checking, downloading, verifying, and opening an update.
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
  case readyToInstall(release: UpdateReleaseInfo, localDMGURL: URL, sha256Verified: Bool)
  case failed(message: String)
}

/// Typed errors surfaced by the GitHub Release updater.
public enum AppUpdateError: LocalizedError, Equatable, Sendable {
  case invalidRepository(String)
  case unauthorizedPrivateRepository
  case rateLimited(resetAt: Date?)
  case noPublishedReleases
  case networkFailure(String)
  case invalidResponse(Int)
  case missingInstallerAsset
  case checksumMismatch(expected: String, actual: String)
  case fileOperationFailed(String)

  public var errorDescription: String? {
    switch self {
    case .invalidRepository(let repo):
      return "无效的 GitHub 仓库配置：\(repo)"
    case .unauthorizedPrivateRepository:
      return "无法访问发布源（私有仓库请在“设置 → 软件更新”中配置只读 GitHub Token）。"
    case .rateLimited(let resetAt):
      if let resetAt {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return "GitHub API 请求已达限额，请于 \(formatter.string(from: resetAt)) 后重试或在设置中配置 Token。"
      }
      return "GitHub API 请求已达限额，请稍后重试或在设置中配置 Token。"
    case .noPublishedReleases:
      return "当前仓库尚未发布任何 Release 版本。"
    case .networkFailure(let detail):
      return "网络连接失败：\(detail)"
    case .invalidResponse(let statusCode):
      return "更新服务返回异常状态码：HTTP \(statusCode)"
    case .missingInstallerAsset:
      return "该版本未附带可下载的 .dmg 安装包，请前往 GitHub Release 页面手动查看。"
    case .checksumMismatch(let expected, let actual):
      return "安装包 SHA-256 校验失败（预期 \(expected.prefix(12))…，实际 \(actual.prefix(12))…），已自动丢弃。"
    case .fileOperationFailed(let detail):
      return "保存安装包失败：\(detail)"
    }
  }
}
