import AppKit
import Foundation
import Observation

/// Observable coordinator managing version discovery, scheduled automatic checks,
/// in-app `.dmg` downloads with SHA-256 verification, and update preferences.
@MainActor
@Observable
public final class AppUpdateManager {
  private enum DefaultsKey {
    static let preferences = "dev.ohmymac.updater.preferences.v1"
  }

  public let repository: String
  public let currentVersion: SemanticVersion
  public let buildNumber: String

  public private(set) var status: AppUpdateStatus = .idle
  public private(set) var availableRelease: UpdateReleaseInfo?
  public private(set) var isUpdateBannerVisible = false
  public private(set) var hasSavedGitHubToken: Bool

  public var automaticallyChecksForUpdates: Bool {
    didSet {
      guard oldValue != automaticallyChecksForUpdates else { return }
      persistPreferences()
      rescheduleAutomaticChecksIfRunning()
    }
  }

  public var checkInterval: UpdateCheckInterval {
    didSet {
      guard oldValue != checkInterval else { return }
      persistPreferences()
      rescheduleAutomaticChecksIfRunning()
    }
  }

  public var includePrereleases: Bool {
    didSet {
      guard oldValue != includePrereleases else { return }
      persistPreferences()
    }
  }

  public private(set) var skippedVersion: String?
  public private(set) var lastCheckedAt: Date?

  private let client: GitHubReleaseClient
  private let tokenStore: any UpdateTokenStore
  private let userDefaults: UserDefaults
  private let downloadsDirectory: URL
  private let now: @Sendable () -> Date
  private let launchCheckDelay: Duration

  private var schedulerTask: Task<Void, Never>?
  private var downloadTask: Task<Void, Never>?
  private var isSchedulerRunning = false

  public init(
    repository: String = "ryanhe919/OhMyMac",
    currentVersion: SemanticVersion = SemanticVersion(major: 0, minor: 1, patch: 0),
    buildNumber: String = "1",
    client: GitHubReleaseClient? = nil,
    tokenStore: any UpdateTokenStore = KeychainUpdateTokenStore(),
    userDefaults: UserDefaults = .standard,
    downloadsDirectory: URL? = nil,
    now: @escaping @Sendable () -> Date = { Date() },
    launchCheckDelay: Duration = .seconds(3),
    initialStatus: AppUpdateStatus = .idle,
    initialAvailableRelease: UpdateReleaseInfo? = nil,
    initialBannerVisible: Bool = false
  ) {
    self.repository = repository
    self.currentVersion = currentVersion
    self.buildNumber = buildNumber
    self.client = client ?? GitHubReleaseClient(repository: repository)
    self.tokenStore = tokenStore
    self.userDefaults = userDefaults
    self.downloadsDirectory = downloadsDirectory ?? Self.defaultDownloadsDirectory()
    self.now = now
    self.launchCheckDelay = launchCheckDelay

    let loaded = Self.loadPreferences(from: userDefaults)
    self.automaticallyChecksForUpdates = loaded.automaticallyChecksForUpdates
    self.checkInterval = loaded.checkInterval
    self.includePrereleases = loaded.includePrereleases
    self.skippedVersion = loaded.skippedVersion
    self.lastCheckedAt = loaded.lastCheckedAt
    self.hasSavedGitHubToken = tokenStore.loadToken() != nil
    self.status = initialStatus
    self.availableRelease = initialAvailableRelease
    self.isUpdateBannerVisible = initialBannerVisible
  }

  /// Creates the production updater configured from `Bundle.main` metadata.
  public static func makeDefault() -> AppUpdateManager {
    let info = Bundle.main.infoDictionary
    let versionString = (info?["CFBundleShortVersionString"] as? String) ?? "0.1.0"
    let buildNumber = (info?["CFBundleVersion"] as? String) ?? "1"
    let repository = (info?["OhMyMacGitHubRepository"] as? String) ?? "ryanhe919/OhMyMac"
    let parsedVersion =
      SemanticVersion(versionString) ?? SemanticVersion(major: 0, minor: 1, patch: 0)

    return AppUpdateManager(
      repository: repository,
      currentVersion: parsedVersion,
      buildNumber: buildNumber
    )
  }

  /// Creates an isolated offline updater instance for SwiftUI Previews and automated visual tests.
  public static func makePreview(
    currentVersion: SemanticVersion = SemanticVersion(major: 0, minor: 1, patch: 0),
    status: AppUpdateStatus = .idle,
    availableRelease: UpdateReleaseInfo? = nil,
    showBanner: Bool = false
  ) -> AppUpdateManager {
    let suiteName = "dev.ohmymac.preview.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName) ?? .standard
    return AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: currentVersion,
      buildNumber: "42",
      client: GitHubReleaseClient(
        repository: "ryanhe919/OhMyMac",
        transport: PreviewUpdateTransport()
      ),
      tokenStore: InMemoryUpdateTokenStore(),
      userDefaults: defaults,
      launchCheckDelay: .seconds(3600),
      initialStatus: status,
      initialAvailableRelease: availableRelease,
      initialBannerVisible: showBanner
    )
  }

  /// Sample update release used in Previews and visual regression tests.
  public nonisolated static var sampleAvailableRelease: UpdateReleaseInfo {
    UpdateReleaseInfo(
      tagName: "v0.2.0",
      version: SemanticVersion(major: 0, minor: 2, patch: 0),
      title: "OhMyMac v0.2.0 — 应用内更新与深度扫描优化",
      releaseNotes: """
        ### 新增功能
        - 支持通过 GitHub Tag 自动编译打包 Apple Silicon `.dmg` 安装包
        - 新增应用内版本检测、定时检查更新、SHA-256 校验与一键打开安装包
        - 全面遵循 Google 开源代码风格与命名规范
        """,
      publishedAt: Date(timeIntervalSince1970: 1_798_000_000),
      htmlURL: URL(string: "https://github.com/ryanhe919/OhMyMac/releases/tag/v0.2.0")!,
      isPrerelease: false,
      dmgAsset: UpdateReleaseAsset(
        id: 1,
        name: "OhMyMac-0.2.0-arm64.dmg",
        downloadURL: URL(
          string:
            "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg"
        )!,
        apiURL: URL(
          string: "https://api.github.com/repos/ryanhe919/OhMyMac/releases/assets/1"
        )!,
        sizeBytes: 18_400_000,
        contentType: "application/x-apple-diskimage"
      ),
      sha256Asset: UpdateReleaseAsset(
        id: 2,
        name: "OhMyMac-0.2.0-arm64.dmg.sha256",
        downloadURL: URL(
          string:
            "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg.sha256"
        )!,
        apiURL: URL(
          string: "https://api.github.com/repos/ryanhe919/OhMyMac/releases/assets/2"
        )!,
        sizeBytes: 92,
        contentType: "text/plain"
      )
    )
  }

  public var isChecking: Bool {
    if case .checking = status { return true }
    return false
  }

  public var isDownloadingOrVerifying: Bool {
    switch status {
    case .downloading, .verifying: true
    default: false
    }
  }

  public var downloadedDMGURL: URL? {
    if case .readyToInstall(_, let localDMGURL, _) = status {
      return localDMGURL
    }
    return nil
  }

  /// Starts the scheduled background update check loop according to user preferences.
  public func startAutomaticChecks() {
    isSchedulerRunning = true
    rescheduleAutomaticChecksIfRunning()
  }

  /// Stops any active scheduled background update timer.
  public func stopAutomaticChecks() {
    isSchedulerRunning = false
    schedulerTask?.cancel()
    schedulerTask = nil
  }

  /// Returns `true` when an automatic background check should execute at `date`.
  public func isScheduledCheckDue(at date: Date) -> Bool {
    guard automaticallyChecksForUpdates else { return false }
    guard let interval = checkInterval.timeInterval else {
      return true
    }
    guard let lastCheckedAt else { return true }
    return date.timeIntervalSince(lastCheckedAt) >= interval
  }

  /// Seconds remaining until the next periodic check, or `nil` if periodic checks are disabled.
  public func nextScheduledCheckDelay(from date: Date) -> TimeInterval? {
    guard automaticallyChecksForUpdates, let interval = checkInterval.timeInterval else {
      return nil
    }
    guard let lastCheckedAt else { return 0 }
    let elapsed = date.timeIntervalSince(lastCheckedAt)
    return max(interval - elapsed, 0)
  }

  /// Checks GitHub Releases for a newer version than `currentVersion`.
  public func checkForUpdates(userInitiated: Bool = true) async {
    guard !isChecking, !isDownloadingOrVerifying else { return }

    let previousAvailable = availableRelease
    let previousBannerVisible = isUpdateBannerVisible
    status = .checking

    do {
      let token = tokenStore.loadToken()
      let latest = try await client.fetchLatestRelease(
        includePrereleases: includePrereleases,
        authToken: token
      )
      let checkedAt = now()
      lastCheckedAt = checkedAt
      persistPreferences()

      guard let latest else {
        availableRelease = nil
        isUpdateBannerVisible = false
        status = .upToDate(currentVersion: currentVersion, checkedAt: checkedAt)
        return
      }

      if latest.version > currentVersion {
        availableRelease = latest
        let isSkipped = skippedVersion == latest.version.description
        if userInitiated {
          isUpdateBannerVisible = true
          status = .updateAvailable(latest)
        } else if isSkipped {
          isUpdateBannerVisible = false
          status = .upToDate(currentVersion: currentVersion, checkedAt: checkedAt)
        } else {
          isUpdateBannerVisible = true
          status = .updateAvailable(latest)
        }
      } else {
        availableRelease = nil
        isUpdateBannerVisible = false
        status = .upToDate(currentVersion: currentVersion, checkedAt: checkedAt)
      }
    } catch {
      if userInitiated {
        status = .failed(message: error.localizedDescription)
      } else {
        // Keep background failures quiet so launch/idle experience stays distraction-free.
        availableRelease = previousAvailable
        isUpdateBannerVisible = previousBannerVisible
        status = .idle
      }
    }
  }

  /// Downloads the `.dmg` installer for `availableRelease` and verifies SHA-256 when provided.
  public func downloadAvailableUpdate() async {
    guard let release = availableRelease else { return }
    guard !isDownloadingOrVerifying else { return }

    let expectedTotal = release.dmgAsset?.sizeBytes ?? 0
    status = .downloading(
      release: release,
      progress: 0,
      receivedBytes: 0,
      totalBytes: expectedTotal
    )

    let client = self.client
    let directory = self.downloadsDirectory
    let token = self.tokenStore.loadToken()

    let task = Task { [weak self] in
      let manager = self
      do {
        let (localURL, verified) = try await client.downloadInstaller(
          for: release,
          to: directory,
          authToken: token,
          onProgress: { [weak manager] received, total in
            Task { @MainActor in
              guard let manager else { return }
              let denominator = total > 0 ? total : expectedTotal
              let fraction =
                denominator > 0
                ? min(max(Double(received) / Double(denominator), 0), 1)
                : 0
              manager.status = .downloading(
                release: release,
                progress: fraction,
                receivedBytes: received,
                totalBytes: denominator
              )
            }
          },
          onStageVerifying: { [weak manager] in
            Task { @MainActor in
              manager?.status = .verifying(release: release)
            }
          }
        )

        await MainActor.run { [weak manager] in
          guard let manager else { return }
          manager.status = .readyToInstall(
            release: release,
            localDMGURL: localURL,
            sha256Verified: verified
          )
        }
      } catch is CancellationError {
        await MainActor.run { [weak manager] in
          guard let manager else { return }
          manager.status = .updateAvailable(release)
        }
      } catch {
        await MainActor.run { [weak manager] in
          guard let manager else { return }
          manager.status = .failed(message: error.localizedDescription)
        }
      }
    }

    downloadTask = task
    await task.value
    downloadTask = nil
  }

  /// Cancels an active `.dmg` download and restores `.updateAvailable` state.
  public func cancelDownload() {
    downloadTask?.cancel()
    downloadTask = nil
  }

  /// Opens (mounts) the downloaded `.dmg` installer via macOS Finder/DiskImageMounter.
  @discardableResult
  public func openDownloadedInstaller() -> Bool {
    guard let localURL = downloadedDMGURL else { return false }
    return NSWorkspace.shared.open(localURL)
  }

  /// Reveals the downloaded `.dmg` installer in Finder.
  public func revealDownloadedInstallerInFinder() {
    guard let localURL = downloadedDMGURL else { return }
    NSWorkspace.shared.activateFileViewerSelecting([localURL])
  }

  /// Opens the GitHub Release webpage in the user's default browser.
  public func openReleasePage() {
    let url =
      availableRelease?.htmlURL
      ?? URL(string: "https://github.com/\(repository)/releases")!
    NSWorkspace.shared.open(url)
  }

  /// Skips automatic prompts for the currently available version.
  public func skipAvailableVersion() {
    guard let release = availableRelease else { return }
    skippedVersion = release.version.description
    isUpdateBannerVisible = false
    persistPreferences()
  }

  /// Clears any previously skipped version.
  public func clearSkippedVersion() {
    skippedVersion = nil
    persistPreferences()
  }

  /// Hides the in-app banner for this session without skipping the version permanently.
  public func dismissUpdateBanner() {
    isUpdateBannerVisible = false
  }

  /// Stores an optional GitHub Personal Access Token in Keychain for private repo releases.
  public func saveGitHubToken(_ token: String) throws {
    try tokenStore.saveToken(token)
    hasSavedGitHubToken = tokenStore.loadToken() != nil
  }

  /// Removes any saved GitHub token from Keychain.
  public func clearGitHubToken() throws {
    try tokenStore.deleteToken()
    hasSavedGitHubToken = false
  }

  private func rescheduleAutomaticChecksIfRunning() {
    schedulerTask?.cancel()
    schedulerTask = nil

    guard isSchedulerRunning, automaticallyChecksForUpdates else { return }

    let delay = launchCheckDelay
    schedulerTask = Task { @MainActor [weak self] in
      guard let self else { return }
      if delay > .zero {
        try? await Task.sleep(for: delay)
      }
      guard !Task.isCancelled else { return }

      if self.isScheduledCheckDue(at: self.now()) {
        await self.checkForUpdates(userInitiated: false)
      }

      while !Task.isCancelled {
        guard let nextDelay = self.nextScheduledCheckDelay(from: self.now()) else {
          break
        }
        let clampedSeconds = max(nextDelay, 60)
        try? await Task.sleep(for: .seconds(clampedSeconds))
        guard !Task.isCancelled else { break }
        if self.isScheduledCheckDue(at: self.now()) {
          await self.checkForUpdates(userInitiated: false)
        }
      }
    }
  }

  private func persistPreferences() {
    let snapshot = UpdatePreferences(
      automaticallyChecksForUpdates: automaticallyChecksForUpdates,
      checkInterval: checkInterval,
      includePrereleases: includePrereleases,
      skippedVersion: skippedVersion,
      lastCheckedAt: lastCheckedAt
    )
    if let data = try? JSONEncoder().encode(snapshot) {
      userDefaults.set(data, forKey: DefaultsKey.preferences)
    }
  }

  private static func loadPreferences(from defaults: UserDefaults) -> UpdatePreferences {
    guard
      let data = defaults.data(forKey: DefaultsKey.preferences),
      let decoded = try? JSONDecoder().decode(UpdatePreferences.self, from: data)
    else {
      return UpdatePreferences()
    }
    return decoded
  }

  private static func defaultDownloadsDirectory() -> URL {
    let caches =
      FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
      ?? FileManager.default.temporaryDirectory
    return caches.appendingPathComponent("dev.ohmymac.app/Updates", isDirectory: true)
  }
}

private struct PreviewUpdateTransport: AppUpdateTransport {
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let response = HTTPURLResponse(
      url: request.url ?? URL(string: "https://api.github.com")!,
      statusCode: 200,
      httpVersion: nil,
      headerFields: nil
    )!
    return (Data("[]".utf8), response)
  }

  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    HTTPURLResponse(
      url: request.url ?? URL(string: "https://github.com")!,
      statusCode: 200,
      httpVersion: nil,
      headerFields: nil
    )!
  }
}
