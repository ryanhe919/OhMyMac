// 协调应用内版本检测、定时自动检查、安装包下载及偏好持久化。

import AppKit
import Foundation
import Observation

/// 管理应用自身更新状态、定时检查调度与安装包下载的可观察协调器。
@MainActor
@Observable
public final class AppUpdateManager {
  /// 定义更新偏好设置使用的存储键名集合。
  private enum DefaultsKey {
    static let preferences = "dev.ohmymac.updater.preferences.v1"  // 更新偏好设置持久化键名
  }

  private nonisolated static let fallbackSampleURL = URL(fileURLWithPath: "/")  // 静态示例链接无效时的兜底地址
  private static let minimumSchedulerIntervalSeconds: TimeInterval = 60  // 后台调度最小休眠间隔秒数

  public let repository: String
  public let currentVersion: SemanticVersion
  public let buildNumber: String

  public private(set) var status: AppUpdateStatus = .idle
  public private(set) var availableRelease: UpdateReleaseInfo?
  public private(set) var isUpdateBannerVisible = false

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
  private let userDefaults: UserDefaults
  private let downloadsDirectory: URL
  private let now: @Sendable () -> Date
  private let launchCheckDelay: Duration

  private var schedulerTask: Task<Void, Never>?
  private var downloadTask: Task<Void, Never>?
  private var isSchedulerRunning = false

  /// 使用指定仓库配置、版本信息及依赖项创建应用更新管理器。
  public init(
    repository: String = "ryanhe919/OhMyMac",
    currentVersion: SemanticVersion = SemanticVersion(major: 0, minor: 1, patch: 0),
    buildNumber: String = "1",
    client: GitHubReleaseClient? = nil,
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
    self.status = initialStatus
    self.availableRelease = initialAvailableRelease
    self.isUpdateBannerVisible = initialBannerVisible
  }

  /// 基于当前主应用包元数据创建生产环境更新管理器。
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

  /// 创建隔离的离线预览更新管理器实例。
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
      userDefaults: defaults,
      launchCheckDelay: .seconds(3600),
      initialStatus: status,
      initialAvailableRelease: availableRelease,
      initialBannerVisible: showBanner
    )
  }

  /// 提供用于界面预览与测试的示例可用更新信息。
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
      htmlURL: makeSampleURL("https://github.com/ryanhe919/OhMyMac/releases/tag/v0.2.0"),
      isPrerelease: false,
      dmgAsset: UpdateReleaseAsset(
        id: 1,
        name: "OhMyMac-0.2.0-arm64.dmg",
        downloadURL: makeSampleURL(
          "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg"
        ),
        sizeBytes: 18_400_000,
        contentType: "application/x-apple-diskimage"
      ),
      sha256Asset: UpdateReleaseAsset(
        id: 2,
        name: "OhMyMac-0.2.0-arm64.dmg.sha256",
        downloadURL: makeSampleURL(
          "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg.sha256"
        ),
        sizeBytes: 92,
        contentType: "text/plain"
      )
    )
  }

  /// 指示当前是否正在执行更新检查。
  public var isChecking: Bool {
    if case .checking = status { return true }
    return false
  }

  /// 指示当前是否正处于下载或校验阶段。
  public var isDownloadingOrVerifying: Bool {
    switch status {
    case .downloading, .verifying: true
    default: false
    }
  }

  /// 返回已下载完成且待安装的本地磁盘映像路径。
  public var downloadedDMGURL: URL? {
    if case .readyToInstall(_, let localDMGURL, _) = status {
      return localDMGURL
    }
    return nil
  }

  /// 启动按用户偏好周期执行的后台自动检查任务。
  public func startAutomaticChecks() {
    isSchedulerRunning = true
    rescheduleAutomaticChecksIfRunning()
  }

  /// 停止当前运行中的后台自动更新检查调度。
  public func stopAutomaticChecks() {
    isSchedulerRunning = false
    schedulerTask?.cancel()
    schedulerTask = nil
  }

  /// 判断在指定时间点是否应当触发一次自动检查更新。
  public func isScheduledCheckDue(at date: Date) -> Bool {
    guard automaticallyChecksForUpdates else { return false }
    guard let interval = checkInterval.timeInterval else {
      return true
    }
    guard let lastCheckedAt else { return true }
    return date.timeIntervalSince(lastCheckedAt) >= interval
  }

  /// 计算距离下一次周期检查剩余的秒数，未启用周期调度时返回空值。
  public func nextScheduledCheckDelay(from date: Date) -> TimeInterval? {
    guard automaticallyChecksForUpdates, let interval = checkInterval.timeInterval else {
      return nil
    }
    guard let lastCheckedAt else { return 0 }
    let elapsed = date.timeIntervalSince(lastCheckedAt)
    return max(interval - elapsed, 0)
  }

  /// 检查远端是否存在高于当前版本的新发布并更新状态。
  public func checkForUpdates(userInitiated: Bool = true) async {
    guard !isChecking, !isDownloadingOrVerifying else { return }

    let previousAvailable = availableRelease
    let previousBannerVisible = isUpdateBannerVisible
    status = .checking

    do {
      let latest = try await client.fetchLatestRelease(
        includePrereleases: includePrereleases
      )
      let checkedAt = now()
      lastCheckedAt = checkedAt
      persistPreferences()
      applyCheckResult(latest: latest, checkedAt: checkedAt, userInitiated: userInitiated)
    } catch {
      handleCheckError(
        error,
        userInitiated: userInitiated,
        previousAvailable: previousAvailable,
        previousBannerVisible: previousBannerVisible
      )
    }
  }

  /// 下载当前可用版本的安装包并完成完整性校验。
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

    let task = makeDownloadTask(release: release, expectedTotal: expectedTotal)
    downloadTask = task
    await task.value
    downloadTask = nil
  }

  /// 取消正在进行的安装包下载任务。
  public func cancelDownload() {
    downloadTask?.cancel()
    downloadTask = nil
  }

  /// 使用系统默认方式打开已下载的安装包映像。
  @discardableResult
  public func openDownloadedInstaller() -> Bool {
    guard let localURL = downloadedDMGURL else { return false }
    return NSWorkspace.shared.open(localURL)
  }

  /// 在访达中定位并选中已下载的安装包文件。
  public func revealDownloadedInstallerInFinder() {
    guard let localURL = downloadedDMGURL else { return }
    NSWorkspace.shared.activateFileViewerSelecting([localURL])
  }

  /// 在默认浏览器中打开发布说明页面。
  public func openReleasePage() {
    guard
      let url = availableRelease?.htmlURL
        ?? URL(string: "https://github.com/\(repository)/releases")
    else {
      return
    }
    NSWorkspace.shared.open(url)
  }

  /// 跳过当前发现的新版本以静默后续自动提示。
  public func skipAvailableVersion() {
    guard let release = availableRelease else { return }
    skippedVersion = release.version.description
    isUpdateBannerVisible = false
    persistPreferences()
  }

  /// 清除已记录的跳过版本配置。
  public func clearSkippedVersion() {
    skippedVersion = nil
    persistPreferences()
  }

  /// 在当前会话中隐藏顶部更新提示横幅。
  public func dismissUpdateBanner() {
    isUpdateBannerVisible = false
  }

  /// 根据检查返回的最新发布记录刷新更新状态与提示可见性。
  private func applyCheckResult(
    latest: UpdateReleaseInfo?,
    checkedAt: Date,
    userInitiated: Bool
  ) {
    guard let latest, latest.version > currentVersion else {
      availableRelease = nil
      isUpdateBannerVisible = false
      status = .upToDate(currentVersion: currentVersion, checkedAt: checkedAt)
      return
    }

    availableRelease = latest
    let isSkipped = skippedVersion == latest.version.description
    if !userInitiated && isSkipped {
      isUpdateBannerVisible = false
      status = .upToDate(currentVersion: currentVersion, checkedAt: checkedAt)
    } else {
      isUpdateBannerVisible = true
      status = .updateAvailable(latest)
    }
  }

  /// 按触发来源处理检查失败状态并保持后台静默体验。
  private func handleCheckError(
    _ error: Error,
    userInitiated: Bool,
    previousAvailable: UpdateReleaseInfo?,
    previousBannerVisible: Bool
  ) {
    if userInitiated {
      status = .failed(message: error.localizedDescription)
    } else {
      availableRelease = previousAvailable
      isUpdateBannerVisible = previousBannerVisible
      status = .idle
    }
  }

  /// 构建执行安装包下载与校验的后台异步任务。
  private func makeDownloadTask(
    release: UpdateReleaseInfo,
    expectedTotal: Int64
  ) -> Task<Void, Never> {
    let client = self.client
    let directory = self.downloadsDirectory

    return Task { [weak self] in
      let manager = self
      do {
        let (localURL, verified) = try await client.downloadInstaller(
          for: release,
          to: directory,
          onProgress: { [weak manager] received, total in
            Task { @MainActor in
              manager?.updateDownloadProgress(
                release: release,
                received: received,
                total: total,
                expectedTotal: expectedTotal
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
          manager?.status = .readyToInstall(
            release: release,
            localDMGURL: localURL,
            sha256Verified: verified
          )
        }
      } catch is CancellationError {
        await MainActor.run { [weak manager] in
          manager?.status = .updateAvailable(release)
        }
      } catch {
        await MainActor.run { [weak manager] in
          manager?.status = .failed(message: error.localizedDescription)
        }
      }
    }
  }

  /// 刷新下载阶段的字节统计与进度比例。
  private func updateDownloadProgress(
    release: UpdateReleaseInfo,
    received: Int64,
    total: Int64,
    expectedTotal: Int64
  ) {
    let denominator = total > 0 ? total : expectedTotal
    let fraction =
      denominator > 0
      ? min(max(Double(received) / Double(denominator), 0), 1)
      : 0
    status = .downloading(
      release: release,
      progress: fraction,
      receivedBytes: received,
      totalBytes: denominator
    )
  }

  /// 在调度处于运行态时按最新偏好重建定时自动检查循环。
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
        let clampedSeconds = max(nextDelay, Self.minimumSchedulerIntervalSeconds)
        try? await Task.sleep(for: .seconds(clampedSeconds))
        guard !Task.isCancelled else { break }
        if self.isScheduledCheckDue(at: self.now()) {
          await self.checkForUpdates(userInitiated: false)
        }
      }
    }
  }

  /// 将当前更新偏好快照写入本地用户配置存储。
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

  /// 从本地用户配置存储恢复历史更新偏好设置。
  private static func loadPreferences(from defaults: UserDefaults) -> UpdatePreferences {
    guard
      let data = defaults.data(forKey: DefaultsKey.preferences),
      let decoded = try? JSONDecoder().decode(UpdatePreferences.self, from: data)
    else {
      return UpdatePreferences()
    }
    return decoded
  }

  /// 解析应用更新安装包默认的本地缓存目录路径。
  private static func defaultDownloadsDirectory() -> URL {
    let caches =
      FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
      ?? FileManager.default.temporaryDirectory
    return caches.appendingPathComponent("dev.ohmymac.app/Updates", isDirectory: true)
  }

  /// 安全构造预览示例使用的非空链接地址。
  private nonisolated static func makeSampleURL(_ raw: String) -> URL {
    URL(string: raw) ?? fallbackSampleURL
  }
}

/// 供离线预览环境使用的空响应模拟传输实现。
private struct PreviewUpdateTransport: AppUpdateTransport {
  /// 返回空发布列表响应以避免预览触发真实网络请求。
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let response = try makeOKResponse(for: request, fallbackURL: "https://api.github.com")
    return (Data("[]".utf8), response)
  }

  /// 返回成功状态响应以模拟离线下载完成。
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    try makeOKResponse(for: request, fallbackURL: "https://github.com")
  }

  /// 为模拟请求构造成功状态的网络响应对象。
  private func makeOKResponse(
    for request: URLRequest,
    fallbackURL: String
  ) throws -> HTTPURLResponse {
    guard
      let targetURL = request.url ?? URL(string: fallbackURL),
      let response = HTTPURLResponse(
        url: targetURL,
        statusCode: 200,
        httpVersion: nil,
        headerFields: nil
      )
    else {
      throw AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse"))
    }
    return response
  }
}
