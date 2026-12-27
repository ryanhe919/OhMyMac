// 协调应用内版本检测、定时自动检查、安装包下载、就绪提醒及偏好持久化。

import AppKit
import Foundation
import Observation

/// 标识来自系统通知或跨窗口唤起的应用更新面板待执行动作。
public enum PendingUpdateSheetAction: Equatable, Sendable {
  case openSheet
  case installAndRestart
}

/// 管理应用自身更新状态、定时检查调度、下载校验与自动替换重启的可观察协调器。
@MainActor
@Observable
public final class AppUpdateManager {
  /// 定义更新偏好与待对账自更新安装记录使用的持久化键名集合。
  enum DefaultsKey {
    static let preferences = "dev.ohmymac.updater.preferences.v1"  // 更新偏好设置持久化键名
    static let pendingInstall = "dev.ohmymac.updater.pendingInstall.v1"  // 跨重启待核验自更新记录键名
  }

  public static let willTerminateForUpdateNotification = Notification.Name(  // 退出更新前通知
    "dev.ohmymac.updater.willTerminateForUpdate"
  )

  private nonisolated static let fallbackSampleURL = URL(fileURLWithPath: "/")  // 静态示例链接无效时的兜底地址
  private static let minimumSchedulerIntervalSeconds: TimeInterval = 60  // 后台调度最小休眠间隔秒数

  public let repository: String
  public let currentVersion: SemanticVersion
  public let buildNumber: String

  public internal(set) var status: AppUpdateStatus = .idle
  public internal(set) var availableRelease: UpdateReleaseInfo?
  public internal(set) var isUpdateBannerVisible = false
  public internal(set) var recentlyInstalledVersion: String?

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

  public internal(set) var skippedVersion: String?
  public internal(set) var lastCheckedAt: Date?

  let client: GitHubReleaseClient
  let installer: any AppUpdateInstalling
  let notificationPoster: any AppUpdateNotificationPosting
  let userDefaults: UserDefaults
  let downloadsDirectory: URL
  let targetAppURL: URL
  let bundleIdentifier: String
  let now: @Sendable () -> Date
  let currentPIDProvider: @Sendable () -> pid_t
  let terminateApplication: (@MainActor @Sendable () -> Void)?
  let requestUserAttention: @MainActor @Sendable () -> Void
  let relaunchAfterInstall: Bool
  let terminationYieldDuration: Duration
  private let launchCheckDelay: Duration

  var schedulerTask: Task<Void, Never>?
  var downloadTask: Task<Void, Never>?
  var activeStagingDirectoryURL: URL?
  private var isSchedulerRunning = false
  private var pendingSheetAction: PendingUpdateSheetAction?

  /// 使用指定仓库配置、版本信息、安装器与通知依赖项创建应用更新管理器。
  public init(
    repository: String = "ryanhe919/OhMyMac",
    currentVersion: SemanticVersion = SemanticVersion(major: 0, minor: 1, patch: 0),
    buildNumber: String = "1",
    client: GitHubReleaseClient? = nil,
    installer: (any AppUpdateInstalling)? = nil,
    notificationPoster: (any AppUpdateNotificationPosting)? = nil,
    userDefaults: UserDefaults = .standard,
    downloadsDirectory: URL? = nil,
    targetAppURL: URL = Bundle.main.bundleURL,
    bundleIdentifier: String = Bundle.main.bundleIdentifier ?? "dev.ohmymac.app",
    now: @escaping @Sendable () -> Date = { Date() },
    currentPIDProvider: @escaping @Sendable () -> pid_t = {
      ProcessInfo.processInfo.processIdentifier
    },
    terminateApplication: (@MainActor @Sendable () -> Void)? = nil,
    requestUserAttention: @escaping @MainActor @Sendable () -> Void = {
      if !NSApp.isActive {
        _ = NSApp.requestUserAttention(.informationalRequest)
      }
    },
    relaunchAfterInstall: Bool = true,
    terminationYieldDuration: Duration = .milliseconds(120),
    launchCheckDelay: Duration = .seconds(3),
    initialStatus: AppUpdateStatus = .idle,
    initialAvailableRelease: UpdateReleaseInfo? = nil,
    initialBannerVisible: Bool = false
  ) {
    let underTests = ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    self.repository = repository
    self.currentVersion = currentVersion
    self.buildNumber = buildNumber
    self.client = client ?? GitHubReleaseClient(repository: repository)
    self.installer = installer ?? MacOSAppUpdateInstaller()
    self.notificationPoster =
      notificationPoster
      ?? (underTests
        ? InMemoryAppUpdateNotificationPoster()
        : SystemAppUpdateNotificationPoster(isRunningUnderTests: false))
    self.userDefaults = userDefaults
    self.downloadsDirectory = downloadsDirectory ?? Self.defaultDownloadsDirectory()
    self.targetAppURL = targetAppURL
    self.bundleIdentifier = bundleIdentifier
    self.now = now
    self.currentPIDProvider = currentPIDProvider
    self.terminateApplication = terminateApplication
    self.requestUserAttention = requestUserAttention
    self.relaunchAfterInstall = relaunchAfterInstall
    self.terminationYieldDuration = terminationYieldDuration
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
      installer: PreviewAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      targetAppURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      terminateApplication: {},
      requestUserAttention: {},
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
      title: "OhMyMac v0.2.0 — 自动替换更新与深度扫描优化",
      releaseNotes: """
        ### 新增功能
        - 支持应用内下载、SHA-256 校验、自动关闭替换当前应用并重启，无需手动拖拽
        - 支持通过 GitHub Tag 自动编译打包 Apple Silicon `.dmg` 安装包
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

  /// 提供用于界面预览与测试的示例待安装更新载荷。
  public nonisolated static var samplePreparedUpdate: PreparedAppUpdate {
    let base = URL(fileURLWithPath: "/Users/demo/Library/Caches/dev.ohmymac.app/Updates")
    let stagingDir = base.appendingPathComponent("staging-preview", isDirectory: true)
    return PreparedAppUpdate(
      localDMGURL: base.appendingPathComponent("OhMyMac-0.2.0-arm64.dmg"),
      stagedAppURL: stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true),
      stagingDirectoryURL: stagingDir,
      targetAppURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      sha256Verified: true,
      canAutoInstall: true,
      autoInstallUnavailableReason: nil
    )
  }

  /// 指示当前是否正在执行更新检查。
  public var isChecking: Bool {
    if case .checking = status { return true }
    return false
  }

  /// 指示当前是否正处于下载、校验或解包准备阶段。
  public var isDownloadingOrVerifying: Bool {
    switch status {
    case .downloading, .verifying, .preparingInstall: true
    default: false
    }
  }

  /// 指示当前是否正在执行最终关闭替换与重启交接。
  public var isInstalling: Bool {
    if case .installing = status { return true }
    return false
  }

  /// 指示更新管理器当前是否处于任意活跃阻塞状态。
  public var isBusy: Bool {
    isChecking || isDownloadingOrVerifying || isInstalling
  }

  /// 指示新版本安装包是否已下载并校验完成等待用户确认重启。
  public var isReadyToInstall: Bool {
    if case .readyToInstall = status { return true }
    return false
  }

  /// 返回当前处于待安装状态的预检更新载荷。
  public var preparedUpdate: PreparedAppUpdate? {
    if case .readyToInstall(_, let prepared) = status {
      return prepared
    }
    return nil
  }

  /// 指示当前就绪更新是否满足自动关闭替换并重启条件。
  public var canAutoInstallReadyUpdate: Bool {
    preparedUpdate?.canAutoInstall == true
  }

  /// 返回已下载完成且待安装的本地磁盘映像路径。
  public var downloadedDMGURL: URL? {
    preparedUpdate?.localDMGURL
  }

  /// 启动按用户偏好周期执行的后台自动检查任务并在启动时对账上次重启更新结果。
  public func startAutomaticChecks() {
    isSchedulerRunning = true
    Task { @MainActor [weak self] in
      await self?.reconcilePendingInstallOnLaunch()
    }
    rescheduleAutomaticChecksIfRunning()
  }

  /// 停止当前运行中的后台自动更新检查调度。
  public func stopAutomaticChecks() {
    isSchedulerRunning = false
    schedulerTask?.cancel()
    schedulerTask = nil
  }

  /// 记录待主窗口恢复或激活后消费的更新面板弹出动作。
  public func enqueuePendingSheetAction(_ action: PendingUpdateSheetAction) {
    pendingSheetAction = action
  }

  /// 读取并清空此前挂起的更新面板弹出动作。
  public func consumePendingSheetAction() -> PendingUpdateSheetAction? {
    let action = pendingSheetAction
    pendingSheetAction = nil
    return action
  }

  /// 清除重启后展示的已更新版本提示状态。
  public func dismissRecentlyInstalledNotice() {
    recentlyInstalledVersion = nil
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
    guard !isBusy else { return }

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

  /// 取消正在进行的安装包下载与准备任务。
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

  /// 在默认浏览器中安全打开发布说明页面（仅允许 github.com 的 HTTPS 链接）。
  public func openReleasePage() {
    guard
      let safeURL = Self.validatedReleasePageURL(
        candidate: availableRelease?.htmlURL,
        repository: repository
      )
    else { return }
    NSWorkspace.shared.open(safeURL)
  }

  /// 校验发布页链接为无凭据的 `https://github.com` 地址，否则回退至仓库 Releases 页。
  nonisolated static func validatedReleasePageURL(candidate: URL?, repository: String) -> URL? {
    let fallbackURL = URL(string: "https://github.com/\(repository)/releases")
    if let candidate,
      candidate.scheme?.lowercased() == "https",
      candidate.host?.lowercased() == "github.com",
      candidate.user == nil,
      candidate.password == nil
    {
      return candidate
    }
    return fallbackURL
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
