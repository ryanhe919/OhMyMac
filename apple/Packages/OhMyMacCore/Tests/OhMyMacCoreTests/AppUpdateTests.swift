// 验证语义化版本解析、发布客户端拉取校验及应用内更新管理器调度、提醒与重启对账行为。

import CryptoKit
import Foundation
import Testing

@testable import OhMyMacCore

/// 为应用内更新测试提供可控响应与请求记录的模拟网络传输层。
private final class MockUpdateTransport: AppUpdateTransport, @unchecked Sendable {
  private let lock = NSLock()
  private var recordedRequests: [URLRequest] = []
  private let dataHandler: @Sendable (URLRequest) throws -> (Data, HTTPURLResponse)
  private let downloadHandler:
    @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) throws ->
      HTTPURLResponse

  /// 使用自定义数据与下载处理器初始化模拟传输实例。
  init(
    dataHandler: @escaping @Sendable (URLRequest) throws -> (Data, HTTPURLResponse),
    downloadHandler:
      @escaping @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) throws ->
      HTTPURLResponse = { request, destinationURL, onProgress in
        let payload = Data("mock-dmg-payload".utf8)
        try FileManager.default.createDirectory(
          at: destinationURL.deletingLastPathComponent(),
          withIntermediateDirectories: true
        )
        try payload.write(to: destinationURL)
        onProgress(Int64(payload.count), Int64(payload.count))
        guard let url = request.url else {
          throw URLError(.badURL)
        }
        return try makeHTTPResponse(url: url)
      }
  ) {
    self.dataHandler = dataHandler
    self.downloadHandler = downloadHandler
  }

  /// 返回按时间顺序记录的全部历史网络请求。
  var requests: [URLRequest] {
    lock.withLock { recordedRequests }
  }

  /// 记录数据请求并交由模拟处理器返回预设响应。
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    lock.withLock { recordedRequests.append(request) }
    return try dataHandler(request)
  }

  /// 记录下载请求并交由模拟处理器写入测试载荷。
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    lock.withLock { recordedRequests.append(request) }
    return try downloadHandler(request, destinationURL, onProgress)
  }
}

/// 构造测试专用的网络状态响应对象并在地址非法时抛出错误。
private func makeHTTPResponse(
  url: URL,
  statusCode: Int = 200,
  headers: [String: String]? = nil
) throws -> HTTPURLResponse {
  guard
    let response = HTTPURLResponse(
      url: url,
      statusCode: statusCode,
      httpVersion: nil,
      headerFields: headers
    )
  else {
    throw URLError(.badServerResponse)
  }
  return response
}

/// 从网络请求中提取目标地址并在缺失时抛出错误。
private func requireRequestURL(_ request: URLRequest) throws -> URL {
  guard let url = request.url else {
    throw URLError(.badURL)
  }
  return url
}

/// 计算测试字节数据的十六进制摘要字符串。
private func sha256Hex(of data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

/// 覆盖语义化版本号与应用内更新管理器核心行为的单元测试套件。
@Suite("SemanticVersion & In-App Updater")
struct AppUpdateTests {
  /// 验证语义化版本标签解析、预发布排序、构建元数据等价性与非法格式拒绝。
  @Test("SemanticVersion parses tags and follows SemVer 2.0.0 ordering")
  func semanticVersionParsingAndOrdering() throws {
    let v010 = try #require(SemanticVersion("v0.1.0"))
    let v020Alpha1 = try #require(SemanticVersion("0.2.0-alpha.1"))
    let v020Beta2 = try #require(SemanticVersion("0.2.0-beta.2"))
    let v020Beta11 = try #require(SemanticVersion("0.2.0-beta.11"))
    let v020 = try #require(SemanticVersion("v0.2.0+build.42"))
    let v020Plain = try #require(SemanticVersion("0.2.0"))
    let v12 = try #require(SemanticVersion("1.2"))

    #expect(v010 < v020Alpha1)
    #expect(v020Alpha1 < v020Beta2)
    #expect(v020Beta2 < v020Beta11)
    #expect(v020Beta11 < v020)
    #expect(v020 == v020Plain)
    #expect(v12.major == 1 && v12.minor == 2 && v12.patch == 0)
    #expect(v020Alpha1.isPrerelease)
    #expect(!v020.isPrerelease)

    #expect(SemanticVersion("") == nil)
    #expect(SemanticVersion("not-a-version") == nil)
    #expect(SemanticVersion("1.2.3-") == nil)
    #expect(SemanticVersion("1.2.3+") == nil)
    #expect(SemanticVersion("1.2.3-alpha..1") == nil)
  }

  /// 验证公开仓库发布筛选、架构资产匹配及无鉴权请求头约束。
  @Test("GitHubReleaseClient fetches public releases without Authorization headers")
  func releaseClientFilteringAndAssetSelection() async throws {
    let releasesJSON = Self.makeMultiChannelReleasesJSON()
    let transport = MockUpdateTransport { request in
      let url = try requireRequestURL(request)
      return (Data(releasesJSON.utf8), try makeHTTPResponse(url: url))
    }
    let client = GitHubReleaseClient(
      repository: "ryanhe919/OhMyMac",
      preferredArchitecture: "arm64",
      transport: transport
    )

    let stable = try #require(try await client.fetchLatestRelease(includePrereleases: false))
    #expect(stable.version == SemanticVersion("0.2.0"))
    #expect(stable.dmgAsset?.name == "OhMyMac-0.2.0-arm64.dmg")
    #expect(stable.sha256Asset?.name == "OhMyMac-0.2.0-arm64.dmg.sha256")
    #expect(transport.requests.first?.value(forHTTPHeaderField: "Authorization") == nil)

    let beta = try #require(try await client.fetchLatestRelease(includePrereleases: true))
    #expect(beta.version == SemanticVersion("0.3.0-beta.1"))
    #expect(beta.isPrerelease)
  }

  /// 验证公开接口空发布状态与限流响应向更新错误的正确映射。
  @Test("GitHubReleaseClient maps 404 to noPublishedReleases and 403 rate limit to rateLimited")
  func releaseClientMapsPublicAPIErrors() async {
    let notFoundClient = GitHubReleaseClient(
      transport: MockUpdateTransport { request in
        let url = try requireRequestURL(request)
        return (Data(), try makeHTTPResponse(url: url, statusCode: 404))
      }
    )
    await #expect(throws: AppUpdateError.noPublishedReleases) {
      _ = try await notFoundClient.fetchLatestRelease(includePrereleases: false)
    }

    let rateLimitedClient = GitHubReleaseClient(
      transport: MockUpdateTransport { request in
        let url = try requireRequestURL(request)
        return (
          Data(),
          try makeHTTPResponse(
            url: url,
            statusCode: 403,
            headers: ["X-RateLimit-Remaining": "0"]
          )
        )
      }
    )
    await #expect(throws: AppUpdateError.rateLimited(resetAt: nil)) {
      _ = try await rateLimitedClient.fetchLatestRelease(includePrereleases: false)
    }
  }

  /// 验证公开安装包下载的摘要校验成功路径与损坏文件清理行为。
  @Test("GitHubReleaseClient downloads from public URL, verifies SHA-256, and cleans corrupted DMG")
  func installerDownloadVerifiesSHA256() async throws {
    let goodPayload = Data("ohmymac-dmg-binary-contents".utf8)
    let goodHash = sha256Hex(of: goodPayload)
    let checksumLine = "\(goodHash)  OhMyMac-0.2.0-arm64.dmg\n"

    let release = AppUpdateManager.sampleAvailableRelease
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("ohmymac-update-test-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let validTransport = Self.makeInstallerTransport(
      payload: goodPayload,
      checksumText: checksumLine
    )
    let validClient = GitHubReleaseClient(transport: validTransport)
    let (downloadedURL, verified) = try await validClient.downloadInstaller(
      for: release,
      to: tempDir,
      onProgress: { _, _ in }
    )
    #expect(verified)
    #expect(FileManager.default.fileExists(atPath: downloadedURL.path))
    #expect(validTransport.requests.first?.url == release.dmgAsset?.downloadURL)
    #expect(validTransport.requests.first?.value(forHTTPHeaderField: "Authorization") == nil)
    #expect(validTransport.requests.first?.value(forHTTPHeaderField: "Accept") == nil)

    let wrongHash = String(repeating: "a", count: 64)
    let badTransport = Self.makeInstallerTransport(
      payload: goodPayload,
      checksumText: "\(wrongHash)  OhMyMac-0.2.0-arm64.dmg\n"
    )
    let badClient = GitHubReleaseClient(transport: badTransport)
    await #expect(throws: AppUpdateError.self) {
      _ = try await badClient.downloadInstaller(
        for: release,
        to: tempDir,
        onProgress: { _, _ in }
      )
    }
    #expect(!FileManager.default.fileExists(atPath: downloadedURL.path))
  }

  /// 封装更新管理器生命周期测试所需的共享上下文与模拟依赖。
  private struct UpdateLifecycleContext {
    let manager: AppUpdateManager
    let client: GitHubReleaseClient
    let mockInstaller: MockAppUpdateInstaller
    let notificationPoster: InMemoryAppUpdateNotificationPoster
    let defaults: UserDefaults
    let tempDir: URL
    let attentionCount: () -> Int
    let terminateCount: () -> Int
  }

  /// 验证应用更新管理器的版本发现、跳过策略、下载提醒、自动重启替换与重启后对账闭环。
  @MainActor
  @Test(
    "AppUpdateManager detects updates, notifies when ready, triggers replace-restart, and reconciles"
  )
  func updateManagerLifecycleAndScheduling() async throws {
    let baseDate = Date(timeIntervalSince1970: 1_800_000_000)
    let releasesJSON = Self.makeSingleReleaseJSON()
    let suiteName = "dev.ohmymac.tests.updater.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("ohmymac-mgr-test-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let transport = MockUpdateTransport { request in
      let url = try requireRequestURL(request)
      return (Data(releasesJSON.utf8), try makeHTTPResponse(url: url))
    }
    let client = GitHubReleaseClient(transport: transport)
    let mockInstaller = MockAppUpdateInstaller()
    let notificationPoster = InMemoryAppUpdateNotificationPoster()
    var attentionCount = 0
    var terminateCount = 0

    let manager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      buildNumber: "1",
      client: client,
      installer: mockInstaller,
      notificationPoster: notificationPoster,
      userDefaults: defaults,
      downloadsDirectory: tempDir,
      targetAppURL: tempDir.appendingPathComponent("OhMyMac.app", isDirectory: true),
      now: { baseDate },
      currentPIDProvider: { 4242 },
      terminateApplication: { terminateCount += 1 },
      requestUserAttention: { attentionCount += 1 },
      relaunchAfterInstall: false,
      terminationYieldDuration: .zero,
      launchCheckDelay: .zero
    )

    #expect(manager.isScheduledCheckDue(at: baseDate))
    #expect(manager.nextScheduledCheckDelay(from: baseDate) == 0)

    await manager.checkForUpdates(userInitiated: false)
    #expect(manager.availableRelease?.version == SemanticVersion("0.2.0"))
    #expect(manager.isUpdateBannerVisible)
    #expect(manager.lastCheckedAt == baseDate)
    if case .updateAvailable(let release) = manager.status {
      #expect(release.tagName == "v0.2.0")
    } else {
      Issue.record("Expected updateAvailable status, got \(manager.status)")
    }

    manager.checkInterval = .daily
    #expect(!manager.isScheduledCheckDue(at: baseDate.addingTimeInterval(3600)))
    #expect(manager.isScheduledCheckDue(at: baseDate.addingTimeInterval(24 * 3600)))

    let context = UpdateLifecycleContext(
      manager: manager,
      client: client,
      mockInstaller: mockInstaller,
      notificationPoster: notificationPoster,
      defaults: defaults,
      tempDir: tempDir,
      attentionCount: { attentionCount },
      terminateCount: { terminateCount }
    )
    try await verifySkipDownloadAndRestartHandoff(context)
  }

  /// 验证版本跳过静默、下载准备提醒、启动替换重启交接以及重启后成功与回滚对账。
  @MainActor
  private func verifySkipDownloadAndRestartHandoff(_ context: UpdateLifecycleContext) async throws {
    let manager = context.manager
    manager.skipAvailableVersion()
    #expect(manager.skippedVersion == "0.2.0")
    #expect(!manager.isUpdateBannerVisible)

    await manager.checkForUpdates(userInitiated: false)
    #expect(!manager.isUpdateBannerVisible)

    await manager.checkForUpdates(userInitiated: true)
    #expect(manager.isUpdateBannerVisible)

    await manager.downloadAvailableUpdate()
    if case .readyToInstall(let release, let prepared) = manager.status {
      #expect(release.version == SemanticVersion("0.2.0"))
      #expect(prepared.canAutoInstall)
      #expect(FileManager.default.fileExists(atPath: prepared.localDMGURL.path))
      #expect(FileManager.default.fileExists(atPath: prepared.stagedAppURL.path))
    } else {
      Issue.record("Expected readyToInstall status, got \(manager.status)")
    }
    #expect(context.attentionCount() == 1)
    let readyNotices = context.notificationPoster.postedNotifications()
    #expect(readyNotices.count == 1)
    #expect(readyNotices.first?.event == AppUpdateNotificationConstants.readyEventValue)
    #expect(
      readyNotices.first?.categoryIdentifier == AppUpdateNotificationConstants.readyCategoryID)

    manager.enqueuePendingSheetAction(.installAndRestart)
    #expect(manager.consumePendingSheetAction() == .installAndRestart)
    #expect(manager.consumePendingSheetAction() == nil)

    let started = await manager.installPreparedUpdateAndRestart()
    #expect(started)
    #expect(context.terminateCount() == 1)
    #expect(context.mockInstaller.recordedInstallRequests.count == 1)
    #expect(context.mockInstaller.recordedInstallRequests.first?.currentPID == 4242)
    if case .installing(let release) = manager.status {
      #expect(release.version == SemanticVersion("0.2.0"))
    } else {
      Issue.record("Expected installing status, got \(manager.status)")
    }

    let postUpgradePoster = InMemoryAppUpdateNotificationPoster()
    let upgradedManager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 0, minor: 2, patch: 0),
      client: context.client,
      installer: context.mockInstaller,
      notificationPoster: postUpgradePoster,
      userDefaults: context.defaults,
      downloadsDirectory: context.tempDir
    )
    await upgradedManager.reconcilePendingInstallOnLaunch()
    #expect(upgradedManager.recentlyInstalledVersion == "0.2.0")
    #expect(postUpgradePoster.postedNotifications().count == 1)
    #expect(
      postUpgradePoster.postedNotifications().first?.event
        == AppUpdateNotificationConstants.installedEventValue
    )

    try await verifyRollbackReconciliationAndPreferences(context)
  }

  /// 验证回滚重启后的错误日志读取对账及更新偏好持久化恢复。
  @MainActor
  private func verifyRollbackReconciliationAndPreferences(
    _ context: UpdateLifecycleContext
  ) async throws {
    let errorLog = context.tempDir.appendingPathComponent("rollback-error.log")
    try Data("Permission denied while swapping bundle".utf8).write(to: errorLog)
    let pending = PendingAppUpdateInstall(
      targetVersion: "0.3.0",
      fromVersion: "0.1.0",
      targetAppPath: context.tempDir.appendingPathComponent("OhMyMac.app").path,
      stagingDirectoryPath: context.tempDir.appendingPathComponent("staging-leftover").path,
      localDMGPath: context.tempDir.appendingPathComponent("leftover.dmg").path,
      errorLogPath: errorLog.path,
      initiatedAt: Date()
    )
    context.defaults.set(
      try JSONEncoder().encode(pending),
      forKey: AppUpdateManager.DefaultsKey.pendingInstall
    )

    let rolledBackManager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      client: context.client,
      installer: context.mockInstaller,
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: context.defaults,
      downloadsDirectory: context.tempDir
    )
    await rolledBackManager.reconcilePendingInstallOnLaunch()
    if case .failed(let message) = rolledBackManager.status {
      #expect(message.contains("Permission denied while swapping bundle"))
    } else {
      Issue.record("Expected failed rollback status, got \(rolledBackManager.status)")
    }
    #expect(!FileManager.default.fileExists(atPath: errorLog.path))

    context.manager.automaticallyChecksForUpdates = false
    context.manager.checkInterval = .everySixHours
    context.manager.includePrereleases = true

    let reloaded = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      client: context.client,
      installer: context.mockInstaller,
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: context.defaults,
      downloadsDirectory: context.tempDir
    )
    #expect(!reloaded.automaticallyChecksForUpdates)
    #expect(reloaded.checkInterval == .everySixHours)
    #expect(reloaded.includePrereleases)
    #expect(reloaded.skippedVersion == "0.2.0")
  }

  /// 构造返回指定载荷与校验文本的模拟下载传输实例。
  private static func makeInstallerTransport(
    payload: Data,
    checksumText: String
  ) -> MockUpdateTransport {
    MockUpdateTransport(
      dataHandler: { request in
        let url = try requireRequestURL(request)
        return (Data(checksumText.utf8), try makeHTTPResponse(url: url))
      },
      downloadHandler: { request, destinationURL, onProgress in
        try FileManager.default.createDirectory(
          at: destinationURL.deletingLastPathComponent(),
          withIntermediateDirectories: true
        )
        try payload.write(to: destinationURL)
        onProgress(Int64(payload.count), Int64(payload.count))
        let url = try requireRequestURL(request)
        return try makeHTTPResponse(url: url)
      }
    )
  }

  /// 生成包含正式版、预发布版与草稿版本的发布列表测试报文。
  private static func makeMultiChannelReleasesJSON() -> String {
    """
    [
      {
        "tag_name": "v0.3.0-beta.1",
        "name": "OhMyMac v0.3.0-beta.1",
        "body": "Beta build",
        "draft": false,
        "prerelease": true,
        "published_at": "2026-12-23T10:00:00Z",
        "html_url": "https://github.com/ryanhe919/OhMyMac/releases/tag/v0.3.0-beta.1",
        "assets": [
          {
            "id": 31,
            "name": "OhMyMac-0.3.0-beta.1-arm64.dmg",
            "browser_download_url": "https://github.com/ryanhe919/OhMyMac/releases/download/v0.3.0-beta.1/OhMyMac-0.3.0-beta.1-arm64.dmg",
            "size": 1200,
            "content_type": "application/x-apple-diskimage"
          }
        ]
      },
      {
        "tag_name": "v9.9.9",
        "name": "Draft Release",
        "body": "Ignore drafts",
        "draft": true,
        "prerelease": false,
        "published_at": "2026-12-24T00:00:00Z",
        "html_url": "https://github.com/ryanhe919/OhMyMac/releases/tag/v9.9.9",
        "assets": []
      },
      {
        "tag_name": "v0.2.0",
        "name": "OhMyMac v0.2.0",
        "body": "Stable release notes",
        "draft": false,
        "prerelease": false,
        "published_at": "2026-12-22T08:00:00Z",
        "html_url": "https://github.com/ryanhe919/OhMyMac/releases/tag/v0.2.0",
        "assets": [
          {
            "id": 21,
            "name": "OhMyMac-0.2.0-x86_64.dmg",
            "browser_download_url": "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-x86_64.dmg",
            "size": 2000,
            "content_type": "application/x-apple-diskimage"
          },
          {
            "id": 22,
            "name": "OhMyMac-0.2.0-arm64.dmg",
            "browser_download_url": "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg",
            "size": 1800,
            "content_type": "application/x-apple-diskimage"
          },
          {
            "id": 23,
            "name": "OhMyMac-0.2.0-arm64.dmg.sha256",
            "browser_download_url": "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg.sha256",
            "size": 92,
            "content_type": "text/plain"
          }
        ]
      }
    ]
    """
  }

  /// 生成仅包含单个正式版本的发布列表测试报文。
  private static func makeSingleReleaseJSON() -> String {
    """
    [
      {
        "tag_name": "v0.2.0",
        "name": "OhMyMac v0.2.0",
        "body": "Release notes for 0.2.0",
        "draft": false,
        "prerelease": false,
        "published_at": "2026-12-23T10:00:00Z",
        "html_url": "https://github.com/ryanhe919/OhMyMac/releases/tag/v0.2.0",
        "assets": [
          {
            "id": 10,
            "name": "OhMyMac-0.2.0-arm64.dmg",
            "browser_download_url": "https://github.com/ryanhe919/OhMyMac/releases/download/v0.2.0/OhMyMac-0.2.0-arm64.dmg",
            "size": 32,
            "content_type": "application/x-apple-diskimage"
          }
        ]
      }
    ]
    """
  }
}
