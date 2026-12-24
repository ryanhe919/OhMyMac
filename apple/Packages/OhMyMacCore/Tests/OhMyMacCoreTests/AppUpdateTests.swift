import CryptoKit
import Foundation
import Testing

@testable import OhMyMacCore

private final class MockUpdateTransport: AppUpdateTransport, @unchecked Sendable {
  private let lock = NSLock()
  private var recordedRequests: [URLRequest] = []
  private let dataHandler: @Sendable (URLRequest) throws -> (Data, HTTPURLResponse)
  private let downloadHandler:
    @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) throws ->
      HTTPURLResponse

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
        return HTTPURLResponse(
          url: request.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
      }
  ) {
    self.dataHandler = dataHandler
    self.downloadHandler = downloadHandler
  }

  var requests: [URLRequest] {
    lock.withLock { recordedRequests }
  }

  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    lock.withLock { recordedRequests.append(request) }
    return try dataHandler(request)
  }

  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    lock.withLock { recordedRequests.append(request) }
    return try downloadHandler(request, destinationURL, onProgress)
  }
}

private func makeHTTPResponse(
  url: URL,
  statusCode: Int = 200,
  headers: [String: String]? = nil
) -> HTTPURLResponse {
  HTTPURLResponse(
    url: url,
    statusCode: statusCode,
    httpVersion: nil,
    headerFields: headers
  )!
}

private func sha256Hex(of data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

@Suite("SemanticVersion & In-App Updater")
struct AppUpdateTests {
  @Test("SemanticVersion parses tags and follows SemVer 2.0.0 ordering")
  func semanticVersionParsingAndOrdering() throws {
    let v010 = try #require(SemanticVersion("v0.1.0"))
    let v020Alpha1 = try #require(SemanticVersion("0.2.0-alpha.1"))
    let v020Beta2 = try #require(SemanticVersion("v0.2.0-beta.2"))
    let v020Beta11 = try #require(SemanticVersion("v0.2.0-beta.11"))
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

  @Test("GitHubReleaseClient fetches public releases without Authorization headers")
  func releaseClientFilteringAndAssetSelection() async throws {
    let releasesJSON = """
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

    let transport = MockUpdateTransport { request in
      (Data(releasesJSON.utf8), makeHTTPResponse(url: request.url!))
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

  @Test("GitHubReleaseClient maps 404 to noPublishedReleases and 403 rate limit to rateLimited")
  func releaseClientMapsPublicAPIErrors() async {
    let notFoundClient = GitHubReleaseClient(
      transport: MockUpdateTransport { request in
        (Data(), makeHTTPResponse(url: request.url!, statusCode: 404))
      }
    )
    await #expect(throws: AppUpdateError.noPublishedReleases) {
      _ = try await notFoundClient.fetchLatestRelease(includePrereleases: false)
    }

    let rateLimitedClient = GitHubReleaseClient(
      transport: MockUpdateTransport { request in
        (
          Data(),
          makeHTTPResponse(
            url: request.url!,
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

  @Test("GitHubReleaseClient downloads from public URL, verifies SHA-256, and cleans corrupted DMG")
  func installerDownloadVerifiesSHA256() async throws {
    let goodPayload = Data("ohmymac-dmg-binary-contents".utf8)
    let goodHash = sha256Hex(of: goodPayload)
    let checksumLine = "\(goodHash)  OhMyMac-0.2.0-arm64.dmg\n"

    let release = AppUpdateManager.sampleAvailableRelease
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("ohmymac-update-test-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    // 1. Valid SHA-256 downloads directly from the public browser_download_url with no auth header.
    let validTransport = MockUpdateTransport(
      dataHandler: { request in
        (Data(checksumLine.utf8), makeHTTPResponse(url: request.url!))
      },
      downloadHandler: { request, destinationURL, onProgress in
        try FileManager.default.createDirectory(
          at: destinationURL.deletingLastPathComponent(),
          withIntermediateDirectories: true
        )
        try goodPayload.write(to: destinationURL)
        onProgress(Int64(goodPayload.count), Int64(goodPayload.count))
        return makeHTTPResponse(url: request.url!)
      }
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

    // 2. Corrupted SHA-256 throws checksumMismatch and cleans up the bad file.
    let badTransport = MockUpdateTransport(
      dataHandler: { request in
        let wrongHash = String(repeating: "a", count: 64)
        return (
          Data("\(wrongHash)  OhMyMac-0.2.0-arm64.dmg\n".utf8), makeHTTPResponse(url: request.url!)
        )
      },
      downloadHandler: { request, destinationURL, onProgress in
        try FileManager.default.createDirectory(
          at: destinationURL.deletingLastPathComponent(),
          withIntermediateDirectories: true
        )
        try goodPayload.write(to: destinationURL)
        onProgress(Int64(goodPayload.count), Int64(goodPayload.count))
        return makeHTTPResponse(url: request.url!)
      }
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

  @MainActor
  @Test("AppUpdateManager detects updates, respects skipped versions, and schedules checks")
  func updateManagerLifecycleAndScheduling() async throws {
    let baseDate = Date(timeIntervalSince1970: 1_800_000_000)
    let releasesJSON = """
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

    let suiteName = "dev.ohmymac.tests.updater.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("ohmymac-mgr-test-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let transport = MockUpdateTransport { request in
      (Data(releasesJSON.utf8), makeHTTPResponse(url: request.url!))
    }
    let client = GitHubReleaseClient(transport: transport)

    let manager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      buildNumber: "1",
      client: client,
      userDefaults: defaults,
      downloadsDirectory: tempDir,
      now: { baseDate },
      launchCheckDelay: .zero
    )

    // Before first check, automatic check is immediately due.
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

    // Daily interval is not due 1 hour later, but IS due 24 hours later.
    manager.checkInterval = .daily
    #expect(!manager.isScheduledCheckDue(at: baseDate.addingTimeInterval(3600)))
    #expect(manager.isScheduledCheckDue(at: baseDate.addingTimeInterval(24 * 3600)))

    // Skipping v0.2.0 suppresses automatic checks, while manual check still prompts.
    manager.skipAvailableVersion()
    #expect(manager.skippedVersion == "0.2.0")
    #expect(!manager.isUpdateBannerVisible)

    await manager.checkForUpdates(userInitiated: false)
    #expect(!manager.isUpdateBannerVisible)

    await manager.checkForUpdates(userInitiated: true)
    #expect(manager.isUpdateBannerVisible)
    if case .updateAvailable = manager.status {
      // Expected
    } else {
      Issue.record("Manual check should surface skipped version")
    }

    // Download completes cleanly into readyToInstall state.
    await manager.downloadAvailableUpdate()
    if case .readyToInstall(let release, let localURL, _) = manager.status {
      #expect(release.version == SemanticVersion("0.2.0"))
      #expect(FileManager.default.fileExists(atPath: localURL.path))
    } else {
      Issue.record("Expected readyToInstall status, got \(manager.status)")
    }

    // Persisted preferences reload in a fresh manager instance.
    manager.automaticallyChecksForUpdates = false
    manager.checkInterval = .everySixHours
    manager.includePrereleases = true

    let reloaded = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      client: client,
      userDefaults: defaults,
      downloadsDirectory: tempDir
    )
    #expect(!reloaded.automaticallyChecksForUpdates)
    #expect(reloaded.checkInterval == .everySixHours)
    #expect(reloaded.includePrereleases)
    #expect(reloaded.skippedVersion == "0.2.0")
  }
}
