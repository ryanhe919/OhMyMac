// 覆盖 URLSessionUpdateTransport、GitHubReleaseClient、AppUpdateManager 与 MacOSAppUpdateInstaller 边界测试。

import CryptoKit
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 为下载取消、错误注入与安装器异常路径提供可控回调的模拟传输层。
final class CovControllableTransport: AppUpdateTransport, @unchecked Sendable {
  let onData: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)
  let onDownload:
    @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) async throws ->
      HTTPURLResponse

  /// 使用自定义异步数据与下载闭包初始化可控模拟传输层。
  init(
    onData: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse),
    onDownload:
      @escaping @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) async throws
      -> HTTPURLResponse = { request, dest, onProgress in
        let data = Data("payload".utf8)
        try FileManager.default.createDirectory(
          at: dest.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        try data.write(to: dest)
        onProgress(Int64(data.count), 0)
        guard let url = request.url,
          let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)
        else { throw URLError(.badURL) }
        return resp
      }
  ) {
    self.onData = onData
    self.onDownload = onDownload
  }

  /// 调用自定义数据请求处理器。
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    try await onData(request)
  }

  /// 调用自定义下载处理器。
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    try await onDownload(request, destinationURL, onProgress)
  }
}

/// 可按场景抛出异常或报告不可安装原因的模拟应用自更新安装器。
final class CovFailingAppUpdateInstaller: AppUpdateInstalling, @unchecked Sendable {
  let prepareError: Error?
  let launchError: Error?
  let eligibilityReason: String?
  let canAutoInstallPrepared: Bool

  /// 初始化可控成功或失败模式的模拟安装器。
  init(
    prepareError: Error? = nil,
    launchError: Error? = nil,
    eligibilityReason: String? = nil,
    canAutoInstallPrepared: Bool = true
  ) {
    self.prepareError = prepareError
    self.launchError = launchError
    self.eligibilityReason = eligibilityReason
    self.canAutoInstallPrepared = canAutoInstallPrepared
  }

  /// 返回预设暂存结果或抛出预设准备阶段错误。
  func prepareUpdate(_ request: AppUpdatePrepareRequest) async throws -> PreparedAppUpdate {
    if let prepareError { throw prepareError }
    let stagingDir = request.stagingRootURL.appendingPathComponent(
      "cov-stage-\(UUID().uuidString)", isDirectory: true
    )
    let appURL = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try FileManager.default.createDirectory(at: appURL, withIntermediateDirectories: true)
    return PreparedAppUpdate(
      localDMGURL: request.localDMGURL,
      stagedAppURL: appURL,
      stagingDirectoryURL: stagingDir,
      targetAppURL: request.targetAppURL,
      sha256Verified: request.sha256Verified,
      canAutoInstall: canAutoInstallPrepared,
      autoInstallUnavailableReason: canAutoInstallPrepared ? nil : "Read-only volume"
    )
  }

  /// 返回预设目标资格检测错误文案。
  func validateTargetEligibility(targetAppURL: URL) -> String? { eligibilityReason }

  /// 在配置了启动错误时抛出异常以验证状态回滚。
  func launchDetachedInstall(_ request: AppUpdateInstallRequest) throws {
    if let launchError { throw launchError }
  }
}

/// 覆盖应用自更新传输层、客户端、管理器状态机与安装器边界场景的测试套件。
@Suite("Coverage: AppUpdate Client, Manager & Installer", .serialized)
struct CoreCovAppUpdateTests {
  /// 验证 URLSessionUpdateTransport 流式下载、分块进度汇报、非 2xx 暂存清理及 SSRF/大小拦截。
  @Test("URLSessionUpdateTransport streams downloads, reports progress, and cleans up on errors")
  func urlSessionUpdateTransportStreamingAndGuards() async throws {
    let payload = Data(repeating: 0x42, count: 300_000)
    let okDataURL = "https://api.github.com/repos/ryanhe919/OhMyMac/releases?cov=1"
    let okDmgURL = "https://github.com/ryanhe919/OhMyMac/releases/download/v1.0.0/App.dmg"
    let errDmgURL = "https://github.com/ryanhe919/OhMyMac/releases/download/v1.0.0/Missing.dmg"
    let failDataURL = "https://api.github.com/repos/ryanhe919/OhMyMac/releases?cov=fail"

    let cfg = makeCovUpdaterSessionConfig(routes: [
      okDataURL: .response(
        status: 200, headers: ["Content-Length": "2"], body: Data("[]".utf8), chunkSize: 2
      ),
      okDmgURL: .response(
        status: 200,
        headers: ["Content-Length": "\(payload.count)"],
        body: payload,
        chunkSize: 70_000
      ),
      errDmgURL: .response(status: 404, headers: [:], body: Data("nope".utf8), chunkSize: 4),
      failDataURL: .failure(.notConnectedToInternet),
    ])
    let transport = URLSessionUpdateTransport(
      sessionConfiguration: cfg,
      allowedDomainSuffixes: UpdaterNetworkGuard.githubAllowedDomainSuffixes,
      maxDataBytes: 1024,
      maxDownloadBytes: 500_000
    )

    let (body, dataResp) = try await transport.data(
      for: URLRequest(url: try #require(URL(string: okDataURL)))
    )
    #expect(dataResp.statusCode == 200 && body == Data("[]".utf8))

    await #expect(throws: AppUpdateError.self) {
      _ = try await transport.data(
        for: URLRequest(url: try #require(URL(string: "https://evil.example.com/releases")))
      )
    }
    await #expect(throws: AppUpdateError.self) {
      _ = try await transport.data(
        for: URLRequest(url: try #require(URL(string: failDataURL)))
      )
    }

    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-transport-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let dest = tmpDir.appendingPathComponent("App.dmg")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    try Data("stale".utf8).write(to: dest)
    try Data("stale-part".utf8).write(to: dest.appendingPathExtension("part"))

    let progressCalls = Mutex<Int>(0)
    let dlResp = try await transport.download(
      for: URLRequest(url: try #require(URL(string: okDmgURL))),
      to: dest,
      onProgress: { _, _ in progressCalls.withLock { $0 += 1 } }
    )
    #expect(dlResp.statusCode == 200)
    #expect(try Data(contentsOf: dest) == payload)
    #expect(progressCalls.withLock { $0 } >= 2)
    #expect(!FileManager.default.fileExists(atPath: dest.appendingPathExtension("part").path))

    let missingDest = tmpDir.appendingPathComponent("Missing.dmg")
    let errResp = try await transport.download(
      for: URLRequest(url: try #require(URL(string: errDmgURL))),
      to: missingDest,
      onProgress: { _, _ in }
    )
    #expect(errResp.statusCode == 404)
    #expect(
      !FileManager.default.fileExists(atPath: missingDest.appendingPathExtension("part").path))

    await #expect(throws: AppUpdateError.self) {
      _ = try await transport.download(
        for: URLRequest(url: try #require(URL(string: "http://github.com/bad.dmg"))),
        to: tmpDir.appendingPathComponent("bad.dmg"),
        onProgress: { _, _ in }
      )
    }
  }

  /// 验证 GitHubReleaseClient 非法仓库、损坏 JSON、回退架构挑选、校验文件解析失败及 HTTP 异常映射。
  @Test("GitHubReleaseClient handles invalid repo, corrupt JSON, arch fallback, and HTTP errors")
  func githubReleaseClientEdgeAndErrorCases() async throws {
    let okTransport = CovControllableTransport(onData: { req in
      let url = try #require(req.url)
      let resp = try #require(
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
      return (Data("not-json".utf8), resp)
    })
    let badRepoClient = GitHubReleaseClient(repository: "invalid-no-slash", transport: okTransport)
    await #expect(throws: AppUpdateError.invalidRepository("invalid-no-slash")) {
      _ = try await badRepoClient.fetchLatestRelease(includePrereleases: false)
    }
    let badJSONClient = GitHubReleaseClient(transport: okTransport)
    await #expect(throws: AppUpdateError.self) {
      _ = try await badJSONClient.fetchLatestRelease(includePrereleases: false)
    }

    let rateResetClient = GitHubReleaseClient(
      transport: CovControllableTransport(onData: { req in
        let url = try #require(req.url)
        let resp = try #require(
          HTTPURLResponse(
            url: url, statusCode: 403, httpVersion: nil,
            headerFields: ["X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"]
          )
        )
        return (Data(), resp)
      })
    )
    await #expect(
      throws: AppUpdateError.rateLimited(resetAt: Date(timeIntervalSince1970: 1_800_000_000))
    ) {
      _ = try await rateResetClient.fetchLatestRelease(includePrereleases: false)
    }

    let forbidden403Client = GitHubReleaseClient(
      transport: CovControllableTransport(onData: { req in
        let url = try #require(req.url)
        let resp = try #require(
          HTTPURLResponse(url: url, statusCode: 403, httpVersion: nil, headerFields: nil)
        )
        return (Data(), resp)
      })
    )
    await #expect(throws: AppUpdateError.invalidResponse(403)) {
      _ = try await forbidden403Client.fetchLatestRelease(includePrereleases: false)
    }

    let server500Client = GitHubReleaseClient(
      transport: CovControllableTransport(onData: { req in
        let url = try #require(req.url)
        let resp = try #require(
          HTTPURLResponse(url: url, statusCode: 500, httpVersion: nil, headerFields: nil)
        )
        return (Data(), resp)
      })
    )
    await #expect(throws: AppUpdateError.invalidResponse(500)) {
      _ = try await server500Client.fetchLatestRelease(includePrereleases: false)
    }
  }

  /// 验证 GitHubReleaseClient 通用架构资产回退、缺失 DMG、无效校验和解析与哈希读取失败。
  @Test("GitHubReleaseClient handles arch fallback, missing asset, bad checksum, and missing file")
  func githubReleaseClientAssetFallbackAndChecksumErrors() async throws {
    let fallbackJSON = """
      [{
        "tag_name": "v1.0.0", "name": "", "body": null, "draft": false, "prerelease": false,
        "html_url": "https://github.com/ryanhe919/OhMyMac/releases/tag/v1.0.0",
        "assets": [
          {"id": 1, "name": "OhMyMac-1.0.0-universal.dmg", "browser_download_url": "https://github.com/a/b/OhMyMac-1.0.0-universal.dmg", "size": 100, "content_type": "application/octet-stream"},
          {"id": 2, "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/a/b/SHA256SUMS.txt", "size": 64, "content_type": "text/plain"}
        ]
      }]
      """
    let universalClient = GitHubReleaseClient(
      preferredArchitecture: "arm64",
      transport: CovControllableTransport(onData: { req in
        let url = try #require(req.url)
        let resp = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
        return (Data(fallbackJSON.utf8), resp)
      })
    )
    let release = try #require(
      try await universalClient.fetchLatestRelease(includePrereleases: false))
    #expect(release.title == "v1.0.0")
    #expect(release.dmgAsset?.name == "OhMyMac-1.0.0-universal.dmg")
    #expect(release.sha256Asset?.name == "SHA256SUMS.txt")

    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-client-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let noDMGRelease = UpdateReleaseInfo(
      tagName: "v1.0.0", version: SemanticVersion(major: 1, minor: 0, patch: 0), title: "v1",
      releaseNotes: "", publishedAt: nil,
      htmlURL: try #require(URL(string: "https://github.com/ryanhe919/OhMyMac")),
      isPrerelease: false, dmgAsset: nil, sha256Asset: nil
    )
    await #expect(throws: AppUpdateError.missingInstallerAsset) {
      _ = try await universalClient.downloadInstaller(
        for: noDMGRelease, to: tmpDir, onProgress: { _, _ in })
    }

    let badChecksumClient = GitHubReleaseClient(
      transport: CovControllableTransport(onData: { req in
        let url = try #require(req.url)
        let resp = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
        return (Data("not-a-valid-sha256".utf8), resp)
      })
    )
    await #expect(throws: AppUpdateError.self) {
      _ = try await badChecksumClient.downloadInstaller(
        for: AppUpdateManager.sampleAvailableRelease, to: tmpDir, onProgress: { _, _ in }
      )
    }

    #expect(throws: AppUpdateError.self) {
      _ = try GitHubReleaseClient.computeFileSHA256(
        at: tmpDir.appendingPathComponent("missing.dmg"))
    }
  }
}
