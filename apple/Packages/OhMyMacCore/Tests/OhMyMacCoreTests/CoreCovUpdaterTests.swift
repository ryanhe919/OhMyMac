// 覆盖语义版本、应用更新模型、通知、软件更新状态模型、规则存储及更新网络守卫的正负边界测试。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 为更新网络守卫与传输测试提供可定制响应头、重定向、错误与分块投递的离线协议桩。
final class CovUpdaterURLProtocol: URLProtocol {
  /// 描述离线协议桩对单条请求执行的模拟响应行为。
  enum RouteBehavior: Sendable {
    case response(status: Int, headers: [String: String], body: Data, chunkSize: Int)
    case redirect(location: String, status: Int)
    case failure(URLError.Code)
    case nonHTTPResponse(Data)
  }

  static let routes = Mutex<[String: RouteBehavior]>([:])  // 按请求完整地址索引的离线模拟行为表

  /// 判断当前请求地址是否已在离线路由表中注册。
  override class func canInit(with request: URLRequest) -> Bool {
    guard let key = request.url?.absoluteString else { return false }
    return routes.withLock { $0[key] != nil }
  }

  /// 原样返回规范化网络请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 按已注册模拟行为向会话客户端发送响应、重定向、分块数据或网络错误。
  override func startLoading() {
    guard let url = request.url, let behavior = Self.routes.withLock({ $0[url.absoluteString] })
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
      return
    }
    switch behavior {
    case .failure(let code):
      client?.urlProtocol(self, didFailWithError: URLError(code))
    case .nonHTTPResponse(let data):
      let resp = URLResponse(
        url: url, mimeType: "application/octet-stream", expectedContentLength: data.count,
        textEncodingName: nil
      )
      client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(self, didLoad: data)
      client?.urlProtocolDidFinishLoading(self)
    case .redirect(let location, let status):
      if let targetURL = URL(string: location),
        let resp = HTTPURLResponse(
          url: url, statusCode: status, httpVersion: "HTTP/1.1",
          headerFields: ["Location": location]
        )
      {
        client?.urlProtocol(
          self, wasRedirectedTo: URLRequest(url: targetURL), redirectResponse: resp)
      } else {
        client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      }
    case .response(let status, let headers, let body, let chunkSize):
      guard
        let resp = HTTPURLResponse(
          url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers
        )
      else {
        client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
        return
      }
      client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
      let step = max(1, chunkSize)
      var offset = 0
      while offset < body.count {
        let end = min(offset + step, body.count)
        client?.urlProtocol(self, didLoad: body.subdata(in: offset..<end))
        offset = end
      }
      client?.urlProtocolDidFinishLoading(self)
    }
  }

  /// 响应取消加载通知且无需额外清理。
  override func stopLoading() {}
}

/// 构造挂载离线协议桩的临时会话配置并注册指定路由。
func makeCovUpdaterSessionConfig(
  routes: [String: CovUpdaterURLProtocol.RouteBehavior]
) -> URLSessionConfiguration {
  CovUpdaterURLProtocol.routes.withLock { map in
    for (k, v) in routes {
      map[k] = v
    }
  }
  let cfg = URLSessionConfiguration.ephemeral
  cfg.protocolClasses = [CovUpdaterURLProtocol.self]
  return cfg
}

/// 模拟 DNS 解析器以确定性验证公网 IP、私网拦截与解析失败路径。
private struct MockUpdaterDNSResolver: MailDNSResolving {
  let result: Result<[String], Error>

  /// 返回预设的 IP 解析列表或抛出预设错误。
  func resolveIPAddresses(for host: String) async throws -> [String] {
    try result.get()
  }
}

/// 覆盖更新器基础模型、版本排序、通知、规则存储与网络守卫的测试套件。
@Suite("Coverage: Updater Models, Rules & NetworkGuard", .serialized)
struct CoreCovUpdaterTests {
  /// 验证语义化版本预发布标识符排序、标签格式化、哈希等价性与非法格式拒绝边界。
  @Test("SemanticVersion covers PrereleaseIdentifier ordering, hashing, tags, and invalid strings")
  func semanticVersionFullEdgeMatrix() throws {
    let num1 = SemanticVersion.PrereleaseIdentifier("1")
    let num2 = SemanticVersion.PrereleaseIdentifier("2")
    let alpha = SemanticVersion.PrereleaseIdentifier("alpha")
    let beta = SemanticVersion.PrereleaseIdentifier("beta")
    #expect(num1 < num2)
    #expect(num2 < alpha)
    #expect(!(alpha < num1))
    #expect(alpha < beta)
    #expect(num1.rawValue == "1")
    #expect(alpha.rawValue == "alpha")

    let vWithMeta = try #require(SemanticVersion("V1.2.3-rc.1+build.99"))
    let vSameCore = try #require(SemanticVersion("1.2.3-rc.1"))
    let vLongerPre = try #require(SemanticVersion("1.2.3-rc.1.0"))
    let vRelease = try #require(SemanticVersion("1.2.3"))
    #expect(vWithMeta.description == "1.2.3-rc.1+build.99")
    #expect(vWithMeta.tagString == "v1.2.3-rc.1+build.99")
    #expect(vWithMeta == vSameCore)
    #expect(Set([vWithMeta, vSameCore]).count == 1)
    #expect(vSameCore < vLongerPre)
    #expect(vLongerPre < vRelease)
    #expect(!(vRelease < vSameCore))
    #expect(!(vRelease < vRelease))

    for invalid in ["1", "1.2.3.4", "-1.0.0", "1.-2.0", "1.2.-3", "1.2.abc", "v"] {
      #expect(SemanticVersion(invalid) == nil)
    }
  }

  /// 验证应用更新间隔、资产分类、全部错误本地化文案与更新通知派发行为。
  @Test("AppUpdateModels and AppUpdateNotifications cover all cases and test-mode guards")
  func appUpdateModelsAndNotificationsCoverage() async {
    for interval in UpdateCheckInterval.allCases {
      #expect(interval.id == interval.rawValue)
      #expect(!interval.displayName.isEmpty)
      #expect((interval == .onLaunchOnly) == (interval.timeInterval == nil))
    }

    let url = URL(fileURLWithPath: "/tmp/a")
    let dmg = UpdateReleaseAsset(
      id: 1, name: "App.DMG", downloadURL: url, sizeBytes: 10, contentType: "a")
    let sum1 = UpdateReleaseAsset(
      id: 2, name: "App.dmg.sha256", downloadURL: url, sizeBytes: 10, contentType: "t")
    let sum2 = UpdateReleaseAsset(
      id: 3, name: "App.sha256sum", downloadURL: url, sizeBytes: 10, contentType: "t")
    let sum3 = UpdateReleaseAsset(
      id: 4, name: "SHA256SUMS.txt", downloadURL: url, sizeBytes: 10, contentType: "t")
    #expect(dmg.isDMG && !dmg.isSHA256Checksum)
    #expect(!sum1.isDMG && sum1.isSHA256Checksum && sum2.isSHA256Checksum && sum3.isSHA256Checksum)

    let allErrors: [AppUpdateError] = [
      .invalidRepository("bad"),
      .rateLimited(resetAt: Date(timeIntervalSince1970: 1_800_000_000)),
      .rateLimited(resetAt: nil),
      .noPublishedReleases,
      .networkFailure("offline"),
      .invalidResponse(502),
      .missingInstallerAsset,
      .checksumMismatch(expected: "aa", actual: "bb"),
      .fileOperationFailed("disk"),
      .installPreparationFailed("mount"),
      .installIntegrityFailed("sig"),
      .installUnsupportedLocation("ro"),
      .installLaunchFailed("spawn"),
    ]
    for err in allErrors {
      #expect(err.errorDescription?.isEmpty == false)
    }

    let category = SystemAppUpdateNotificationPoster.makeReadyNotificationCategory()
    #expect(category.identifier == AppUpdateNotificationConstants.readyCategoryID)
    #expect(category.actions.count == 3)

    let sysPosterTest = SystemAppUpdateNotificationPoster(isRunningUnderTests: true)
    await sysPosterTest.postUpdateReady(
      release: AppUpdateManager.sampleAvailableRelease, canAutoInstall: true)
    await sysPosterTest.postUpdateInstalled(version: SemanticVersion(major: 1, minor: 0, patch: 0))

    let sysPosterNonBundle = SystemAppUpdateNotificationPoster(isRunningUnderTests: false)
    await sysPosterNonBundle.postUpdateReady(
      release: AppUpdateManager.sampleAvailableRelease, canAutoInstall: false)
    await sysPosterNonBundle.postUpdateInstalled(
      version: SemanticVersion(major: 1, minor: 0, patch: 0))

    let memPoster = InMemoryAppUpdateNotificationPoster()
    await memPoster.postUpdateReady(
      release: AppUpdateManager.sampleAvailableRelease, canAutoInstall: false)
    await memPoster.postUpdateInstalled(version: SemanticVersion(major: 2, minor: 0, patch: 0))
    let posted = memPoster.postedNotifications()
    #expect(posted.count == 2)
    #expect(posted[0].categoryIdentifier.isEmpty)
    #expect(posted[1].event == AppUpdateNotificationConstants.installedEventValue)
  }

  /// 验证软件更新模型全部通道、执行方案、状态派生属性与更新规则持久化边界。
  @Test(
    "UpdateModels and UpdateRulesStore cover all statuses, execution plans, and corrupt fallback")
  func updateModelsAndRulesStoreCoverage() throws {
    let brewEntry = BrewOutdatedEntry(
      token: "jq", isCask: false, installedVersions: ["1.6"], currentVersion: "1.7"
    )
    let caskEntry = BrewOutdatedEntry(
      token: "raycast", isCask: true, installedVersions: ["1.0"], currentVersion: "2.0"
    )
    #expect(brewEntry.id == "formula:jq")
    #expect(caskEntry.id == "cask:raycast")
    let masEntry = MasOutdatedEntry(
      appID: 123, name: "Pages", installedVersion: "1.0", latestVersion: "2.0"
    )
    #expect(masEntry.id == 123)

    for ch in UpdateCheckChannel.allCases {
      #expect(!ch.displayName.isEmpty)
      #expect(ch.supportsSilentBrewUpgrade == (ch == .homebrewCask || ch == .homebrewFormula))
    }

    let ruleVer = UserUpdateRule(targetKey: "k1", appName: "A", kind: .ignoreVersion("2.0"))
    let ruleAll = UserUpdateRule(targetKey: "k2", appName: "B", kind: .ignoreAll)
    #expect(ruleVer.id == "k1")
    #expect(!ruleVer.displaySummary.isEmpty && !ruleAll.displaySummary.isEmpty)

    let dlURL = try #require(URL(string: "https://example.com/app.zip"))
    let plans: [UpdateExecutionPlan] = [
      .brewUpgrade(token: "raycast", isCask: true),
      .brewUpgrade(token: "jq", isCask: false),
      .brewCaskAdopt(token: "dual", requiresAdmin: true),
      .masUpgrade(appID: 42),
      .sparkleDirect(
        downloadURL: dlURL, edSignature: nil, expectedLength: 10,
        minimumSystemVersion: nil, releaseNotesURL: nil
      ),
      .openExternal,
    ]
    #expect(plans[0].supportsInAppUpgrade && !plans[5].supportsInAppUpgrade)
    #expect(plans[2].isRouteABrewAdopt && !plans[0].isRouteABrewAdopt)
    #expect(plans[4].isRouteBSparkleDirect && !plans[0].isRouteBSparkleDirect)
    #expect(plans[3].isMasUpgrade && !plans[0].isMasUpgrade)

    let statuses: [SoftwareUpdateStatus] = [
      .unchecked,
      .checking,
      .upToDate(latestVersion: "1.0", channel: .caskCatalog, adoptableCaskToken: "indie"),
      .updateAvailable(latestVersion: "2.0", channel: .homebrewCask, execution: plans[0]),
      .updateAvailable(latestVersion: "3.0", channel: .caskCatalog, execution: plans[2]),
      .pinned(latestVersion: "2.0", channel: .homebrewFormula, token: "jq", isCask: false),
      .ignored(latestVersion: "2.0", channel: .sparkle, rule: ruleVer),
      .systemManaged,
      .unsupported(reason: "none"),
    ]
    #expect(!statuses[0].isUpdateAvailable && statuses[3].isUpdateAvailable)
    #expect(
      statuses[5].isMutedOrPinned && statuses[6].isMutedOrPinned && !statuses[0].isMutedOrPinned)
    #expect(statuses[0].latestVersion == nil && statuses[2].latestVersion == "1.0")
    #expect(statuses[5].latestVersion == "2.0" && statuses[6].latestVersion == "2.0")
    #expect(statuses[7].channel == .system && statuses[8].channel == .unsupported)
    #expect(statuses[2].adoptableCaskToken == "indie" && statuses[0].adoptableCaskToken == nil)
    #expect(statuses[3].supportsInAppUpgrade && !statuses[0].supportsInAppUpgrade)
    #expect(statuses[3].matchedBrewCaskToken == "raycast")
    #expect(statuses[4].matchedBrewCaskToken == "dual" && statuses[4].requiresAdminExecution)
    #expect(statuses[2].matchedBrewCaskToken == "indie" && !statuses[3].requiresAdminExecution)

    #expect(UpdateRulesStore.defaultFileURL.lastPathComponent == "update-rules.json")
    let tmpURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-rules-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: tmpURL) }
    try Data("{corrupt json".utf8).write(to: tmpURL)
    let store = UpdateRulesStore(fileURL: tmpURL)
    #expect(store.allRules().isEmpty)
    store.autoCleanBrewCacheAfterUpgrade = true
    store.setRule(ruleVer)
    store.setRule(ruleAll)
    #expect(store.allRules().count == 2)
    #expect(store.matchesIgnoreRule(for: "k1", latestVersion: "2.0") != nil)
    #expect(store.matchesIgnoreRule(for: "k1", latestVersion: "2.1") == nil)
    #expect(store.matchesIgnoreRule(for: "k1", latestVersion: nil) != nil)
    #expect(store.matchesIgnoreRule(for: "k2", latestVersion: "99.0") != nil)
    let reloaded = UpdateRulesStore(fileURL: tmpURL)
    #expect(reloaded.autoCleanBrewCacheAfterUpgrade)
    reloaded.removeRule(for: "k1")
    #expect(reloaded.rule(for: "k1") == nil)
  }

  /// 验证 UpdaterNetworkGuard 的域名白名单、DNS 公网解析校验、受限分块流式传输及重定向防降级。
  @Test(
    "UpdaterNetworkGuard enforces domain allowlist, DNS checks, size limits, and redirect rules")
  func updaterNetworkGuardStreamingAndSecurity() async throws {
    #expect(UpdaterNetworkGuard.isPublicIPAddress("93.184.216.34"))
    #expect(!UpdaterNetworkGuard.isPublicIPAddress("127.0.0.1"))
    #expect(throws: AppUpdateError.self) {
      try UpdaterNetworkGuard.validateURL(try #require(URL(string: "https:///no-host")))
    }
    #expect(throws: AppUpdateError.self) {
      try UpdaterNetworkGuard.validateURL(
        try #require(URL(string: "https://evil.example.com/a.dmg")),
        allowedDomainSuffixes: UpdaterNetworkGuard.githubAllowedDomainSuffixes
      )
    }
    try UpdaterNetworkGuard.validateURL(
      try #require(URL(string: "http://example.com/app.zip")), allowHTTP: true
    )

    let pubURL = try #require(URL(string: "https://example.com/file.zip"))
    try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(
      for: pubURL,
      resolver: MockUpdaterDNSResolver(result: .success(["93.184.216.34"])),
      usesSystemProxy: { _ in false }
    )
    await #expect(throws: AppUpdateError.self) {
      try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(
        for: pubURL,
        resolver: MockUpdaterDNSResolver(result: .success(["10.0.0.5"])),
        usesSystemProxy: { _ in false }
      )
    }
    await #expect(throws: AppUpdateError.self) {
      try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(
        for: pubURL,
        resolver: MockUpdaterDNSResolver(result: .failure(URLError(.cannotFindHost))),
        usesSystemProxy: { _ in false }
      )
    }
  }

  /// 验证 UpdaterNetworkGuard 受限分块流式传输的字节上限、非 HTTP 响应与重定向防降级安全代理。
  @Test("UpdaterNetworkGuard streams bounded data, aborts oversize, and blocks unsafe redirects")
  func updaterNetworkGuardBoundedStreamingAndRedirects() async throws {
    let okEndpoint = "https://objects.githubusercontent.com/cov-ok"
    let bigHeaderEndpoint = "https://objects.githubusercontent.com/cov-big-hdr"
    let bigStreamEndpoint = "https://objects.githubusercontent.com/cov-big-stream"
    let nonHTTPEndpoint = "https://objects.githubusercontent.com/cov-nonhttp"
    let redirOK = "https://github.com/cov-redir-ok"
    let redirDowngrade = "https://github.com/cov-redir-down"
    let redirEvil = "https://github.com/cov-redir-evil"
    let failEndpoint = "https://objects.githubusercontent.com/cov-fail"
    let cfg = makeCovUpdaterSessionConfig(routes: [
      okEndpoint: .response(
        status: 200, headers: ["Content-Length": "12"], body: Data("hello-stream".utf8),
        chunkSize: 4
      ),
      bigHeaderEndpoint: .response(
        status: 200, headers: ["Content-Length": "99999"], body: Data("x".utf8), chunkSize: 1
      ),
      bigStreamEndpoint: .response(
        status: 200, headers: [:], body: Data(repeating: 0x41, count: 64), chunkSize: 16
      ),
      nonHTTPEndpoint: .nonHTTPResponse(Data("raw".utf8)),
      redirOK: .redirect(location: okEndpoint, status: 302),
      redirDowngrade: .redirect(location: "http://github.com/cov-ok", status: 302),
      redirEvil: .redirect(location: "https://evil.example.com/cov-ok", status: 302),
      failEndpoint: .failure(.timedOut),
    ])
    let session = URLSession(configuration: cfg)

    let (data, http) = try await UpdaterNetworkGuard.fetchBoundedData(
      session: session,
      request: URLRequest(url: try #require(URL(string: okEndpoint))),
      maxBytes: 128
    )
    #expect(http.statusCode == 200 && String(decoding: data, as: UTF8.self) == "hello-stream")

    await #expect(throws: AppUpdateError.self) {
      _ = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: try #require(URL(string: bigHeaderEndpoint))),
        maxBytes: 100
      )
    }
    await #expect(throws: AppUpdateError.self) {
      _ = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: try #require(URL(string: bigStreamEndpoint))),
        maxBytes: 20
      )
    }
    await #expect(throws: AppUpdateError.self) {
      _ = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: try #require(URL(string: nonHTTPEndpoint))),
        maxBytes: 128
      )
    }
    await #expect(throws: Error.self) {
      _ = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: try #require(URL(string: failEndpoint))),
        maxBytes: 128
      )
    }
    await #expect(throws: AppUpdateError.self) {
      _ = try await UpdaterNetworkGuard.streamBounded(
        session: session,
        request: URLRequest(url: try #require(URL(string: okEndpoint))),
        maxBytes: 128,
        redirectDelegate: nil,
        onChunk: { _, _, _ in throw AppUpdateError.fileOperationFailed("chunk-err") }
      )
    }
  }

  /// 验证 UpdaterRedirectSecurityDelegate 放行白名单加密重定向并拦截协议降级与非白名单域名。
  @Test("UpdaterRedirectSecurityDelegate allows allowlisted HTTPS and blocks downgrade or evil")
  func updaterRedirectSecurityDelegatePolicy() async throws {
    let okEndpoint = "https://objects.githubusercontent.com/cov-ok-r"
    let redirOK = "https://github.com/cov-redir-ok-r"
    let cfg = makeCovUpdaterSessionConfig(routes: [
      okEndpoint: .response(status: 200, headers: [:], body: Data("ok".utf8), chunkSize: 2),
      redirOK: .redirect(location: okEndpoint, status: 302),
    ])
    let session = URLSession(configuration: cfg)
    let secDelegate = UpdaterRedirectSecurityDelegate(
      allowHTTP: false,
      allowedDomainSuffixes: UpdaterNetworkGuard.githubAllowedDomainSuffixes
    )
    let redirRes = try await UpdaterNetworkGuard.streamBounded(
      session: session,
      request: URLRequest(url: try #require(URL(string: redirOK))),
      maxBytes: 128,
      redirectDelegate: secDelegate,
      onChunk: { _, _, _ in }
    )
    #expect(redirRes.statusCode == 200)

    let redirOKURL = try #require(URL(string: redirOK))
    let dummyTask = session.dataTask(with: redirOKURL)
    let httpsResp = try #require(
      HTTPURLResponse(url: redirOKURL, statusCode: 302, httpVersion: nil, headerFields: nil)
    )
    let downAllowed = await Self.evaluateRedirect(
      delegate: secDelegate, session: session, task: dummyTask, response: httpsResp,
      newRequest: URLRequest(url: try #require(URL(string: "http://github.com/cov-ok-r")))
    )
    #expect(downAllowed == nil)

    let evilAllowed = await Self.evaluateRedirect(
      delegate: secDelegate, session: session, task: dummyTask, response: httpsResp,
      newRequest: URLRequest(url: try #require(URL(string: "https://evil.example.com/cov-ok-r")))
    )
    #expect(evilAllowed == nil)

    let httpDelegate = UpdaterRedirectSecurityDelegate(allowHTTP: true)
    let httpStartURL = try #require(URL(string: "http://example.com/start"))
    let httpResp = try #require(
      HTTPURLResponse(url: httpStartURL, statusCode: 302, httpVersion: nil, headerFields: nil)
    )
    let httpAllowed = await Self.evaluateRedirect(
      delegate: httpDelegate, session: session, task: dummyTask, response: httpResp,
      newRequest: URLRequest(url: try #require(URL(string: "http://example.com/next")))
    )
    #expect(httpAllowed != nil)
    dummyTask.cancel()
  }

  /// 调用重定向安全代理并返回允许的后续请求或拦截结果。
  private static func evaluateRedirect(
    delegate: UpdaterRedirectSecurityDelegate,
    session: URLSession,
    task: URLSessionTask,
    response: HTTPURLResponse,
    newRequest: URLRequest
  ) async -> URLRequest? {
    await withCheckedContinuation { cont in
      delegate.urlSession(
        session, task: task, willPerformHTTPRedirection: response, newRequest: newRequest
      ) { resolved in
        cont.resume(returning: resolved)
      }
    }
  }
}
