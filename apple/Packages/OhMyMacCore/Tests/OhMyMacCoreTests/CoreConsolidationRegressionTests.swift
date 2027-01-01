// 覆盖安全校验器整合（SSRF/DNS、Bundle ID、codesign -R =...）及核心冗余调用消除的回归测试套件。

import AppKit
import Foundation
import SQLite3
import Synchronization
import Testing

@testable import OhMyMacCore

/// 返回预设解析 IP 列表并记录解析主机名的确定性异步 DNS 测试桩。
private final class StubPublicGuardDNSResolver: MailDNSResolving, @unchecked Sendable {
  private let lock = NSLock()
  private let responder: @Sendable (String) throws -> [String]
  private var hosts: [String] = []

  /// 使用按主机返回 IP 数组的闭包初始化模拟 DNS 解析器。
  init(responder: @escaping @Sendable (String) throws -> [String]) {
    self.responder = responder
  }

  /// 记录待解析主机名并返回预设 IP 地址集合。
  func resolveIPAddresses(for host: String) async throws -> [String] {
    lock.withLock { hosts.append(host) }
    return try responder(host)
  }

  /// 返回已触发 DNS 预解析的全部主机名快照。
  func resolvedHosts() -> [String] {
    lock.withLock { hosts }
  }
}

/// 统计出站 AI HTTP 请求次数的失败关闭传输桩，用于验证 DNS SSRF 拦截早于任何网络发包。
private final class CountingAIHTTPTransport: AIHTTPTransporting, @unchecked Sendable {
  private let count = Mutex(0)

  /// 递增请求计数并返回最小成功响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    count.withLock { $0 += 1 }
    let url = try #require(request.url)
    let http = try #require(
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
    )
    return (Data("{\"data\":[]}".utf8), http)
  }

  /// 返回实际穿透到传输层的请求次数。
  func requestCount() -> Int {
    count.withLock { $0 }
  }
}

/// 统计 `probeCurrentApp()` 调用次数的签名探测桩，用于验证单次注册绝不重复探测当前进程。
private final class CountingSigningProbe: AppCodeSigningProbing, @unchecked Sendable {
  private let snapshot: AppCodeSigningSnapshot
  private let callCount = Mutex(0)

  /// 使用固定签名快照初始化可计数的探测桩。
  init(snapshot: AppCodeSigningSnapshot) {
    self.snapshot = snapshot
  }

  /// 记录调用次数并返回固定快照。
  func probeCurrentApp() -> AppCodeSigningSnapshot {
    callCount.withLock { $0 += 1 }
    return snapshot
  }

  /// 返回累计探测次数。
  func probeCount() -> Int {
    callCount.withLock { $0 }
  }
}

/// 可配置注册成功或抛出异常的守护进程控制器测试桩。
private final class ConfigurableDaemonController: PrivilegedDaemonServiceControlling,
  @unchecked Sendable
{
  private let lock = NSLock()
  private var status: PrivilegedDaemonServiceStatus
  private let shouldFailRegister: Bool

  /// 初始化守护进程控制器状态与是否模拟注册失败标记。
  init(status: PrivilegedDaemonServiceStatus, shouldFailRegister: Bool = false) {
    self.status = status
    self.shouldFailRegister = shouldFailRegister
  }

  /// 返回当前模拟守护进程状态。
  func currentStatus() -> PrivilegedDaemonServiceStatus {
    lock.withLock { status }
  }

  /// 按配置模拟注册成功转待批准或抛出错误。
  func register() throws {
    if shouldFailRegister {
      throw NSError(
        domain: "TestDaemon", code: 5, userInfo: [NSLocalizedDescriptionKey: "register denied"])
    }
    lock.withLock { status = .requiresApproval }
  }

  /// 模拟注销守护进程。
  func unregister() throws {
    lock.withLock { status = .notRegistered }
  }

  /// 单元测试空实现。
  @MainActor
  func openLoginItemsSettings() {}
}

/// 拦截真实 RedirectBlockingAIHTTPTransport 请求并返回 200 空列表的轻量测试 URLProtocol。
private final class StubPassThroughAIProtocol: URLProtocol {
  private static let hitCount = Mutex(0)  // 记录成功穿透到 URLSession 层的请求次数

  /// 重置并返回上次记录的请求命中计数。
  static func resetCount() -> Int {
    hitCount.withLock { value in
      let current = value
      value = 0
      return current
    }
  }

  /// 拦截全部测试请求。
  override class func canInit(with request: URLRequest) -> Bool {
    true
  }

  /// 原样返回规范化请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest {
    request
  }

  /// 返回状态码 200 的最小 JSON 响应并累加命中计数。
  override func startLoading() {
    Self.hitCount.withLock { $0 += 1 }
    guard let url = request.url,
      let http = HTTPURLResponse(
        url: url,
        statusCode: 200,
        httpVersion: "HTTP/1.1",
        headerFields: ["Content-Type": "application/json"]
      )
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: Data("{\"data\":[]}".utf8))
    client?.urlProtocolDidFinishLoading(self)
  }

  /// 响应 URLSession 取消回调。
  override func stopLoading() {}
}

/// 覆盖安全校验器整合（Issue #85）与核心冗余调用消除（Issue #87）的回归与安全测试套件。
@Suite("CoreConsolidationRegressionTests", .serialized)
struct CoreConsolidationRegressionTests {
  /// 验证 PublicEndpointNetworkGuard、UpdaterNetworkGuard 与 AIEndpointValidator 统一拦截特殊网段、元数据与混淆主机。
  @Test("Consolidated SSRF guard blocks metadata, special IPv4/IPv6, and obfuscated numeric hosts")
  func consolidatedSSRFGuardBlocksAllUnsafeHosts() throws {
    let blockedURLs = [
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://metadata/latest/meta-data",
      "https://internal.localdomain/v1",
      "https://192.0.2.1/v1",
      "https://198.18.0.1/v1",
      "https://198.51.100.1/v1",
      "https://203.0.113.1/v1",
      "https://[2002:7f00:1::1]/v1",
      "https://[2001:db8::1]/v1",
      "https://[2001::1]/v1",
      "https://2130706433/v1",
      "https://0x7f000001/v1",
      "https://0177.0.0.1/v1",
      "https://127.1/v1",
    ]
    for raw in blockedURLs {
      let url = try #require(URL(string: raw))
      #expect(throws: (any Error).self, "UpdaterNetworkGuard must block: \(raw)") {
        try UpdaterNetworkGuard.validateURL(url)
      }
      #expect(throws: (any Error).self, "AIEndpointValidator must block: \(raw)") {
        _ = try AIEndpointValidator.validateHTTPSURL(raw)
      }
    }
    let publicIPURL = try #require(URL(string: "https://8.8.8.8/v1"))
    try UpdaterNetworkGuard.validateURL(publicIPURL)
    _ = try AIEndpointValidator.validateHTTPSURL("https://8.8.8.8/v1")
  }

  /// 验证自定义 OpenAI Base URL 在网络发包前执行异步 DNS 公网 IP 预解析并阻断私网/环回 DNS 重绑定。
  @Test("AIEndpointValidator and OpenAIAPIClient block private DNS resolution before HTTP send")
  func aiEndpointAsyncDNSGuardBlocksPrivateResolutionBeforeNetworkSend() async throws {
    let privateResolver = StubPublicGuardDNSResolver { _ in ["127.0.0.1"] }
    let emptyResolver = StubPublicGuardDNSResolver { _ in [] }
    let publicResolver = StubPublicGuardDNSResolver { _ in ["93.184.216.34"] }

    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://rebind.example.com",
        resolver: privateResolver
      )
    }
    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://empty.example.com",
        resolver: emptyResolver
      )
    }
    let okURL = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
      "https://gateway.example.com",
      resolver: publicResolver
    )
    #expect(okURL.host == "gateway.example.com")

    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-proj-dnsguardcheck123456",
        updatedAtEpochSecs: 1_750_000_000
      )
    ])
    let spyTransport = CountingAIHTTPTransport()
    let client = OpenAIAPIClient(
      credentialStore: credStore,
      transport: spyTransport,
      dnsResolver: privateResolver
    )
    await #expect(throws: AIReviewError.self) {
      _ = try await client.fetchModels(baseURL: "https://rebind.example.com")
    }
    #expect(spyTransport.requestCount() == 0)

    let blockingTransport = RedirectBlockingAIHTTPTransport(
      timeoutInterval: 5,
      dnsResolver: privateResolver
    )
    let req = URLRequest(url: try #require(URL(string: "https://rebind.example.com/v1/models")))
    await #expect(throws: AIReviewError.self) {
      _ = try await blockingTransport.send(req)
    }
  }

  /// 验证透明代理 Fake-IP（198.18.0.0/15）解析放行公网域名，同时继续拦截字面量、内网与混合私网解析结果。
  @Test(
    "PublicEndpointNetworkGuard permits RFC 2544 Fake-IP DNS while still blocking literal and private IPs"
  )
  func publicGuardPermitsProxyFakeIPResolutionAndBlocksUnsafeTargets() async throws {
    let fakeIPResolver = StubPublicGuardDNSResolver { _ in ["198.18.82.165"] }
    let mixedResolver = StubPublicGuardDNSResolver { _ in ["198.18.82.165", "127.0.0.1"] }
    let privateLANResolver = StubPublicGuardDNSResolver { _ in ["10.0.0.8"] }

    let geminiURL = try #require(
      URL(
        string:
          "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
      )
    )
    try await AIEndpointValidator.verifyResolvedIPsArePublic(
      for: geminiURL,
      resolver: fakeIPResolver
    )

    let customGatewayURL = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
      "https://openrouter.ai/api",
      resolver: fakeIPResolver
    )
    #expect(customGatewayURL.host == "openrouter.ai")

    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://mixed-rebind.example.com",
        resolver: mixedResolver
      )
    }
    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://lan-rebind.example.com",
        resolver: privateLANResolver
      )
    }
    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://198.18.0.1",
        resolver: fakeIPResolver
      )
    }
    await #expect(throws: AIReviewError.self) {
      _ = try await AIEndpointValidator.validateAndVerifyCustomOpenAIBaseURL(
        "https://metadata.google.internal",
        resolver: fakeIPResolver
      )
    }

    #expect(!PublicEndpointNetworkGuard.isPublicIPAddress("198.18.0.1"))
    #expect(PublicEndpointNetworkGuard.isTransparentProxyFakeIPAddress("198.18.82.165"))
    #expect(PublicEndpointNetworkGuard.isTransparentProxyFakeIPAddress("198.19.255.254"))
    #expect(!PublicEndpointNetworkGuard.isTransparentProxyFakeIPAddress("198.20.0.1"))
    #expect(!PublicEndpointNetworkGuard.isTransparentProxyFakeIPAddress("127.0.0.1"))

    let sparkleFeedURL = try #require(URL(string: "https://sparkle-project.org/appcast.xml"))
    try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(
      for: sparkleFeedURL,
      resolver: fakeIPResolver
    )
    await #expect(throws: AppUpdateError.self) {
      try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(
        for: sparkleFeedURL,
        resolver: privateLANResolver
      )
    }
  }

  /// 验证官方 AI 端点跳过本地 DNS 预解析，系统代理下自定义公网域名放行且静态不安全主机仍被严格阻断。
  @Test(
    "Official AI hosts and system-proxied custom endpoints bypass local DNS while blocking unsafe hosts"
  )
  func officialAIHostsAndSystemProxyBypassLocalDNSWhileBlockingUnsafeHosts() async throws {
    let failingResolver = StubPublicGuardDNSResolver { _ in ["fc00::1"] }
    _ = StubPassThroughAIProtocol.resetCount()
    let transport = RedirectBlockingAIHTTPTransport(
      timeoutInterval: 5,
      protocolClasses: [StubPassThroughAIProtocol.self],
      dnsResolver: failingResolver
    )
    let officialURLs = [
      "https://generativelanguage.googleapis.com/v1beta/models",
      "https://api.openai.com/v1/responses",
      "https://chatgpt.com/backend-api/codex/responses",
      "https://auth.openai.com/oauth/token",
    ]
    for raw in officialURLs {
      let url = try #require(URL(string: raw))
      #expect(AIEndpointValidator.isOfficialAIHTTPSURL(url))
      let (_, http) = try await transport.send(URLRequest(url: url))
      #expect(http.statusCode == 200)
    }
    #expect(failingResolver.resolvedHosts().isEmpty)
    #expect(StubPassThroughAIProtocol.resetCount() == officialURLs.count)

    let badOfficialPort = try #require(URL(string: "https://api.openai.com:8443/v1/responses"))
    let badOfficialScheme = try #require(URL(string: "http://api.openai.com/v1/responses"))
    #expect(!AIEndpointValidator.isOfficialAIHTTPSURL(badOfficialPort))
    #expect(!AIEndpointValidator.isOfficialAIHTTPSURL(badOfficialScheme))

    let proxiedTransport = RedirectBlockingAIHTTPTransport(
      timeoutInterval: 5,
      protocolClasses: [StubPassThroughAIProtocol.self],
      dnsResolver: failingResolver,
      usesSystemProxy: { _ in true }
    )
    let customURL = try #require(URL(string: "https://openrouter.ai/api/v1/models"))
    let (_, proxiedHTTP) = try await proxiedTransport.send(URLRequest(url: customURL))
    #expect(proxiedHTTP.statusCode == 200)
    #expect(failingResolver.resolvedHosts().isEmpty)
    #expect(StubPassThroughAIProtocol.resetCount() == 1)

    for unsafeRaw in [
      "https://198.18.0.1/v1/models",
      "https://127.0.0.1/v1/models",
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://localhost/v1/models",
    ] {
      let unsafeURL = try #require(URL(string: unsafeRaw))
      await #expect(throws: AIReviewError.self) {
        _ = try await proxiedTransport.send(URLRequest(url: unsafeURL))
      }
    }
    #expect(StubPassThroughAIProtocol.resetCount() == 0)
  }

  /// 验证共享 BundleIdentifierValidator 在 TCC 与特权助手鉴权器间保持完全一致的严格反向域名规则。
  @Test("BundleIdentifierValidator is shared identically across TCC and PrivilegedHelper")
  func unifiedBundleIdentifierValidatorConsistency() {
    let validIDs = [
      "dev.ohmymac.app",
      "dev.ohmymac.app.helper",
      "com.company.my_app-2",
      "io.github.user123.tool",
    ]
    for id in validIDs {
      #expect(BundleIdentifierValidator.isValid(id))
      #expect(TccPermissionInspector.isValidBundleIdentifier(id))
      #expect(PrivilegedHelperAuditValidator.isValidBundleIdentifier(id))
    }

    let invalidIDs = [
      "",
      "nodots",
      "-leading.dash",
      "com.-dashsegment",
      ".leading.dot",
      "trailing.dot.",
      "com..double",
      "com.evil\"or true",
      "com." + String(repeating: "a", count: 256),
    ]
    for id in invalidIDs {
      #expect(!BundleIdentifierValidator.isValid(id))
      #expect(!TccPermissionInspector.isValidBundleIdentifier(id))
      #expect(!PrivilegedHelperAuditValidator.isValidBundleIdentifier(id))
      #expect(throws: PrivilegedAuditRejectionReason.invalidHelperTeamID) {
        _ = try PrivilegedHelperAuditValidator.buildDesignatedRequirement(
          bundleIdentifier: id,
          teamIdentifier: "A1B2C3D4E5"
        )
      }
    }
  }

  /// 验证共享 CodeSignatureValidator 强制附加 `-R =...` 前缀并校验 Developer ID OID `1.2.840.113635.100.6.2.6`。
  @Test("CodeSignatureValidator enforces inline -R = prefix and Developer ID OID across updaters")
  func unifiedCodeSignatureValidatorEnforcesInlinePrefixAndDevIDOID() {
    #expect(
      CodeSignatureValidator.inlineRequirementArgument(for: "anchor apple generic")
        == "=anchor apple generic"
    )
    #expect(
      CodeSignatureValidator.inlineRequirementArgument(for: "=anchor apple generic")
        == "=anchor apple generic"
    )

    let invocations = Mutex<[[String]]>([])
    let runner: CodeSignatureValidator.CommandRunner = { _, args in
      invocations.withLock { $0.append(args) }
      if args.first == "-dvv" {
        return CodeSignatureValidator.CommandOutput(
          exitCode: 0,
          stdout: "",
          stderr: "Identifier=dev.ohmymac.app\nTeamIdentifier=K6GAQ4B4FH\n"
        )
      }
      return CodeSignatureValidator.CommandOutput(exitCode: 0, stdout: "", stderr: "")
    }

    let fakeURL = URL(fileURLWithPath: "/Applications/Fake.app")
    let summary = CodeSignatureValidator.inspectCodeSignature(at: fakeURL, runner: runner)
    #expect(summary.isSigned)
    #expect(summary.hasAppleGenericAnchor)
    #expect(summary.hasDeveloperIDAnchor)
    #expect(summary.teamID == "K6GAQ4B4FH")

    let calls = invocations.withLock { $0 }
    #expect(calls.count == 3)
    #expect(calls[1].contains("=\(CodeSignatureValidator.appleGenericAnchorRequirement)"))
    #expect(calls[2].contains("=\(CodeSignatureValidator.developerIDAnchorRequirement)"))

    let req = CodeSignatureValidator.buildUpdateVerificationRequirement(for: summary)
    #expect(req?.contains("1.2.840.113635.100.6.2.6") == true)
    #expect(req?.contains("K6GAQ4B4FH") == true)
    #expect(
      MacOSAppUpdateInstaller.buildUpdateVerificationRequirement(for: summary) == req
    )
  }

  /// 验证 TCC 全局审计单次去重保留最高权限与最新时间戳，且公开 buildReport 直接调用仍安全去重。
  @Test("TccPermissionInspector deduplicates accurately in auditGlobal and direct buildReport")
  func tccAuditGlobalAndDirectBuildReportDeduplication() async throws {
    let dir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-tcc-dedup-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let dbURL = dir.appendingPathComponent("TCC.db")
    var db: OpaquePointer?
    #expect(sqlite3_open(dbURL.path, &db) == SQLITE_OK)
    let sql = """
      CREATE TABLE access (
        service TEXT NOT NULL,
        client TEXT NOT NULL,
        client_type INTEGER NOT NULL DEFAULT 0,
        auth_value INTEGER NOT NULL,
        last_modified INTEGER
      );
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.Cam', 0, 0, 100);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.cam', 0, 2, 200);
      """
    #expect(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
    sqlite3_close(db)

    let report = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: dbURL.path,
      systemDBPath: dir.appendingPathComponent("missing.db").path,
      bundleInstallResolver: { _ in nil },
      nowEpochSecs: 300
    )
    #expect(report.entries.count == 1)
    #expect(report.entries[0].allowed)
    #expect(report.entries[0].lastModifiedEpochSecs == 200)

    let dupDenied = TccAuditEntry(
      clientBundleID: "com.example.Cam",
      clientDisplayName: "Cam",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: false,
      scope: .user,
      riskLevel: .high,
      settingsURL: nil
    )
    let dupAllowed = TccAuditEntry(
      clientBundleID: "com.example.cam",
      clientDisplayName: "Cam",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: true,
      scope: .user,
      riskLevel: .high,
      settingsURL: nil
    )
    let directReport = TccPermissionInspector.buildReport(entries: [dupDenied, dupAllowed])
    #expect(directReport.entries.count == 1)
    #expect(directReport.entries[0].allowed)
  }

  /// 验证自更新退出协调在包含重试的情况下仅派发一次退出前通知而不重复广播。
  @MainActor
  @Test("AppUpdateManager.terminateCurrentApplicationForUpdate posts notification exactly once")
  func terminateForUpdatePostsPreTerminationNotificationOnce() async {
    var noticeCount = 0
    var terminateCalls = 0
    let token = NotificationCenter.default.addObserver(
      forName: AppUpdateManager.willTerminateForUpdateNotification,
      object: nil,
      queue: .main
    ) { _ in
      MainActor.assumeIsolated {
        noticeCount += 1
      }
    }
    defer { NotificationCenter.default.removeObserver(token) }

    await withCheckedContinuation { continuation in
      AppUpdateManager.terminateCurrentApplicationForUpdate(
        in: NSApplication.shared,
        retryCount: 2,
        retryInterval: .milliseconds(1),
        terminateAction: { _ in terminateCalls += 1 },
        onAborted: { continuation.resume() }
      )
    }

    #expect(noticeCount == 1)
    #expect(terminateCalls == 3)
  }

  /// 验证 PrivilegedHelperManager 的同步与异步注册流程均只探测当前进程签名一次，消除冗余调用。
  @MainActor
  @Test("PrivilegedHelperManager probes current app signing once per register and registerAsync")
  func privilegedHelperRegistrationProbesSigningOnce() async {
    let signedSnapshot = AppCodeSigningSnapshot(
      isSignedWithDeveloperID: true,
      isAdHocSigned: false,
      teamID: "A1B2C3D4E5",
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      hasEmbeddedDaemonPlist: true,
      hasEmbeddedHelperBinary: true
    )

    let syncProbe = CountingSigningProbe(snapshot: signedSnapshot)
    let syncManager = PrivilegedHelperManager(
      codeSigningProbe: syncProbe,
      daemonController: ConfigurableDaemonController(status: .notRegistered),
      observeAppActivation: false
    )
    let baselineSync = syncProbe.probeCount()
    #expect(syncManager.registerHelper())
    #expect(syncProbe.probeCount() == baselineSync + 1)

    let asyncProbe = CountingSigningProbe(snapshot: signedSnapshot)
    let asyncManager = PrivilegedHelperManager(
      codeSigningProbe: asyncProbe,
      daemonController: ConfigurableDaemonController(
        status: .notRegistered, shouldFailRegister: true),
      observeAppActivation: false
    )
    let baselineAsync = asyncProbe.probeCount()
    #expect(!(await asyncManager.registerHelperAsync()))
    #expect(asyncProbe.probeCount() == baselineAsync + 1)
  }
}
