// 覆盖 EngineProtocol+RemoteCloud/Cloud 默认实现、CloudOAuthWebSession 状态机、模型投影、脱敏与 Keychain 边界测试。

import AuthenticationServices
import Foundation
import Security
import Testing

@testable import OhMyMacCore

/// 仅实现核心引擎必需方法的最小桩类型，用于直接验证 EngineProtocol+RemoteCloud 与 +Cloud 默认实现。
private final class CloudDefaultsStubEngine: OhMyMacEngineProtocol, Sendable {
  /// 返回占位健康状态。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "0.1.0",
      rustTarget: "aarch64",
      hostArch: "arm64",
      registeredProviders: [],
      uptimeMs: 0
    )
  }

  /// 返回空缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空扫描软件清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }

  /// 默认放行测试路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空应用空间分析结果。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID,
      binaryBytes: 0,
      cacheBytes: 0,
      userDataBytes: 0,
      otherBytes: 0,
      artifacts: []
    )
  }

  /// 返回空全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0,
      totalOrphanBytes: 0,
      totalQuickCleanBytes: 0,
      appCacheSummaries: [],
      orphanGroups: [],
      quickCleanItems: []
    )
  }

  /// 返回空 Homebrew 过期列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 返回默认升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 返回默认未取消状态。
  func cancelOperation(operationID: String) -> Bool { false }
}

/// 面向无弹窗 OAuth 浏览器会话测试的可编程主线程会话驱动替身。
@MainActor
private final class StubWebAuthDriver: CloudWebAuthSessionDriving {
  var prefersEphemeralWebBrowserSession = false
  var startReturnValue = true
  var startCount = 0
  var cancelCount = 0
  let completion: @Sendable (URL?, (any Error)?) -> Void
  var onStart: (@MainActor (StubWebAuthDriver) -> Void)?

  /// 初始化可控模拟授权会话驱动器。
  init(completion: @escaping @Sendable (URL?, (any Error)?) -> Void) {
    self.completion = completion
  }

  /// 记录启动调用并触发预设回调动作。
  func start() -> Bool {
    startCount += 1
    onStart?(self)
    return startReturnValue
  }

  /// 记录系统会话取消调用次数。
  func cancel() {
    cancelCount += 1
  }
}

/// 面向云盘 Keychain 错误路径验证的可编程底层操作替身。
private final class FaultyCloudKeychainSpy: @unchecked Sendable {
  var updateStatuses: [OSStatus] = []
  var addStatus: OSStatus = errSecSuccess
  var copyStatus: OSStatus = errSecItemNotFound
  var deleteStatus: OSStatus = errSecSuccess
  private var updateIndex = 0

  /// 构造绑定预设 OSStatus 的 KeychainOperations 集合。
  func makeOperations() -> KeychainOperations {
    KeychainOperations(
      add: { [self] _ in addStatus },
      copyMatching: { [self] _, _ in copyStatus },
      update: { [self] _, _ in
        let status =
          updateIndex < updateStatuses.count ? updateStatuses[updateIndex] : errSecItemNotFound
        updateIndex += 1
        return status
      },
      delete: { [self] _ in deleteStatus }
    )
  }
}

/// 面向 WebAuth 错误脱敏测试的轻量错误结构。
private struct WebAuthStubFailure: LocalizedError {
  let detail: String

  var errorDescription: String? { detail }
}

/// 覆盖云端协议默认扩展、OAuth Web 会话状态机、模型投影、脱敏器与 Keychain 边界的测试套件。
@Suite("CoreCov: Cloud Defaults, WebSession, Models, Redactor & Keychain")
struct CoreCovCloudTests {
  /// 验证 EngineProtocol+RemoteCloud 与 EngineProtocol+Cloud 的描述符、URL 白名单与 Client ID 校验。
  @Test(
    "EngineProtocol+RemoteCloud and +Cloud cover descriptors, URL allowlist, and clientID guard")
  func engineProtocolRemoteCloudURLAndClientID() async throws {
    let engine = CloudDefaultsStubEngine()

    let localReport = try await engine.scanCloudStorage()
    #expect(localReport.items.isEmpty)

    for provider in RemoteCloudProvider.allCases {
      let desc = engine.remoteCloudOAuthDescriptor(provider: provider)
      #expect(desc.provider == provider && desc.pkceRequired && !desc.allowedHosts.isEmpty)
    }

    #expect(
      try engine.validateRemoteCloudURL(
        provider: .googleDrive,
        rawURL: "https://www.googleapis.com:443/drive/v3/files"
      ) == "https://www.googleapis.com:443/drive/v3/files"
    )
    #expect(
      try engine.validateRemoteCloudURL(
        provider: .dropbox,
        rawURL: "https://api.dropboxapi.com/2/files/list_folder"
      ) == "https://api.dropboxapi.com/2/files/list_folder"
    )
    let badURLs = [
      "http://www.googleapis.com/drive/v3/files",
      "https://www.googleapis.com/drive/v3/files#frag",
      "https://www.googleapis.com",
      "https://user@www.googleapis.com/drive/v3/files",
      "https://www.googleapis.com:8443/drive/v3/files",
      "https://www.googleapis.com./drive/v3/files",
      "https://evil.example.com/drive/v3/files",
    ]
    for raw in badURLs {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudURL(provider: .googleDrive, rawURL: raw)
      }
    }

    #expect(
      try engine.validateRemoteCloudClientID(provider: .googleDrive, clientID: "  client_id_1234  ")
        == "client_id_1234"
    )
    for badID in ["short", "bad!id#1234", "GOCSPX-secret9999", "ya29.tok9999", "eyJ_jwt_9999"] {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudClientID(provider: .googleDrive, clientID: badID)
      }
    }
  }

  /// 验证 EngineProtocol+RemoteCloud 的文件 ID、回调 URI、PKCE 校验、脱敏与默认解析兜底实现。
  @Test("EngineProtocol+RemoteCloud covers file ID, redirect URI, PKCE, redaction, and parse stubs")
  func engineProtocolRemoteCloudFileIDRedirectPKCE() async throws {
    let engine = CloudDefaultsStubEngine()

    #expect(
      try engine.validateRemoteCloudFileID(provider: .googleDrive, remoteID: "file_42") == "file_42"
    )
    #expect(
      try engine.validateRemoteCloudFileID(provider: .dropbox, remoteID: "id:abc123") == "id:abc123"
    )
    #expect(
      try engine.validateRemoteCloudFileID(provider: .dropbox, remoteID: "/Docs/report.pdf")
        == "/Docs/report.pdf"
    )
    let badIDs: [(RemoteCloudProvider, String)] = [
      (.googleDrive, ""), (.googleDrive, ".."), (.googleDrive, "a/b"), (.googleDrive, "a b"),
      (.oneDrive, "a?q=1"), (.dropbox, "id:"), (.dropbox, "id:a/b"), (.dropbox, "relative/path"),
      (.dropbox, "/"), (.dropbox, "/a/./b"),
    ]
    for (prov, bad) in badIDs {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudFileID(provider: prov, remoteID: bad)
      }
    }

    #expect(
      try engine.validateRemoteCloudRedirectURI(
        provider: .googleDrive, rawURI: "http://127.0.0.1:49152/oauth/callback"
      ) == "http://127.0.0.1:49152/oauth/callback"
    )
    #expect(
      try engine.validateRemoteCloudRedirectURI(
        provider: .oneDrive, rawURI: "ohmymac://oauth/callback/onedrive"
      ) == "ohmymac://oauth/callback/onedrive"
    )
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudRedirectURI(
        provider: .googleDrive, rawURI: "http://127.0.0.1:80/oauth/callback"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudRedirectURI(
        provider: .googleDrive, rawURI: "https://evil.test/oauth/callback"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudRedirectURI(
        provider: .dropbox, rawURI: "ohmymac://oauth/callback/wrong"
      )
    }

    #expect(try engine.validateRemoteCloudPKCEVerifier(String(repeating: "a", count: 43)))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudPKCEVerifier("too_short")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudPKCEVerifier(String(repeating: "+", count: 43))
    }

    let redacted = engine.redactRemoteCloudText("Bearer ya29.secret99", extraSecrets: ["extra"])
    #expect(!redacted.contains("ya29.secret99"))
    let quota = try engine.parseRemoteCloudQuotaJSON(provider: .dropbox, rawJSON: "{}")
    #expect(quota.provider == .dropbox)
    let page = try engine.parseRemoteCloudFilesPageJSON(
      provider: .oneDrive, rawJSON: "{}", nowEpochSecs: 100
    )
    #expect(page.files.isEmpty)
    let report = try await engine.analyzeRemoteCloudFiles(
      provider: .googleDrive, quota: quota, files: [], config: RemoteCloudScanConfig()
    )
    #expect(report.provider == .googleDrive)
  }

  /// 验证 CloudOAuthWebSession 的正常回调、启动失败、用户取消、脱敏错误、任务取消与真实驱动构造。
  @Test("CloudOAuthWebSession handles success, start failure, cancel, redaction, and live driver")
  @MainActor
  func cloudOAuthWebSessionStateMachineAndDriver() async throws {
    let authURL = try #require(
      URL(string: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"))
    let callbackURL = try #require(
      URL(string: "ohmymac://oauth/callback/onedrive?code=ok&state=st"))

    _ = ASWebAuthenticationSessionLauncher()
    let liveDriver = LiveASWebAuthSessionDriver(
      url: authURL,
      callbackScheme: "ohmymac",
      completionHandler: { _, _ in }
    )
    liveDriver.prefersEphemeralWebBrowserSession = true
    #expect(liveDriver.prefersEphemeralWebBrowserSession)
    liveDriver.cancel()

    let anchor = MacWebAuthPresentationAnchor()
    let unstartedSession = ASWebAuthenticationSession(
      url: authURL,
      callbackURLScheme: "ohmymac",
      completionHandler: { _, _ in }
    )
    _ = anchor.presentationAnchor(for: unstartedSession)

    var capturedEphemeral = false
    let okLauncher = ASWebAuthenticationSessionLauncher { _, _, completion in
      let driver = StubWebAuthDriver(completion: completion)
      driver.onStart = { drv in
        capturedEphemeral = drv.prefersEphemeralWebBrowserSession
        drv.completion(callbackURL, nil)
        drv.completion(callbackURL, nil)
      }
      return driver
    }
    let received = try await okLauncher.authenticate(url: authURL, callbackScheme: "ohmymac")
    #expect(received == callbackURL)
    #expect(capturedEphemeral)

    let failStartLauncher = ASWebAuthenticationSessionLauncher { _, _, completion in
      let driver = StubWebAuthDriver(completion: completion)
      driver.startReturnValue = false
      return driver
    }
    await #expect(throws: RemoteCloudError.self) {
      _ = try await failStartLauncher.authenticate(url: authURL, callbackScheme: "ohmymac")
    }

    let userCancelLauncher = ASWebAuthenticationSessionLauncher { _, _, completion in
      let driver = StubWebAuthDriver(completion: completion)
      driver.onStart = { drv in
        drv.completion(nil, ASWebAuthenticationSessionError(.canceledLogin))
      }
      return driver
    }
    await #expect(throws: RemoteCloudError.authorizationCancelled) {
      _ = try await userCancelLauncher.authenticate(url: authURL, callbackScheme: "ohmymac")
    }

    let secretErrLauncher = ASWebAuthenticationSessionLauncher { _, _, completion in
      let driver = StubWebAuthDriver(completion: completion)
      driver.onStart = { drv in
        drv.completion(nil, WebAuthStubFailure(detail: "Denied Bearer ya29.LeakWebToken99"))
      }
      return driver
    }
    do {
      _ = try await secretErrLauncher.authenticate(url: authURL, callbackScheme: "ohmymac")
      Issue.record("Expected authorizationDenied")
    } catch let err as RemoteCloudError {
      #expect(!err.description.contains("LeakWebToken99"))
    }

    let nilBothLauncher = ASWebAuthenticationSessionLauncher { _, _, completion in
      let driver = StubWebAuthDriver(completion: completion)
      driver.onStart = { drv in drv.completion(nil, nil) }
      return driver
    }
    await #expect(throws: RemoteCloudError.authorizationDenied("Authorization failed")) {
      _ = try await nilBothLauncher.authenticate(url: authURL, callbackScheme: "ohmymac")
    }

    var cancelledDriver: StubWebAuthDriver?
    let hangLauncher = ASWebAuthenticationSessionLauncher { _, _, completion in
      let driver = StubWebAuthDriver(completion: completion)
      cancelledDriver = driver
      return driver
    }
    let pendingTask = Task { @MainActor in
      try await hangLauncher.authenticate(url: authURL, callbackScheme: "ohmymac")
    }
    await Task.yield()
    pendingTask.cancel()
    await #expect(throws: RemoteCloudError.authorizationCancelled) {
      _ = try await pendingTask.value
    }
    #expect((cancelledDriver?.cancelCount ?? 0) >= 1)
  }

  /// 验证 CloudStorageModels 的全部提供方元数据、驱逐条件与全部 14 种安全阻断文案。
  @Test("CloudStorageModels covers all providers, eviction flags, and localized block reasons")
  func cloudStorageModelsAndEvictReasons() {
    for kind in CloudProviderKind.allCases {
      #expect(!kind.id.isEmpty && !kind.displayName.isEmpty && !kind.systemImage.isEmpty)
      #expect(kind.supportsSafeEviction == (kind == .iCloudDrive))
    }
    let summary = CloudProviderSummary(
      provider: .iCloudDrive, displayName: "iCloud", mountPath: "/Users/demo/MobileDocs"
    )
    #expect(summary.id == "/Users/demo/MobileDocs")
    let localItem = CloudStorageItem(
      id: "1", provider: .iCloudDrive, displayName: "a.mov", path: "/a", relativePath: "a",
      logicalBytes: 100, physicalBytes: 100, isDataless: false, supportsSafeEviction: true
    )
    #expect(localItem.canSafelyEvict)

    let blockReasons: [CloudEvictBlockReason] = [
      .invalidPath, .protectedPath, .outsideICloudDrive, .symlinkDetected, .missingFile,
      .notRegularFile, .notUbiquitousItem, .notUploaded, .currentlyUploading,
      .currentlyDownloading, .unresolvedConflicts, .uploadingError("err"), .alreadyEvicted,
      .statusProbeFailed("probe"),
    ]
    for reason in blockReasons {
      #expect(!reason.localizedDescription.isEmpty)
    }
    #expect(CloudEvictionSafetyCheck(path: "/p", canEvict: true).id == "/p")
    #expect(CloudEvictItemOutcome(path: "/p", succeeded: true).id == "/p")
    #expect(CloudTrashItemOutcome(path: "/p", succeeded: true).id == "/p")
  }

  /// 验证 RemoteCloudModels、Projection 投影、饱和算术与 CloudTokenRedactor 全链路边界。
  @Test("RemoteCloudModels, Projection, saturating math, and CloudTokenRedactor cover all surfaces")
  func remoteCloudModelsProjectionAndRedactor() throws {
    for provider in RemoteCloudProvider.allCases {
      #expect(!provider.id.isEmpty && !provider.slug.isEmpty && !provider.displayName.isEmpty)
      #expect(!provider.systemImage.isEmpty && !provider.officialClientIDPlistKey.isEmpty)
      #expect(provider.supportsServerRevocation == (provider != .oneDrive))
    }
    for mode in [RemoteCloudAuthMode.official, .byo, .unconfigured] {
      #expect(!mode.badgeTitle.isEmpty)
    }
    #expect(
      RemoteCloudQuota(provider: .googleDrive, usedBytes: 50, totalBytes: 0).usageFraction == 0)
    #expect(
      RemoteCloudQuota(provider: .googleDrive, usedBytes: 250, totalBytes: 100).usageFraction == 1)
    #expect(!RemoteCloudDuplicateMatchKind.contentHash.badgeTitle.isEmpty)
    #expect(!RemoteCloudDuplicateMatchKind.nameAndSize.badgeTitle.isEmpty)

    let f1 = RemoteCloudFile(
      remoteID: "r1", provider: .googleDrive, name: "a.bin", pathDisplay: "/a.bin",
      sizeBytes: 1_000, modifiedEpochSecs: 100
    )
    let f2 = RemoteCloudFile(
      remoteID: "r2", provider: .googleDrive, name: "a.bin", pathDisplay: "/copy/a.bin",
      sizeBytes: 1_000, modifiedEpochSecs: 90
    )
    let f3 = RemoteCloudFile(
      remoteID: "r3", provider: .googleDrive, name: "a.bin", pathDisplay: "/old/a.bin",
      sizeBytes: 1_000, modifiedEpochSecs: 80
    )
    let group = RemoteCloudDuplicateGroup(
      groupID: "g1", provider: .googleDrive, matchKind: .contentHash, matchKey: "h",
      sizeBytes: 1_000, reclaimableBytes: 2_000, files: [f1, f2, f3]
    )
    #expect(group.id == "g1" && group.primaryFile == f1 && group.redundantFiles == [f2, f3])
    #expect(f1.id == "google_drive:r1")
    #expect(RemoteCloudTrashItemOutcome(remoteID: "r1", name: "a", succeeded: true).id == "r1")
    let cfgStatus = RemoteCloudClientConfigStatus(
      provider: .googleDrive, officialClientID: "off_id_1234", byoClientID: nil,
      redirectURI: "http://127.0.0.1/oauth/callback"
    )
    #expect(
      RemoteCloudAccountSnapshot(
        provider: .googleDrive, isConnected: false, authMode: .official, clientConfig: cfgStatus
      ).id == "google_drive"
    )

    let report = RemoteCloudAnalysisReport(
      provider: .googleDrive,
      quota: RemoteCloudQuota(provider: .googleDrive, usedBytes: 3_000, totalBytes: 10_000),
      totalScannedFiles: 3, totalScannedBytes: 3_000, largeFiles: [f1], staleFiles: [f2],
      duplicateGroups: [group], trashedFiles: [], reclaimableLargeBytes: 1_000,
      reclaimableStaleBytes: 1_000, reclaimableDuplicateBytes: 2_000, trashBytes: 0
    )
    #expect(report.applyingTrashedRemoteIDs([]) == report)
    let afterOne = report.applyingTrashedRemoteIDs(["r3"])
    #expect(afterOne.duplicateGroups.count == 1 && afterOne.duplicateGroups[0].files.count == 2)
    let afterTwo = afterOne.applyingTrashedRemoteIDs(["r2", "r3"])
    #expect(afterTwo.duplicateGroups.isEmpty)
    let warnReport = afterTwo.withTruncationWarning("cap").withTruncationWarning("cap")
    #expect(warnReport.truncated && warnReport.warnings == ["cap"])

    #expect(RemoteCloudMath.saturatingAdd(UInt64.max, 1) == UInt64.max)
    #expect(RemoteCloudMath.saturatingAdd(UInt32.max, 1) == UInt32.max)
    #expect(RemoteCloudMath.saturatingMultiply(UInt64.max, 2) == UInt64.max)

    let allErrors: [RemoteCloudError] = [
      .clientIDNotConfigured(.googleDrive), .invalidClientID("bad"), .invalidEndpointURL("bad"),
      .invalidRemoteFileID("bad"), .invalidCallbackState, .authorizationDenied("denied"),
      .authorizationCancelled, .notConnected(.oneDrive), .tokenRefreshUnavailable(.dropbox),
      .redirectBlocked("302"), .responseTooLarge(2_097_152), .loopbackListenerFailed("bind"),
      .httpFailure(500, "err"), .keychainFailure(-1), .networkFailure("offline"),
      .invalidResponse("bad json"),
    ]
    for err in allErrors {
      #expect(!err.description.isEmpty && !err.debugDescription.isEmpty)
    }

    let sensitiveURL = try #require(
      URL(
        string:
          "https://user:pass@example.com/cb?access_token=abc&keep=1#refresh_token=xyz&plain=ok&ya29.fragToken"
      )
    )
    let scrubbedURL = CloudTokenRedactor.redactedURL(sensitiveURL)
    #expect(!scrubbedURL.contains("user:pass") && !scrubbedURL.contains("abc"))
    #expect(!scrubbedURL.contains("xyz") && !scrubbedURL.contains("ya29.fragToken"))
    #expect(scrubbedURL.contains("keep=1"))
  }

  /// 验证 KeychainCloudOAuthStore 各类 OSStatus 故障、deleteAll/connectedProviders 与官方槽位解析。
  @Test(
    "CloudOAuthKeychainStore covers OSStatus failures, deleteAll, connectedProviders, and official slot"
  )
  func cloudKeychainErrorsAndConfigStore() throws {
    let record = CloudOAuthCredentialRecord(
      accessToken: "tok",
      refreshToken: "ref",
      expiresAtEpochSecs: 9_999,
      authMode: .byo,
      clientID: "client_123456"
    )

    let updateErrSpy = FaultyCloudKeychainSpy()
    updateErrSpy.updateStatuses = [errSecAuthFailed]
    let s1 = KeychainCloudOAuthStore(
      serviceName: "dev.ohmymac.tests.cov.cloud.kc1",
      operations: updateErrSpy.makeOperations()
    )
    #expect(throws: RemoteCloudError.keychainFailure(errSecAuthFailed)) {
      try s1.save(record, for: .googleDrive)
    }

    let addErrSpy = FaultyCloudKeychainSpy()
    addErrSpy.updateStatuses = [errSecItemNotFound]
    addErrSpy.addStatus = errSecDiskFull
    let s2 = KeychainCloudOAuthStore(
      serviceName: "dev.ohmymac.tests.cov.cloud.kc2",
      operations: addErrSpy.makeOperations()
    )
    #expect(throws: RemoteCloudError.keychainFailure(errSecDiskFull)) {
      try s2.save(record, for: .googleDrive)
    }

    let retryErrSpy = FaultyCloudKeychainSpy()
    retryErrSpy.updateStatuses = [errSecItemNotFound, errSecParam]
    retryErrSpy.addStatus = errSecDuplicateItem
    let s3 = KeychainCloudOAuthStore(
      serviceName: "dev.ohmymac.tests.cov.cloud.kc3",
      operations: retryErrSpy.makeOperations()
    )
    #expect(throws: RemoteCloudError.keychainFailure(errSecParam)) {
      try s3.save(record, for: .googleDrive)
    }

    let loadDelErrSpy = FaultyCloudKeychainSpy()
    loadDelErrSpy.copyStatus = errSecInteractionNotAllowed
    loadDelErrSpy.deleteStatus = errSecAuthFailed
    let s4 = KeychainCloudOAuthStore(
      serviceName: "dev.ohmymac.tests.cov.cloud.kc4",
      operations: loadDelErrSpy.makeOperations()
    )
    #expect(throws: RemoteCloudError.keychainFailure(errSecInteractionNotAllowed)) {
      _ = try s4.load(for: .googleDrive)
    }
    #expect(throws: RemoteCloudError.keychainFailure(errSecAuthFailed)) {
      try s4.delete(for: .googleDrive)
    }

    let workingSpy = KeychainSpyRecorder()
    let s5 = KeychainCloudOAuthStore(
      serviceName: "dev.ohmymac.tests.cov.cloud.kc5",
      operations: workingSpy.makeOperations()
    )
    try s5.save(record, for: .oneDrive)
    #expect(try s5.connectedProviders() == [.oneDrive])
    try s5.deleteAll()
    #expect(try s5.connectedProviders().isEmpty)

    let mem = InMemoryCloudOAuthCredentialStore()
    try mem.save(record, for: .dropbox)
    #expect(try mem.connectedProviders() == [.dropbox])
    try mem.deleteAll()
    #expect(try mem.connectedProviders().isEmpty)

    let engine = CloudDefaultsStubEngine()
    let suite = "dev.ohmymac.tests.cov.cloud.cfg.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let cfgStore = CloudOAuthClientConfigStore(
      engine: engine,
      userDefaults: defaults,
      infoDictionary: [
        RemoteCloudProvider.googleDrive.officialClientIDPlistKey: "official_client_12345",
        RemoteCloudProvider.oneDrive.officialClientIDPlistKey: "bad",
      ]
    )
    #expect(cfgStore.status(for: .googleDrive).effectiveMode == .official)
    #expect(cfgStore.status(for: .oneDrive).effectiveMode == .unconfigured)
    #expect(throws: RemoteCloudError.self) {
      _ = try cfgStore.saveBYOClientID("bad", for: .dropbox)
    }
    _ = try cfgStore.saveBYOClientID("byo_client_12345", for: .googleDrive)
    #expect(cfgStore.status(for: .googleDrive).effectiveMode == .byo)
    _ = cfgStore.clearBYOClientID(for: .googleDrive)
    #expect(cfgStore.status(for: .googleDrive).effectiveMode == .official)
  }
}
