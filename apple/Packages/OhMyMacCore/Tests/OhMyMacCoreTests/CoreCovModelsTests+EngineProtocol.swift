// 覆盖核心引擎协议全部 15 个默认扩展实现的正例、负例、安全护栏与便捷重载契约。

import Foundation
import Testing

@testable import OhMyMacCore

/// 仅实现核心协议中无默认实现方法的最小测试引擎，用于精准验证全部协议默认扩展。
private struct BareDefaultEngine: OhMyMacEngineProtocol {
  let sampleSoftware: [SoftwareItem]
  let removableAllowed: Bool

  /// 创建最小协议默认实现测试引擎实例。
  init(sampleSoftware: [SoftwareItem] = [], removableAllowed: Bool = true) {
    self.sampleSoftware = sampleSoftware
    self.removableAllowed = removableAllowed
  }

  /// 返回最小健康状态快照。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "0.1.0", rustTarget: "aarch64-apple-darwin", hostArch: "aarch64",
      registeredProviders: [], uptimeMs: 1
    )
  }

  /// 返回预设软件缓存清单。
  func cachedSoftware() -> [SoftwareItem] { sampleSoftware }

  /// 返回预设软件扫描结果。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { sampleSoftware }

  /// 按预设开关返回或拒绝路径移除校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    guard removableAllowed else { throw OhMyMacEngineError.protectedPath(path) }
    return true
  }

  /// 返回空的应用存储分解结构。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: []
    )
  }

  /// 返回空的全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0,
      appCacheSummaries: [], orphanGroups: [], quickCleanItems: []
    )
  }

  /// 返回空的 Homebrew 过期包列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 模拟执行 Homebrew 升级并返回成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 返回未找到待取消操作的默认结果。
  func cancelOperation(operationID: String) -> Bool { false }
}

/// 验证核心引擎协议全部扩展默认实现的完整测试套件。
@Suite("Coverage: EngineProtocol Defaults")
struct CoreCovEngineProtocolDefaultsTests {
  /// 验证核心通用默认实现覆盖软件、清理、养护、维护、扩展、启动项与进程兜底契约。
  @Test("EngineProtocol+Defaults fulfills fallback contracts and validation boundaries")
  func coreProtocolDefaultsContract() async throws {
    let engine = BareDefaultEngine()

    #expect(
      try engine.reconcileRemovedPaths(removedIDs: [], removedPaths: [], trashEmptied: false) == nil
    )
    #expect(
      try engine.reconcileRemovedPaths(
        removedIDs: ["a"], removedPaths: ["/tmp/a"], trashEmptied: true) == nil)
    #expect(try engine.reconcileEvictedCloudPaths(evictedPaths: ["/tmp/c"]) == nil)
    #expect(
      try await engine.syncSmartCareLiveDimensions(
        invalidateOutdatedCache: true, resolvedUpdateCount: 1
      ) == nil
    )
    #expect(
      try await engine.syncSmartCareSoftwareUpdates(installedCount: 5, outdatedIDs: ["a"]) == nil
    )
    #expect(try await engine.enrichSoftwareSecurityMetadata(appIDs: nil, operationID: nil).isEmpty)

    let defaultCfg = engine.cleanupConfig()
    #expect(try engine.saveCleanupConfig(defaultCfg) == defaultCfg)
    let ignoredCfg = try engine.addCleanupIgnoredPath("/tmp/keep")
    #expect(ignoredCfg.ignoredPaths.contains("/tmp/keep"))
    #expect(engine.cachedCleanupReport() == nil)
    let deepReport = try await engine.scanDeepCleanup(config: nil, onProgress: nil)
    #expect(deepReport.items.isEmpty)
    let actionRes = await engine.executeCleanupAction(
      CleanupActionRequest(itemID: "x", action: .dockerImageRemove, resourceID: "r", targetPath: "")
    )
    #expect(!actionRes.succeeded)

    #expect(engine.isHomebrewInstalled())
    #expect(!engine.isMasInstalled())
    #expect(try await engine.inspectAppLaunchItems(appID: "a").isEmpty)
    let toggleReq = LaunchItemToggleRequest(
      operationID: "o1", label: "l", plistPath: "/tmp/l.plist", scope: .userAgent, enabled: true
    )
    #expect(try await engine.setLaunchItemEnabled(toggleReq, onLog: nil, onSudoPrompt: nil))
    #expect(try await engine.resetAppTccPermission(service: "Camera", bundleID: "com.a.b"))
    #expect(try await engine.clearAppDefaultsCache(bundleID: "com.a.b"))
    #expect(try await engine.checkMasOutdated().isEmpty)
    #expect(
      try await engine.runBrewUpgrade(operationID: "o", tokens: ["jq"], isCask: false, onLog: nil))
    #expect(
      try await engine.runBrewAdoptCask(
        operationID: "o", token: "raycast", appdir: nil, forceOverwrite: true,
        onLog: nil, onSudoPrompt: nil
      )
    )
    #expect(
      try await engine.runBrewInstall(
        operationID: "o", token: "jq", isCask: false, appdir: nil, onLog: nil, onSudoPrompt: nil
      )
    )
    #expect(try await engine.runBrewPin(token: "jq", isCask: false, pin: true))
    #expect(try await engine.runBrewCleanupTokens(operationID: "o", tokens: ["jq"], onLog: nil))
    #expect(try await engine.runMasUpgrade(operationID: "o", appIDs: [1], onLog: nil))
    #expect(try await engine.runMasInstall(operationID: "o", appID: 1, onLog: nil))
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runPkgInstaller(
        operationID: "o", pkgPath: "/tmp/a.pkg", onLog: nil, onSudoPrompt: nil
      )
    }
  }

  /// 验证引擎协议通用默认扩展的持久化活动、智能养护、维护、扩展与进程兜底契约。
  @Test("EngineProtocol+Defaults covers persistence, SmartCare, maintenance, extensions, and procs")
  func coreProtocolDefaultsPersistenceAndSystem() async throws {
    let engine = BareDefaultEngine()
    let act = try engine.recordActivity(
      NewActivityEvent(module: .cleanup, action: "clean", title: "Test")
    )
    #expect(act.id.hasPrefix("act:"))
    #expect(try engine.listActivities(limit: 10, module: nil).isEmpty)
    #expect(try engine.activitySummary().totalEvents == 0)
    #expect(try engine.clearActivities() == 0)
    #expect(try engine.listIgnoreRules(scope: nil).isEmpty)
    let rule = try engine.addIgnoreRule(
      NewIgnoreRule(scope: .global, matchKind: .exactId, target: "item-1")
    )
    #expect(rule.id.hasPrefix("ign:"))
    #expect(try !engine.removeIgnoreRule(id: rule.id))

    let prefs = try engine.smartCarePreferences()
    #expect(try engine.saveSmartCarePreferences(prefs) == prefs)
    #expect(try engine.loadPersistedSoftwareSnapshot().isEmpty)
    #expect(try engine.loadPersistedCleanupReport() == nil)
    let scReport = try await engine.runSmartCareScan(
      operationID: nil, preferences: nil, onProgress: nil)
    #expect(scReport.cards.count == SmartCareDimension.allCases.count)
    #expect(try engine.lastSmartCareReport() == nil)
    #expect(try engine.pruneSmartCareReport(removedItemIDs: ["a"]) == nil)
    #expect(try engine.macHealthScore().score == 100)

    #expect(await engine.maintenanceOverview().tasks.isEmpty)
    let mReq = MaintenanceRunRequest(taskIDs: [.freeUpRam])
    #expect(
      try await engine.runMaintenanceTasks(mReq, onLog: nil, onSudoPrompt: nil).results.isEmpty)
    #expect(try await engine.scanExtensions().items.isEmpty)
    let extToggle = try await engine.toggleExtension(
      extensionID: "e1", identifier: "id", enabled: true)
    #expect(!extToggle.succeeded)

    let removableExt = ExtensionItem(
      id: "e1", name: "Ext", category: .audioPlugin, scope: .user,
      path: "/tmp/a.component", canRemove: true, isProtected: false
    )
    let sysExt = ExtensionItem(
      id: "e2", name: "Sys", category: .audioPlugin, scope: .system,
      path: "/Library/a.component", canRemove: true, isProtected: false
    )
    #expect(try engine.validateRemovableExtension(removableExt))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemovableExtension(sysExt)
    }

    #expect(await engine.scanGlobalStartupItems().allItems.isEmpty)
    #expect(try await engine.sampleRunningProcesses().processes.isEmpty)
    let procRes = try await engine.terminateProcess(pid: 99999, signal: .gracefulTerminate)
    #expect(!procRes.succeeded)
  }

  /// 验证后台守护、恶意软件、实时防护、隐私、空间透镜、粉碎机、浏览器、指标、云盘与杂乱默认实现。
  @Test("EngineProtocol feature subdomain defaults enforce confirmation gates and return fallbacks")
  func subdomainProtocolDefaultsAndGuards() async throws {
    let engine = BareDefaultEngine()

    let alertCfg = try engine.healthAlertConfig()
    #expect(try engine.saveHealthAlertConfig(alertCfg) == alertCfg)
    let evalInput = HealthAlertEvaluationInput(
      startupDiskTotalBytes: 100, startupDiskFreeBytes: 50, trashTotalBytes: 0,
      memoryUsedPercent: 30
    )
    #expect(try engine.evaluateHealthAlerts(evalInput).triggeredAlerts.isEmpty)
    #expect(try engine.listHealthAlerts(limit: 5, activeOnly: true).isEmpty)
    #expect(try !engine.acknowledgeHealthAlert(alertID: "a1"))
    #expect(try !engine.startTrashAppWatcher(customTrashDir: nil, customHomeDir: nil).isRunning)
    #expect(try !engine.stopTrashAppWatcher().isRunning)
    #expect(try !engine.trashAppWatcherStatus().isRunning)
    #expect(
      try engine.inspectTrashedAppNow(trashedAppPath: "/tmp/A.app", homeDirOverride: nil) == nil)
    #expect(try engine.listTrashAppLeftoverOffers(activeOnly: true).isEmpty)
    #expect(try !engine.dismissTrashAppLeftoverOffer(offerID: "o1"))
    let rules = try engine.listScheduledTaskRules()
    #expect(rules.count == 2)
    let savedRule = try engine.saveScheduledTaskRule(rules[0])
    #expect(savedRule.readOnlyEnforced)
    #expect(try engine.listScheduledTaskRuns(limit: 5).isEmpty)
    let execRun = try await engine.executeScheduledTask(
      kind: .smartCareSilentScan, nowEpochSecs: 100)
    #expect(execRun.filesDeletedCount == 0)
    #expect(try await engine.runDueScheduledTasks(nowEpochSecs: 100).isEmpty)

    #expect(
      try await engine.scanMalware(MalwareScanRequest(), operationID: nil, onProgress: nil).threats
        .isEmpty)
    #expect(try engine.malwareStatus().quarantineCount == 0)
    #expect(engine.lastMalwareScanReport() == nil)
    #expect(try engine.listQuarantineEntries().isEmpty)
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.quarantineMalwareFile(
        QuarantineFileRequest(
          filePath: "/tmp/m", ruleID: "r", ruleName: "R", family: "F", severity: .high, reason: "x"
        )
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.restoreQuarantineEntry(entryID: "q1", addToWhitelist: false)
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.destroyQuarantineEntry(entryID: "q1", confirmed: false)
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.destroyQuarantineEntry(entryID: "q1", confirmed: true)
    }
    #expect(try engine.listMalwareWhitelist().isEmpty)
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.addMalwareWhitelist(matchKind: .sha256, value: "   ", note: nil)
    }
    let mwl = try engine.addMalwareWhitelist(matchKind: .sha256, value: "abcd", note: "ok")
    #expect(mwl.value == "abcd")
    #expect(try !engine.removeMalwareWhitelist(id: mwl.id))
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.updateMalwareRulesFromURL("http://insecure.example.com/rules.json")
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.updateMalwareRulesFromURL("https://example.com/rules.json")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.importMalwareRuleBundleFile(path: "/tmp/rules.bin")
    }

    let rtCfg = try engine.realtimeProtectionConfig()
    #expect(try engine.saveRealtimeProtectionConfig(rtCfg) == rtCfg)
    #expect(try !engine.startRealtimeProtection().isRunning)
    #expect(try !engine.stopRealtimeProtection().isRunning)
    #expect(try !engine.realtimeProtectionStatus().isRunning)
    #expect(try engine.listRealtimeAlerts(limit: 5, activeOnly: true).isEmpty)
    #expect(try !engine.acknowledgeRealtimeAlert(alertID: "a1"))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.quarantineRealtimeAlert(alertID: "a1")
    }
    #expect(
      try await engine.scanMalwareIncremental(IncrementalScanRequest(), operationID: nil)
        .newAlerts.isEmpty
    )
    #expect(try engine.clearIncrementalScanCache() == 0)
  }

  /// 验证隐私、空间透镜、粉碎机、浏览器、指标、云盘、杂乱整理、相似图与 TCC 协议默认扩展。
  @Test(
    "EngineProtocol privacy, space, shredder, browser, metrics, cloud, clutter, and TCC defaults")
  func subdomainProtocolDefaultsStorageAndPrivacy() async throws {
    let engine = BareDefaultEngine()
    #expect(try await engine.scanPrivacyTraces().findings.isEmpty)
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.cleanPrivacyTraces(findingIDs: [], dryRun: true, operationID: nil)
    }
    #expect(
      try await engine.cleanPrivacyTraces(findingIDs: ["f1"], dryRun: true, operationID: nil).dryRun
    )
    #expect(try engine.listCookieWhitelist().isEmpty)
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.addCookieWhitelistDomain("   ")
    }
    #expect(try engine.addCookieWhitelistDomain("Example.COM") == ["example.com"])
    #expect(try engine.removeCookieWhitelistDomain("example.com").isEmpty)

    let sp = try await engine.scanSpaceLens(rootPath: "/tmp", operationID: nil, onProgress: nil)
    #expect(sp.rootPath == "/tmp")
    #expect(try engine.querySpaceLensLevel(sessionID: "s1", path: "/tmp", limit: 10).nodes.isEmpty)
    #expect(try engine.pruneSpaceLensPaths(sessionID: "s1", removedPaths: []).totalFiles == 0)
    #expect(engine.spaceLensSessionSummary() == nil)

    #expect(try await engine.inspectShredTargets(paths: []).allowedCount == 0)
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.executeShredTargets(
        paths: ["/tmp/x"], mode: .singlePassRandom, confirmedIrreversible: false
      )
    }
    #expect(
      try await engine.executeShredTargets(
        paths: [], mode: .threePassRandom, confirmedIrreversible: true
      ).mode == .threePassRandom
    )

    #expect(engine.browserCareOverview().totalTabs == 0)
    let bcRes = try await engine.executeBrowserCareAction(
      BrowserCareActionRequest(action: .closeDuplicates)
    )
    #expect(!bcRes.succeeded)
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.registerBrowserCareHost(BrowserCareRegisterRequest(extensionID: "bad"))
    }
    #expect(
      try engine.registerBrowserCareHost(
        BrowserCareRegisterRequest(extensionID: String(repeating: "a", count: 32))
      ).isEmpty
    )
    #expect(try engine.unregisterBrowserCareHost(browsers: [.chrome]).isEmpty)

    #expect(await engine.sampleSystemMetrics(mode: .activePopover).mode == .activePopover)
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runNetworkSpeedTest()
    }
    #expect(try await engine.scanCloudStorage().items.isEmpty)
    #expect(await engine.listClutterVolumes().isEmpty)
    #expect(try await engine.scanClutter(ClutterScanRequest(), onProgress: nil).downloads.isEmpty)
    #expect(
      try await engine.scanSimilarImages(
        scanRoots: [], sensitivity: .balanced, operationID: nil, onProgress: nil
      ).groups.isEmpty
    )
    let tccReport = await engine.auditGlobalTccPermissions()
    #expect(tccReport.scannedAtEpochSecs >= 0)
  }

  /// 验证第三方云盘协议默认实现的 OAuth 描述符、白名单 URL、文件标识、回调 URI、PKCE 及 JSON 兜底。
  @Test("EngineProtocol+RemoteCloud validates URLs, client IDs, file IDs, redirect URIs, and PKCE")
  func remoteCloudProtocolDefaultsValidation() async throws {
    let engine = BareDefaultEngine()
    for provider in RemoteCloudProvider.allCases {
      let desc = engine.remoteCloudOAuthDescriptor(provider: provider)
      #expect(desc.pkceRequired)
      #expect(!desc.allowedHosts.isEmpty)
    }

    #expect(
      try engine.validateRemoteCloudURL(
        provider: .googleDrive, rawURL: "https://www.googleapis.com:443/drive/v3/files"
      ).contains("googleapis.com")
    )
    let badURLs = [
      "http://www.googleapis.com/drive/v3/files",
      "https://www.googleapis.com",
      "https://user@www.googleapis.com/drive/v3/files",
      "https://www.googleapis.com:8443/drive/v3/files",
      "https://www.googleapis.com./drive/v3/files",
      "https://evil.example.com/drive/v3/files",
      "https://www.googleapis.com/a#frag",
    ]
    for bad in badURLs {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudURL(provider: .googleDrive, rawURL: bad)
      }
    }

    #expect(
      try engine.validateRemoteCloudClientID(provider: .googleDrive, clientID: "  12345678.apps  ")
        == "12345678.apps"
    )
    for badCID in ["short", "bad space id!", "GOCSPX-secret123", "ya29.token123"] {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudClientID(provider: .googleDrive, clientID: badCID)
      }
    }

    #expect(
      try engine.validateRemoteCloudFileID(provider: .googleDrive, remoteID: "file_123")
        == "file_123")
    #expect(
      try engine.validateRemoteCloudFileID(provider: .dropbox, remoteID: "id:abc123") == "id:abc123"
    )
    #expect(
      try engine.validateRemoteCloudFileID(provider: .dropbox, remoteID: "/Docs/a.pdf")
        == "/Docs/a.pdf")
    for badID in ["", ".", "..", "a..b", "a?b=1", "a/b", "a b"] {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudFileID(provider: .googleDrive, remoteID: badID)
      }
    }
    for badDropbox in ["id:", "id:a/b", "relative/path", "/a/./b"] {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemoteCloudFileID(provider: .dropbox, remoteID: badDropbox)
      }
    }
  }

  /// 验证第三方云盘协议默认实现的回调 URI、PKCE 校验、脱敏与 JSON 解析分析兜底。
  @Test("EngineProtocol+RemoteCloud validates redirect URIs, PKCE, redaction, and JSON parsers")
  func remoteCloudProtocolDefaultsRedirectAndParsing() async throws {
    let engine = BareDefaultEngine()
    #expect(
      try engine.validateRemoteCloudRedirectURI(
        provider: .googleDrive, rawURI: "http://127.0.0.1:43210/oauth/callback"
      ) == "http://127.0.0.1:43210/oauth/callback"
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
        provider: .googleDrive, rawURI: "https://evil.test/cb"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudRedirectURI(
        provider: .dropbox, rawURI: "ohmymac://oauth/callback/wrong"
      )
    }

    #expect(try engine.validateRemoteCloudPKCEVerifier(String(repeating: "A", count: 43)))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudPKCEVerifier("too-short")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudPKCEVerifier(String(repeating: "!", count: 50))
    }

    #expect(
      engine.redactRemoteCloudText("token=secret123", extraSecrets: ["secret123"]).contains(
        "[REDACTED]"))
    #expect(
      try engine.parseRemoteCloudQuotaJSON(provider: .dropbox, rawJSON: "{}").provider == .dropbox)
    #expect(
      try engine.parseRemoteCloudFilesPageJSON(provider: .dropbox, rawJSON: "{}", nowEpochSecs: 0)
        .files.isEmpty
    )
    let report = try await engine.analyzeRemoteCloudFiles(
      provider: .dropbox,
      quota: RemoteCloudQuota(provider: .dropbox),
      files: [],
      config: RemoteCloudScanConfig()
    )
    #expect(report.totalScannedFiles == 0)
  }

  /// 验证邮箱协议默认实现的预设目录、IMAPS 校验、防 CRLF 引号与 SSRF 域名/IP 守卫。
  @Test("EngineProtocol+Mail validates IMAPS config, IMAP commands, and unsubscribe SSRF guards")
  func mailProtocolDefaultsValidation() async throws {
    let engine = BareDefaultEngine()
    #expect(engine.listMailProviderPresets().count == MailProviderPresetKind.allCases.count)

    let validCfg = try engine.validateMailServerConfig(
      MailServerConfig(preset: .iCloud, email: "user@icloud.com", imapHost: "")
    )
    #expect(validCfg.imapHost == "imap.mail.me.com")
    #expect(validCfg.archiveMailbox == "Archive")

    let badConfigs = [
      MailServerConfig(
        preset: .iCloud, email: "user@icloud.com", imapHost: "imap.mail.me.com", tlsRequired: false),
      MailServerConfig(
        preset: .iCloud, email: "user@icloud.com", imapHost: "imap.mail.me.com", imapPort: 143),
      MailServerConfig(preset: .iCloud, email: "bad-email", imapHost: "imap.mail.me.com"),
      MailServerConfig(preset: .customImap, email: "u@a.com", imapHost: "localhost"),
      MailServerConfig(preset: .customImap, email: "u@a.com", imapHost: "127.0.0.1"),
      MailServerConfig(preset: .customImap, email: "u@a.com", imapHost: "0x7f.0x00.0x00.0x01"),
      MailServerConfig(preset: .customImap, email: "u@a.com", imapHost: "mail.local"),
    ]
    for cfg in badConfigs {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateMailServerConfig(cfg)
      }
    }

    #expect(try engine.validateIMAPMailboxName(" Archive ") == "Archive")
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPMailboxName("Bad\"Box") }
    #expect(try engine.validateIMAPUIDs([3, 1, 3, 2]) == "1,2,3")
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPUIDs([]) }
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPUIDs([0, 1]) }
    #expect(try engine.buildIMAPQuotedString("a\"b\\c") == "\"a\\\"b\\\\c\"")
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.buildIMAPQuotedString("a\r\nb") }
    #expect(try engine.buildIMAPHeaderFetchCommand(tag: "A1", uidSet: "1,2").contains("BODY.PEEK"))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.buildIMAPHeaderFetchCommand(tag: "", uidSet: "1")
    }
    #expect(
      try engine.buildIMAPMoveCommand(tag: "A2", uidSet: "1", targetMailbox: "Trash")
        == "A2 UID MOVE 1 \"Trash\""
    )

    #expect(
      try engine.validateMailUnsubscribeURL("https://lists.example.com/unsub?id=1")
        == "https://lists.example.com/unsub?id=1"
    )
    for badUnsub in [
      "http://lists.example.com/unsub",
      "https://lists.example.com:8443/unsub",
      "https://127.0.0.1/unsub",
      "https://internal.local/unsub",
    ] {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateMailUnsubscribeURL(badUnsub)
      }
    }

    #expect(try engine.validateMailUnsubscribeResolvedIPs(["93.184.216.34", "2606:2800:220:1::1"]))
    for badIPs in [
      [], ["127.0.0.1"], ["10.0.0.1"], ["192.168.1.1"], ["169.254.169.254"], ["::1"], ["fe80::1"],
      ["2001:db8::1"], ["not-an-ip"],
    ] {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateMailUnsubscribeResolvedIPs(badIPs)
      }
    }

    #expect(
      engine.redactMailSecrets("A1 LOGIN u@a.com mypass", extraSecrets: []).contains("[REDACTED]"))
    #expect(try engine.parseMailHeadersJSON("[]").isEmpty)
    let report = try await engine.analyzeMailEnvelopes(
      accountID: "acc", accountEmail: "u@a.com", provider: .iCloud, envelopes: [],
      config: MailScanConfig()
    )
    #expect(report.totalScannedMessages == 0)
  }
}
