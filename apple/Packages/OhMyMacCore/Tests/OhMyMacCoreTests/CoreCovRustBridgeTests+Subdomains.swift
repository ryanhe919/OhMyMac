// 覆盖守护进程、智能养护对账、进程、恶意软件、实时防护、云盘、邮箱与隐私 Rust FFI 桥接测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 通过独立内存引擎与临时沙盒验证各子域 Rust FFI 桥接往返与错误映射。
@Suite("Coverage: Rust Bridge Subdomains", .serialized)
struct CoreCovRustBridgeSubdomainTests {
  /// 验证守护告警配置保存、告警评估与确认、沙盒废纸篓监听残留分析及只读计划任务往返。
  @Test("RustOhMyMacEngine+Daemon covers alerts, sandboxed trash watcher, and scheduled rules")
  func daemonBridgeAlertsWatcherAndSchedules() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-daemon-\(UUID().uuidString)", isDirectory: true)
    let fakeHome = sandbox.appendingPathComponent("Home", isDirectory: true)
    let fakeTrash = fakeHome.appendingPathComponent(".Trash", isDirectory: true)
    let fakeCaches = fakeHome.appendingPathComponent(
      "Library/Caches/com.cov.trashdemo", isDirectory: true)
    let trashedApp = fakeTrash.appendingPathComponent("TrashDemo.app/Contents", isDirectory: true)
    try FileManager.default.createDirectory(at: fakeCaches, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: trashedApp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let plistData = try PropertyListSerialization.data(
      fromPropertyList: [
        "CFBundleName": "TrashDemo",
        "CFBundleIdentifier": "com.cov.trashdemo",
        "CFBundleShortVersionString": "1.0.0",
      ],
      format: .xml,
      options: 0
    )
    try plistData.write(to: trashedApp.appendingPathComponent("Info.plist"))
    try Data(repeating: 0x41, count: 2_048).write(
      to: fakeCaches.appendingPathComponent("cache.bin")
    )

    var cfg = try engine.healthAlertConfig()
    cfg.memoryPressureSustainedSamples = 1
    cfg.lowDiskFreePercentThreshold = 20
    cfg.trashOverflowGBThreshold = 1
    let savedCfg = try engine.saveHealthAlertConfig(cfg)
    #expect(savedCfg.memoryPressureSustainedSamples == 1)

    let evalInput = HealthAlertEvaluationInput(
      startupDiskTotalBytes: 100_000_000_000,
      startupDiskFreeBytes: 5_000_000_000,
      trashTotalBytes: 2_000_000_000,
      memoryUsedPercent: 95,
      hungApps: [HungAppCandidate(pid: 8888, name: "HungDemo", bundleID: "com.cov.hung")],
      activeMalwareAlertCount: 1,
      nowEpochSecs: 1_800_000_000
    )
    let outcome = try engine.evaluateHealthAlerts(evalInput)
    #expect(!outcome.triggeredAlerts.isEmpty)
    if let firstAlert = outcome.triggeredAlerts.first {
      #expect(try engine.acknowledgeHealthAlert(alertID: firstAlert.id))
    }
    #expect(try !engine.listHealthAlerts(limit: 20, activeOnly: false).isEmpty)

    let started = try engine.startTrashAppWatcher(
      customTrashDir: fakeTrash.path, customHomeDir: fakeHome.path
    )
    #expect(started.isRunning)
    #expect(try engine.trashAppWatcherStatus().isRunning)
    let stopped = try engine.stopTrashAppWatcher()
    #expect(!stopped.isRunning)

    let offer = try engine.inspectTrashedAppNow(
      trashedAppPath: fakeTrash.appendingPathComponent("TrashDemo.app").path,
      homeDirOverride: fakeHome.path
    )
    let offers = try engine.listTrashAppLeftoverOffers(activeOnly: true)
    if let found = offer ?? offers.first {
      #expect(try engine.dismissTrashAppLeftoverOffer(offerID: found.id))
    }

    let rules = try engine.listScheduledTaskRules()
    #expect(rules.count == 2)
    for freq in ScheduleFrequency.allCases {
      var updated = rules[0]
      updated.frequency = freq
      updated.enabled = freq != .off
      let savedRule = try engine.saveScheduledTaskRule(updated)
      #expect(savedRule.readOnlyEnforced)
      #expect(savedRule.frequency == freq)
    }
    let execRes = try await engine.executeScheduledTask(
      kind: .malwareRuleDbCheck, nowEpochSecs: 1_800_000_100
    )
    #expect(execRes.filesDeletedCount == 0)
    #expect(try !engine.listScheduledTaskRuns(limit: 10).isEmpty)
    _ = try await engine.runDueScheduledTasks(nowEpochSecs: 1_800_000_200)
  }

  /// 验证智能养护扫描后的裁剪、路径对账、云盘驱逐对账与实时维度同步桥接。
  @Test("RustOhMyMacEngine+SmartCare covers prune, path reconcile, cloud evict, and live sync")
  func smartCareBridgeReconcileAndSync() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let prefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: true,
      includePerformance: true,
      includeUpdates: false,
      includeClutter: false,
      deepScanEnabled: false
    )
    let report = try await engine.runSmartCareScan(
      operationID: "cov-sc-reconcile", preferences: prefs, onProgress: nil
    )
    #expect(report.cards.count == 5)
    #expect(try engine.lastSmartCareReport() != nil)

    _ = try engine.pruneSmartCareReport(removedItemIDs: ["nonexistent-id"])
    _ = try engine.reconcileRemovedPaths(
      removedIDs: ["nonexistent-id"],
      removedPaths: ["/private/tmp/cov-gone.tmp"],
      trashEmptied: false
    )
    _ = try engine.reconcileEvictedCloudPaths(evictedPaths: ["/private/tmp/cov-evicted.bin"])
    _ = try await engine.syncSmartCareLiveDimensions(
      invalidateOutdatedCache: false, resolvedUpdateCount: 1
    )
    _ = try await engine.syncSmartCareSoftwareUpdates(installedCount: 12, outdatedIDs: ["app:1"])
    let score = try engine.macHealthScore()
    #expect(score.score <= 100)
  }

  /// 验证全局启动项只读扫描、实时进程采样与受保护 PID 1 拒绝终止桥接。
  @Test("RustOhMyMacEngine+Processes scans startup items and blocks PID 1 termination")
  func processesBridgeStartupAndProtectedPidGuard() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let startups = await engine.scanGlobalStartupItems()
    #expect(startups.scannedAtEpochSecs > 0)

    let procSnap = try await engine.sampleRunningProcesses()
    #expect(!procSnap.processes.isEmpty)

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.terminateProcess(
        pid: 1, signal: .gracefulTerminate, expectedName: "launchd", expectedExecutablePath: nil
      )
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.terminateProcess(
        pid: 1, signal: .forceKill, expectedName: "launchd", expectedExecutablePath: nil
      )
    }
  }

  /// 验证恶意软件与实时防护桥接的全模式扫描、白名单往返、错误拦截及增量缓存清理。
  @Test("RustOhMyMacEngine+Malware & RealtimeProtection cover scan modes, errors, and configs")
  func malwareAndRealtimeBridgeRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-mal-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }
    try Data("clean harmless text".utf8).write(to: sandbox.appendingPathComponent("clean.txt"))

    for mode in MalwareScanMode.allCases {
      let report = try await engine.scanMalware(
        MalwareScanRequest(mode: mode, customPaths: [sandbox.path], includeDefaultTargets: false),
        operationID: "cov-mal-\(mode.rawValue)",
        onProgress: nil
      )
      #expect(report.mode == mode)
    }
    #expect(engine.lastMalwareScanReport() != nil)
    _ = try engine.malwareStatus()
    #expect(try engine.listQuarantineEntries().isEmpty)

    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.quarantineMalwareFile(
        QuarantineFileRequest(
          filePath: "/System/Library/CoreServices/Finder.app",
          ruleID: "r1", ruleName: "R", family: "F", severity: .critical, reason: "test"
        )
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.restoreQuarantineEntry(entryID: "missing-q", addToWhitelist: false)
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.destroyQuarantineEntry(entryID: "missing-q", confirmed: false)
    }
    let pathWl = try engine.addMalwareWhitelist(
      matchKind: .canonicalPath, value: sandbox.path, note: "sandbox"
    )
    #expect(pathWl.matchKind == .canonicalPath)
    #expect(try engine.removeMalwareWhitelist(id: pathWl.id))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.addMalwareWhitelist(matchKind: .sha256, value: "not-hex", note: nil)
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.updateMalwareRulesFromURL("http://insecure.example.com/rules.json")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.importMalwareRuleBundleFile(
        path: "/private/tmp/missing-rules-\(UUID().uuidString).json")
    }

    for freq in PeriodicScanFrequency.allCases {
      let rtCfg = RealtimeProtectionConfig(
        enabled: false, periodicFrequency: freq, watchPaths: [sandbox.path]
      )
      let saved = try engine.saveRealtimeProtectionConfig(rtCfg)
      #expect(saved.periodicFrequency == freq)
    }
    #expect(try !engine.realtimeProtectionStatus().isRunning)
    #expect(try !engine.acknowledgeRealtimeAlert(alertID: "missing-alert"))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.quarantineRealtimeAlert(alertID: "missing-alert")
    }
    let incReport = try await engine.scanMalwareIncremental(
      IncrementalScanRequest(customPaths: [sandbox.path], includeDefaultTargets: false),
      operationID: "cov-inc"
    )
    #expect(incReport.newAlerts.isEmpty)
    _ = try engine.clearIncrementalScanCache()
  }

  /// 验证云盘、空间透镜、隐私、邮箱与第三方云盘桥接的过滤枚举与异常错误映射分支。
  @Test("RustOhMyMacEngine Cloud, SpaceLens, Privacy, Mail, and RemoteCloud bridge edge cases")
  func remainingSubdomainsBridgeErrorAndFilterPaths() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    for provider in CloudProviderKind.allCases where provider != .iCloudDrive {
      let cloud = try await engine.scanCloudStorage(
        CloudScanRequest(
          providerFilter: provider, minSizeBytes: 1_000_000_000, includeDataless: false, maxItems: 1
        ),
        operationID: "cov-cloud-\(provider.rawValue)"
      )
      #expect(cloud.items.count <= 1)
    }

    #expect(engine.spaceLensSessionSummary() == nil)
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.querySpaceLensLevel(sessionID: "missing-sess", path: "/tmp", limit: 10)
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.pruneSpaceLensPaths(
        sessionID: "missing-sess", removedPaths: [], failedCount: 0)
    }

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.cleanPrivacyTraces(findingIDs: [], dryRun: true, operationID: nil)
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.addCookieWhitelistDomain("   ")
    }

    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateMailServerConfig(
        MailServerConfig(
          preset: .customImap, email: "bad", imapHost: "localhost", tlsRequired: false)
      )
    }
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPMailboxName("a\r\nb") }
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPUIDs([]) }
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.buildIMAPQuotedString("a\nb") }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.buildIMAPHeaderFetchCommand(tag: "", uidSet: "1")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.buildIMAPMoveCommand(tag: "A1", uidSet: "1", targetMailbox: "a\nb")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateMailUnsubscribeURL("http://x.test")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateMailUnsubscribeResolvedIPs(["127.0.0.1"])
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.parseMailHeadersJSON("{not-an-array")
    }

    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudURL(provider: .googleDrive, rawURL: "http://evil.test/a")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudClientID(provider: .googleDrive, clientID: "bad")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudFileID(provider: .googleDrive, remoteID: "../evil")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudRedirectURI(provider: .oneDrive, rawURI: "http://evil.test")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemoteCloudPKCEVerifier("short")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.parseRemoteCloudQuotaJSON(provider: .dropbox, rawJSON: "not-json")
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.parseRemoteCloudFilesPageJSON(
        provider: .dropbox, rawJSON: "not-json", nowEpochSecs: 0
      )
    }
  }
}
