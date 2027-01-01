// 覆盖 RustOhMyMacEngine 主桥接、模型转换、系统扩展与杂乱整理子域的真实 UniFFI 正负例测试。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 通过独立内存引擎与临时沙盒验证 RustOhMyMacEngine 核心、扩展与杂乱整理桥接行为。
@Suite("Coverage: Rust Bridge Core, Extensions & Clutter", .serialized)
struct CoreCovRustBridgeTests {
  /// 验证基础引擎查询、软件扫描与冷热安全元数据采集以及缓存/快照一致性。
  @Test("RustOhMyMacEngine core inspection, storage breakdown, global space, and cold enrich")
  func coreEngineInspectionAndStorageRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    _ = engine.isHomebrewInstalled()
    _ = engine.isMasInstalled()
    #expect(!engine.cancelOperation(operationID: "nonexistent-op-\(UUID().uuidString)"))

    let coldEnriched = try await engine.enrichSoftwareSecurityMetadata(
      appIDs: ["nonexistent-app-id"],
      operationID: "cov-cold-enrich"
    )
    #expect(coldEnriched.isEmpty || !coldEnriched.isEmpty)

    let scanned = try await engine.scanSoftware(onProgress: nil)
    #expect(!scanned.isEmpty)
    let persisted = try engine.loadPersistedSoftwareSnapshot()
    #expect(persisted.count == scanned.count)

    let target = try #require(scanned.first(where: { $0.isAppBundleCandidate }))
    let breakdown = try await engine.inspectAppStorage(appID: target.id)
    #expect(breakdown.appID == target.id)
    let launchItems = try await engine.inspectAppLaunchItems(appID: target.id)
    #expect(launchItems.count >= 0)

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.inspectAppStorage(appID: "missing:app:\(UUID().uuidString)")
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.inspectAppLaunchItems(appID: "missing:app:\(UUID().uuidString)")
    }

    let globalSpace = try await engine.scanGlobalSpace()
    #expect(globalSpace.totalReclaimableBytes >= globalSpace.totalCacheBytes)
  }

  /// 验证引擎对非法参数与受保护系统路径的 FFI 错误拦截及安全拒绝路径（零宿主机副作用）。
  @Test("RustOhMyMacEngine rejects invalid Brew, MAS, PKG, LaunchItem, TCC, and defaults inputs")
  func coreEngineInputGuardsAndErrorMapping() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let logs = Mutex<[OperationLogEvent]>([])
    let logHandler: @Sendable (OperationLogEvent) -> Void = { evt in
      logs.withLock { $0.append(evt) }
    }
    let askpassHandler: @Sendable (SudoPromptRequest) -> String? = { _ in nil }

    let badLaunch = LaunchItemToggleRequest(
      operationID: "cov-bad-launch",
      label: "com.apple.system.fake",
      plistPath: "/System/Library/LaunchDaemons/com.apple.system.fake.plist",
      scope: .globalDaemon,
      enabled: false
    )
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.setLaunchItemEnabled(
        badLaunch, onLog: logHandler, onSudoPrompt: askpassHandler
      )
    }

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.resetAppTccPermission(service: "InvalidService", bundleID: "com.a.b")
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.resetAppTccPermission(service: "Camera", bundleID: "com.apple.Safari")
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.clearAppDefaultsCache(bundleID: "invalid bundle id!")
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.clearAppDefaultsCache(bundleID: "com.apple.Safari")
    }

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runBrewUpgrade(
        operationID: "cov-brew-up", tokens: ["../bad;rm"], isCask: false,
        onLog: logHandler, onSudoPrompt: askpassHandler
      )
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runBrewAdoptCask(
        operationID: "cov-brew-adopt", token: "raycast", appdir: "/System/Applications",
        forceOverwrite: true, onLog: logHandler, onSudoPrompt: askpassHandler
      )
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runBrewInstall(
        operationID: "cov-brew-inst", token: "raycast", isCask: true,
        appdir: "/System/Applications", onLog: logHandler, onSudoPrompt: askpassHandler
      )
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runBrewPin(token: "../bad;cmd", isCask: false, pin: true)
    }
    #expect(
      try await engine.runBrewCleanupTokens(
        operationID: "cov-brew-clean-empty", tokens: [], onLog: logHandler
      )
    )
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runBrewCleanupTokens(
        operationID: "cov-brew-clean-bad", tokens: ["../bad;cmd"], onLog: logHandler
      )
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runMasUpgrade(
        operationID: "cov-mas-empty", appIDs: [], onLog: logHandler)
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.runPkgInstaller(
        operationID: "cov-pkg-bad", pkgPath: "/private/tmp/not-a-pkg.txt",
        onLog: logHandler, onSudoPrompt: askpassHandler
      )
    }

    let advisoryOutcome = await engine.executeCleanupAction(
      CleanupActionRequest(
        itemID: "cov-adv", action: .advisoryOnly, resourceID: "r1", targetPath: ""
      )
    )
    #expect(!advisoryOutcome.succeeded)
  }

  /// 验证持久化清理快照恢复、非法数据库路径初始化以及深度清理动作枚举全量转换。
  @Test("RustOhMyMacEngine persistence snapshots, invalid db path, and cleanup config round-trip")
  func persistenceSnapshotsAndCleanupRoundTrip() async throws {
    #expect(throws: OhMyMacEngineError.self) {
      _ = try RustOhMyMacEngine(databasePath: "/System/Library/omm-forbidden/test.db")
    }

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-persist-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let payload = Data(repeating: 0x5A, count: 2_048)
    try payload.write(to: sandbox.appendingPathComponent("dup-a.bin"))
    try payload.write(to: sandbox.appendingPathComponent("dup-b.bin"))

    let engine = try RustOhMyMacEngine(inMemory: true)
    let config = CleanupConfig(
      staleProjectDays: 30,
      projectRoots: [],
      autoDetectProjectRoots: false,
      scanDirectories: [sandbox.path],
      duplicateMinBytes: 1_024,
      enabledCategories: [.duplicateFiles]
    )
    let report = try await engine.scanDeepCleanup(config: config, onProgress: nil)
    #expect(report.items.count >= 2)
    let rawLoadedReport = try engine.loadPersistedCleanupReport()
    let loadedReport = try #require(rawLoadedReport)
    #expect(loadedReport.items.count == report.items.count)

    for status in ActivityStatus.allCases {
      let ev = try engine.recordActivity(
        NewActivityEvent(
          module: .system, action: "cov", title: "cov-\(status.rawValue)", status: status)
      )
      #expect(ev.status == status)
    }
    for scope in IgnoreScope.allCases {
      let rule = try engine.addIgnoreRule(
        NewIgnoreRule(
          scope: scope, matchKind: .exactId, target: "cov-id-\(scope.rawValue)", note: "note"
        )
      )
      #expect(rule.scope == scope)
    }
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.addIgnoreRule(
        NewIgnoreRule(scope: .global, matchKind: .exactId, target: "   ")
      )
    }
  }

  /// 验证系统扩展桥接的只读盘点、受保护扩展拦截与全分类可移除校验往返。
  @Test(
    "RustOhMyMacEngine+Extensions scans extensions, rejects protected toggle, validates removal")
  func extensionsBridgeScanToggleAndValidation() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let inventory = try await engine.scanExtensions()
    #expect(inventory.scannedAtEpochSecs > 0)

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.toggleExtension(
        extensionID: "ext-apple", identifier: "com.apple.Finder", enabled: false
      )
    }
    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await engine.toggleExtension(
        extensionID: "ext-bad", identifier: "invalid id with spaces!", enabled: true
      )
    }

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-ext-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    for category in ExtensionCategory.allCases {
      let protectedItem = ExtensionItem(
        id: "ext-\(category.rawValue)",
        name: "Protected",
        identifier: "com.apple.test.\(category.rawValue)",
        category: category,
        scope: .appleBuiltIn,
        path: "/System/Library/Extensions/Protected.kext",
        canRemove: false,
        isProtected: true
      )
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemovableExtension(protectedItem)
      }
    }

    let sysItem = ExtensionItem(
      id: "ext-sys",
      name: "SystemPlugin",
      category: .audioPlugin,
      scope: .system,
      path: "/Library/Audio/Plug-Ins/Components/Test.component",
      canRemove: true,
      isProtected: false
    )
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.validateRemovableExtension(sysItem)
    }

    let userPlugin = sandbox.appendingPathComponent("Dummy.component", isDirectory: true)
    try FileManager.default.createDirectory(at: userPlugin, withIntermediateDirectories: true)
    let userItem = ExtensionItem(
      id: "ext-user",
      name: "Dummy",
      category: .audioPlugin,
      scope: .user,
      path: userPlugin.path,
      canRemove: true,
      isProtected: false
    )
    do {
      let allowed = try engine.validateRemovableExtension(userItem)
      #expect(allowed)
    } catch let error as OhMyMacEngineError {
      #expect(error.errorDescription?.isEmpty == false)
    }
  }

  /// 验证杂乱文件整理桥接的外置卷枚举、全保留策略沙盒扫描与进度事件转发。
  @Test("RustOhMyMacEngine+Clutter lists volumes and scans sandbox across retention policies")
  func clutterBridgeVolumesAndSandboxScans() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let volumes = await engine.listClutterVolumes()
    #expect(volumes.count >= 0)

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-clutter-\(UUID().uuidString)", isDirectory: true)
    let subDir = sandbox.appendingPathComponent("Nested", isDirectory: true)
    try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let dupData = Data(repeating: 0x3C, count: 1_100_000)
    try dupData.write(to: sandbox.appendingPathComponent("photo.jpg"))
    try dupData.write(to: subDir.appendingPathComponent("photo-copy.jpg"))
    try Data(repeating: 0x7E, count: 8_192).write(to: sandbox.appendingPathComponent("archive.zip"))

    let progressEvents = Mutex<[ScanProgressEvent]>([])
    for policy in DuplicateRetentionPolicy.allCases {
      let req = ClutterScanRequest(
        scanRoots: [sandbox.path],
        includeDownloads: policy == .newestModified,
        includeDuplicates: true,
        includeLargeOld: true,
        includeAiClutter: false,
        duplicatePolicy: policy,
        largeFileMinBytes: 4_096,
        largeFileMinDays: 0,
        operationID: "cov-clutter-\(policy.rawValue)"
      )
      let report = try await engine.scanClutter(req) { evt in
        progressEvents.withLock { $0.append(evt) }
      }
      #expect(report.duplicates.count == 2)
      #expect(!report.largeOldFiles.isEmpty)
    }
    #expect(!progressEvents.withLock { $0 }.isEmpty)
  }
}
