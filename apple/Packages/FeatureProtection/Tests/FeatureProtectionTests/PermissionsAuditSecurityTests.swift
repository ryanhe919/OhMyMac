// 验证 TCC 只读审计零篡改不变量、防命令注入白名单拦截以及禁止撤销 Apple 系统进程的安全护栏。

import CryptoKit
import Foundation
import OhMyMacCore
import SQLite3
import Testing

@testable import FeatureProtection

/// 捕获任何越界抵达底层引擎的 TCC 权限撤销调用以验证前置安全拦截。
private final class SpyTccEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private var calls: [(service: String, bundleID: String)] = []

  /// 返回曾传入底层引擎的全部撤销调用参数列表。
  var recordedCalls: [(service: String, bundleID: String)] {
    lock.withLock { calls }
  }

  /// 返回默认健康信息。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 返回空缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空软件扫描清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }

  /// 默认放行测试路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空存储明细。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: []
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

  /// 返回空过期包列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 返回模拟升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 返回模拟取消成功。
  func cancelOperation(operationID: String) -> Bool { true }

  /// 记录任何穿透前置校验抵达引擎层的 TCC 撤销调用。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    lock.withLock { calls.append((service, bundleID)) }
    return true
  }
}

/// 覆盖只读 TCC 数据库防篡改、恶意参数防注入与 Apple 系统进程防误撤的安全对抗测试套件。
@Suite("Security: FeatureProtection TCC Audit & Revocation Guards")
struct PermissionsAuditSecurityTests {
  /// 验证只读审计可在 0444 权限文件与 0555 只读目录中成功读取且零修改文件字节、时间戳或生成日志伴生文件。
  @Test(
    "TccPermissionInspector never mutates TCC.db, succeeds on 0444 DB, and creates zero WAL/SHM")
  func readOnlyAuditNeverMutatesDatabaseOrCreatesJournals() async throws {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.standardizedFileURL
      .appendingPathComponent("omm-tcc-sec-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    let canonicalDir = dir.resolvingSymlinksInPath()
    let dbURL = canonicalDir.appendingPathComponent("TCC.db")

    defer {
      try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: canonicalDir.path)
      try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: dbURL.path)
      try? fm.removeItem(at: canonicalDir)
    }

    var db: OpaquePointer?
    #expect(sqlite3_open(dbURL.path, &db) == SQLITE_OK)
    let setupSQL = """
      PRAGMA journal_mode=DELETE;
      CREATE TABLE access (
        service TEXT NOT NULL,
        client TEXT NOT NULL,
        client_type INTEGER NOT NULL DEFAULT 0,
        auth_value INTEGER NOT NULL,
        last_modified INTEGER
      );
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.safe.camera', 0, 2, 1766550000);
      INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'com.safe.camera', 0, 2, 1766550001);
      """
    #expect(sqlite3_exec(db, setupSQL, nil, nil, nil) == SQLITE_OK)
    sqlite3_close(db)

    let originalBytes = try Data(contentsOf: dbURL)
    let originalDigest = SHA256.hash(data: originalBytes).map { String(format: "%02x", $0) }
      .joined()
    let originalMtime = try fm.attributesOfItem(atPath: dbURL.path)[.modificationDate] as? Date

    try fm.setAttributes([.posixPermissions: 0o444], ofItemAtPath: dbURL.path)
    try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: canonicalDir.path)

    let report = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: dbURL.path,
      systemDBPath: canonicalDir.appendingPathComponent("nonexistent-sys.db").path,
      bundleInstallResolver: { _ in nil }
    )

    #expect(!report.userDBRestricted)
    #expect(report.entries.count == 2)
    #expect(report.totalAllowedCount == 2)

    let afterBytes = try Data(contentsOf: dbURL)
    let afterDigest = SHA256.hash(data: afterBytes).map { String(format: "%02x", $0) }.joined()
    let afterMtime = try fm.attributesOfItem(atPath: dbURL.path)[.modificationDate] as? Date
    let dirEntries = try fm.contentsOfDirectory(atPath: canonicalDir.path)

    #expect(afterBytes == originalBytes)
    #expect(afterDigest == originalDigest)
    #expect(afterMtime == originalMtime)
    #expect(dirEntries == ["TCC.db"])
    #expect(
      !dirEntries.contains {
        $0.hasSuffix("-wal") || $0.hasSuffix("-shm") || $0.hasSuffix("-journal")
      })
  }

  /// 验证服务名与 Bundle ID 白名单在抵达 tccutil 前严格拦截命令注入与畸形参数。
  @MainActor
  @Test("Revocation validator and store reject shell metacharacters, wildcards, and invalid IDs")
  func rejectsInvalidServicesAndShellMetacharacterBundleIDs() async {
    let invalidServices = [
      "",
      "All",
      "SystemPolicyAllFiles",
      "kTCCServiceSystemPolicyAllFiles",
      "Camera; rm -rf /",
      "$(whoami)",
      "`id`",
      "Camera|cat /etc/passwd",
      "Camera\nid",
      "../Camera",
      " Camera ",
      "kTCCServiceCamera",
      "UnknownCustomService",
    ]
    for service in invalidServices {
      #expect(throws: OhMyMacEngineError.self) {
        try TccPermissionInspector.validateRevocation(service: service, bundleID: "com.example.app")
      }
    }
    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(
        service: "SystemPolicyAllFiles",
        bundleID: "com.nssurge.surge-mac"
      )
    }

    let overlongBundle = "com." + String(repeating: "a", count: 260)
    let invalidBundleIDs = [
      "",
      "-evil.bundle",
      "--help",
      "nodots",
      ".leading.dot",
      "trailing.dot.",
      "com..double",
      "com.evil;rm -rf /",
      "com.evil$(id)",
      "com.evil`whoami`",
      "com.evil|sh",
      "com.evil&bg",
      "com.evil space",
      "com.evil\nline",
      "/usr/bin/python3",
      "com.evil/path",
      "com.evil'quote",
      overlongBundle,
    ]
    for bundleID in invalidBundleIDs {
      #expect(!TccPermissionInspector.isValidBundleIdentifier(bundleID))
      #expect(throws: OhMyMacEngineError.self) {
        try TccPermissionInspector.validateRevocation(service: "Camera", bundleID: bundleID)
      }
    }

    let spyEngine = SpyTccEngine()
    let store = ProtectionStore(
      engine: spyEngine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())
    let injectedEntry = TccAuditEntry(
      clientBundleID: "com.evil;rm -rf /",
      clientDisplayName: "Injected",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: true,
      scope: .user,
      riskLevel: .high,
      settingsURL: nil,
      canRevokeViaTccutil: true
    )

    let ok = await store.revokePermission(entry: injectedEntry)
    #expect(!ok)
    #expect(store.lastError != nil)
    #expect(spyEngine.recordedCalls.isEmpty)
  }

  /// 验证 Apple 系统内置进程（com.apple.*）及系统设置独占项在各层均被阻断通过 tccutil 撤销。
  @MainActor
  @Test(
    "Apple system processes (com.apple.*) and System Settings-only grants are blocked from tccutil")
  func blocksRevokingAppleSystemProcessesAndSettingsOnlyGrants() async {
    let appleBundles = [
      "com.apple.finder",
      "com.apple.Safari",
      "COM.APPLE.TERMINAL",
      "com.apple.dt.Xcode",
    ]
    for bundleID in appleBundles {
      #expect(TccPermissionInspector.isAppleSystemBundleID(bundleID))
      #expect(throws: OhMyMacEngineError.self) {
        try TccPermissionInspector.validateRevocation(service: "Camera", bundleID: bundleID)
      }
    }

    let spyEngine = SpyTccEngine()
    let store = ProtectionStore(
      engine: spyEngine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())

    let spoofedAppleEntry = TccAuditEntry(
      clientBundleID: "com.apple.Safari",
      clientDisplayName: "Safari",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: true,
      scope: .user,
      riskLevel: .high,
      settingsURL: nil,
      isInstalled: true,
      isAppleSystemApp: true,
      canRevokeViaTccutil: true
    )
    let singleBlocked = await store.revokePermission(entry: spoofedAppleEntry)
    #expect(!singleBlocked)
    #expect(store.lastError != nil)

    let appleApp = TccAppPermissionSummary(
      clientBundleID: "com.apple.Safari",
      displayName: "Safari",
      entries: [spoofedAppleEntry],
      allowedCount: 1,
      criticalCount: 0,
      isInstalled: true,
      isAppleSystemApp: true
    )
    store.requestBatchRevoke(for: appleApp)
    #expect(store.pendingBatchRevoke == nil)
    let batchCount = await store.revokeAllPermissions(for: appleApp)
    #expect(batchCount == 0)

    let spoofedFdaEntry = TccAuditEntry(
      clientBundleID: "com.nssurge.surge-mac",
      clientDisplayName: "Surge",
      service: "kTCCServiceSystemPolicyAllFiles",
      tccutilServiceName: "SystemPolicyAllFiles",
      serviceDisplayName: "Full Disk Access",
      symbolName: "externaldrive.badge.checkmark",
      allowed: true,
      scope: .system,
      riskLevel: .critical,
      settingsURL: URL(
        string:
          "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles"
      ),
      isInstalled: true,
      canRevokeViaTccutil: true
    )
    let fdaBlocked = await store.revokePermission(entry: spoofedFdaEntry)
    #expect(!fdaBlocked)
    let spoofedFdaApp = TccAppPermissionSummary(
      clientBundleID: "com.nssurge.surge-mac",
      displayName: "Surge",
      entries: [spoofedFdaEntry],
      allowedCount: 1,
      criticalCount: 1,
      isInstalled: true
    )
    let batchFdaCount = await store.revokeAllPermissions(for: spoofedFdaApp)
    #expect(batchFdaCount == 0)
    #expect(spyEngine.recordedCalls.isEmpty)
  }

  /// 验证无读取权限的 000 数据库、含 URI 注入字符路径及损坏非 SQLite 文件均按安全失败关闭处理。
  @Test(
    "Unreadable chmod 000 DB, special URI path characters, and corrupt DB file fail closed safely")
  func unreadableSpecialUriPathAndCorruptDatabaseSecurity() async throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.standardizedFileURL
      .appendingPathComponent("omm-tcc-sec-edge-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    let canonicalRoot = root.resolvingSymlinksInPath()
    let unreadableURL = canonicalRoot.appendingPathComponent("locked-TCC.db")
    let lockedDir = canonicalRoot.appendingPathComponent("locked-dir", isDirectory: true)
    let lockedDirDB = lockedDir.appendingPathComponent("TCC.db")
    let corruptURL = canonicalRoot.appendingPathComponent("corrupt-TCC.db")
    let specialDir = canonicalRoot.appendingPathComponent(
      "dir ?mode=rw#frag %20", isDirectory: true)
    let specialDBURL = specialDir.appendingPathComponent("TCC.db")

    defer {
      try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: lockedDir.path)
      try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: unreadableURL.path)
      try? fm.removeItem(at: canonicalRoot)
    }

    try Data("placeholder".utf8).write(to: unreadableURL)
    try fm.setAttributes([.posixPermissions: 0o000], ofItemAtPath: unreadableURL.path)

    try fm.createDirectory(at: lockedDir, withIntermediateDirectories: true)
    try Data("placeholder".utf8).write(to: lockedDirDB)
    try fm.setAttributes([.posixPermissions: 0o000], ofItemAtPath: lockedDir.path)

    let unreadableReport = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: unreadableURL.path,
      systemDBPath: lockedDirDB.path,
      bundleInstallResolver: { _ in nil }
    )
    #expect(unreadableReport.userDBRestricted)
    #expect(unreadableReport.systemDBRestricted)
    #expect(unreadableReport.entries.isEmpty)

    try Data("this is definitely not a valid sqlite database file".utf8).write(to: corruptURL)
    let corruptReport = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: corruptURL.path,
      systemDBPath: canonicalRoot.appendingPathComponent("missing.db").path,
      bundleInstallResolver: { _ in nil }
    )
    #expect(corruptReport.userDBRestricted)
    #expect(corruptReport.entries.isEmpty)

    try fm.createDirectory(at: specialDir, withIntermediateDirectories: true)
    var db: OpaquePointer?
    #expect(sqlite3_open(specialDBURL.path, &db) == SQLITE_OK)
    let sql = """
      CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, auth_value INTEGER NOT NULL);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.uri.escaped', 2);
      """
    #expect(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
    sqlite3_close(db)

    let specialReport = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: specialDBURL.path,
      systemDBPath: canonicalRoot.appendingPathComponent("missing.db").path,
      bundleInstallResolver: { _ in nil }
    )
    #expect(!specialReport.userDBRestricted)
    #expect(specialReport.entries.count == 1)
    #expect(specialReport.entries.first?.clientBundleID == "com.uri.escaped")
  }
}
