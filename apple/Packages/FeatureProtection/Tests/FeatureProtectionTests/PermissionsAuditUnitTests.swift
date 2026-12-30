// 验证全机合成 TCC SQLite 数据库读取、双向聚合、高危组合判定、筛选搜索与单条/批量撤销状态刷新。

import Foundation
import OhMyMacCore
import SQLite3
import Synchronization
import Testing

@testable import FeatureProtection

/// 封装用于构造合成用户级与系统级 TCC SQLite 数据库夹具的临时沙盒。
struct SyntheticTccSandbox {
  let rootURL: URL
  let userDBPath: String
  let systemDBPath: String

  /// 在规范化临时目录中创建包含完整或精简表结构的合成 TCC 数据库。
  static func create(
    userSQL: String,
    systemSQL: String?,
    minimalSchema: Bool = false
  ) throws -> SyntheticTccSandbox {
    let fm = FileManager.default
    let base = fm.temporaryDirectory.standardizedFileURL
    let dir = base.appendingPathComponent("omm-prot-unit-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    let canonicalDir = dir.resolvingSymlinksInPath()

    let userPath = canonicalDir.appendingPathComponent("user-TCC.db").path
    let systemPath = canonicalDir.appendingPathComponent("system-TCC.db").path
    try createDatabase(at: userPath, insertSQL: userSQL, minimalSchema: minimalSchema)
    if let systemSQL {
      try createDatabase(at: systemPath, insertSQL: systemSQL, minimalSchema: minimalSchema)
    }
    return SyntheticTccSandbox(
      rootURL: canonicalDir,
      userDBPath: userPath,
      systemDBPath: systemPath
    )
  }

  /// 清理合成 TCC 数据库测试沙盒目录。
  func cleanup() {
    try? FileManager.default.removeItem(at: rootURL)
  }

  /// 创建单个包含 access 表的合成 SQLite 数据库并执行写入语句。
  private static func createDatabase(
    at path: String,
    insertSQL: String,
    minimalSchema: Bool
  ) throws {
    var db: OpaquePointer?
    guard sqlite3_open(path, &db) == SQLITE_OK, let db else {
      throw OhMyMacEngineError.operationFailed("无法创建合成测试 TCC.db")
    }
    defer { sqlite3_close(db) }
    let schemaSQL =
      minimalSchema
      ? "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, auth_value INTEGER NOT NULL);"
      : "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL DEFAULT 0, auth_value INTEGER NOT NULL, last_modified INTEGER);"
    let fullSQL = "\(schemaSQL)\n\(insertSQL)"
    guard sqlite3_exec(db, fullSQL, nil, nil, nil) == SQLITE_OK else {
      let msg = String(cString: sqlite3_errmsg(db))
      throw OhMyMacEngineError.operationFailed("初始化合成 TCC.db 失败：\(msg)")
    }
  }
}

/// 控制异步撤销和扫描释放时机的确定性门控信号，避免脆弱的固定时长休眠。
actor AsyncGate {
  private var arrivedContinuation: CheckedContinuation<Void, Never>?
  private var releaseContinuation: CheckedContinuation<Void, Never>?
  private var hasArrived = false
  private var isReleased = false

  /// 标记工作任务已进入门控并挂起等待外部测试代码放行。
  func enterAndWait() async {
    hasArrived = true
    arrivedContinuation?.resume()
    arrivedContinuation = nil
    if isReleased { return }
    await withCheckedContinuation { continuation in
      releaseContinuation = continuation
    }
  }

  /// 等待目标任务确定性抵达门控点。
  func waitUntilArrived() async {
    if hasArrived { return }
    await withCheckedContinuation { continuation in
      arrivedContinuation = continuation
    }
  }

  /// 放行在门控点等待的目标任务。
  func release() {
    isReleased = true
    releaseContinuation?.resume()
    releaseContinuation = nil
  }
}

/// 包装内存模拟引擎以注入可控异步门控并观测权限撤销并发互斥锁行为。
final class GatedRevokeEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let inner: MockOhMyMacEngine
  private let gate: AsyncGate
  private let callLock = NSLock()
  private var recordedCalls: [(service: String, bundleID: String)] = []

  /// 使用底层模拟引擎与异步门控器初始化门控测试引擎。
  init(inner: MockOhMyMacEngine, gate: AsyncGate) {
    self.inner = inner
    self.gate = gate
  }

  /// 返回记录的全部撤销调用序列。
  var calls: [(service: String, bundleID: String)] {
    callLock.withLock { recordedCalls }
  }

  /// 转发核心健康状态查询。
  func health() -> CoreHealthInfo { inner.health() }

  /// 转发软件缓存读取。
  func cachedSoftware() -> [SoftwareItem] { inner.cachedSoftware() }

  /// 转发软件清单扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await inner.scanSoftware(onProgress: onProgress)
  }

  /// 转发移除路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try inner.validateRemovablePath(path)
  }

  /// 转发单应用存储分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await inner.inspectAppStorage(appID: appID)
  }

  /// 转发全局磁盘空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await inner.scanGlobalSpace()
  }

  /// 转发过期包查询。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await inner.checkBrewOutdated(greedy: greedy)
  }

  /// 转发 Homebrew 升级操作。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await inner.runBrewUpgrade(
      operationID: operationID,
      tokens: tokens,
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发操作取消调用。
  func cancelOperation(operationID: String) -> Bool {
    inner.cancelOperation(operationID: operationID)
  }

  /// 转发活动历史记录写入。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try inner.recordActivity(event)
  }

  /// 转发活动历史记录读取。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    try inner.listActivities(limit: limit, module: module)
  }

  /// 转发全局 TCC 权限审计查询。
  func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    await inner.auditGlobalTccPermissions()
  }

  /// 在门控暂停后再委托底层模拟引擎执行单条 TCC 权限重置。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    callLock.withLock { recordedCalls.append((service, bundleID)) }
    await gate.enterAndWait()
    return try await inner.resetAppTccPermission(service: service, bundleID: bundleID)
  }
}

/// 覆盖全机 TCC 双向审计、高危组合与孤立标注、筛选搜索及权限撤销状态刷新的单元测试套件。
@MainActor
@Suite("Unit: FeatureProtection Permissions Audit")
struct PermissionsAuditUnitTests {
  /// 验证从真实合成双库读取、去重合并、双向聚合以及高危组合/孤立/未签名标注准确性。
  @Test("Global audit reads synthetic user & system SQLite TCC DBs with bidirectional aggregation")
  func syntheticDatabaseBidirectionalAuditAndRiskDetection() async throws {
    let userSQL = """
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.combo.studio', 0, 2, 1766500100);
      INSERT INTO access VALUES ('kTCCServiceAppleEvents', 'com.combo.studio', 0, 0, 1766500000);
      INSERT INTO access VALUES ('kTCCServiceAppleEvents', 'com.combo.studio', 0, 2, 1766500200);
      INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.orphan.removed', 0, 2, 1766500300);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.unsigned.macro', 0, 2, 1766500400);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.apple.FaceTime', 0, 2, 1766500500);
      INSERT INTO access VALUES ('kTCCServicePhotos', 'com.denied.viewer', 0, 0, 1766500600);
      """
    let systemSQL = """
      INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'com.combo.studio', 0, 2, 1766500700);
      INSERT INTO access VALUES ('kTCCServiceAccessibility', 'com.combo.studio', 0, 2, 1766500800);
      INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.combo.studio', 0, 2, 1766500900);
      INSERT INTO access VALUES ('kTCCServiceListenEvent', 'com.unsigned.macro', 0, 2, 1766501000);
      INSERT INTO access VALUES ('kTCCServiceAccessibility', 'com.unsigned.macro', 0, 2, 1766501100);
      INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'com.orphan.removed', 0, 2, 1766501200);
      INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', '/usr/bin/env', 1, 2, 1766501300);
      """
    let sandbox = try SyntheticTccSandbox.create(userSQL: userSQL, systemSQL: systemSQL)
    defer { sandbox.cleanup() }

    let installedSoftware: [SoftwareItem] = [
      SoftwareItem(
        id: "app:combo",
        name: "Combo Studio",
        bundleID: "com.combo.studio",
        source: .appBundle,
        installPath: "/Applications/Combo Studio.app",
        codeSignStatus: .signedValid
      ),
      SoftwareItem(
        id: "app:unsigned",
        name: "Unsigned Macro",
        bundleID: "com.unsigned.macro",
        source: .appBundle,
        installPath: "/Applications/Unsigned Macro.app",
        codeSignStatus: .unsigned
      ),
      SoftwareItem(
        id: "app:denied",
        name: "Denied Viewer",
        bundleID: "com.denied.viewer",
        source: .appBundle,
        installPath: "/Applications/Denied Viewer.app",
        codeSignStatus: .brokenSignature
      ),
    ]

    let report = await TccPermissionInspector.auditGlobal(
      installedSoftware: installedSoftware,
      userDBPath: sandbox.userDBPath,
      systemDBPath: sandbox.systemDBPath,
      bundleInstallResolver: { _ in nil },
      nowEpochSecs: 1_766_550_000
    )
    try assertSyntheticAuditFindings(report: report)
  }

  /// 校验合成双库全局审计产出的双向分组、高危组合、孤立应用与未签名标记。
  private func assertSyntheticAuditFindings(report: TccGlobalAuditReport) throws {
    #expect(!report.userDBRestricted)
    #expect(!report.systemDBRestricted)
    #expect(report.entries.count == 13)
    #expect(report.totalAllowedCount == 12)
    #expect(report.orphanGrantCount == 2)
    #expect(report.unsignedAppCount == 2)
    #expect(report.highRiskAppCount == 4)

    let comboApp = try #require(
      report.byApplication.first(where: { $0.clientBundleID == "com.combo.studio" })
    )
    #expect(comboApp.displayName == "Combo Studio")
    #expect(comboApp.allowedCount == 5)
    #expect(comboApp.criticalCount == 3)
    #expect(comboApp.hasHighRiskCombo)
    #expect(comboApp.highRiskComboReasons.count >= 2)
    #expect(!comboApp.isLeftoverOrphan)
    #expect(comboApp.revokableEntries.count == 4)
    #expect(comboApp.systemSettingsOnlyEntries.count == 1)

    let appleEventEntry = try #require(
      comboApp.entries.first(where: { $0.service == "kTCCServiceAppleEvents" })
    )
    #expect(appleEventEntry.allowed)
    #expect(appleEventEntry.lastModifiedEpochSecs == 1_766_500_200)

    let orphanApp = try #require(
      report.byApplication.first(where: { $0.clientBundleID == "com.orphan.removed" })
    )
    #expect(!orphanApp.isInstalled)
    #expect(orphanApp.isLeftoverOrphan)
    #expect(orphanApp.allowedCount == 2)

    let unsignedApp = try #require(
      report.byApplication.first(where: { $0.clientBundleID == "com.unsigned.macro" })
    )
    #expect(unsignedApp.isUnsignedOrBrokenSignature)
    #expect(unsignedApp.hasHighRiskCombo)

    let appleApp = try #require(
      report.byApplication.first(where: { $0.clientBundleID == "com.apple.FaceTime" })
    )
    #expect(appleApp.isAppleSystemApp)
    #expect(!appleApp.isLeftoverOrphan)
    #expect(!appleApp.isHighRiskApp)
    #expect(appleApp.revokableEntries.isEmpty)

    let envEntry = try #require(
      report.entries.first(where: { $0.clientBundleID == "/usr/bin/env" })
    )
    #expect(envEntry.clientType == .executablePath)
    #expect(envEntry.isAppleSystemApp)
    #expect(!envEntry.canRevokeViaTccutil)

    let firstService = try #require(report.byService.first)
    #expect(firstService.riskLevel == .critical)
  }

  /// 验证仅包含三列精简模式的合成 TCC 数据库与单应用向后兼容接口均正常工作。
  @Test("Minimal 3-column TCC schema and legacy single-app inspect API remain fully compatible")
  func minimalSchemaAndLegacyInspectCompatibility() async throws {
    let sql = """
      INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'dev.ohmymac.minimal', 2);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'dev.ohmymac.minimal', 3);
      """
    let sandbox = try SyntheticTccSandbox.create(
      userSQL: sql,
      systemSQL: nil,
      minimalSchema: true
    )
    defer { sandbox.cleanup() }

    let globalReport = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: sandbox.userDBPath,
      systemDBPath: sandbox.systemDBPath,
      bundleInstallResolver: { _ in nil }
    )
    #expect(globalReport.entries.count == 2)
    #expect(globalReport.totalAllowedCount == 2)
    #expect(globalReport.entries.allSatisfy { $0.lastModifiedEpochSecs == nil })

    let legacyResult = await TccPermissionInspector.inspect(
      bundleID: "dev.ohmymac.minimal",
      userDBPath: sandbox.userDBPath,
      systemDBPath: sandbox.systemDBPath
    )
    #expect(legacyResult.permissions.count == 2)
    #expect(legacyResult.permissions.allSatisfy { $0.allowed })
  }

  /// 验证状态容器的风险筛选芯片、双向视图搜索过滤、单条撤销与按应用批量撤销状态刷新。
  @Test("ProtectionStore filters, searches, revokes single & batch grants, and records activities")
  func storeFilteringAndSingleBatchRevocationLifecycle() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ProtectionStore(
      engine: engine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())

    await store.refresh()
    let initialAllowed = store.totalAllowedCount
    #expect(initialAllowed > 0)
    #expect(store.highRiskAppCount >= 2)
    #expect(store.orphanGrantCount >= 2)

    store.filter = .orphans
    #expect(store.filteredApplications.count == 1)
    #expect(store.filteredApplications.first?.clientBundleID == "com.legacy.meetclient")
    #expect(store.filteredServiceGroups.allSatisfy { $0.entries.allSatisfy(\.isLeftoverOrphan) })

    store.filter = .unsigned
    #expect(store.filteredApplications.count == 1)
    #expect(store.filteredApplications.first?.clientBundleID == "com.example.unsignedmacro")

    store.filter = .highRisk
    #expect(store.filteredApplications.allSatisfy { $0.isHighRiskApp })

    store.clearFilters()
    store.searchText = "ScreenStudio"
    #expect(store.filteredApplications.count == 1)
    #expect(!store.filteredServiceGroups.isEmpty)

    store.clearFilters()
    let cameraEntry = try #require(
      store.report?.entries.first(where: {
        $0.clientBundleID == "us.zoom.xos" && $0.service == "kTCCServiceCamera"
      })
    )
    let singleOK = await store.revokePermission(entry: cameraEntry)
    #expect(singleOK)
    #expect(store.lastError == nil)
    #expect(store.lastNotice != nil)
    #expect(store.totalAllowedCount == initialAllowed - 1)
    #expect(
      engine.protectionMock.recordedRevocations.contains {
        $0.service == "Camera" && $0.bundleID == "us.zoom.xos"
      }
    )

    let legacyApp = try #require(
      store.report?.byApplication.first(where: { $0.clientBundleID == "com.legacy.meetclient" })
    )
    let legacyRevokableCount = legacyApp.revokableEntries.count
    #expect(legacyRevokableCount == 3)

    store.requestBatchRevoke(for: legacyApp)
    let pending = try #require(store.pendingBatchRevoke)
    #expect(pending.revokableEntries.count == 3)
    #expect(pending.commandPreviews.count == 3)

    await store.confirmBatchRevoke()
    #expect(store.pendingBatchRevoke == nil)
    #expect(store.orphanGrantCount == 0)
    #expect(store.totalAllowedCount == initialAllowed - 1 - legacyRevokableCount)

    let activities = try engine.listActivities(limit: 20, module: .protection)
    #expect(activities.count >= 2)
  }

  /// 验证 isRevoking 互斥锁阻断并发重入撤销，以及单调代际护栏丢弃过期扫描结果。
  @Test("ProtectionStore enforces isRevoking lock and monotonic scan generation guard")
  func revocationMutualExclusionAndScanGenerationGuard() async throws {
    let baseEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let revokeGate = AsyncGate()
    let gatedEngine = GatedRevokeEngine(inner: baseEngine, gate: revokeGate)
    let store = ProtectionStore(
      engine: gatedEngine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())
    await store.refresh()

    let firstEntry = try #require(
      store.report?.entries.first(where: {
        $0.clientBundleID == "com.raycast.macos" && $0.canRevokeViaTccutil && $0.allowed
      })
    )
    let secondEntry = try #require(
      store.report?.entries.first(where: {
        $0.clientBundleID == "us.zoom.xos" && $0.canRevokeViaTccutil && $0.allowed
      })
    )

    let firstTask = Task { @MainActor in
      await store.revokePermission(entry: firstEntry)
    }
    await revokeGate.waitUntilArrived()
    #expect(store.isRevoking)
    #expect(store.hasActiveOperations)

    let concurrentAllowed = await store.revokePermission(entry: secondEntry)
    #expect(!concurrentAllowed)
    #expect(gatedEngine.calls.count == 1)

    await revokeGate.release()
    let firstResult = await firstTask.value
    #expect(firstResult)
    #expect(!store.isRevoking)

    let staleGate = AsyncGate()
    let freshReport = MockOhMyMacEngine.emptyGlobalAuditReport
    let staleReport = MockOhMyMacEngine.makeSampleGlobalAuditReport()
    let invocationCounter = Mutex(0)

    let raceStore = ProtectionStore(
      engine: baseEngine,
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus(),
      auditProvider: {
        let index = invocationCounter.withLock { current -> Int in
          current += 1
          return current
        }
        if index == 1 {
          await staleGate.enterAndWait()
          return staleReport
        }
        return freshReport
      }
    )

    let staleScanTask = Task { @MainActor in
      await raceStore.refresh()
    }
    await staleGate.waitUntilArrived()

    await raceStore.refresh()
    #expect(raceStore.report == freshReport)

    await staleGate.release()
    await staleScanTask.value
    #expect(raceStore.report == freshReport)
    #expect(!raceStore.isScanning)
  }

  /// 验证无 FDA 降级展示标记与系统设置及 FDA 引导回调触发链路。
  @Test("ProtectionStore exposes FDA restriction state and invokes System Settings callbacks")
  func fdaRestrictionAndDeepLinkCallbacks() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    var openedURLs: [URL] = []
    var fdaOpenCount = 0

    let store = ProtectionStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.makeRestrictedSystemDBAuditReport(),
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus(),
      settingsURLOpener: { url in
        openedURLs.append(url)
        return true
      },
      fullDiskAccessOpener: {
        fdaOpenCount += 1
      }
    )

    #expect(store.isSystemDBRestricted)
    #expect(!store.isUserDBRestricted)
    #expect(store.isPartiallyRestricted)
    #expect(store.totalAllowedCount > 0)

    let cameraURL = try #require(
      URL(
        string:
          "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Camera"
      )
    )
    #expect(store.openSystemSettings(url: cameraURL))
    #expect(openedURLs == [cameraURL])

    store.openFullDiskAccessSettings()
    #expect(fdaOpenCount == 1)
  }
}
