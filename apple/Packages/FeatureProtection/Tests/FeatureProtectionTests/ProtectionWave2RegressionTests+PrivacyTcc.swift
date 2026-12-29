// 覆盖 FeatureProtection 隐私清理物理路径精准广播、浏览器退出解锁、TCC 脏刷新与撤销失败活动记录的回归测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureProtection

/// 包装模拟引擎以记录隐私清理对账批次、模拟自定义清理回执与 TCC 撤销失败场景。
private final class PrivacyTccRegressionEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  private var reconciledPathsList: [[String]] = []
  private var customCleanReport: PrivacyCleanReport?
  private var customScanReports: [PrivacyScanReport] = []
  private var scanCallCount = 0
  private var revokeBehavior: RevokeBehavior = .succeed

  /// 定义 TCC 撤销接口的测试返回行为。
  enum RevokeBehavior {
    case succeed
    case returnFalse
    case throwError(String)
  }

  /// 初始化隐私与权限回归测试用引擎代理。
  init(base: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)) {
    self.base = base
  }

  /// 设置单次隐私清理返回的可控回执。
  func setCustomCleanReport(_ report: PrivacyCleanReport?) {
    lock.withLock { customCleanReport = report }
  }

  /// 设置按序返回的隐私扫描报告序列。
  func setCustomScanReports(_ reports: [PrivacyScanReport]) {
    lock.withLock {
      customScanReports = reports
      scanCallCount = 0
    }
  }

  /// 设置 TCC 权限撤销测试行为（成功、返回 false 或抛出异常）。
  func setRevokeBehavior(_ behavior: RevokeBehavior) {
    lock.withLock { revokeBehavior = behavior }
  }

  /// 返回记录的全部 `reconcileRemovedPaths` 路径列表。
  var recordedReconciledPaths: [[String]] {
    lock.withLock { reconciledPathsList }
  }

  /// 返回累计执行的隐私扫描调用次数。
  var recordedScanCalls: Int {
    lock.withLock { scanCallCount }
  }

  /// 返回基础引擎健康信息。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 委托基础引擎扫描软件。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 委托基础引擎校验路径。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 委托基础引擎分析应用存储。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础引擎扫描全局空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 委托基础引擎检查过期包。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }
  /// 委托基础引擎升级包。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }
  /// 委托基础引擎取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 委托基础引擎记录活动历史。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try base.recordActivity(event)
  }
  /// 委托基础引擎审计 TCC 权限。
  func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    await base.auditGlobalTccPermissions()
  }
  /// 委托基础引擎读取白名单。
  func listCookieWhitelist() throws -> [String] { try base.listCookieWhitelist() }

  /// 返回按序注入或默认模拟的隐私扫描报告。
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    let custom = lock.withLock { () -> PrivacyScanReport? in
      let idx = scanCallCount
      scanCallCount += 1
      return idx < customScanReports.count ? customScanReports[idx] : nil
    }
    if let custom {
      return custom
    }
    return try await base.scanPrivacyTraces(operationID: operationID)
  }

  /// 返回自定义或默认模拟的隐私清理回执。
  func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport {
    if let custom = lock.withLock({ customCleanReport }) {
      return custom
    }
    return try await base.cleanPrivacyTraces(
      findingIDs: findingIDs,
      dryRun: dryRun,
      operationID: operationID
    )
  }

  /// 按测试配置执行 TCC 权限重置（成功、返回 false 或抛出错误）。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    let mode = lock.withLock { revokeBehavior }
    switch mode {
    case .succeed:
      return try await base.resetAppTccPermission(service: service, bundleID: bundleID)
    case .returnFalse:
      return false
    case .throwError(let msg):
      throw OhMyMacEngineError.operationFailed(msg)
    }
  }

  /// 记录路径对账批次并转发至基础模拟引擎。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    lock.withLock { reconciledPathsList.append(removedPaths) }
    return try base.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }
}

/// 覆盖 Wave 2 隐私清理精准广播、浏览器退出响应与 TCC 权限同步的回归测试套件。
@MainActor
@Suite("Regression: FeatureProtection Privacy & TCC Sync")
struct PrivacyAndTccWave2RegressionTests {
  /// 验证隐私清理仅对真实成功且物理移除的缓存/会话/最近记录广播 filesRemoved，严禁包含原地裁剪 SQLite 或失败项。
  @Test("Privacy clean broadcasts filesRemoved only for succeeded physically-removed categories")
  func privacyCleanFiltersPhysicallyRemovedPaths() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-priv-reg-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let removedCachePath = tempRoot.appendingPathComponent("arc-cache-deleted").path
    let sqliteCookiePath = tempRoot.appendingPathComponent("Cookies.sqlite").path
    let failedRecentPath = tempRoot.appendingPathComponent("recent.sfl").path
    try Data("sqlite".utf8).write(to: URL(fileURLWithPath: sqliteCookiePath))
    try Data("sfl".utf8).write(to: URL(fileURLWithPath: failedRecentPath))

    let cacheFinding = PrivacyFinding(
      id: "f:cache",
      category: .browserCache,
      browser: .arc,
      title: "Arc Cache",
      subtitle: "cache",
      targetPath: removedCachePath,
      sizeBytes: 4_096,
      itemCount: 3
    )
    let cookieFinding = PrivacyFinding(
      id: "f:cookies",
      category: .browserCookies,
      browser: .chrome,
      title: "Chrome Cookies",
      subtitle: "cookies",
      targetPath: sqliteCookiePath,
      sizeBytes: 2_048,
      itemCount: 10
    )
    let failedFinding = PrivacyFinding(
      id: "f:recent",
      category: .systemRecentItems,
      title: "Recent Items",
      subtitle: "recent",
      targetPath: failedRecentPath,
      sizeBytes: 512,
      itemCount: 1
    )

    let engine = PrivacyTccRegressionEngine()
    engine.setCustomCleanReport(
      PrivacyCleanReport(
        outcomes: [
          PrivacyCleanOutcome(findingID: "f:cache", succeeded: true, itemsRemoved: 3),
          PrivacyCleanOutcome(findingID: "f:cookies", succeeded: true, itemsRemoved: 10),
          PrivacyCleanOutcome(findingID: "f:recent", succeeded: false, error: "EACCES"),
        ],
        cleanedCount: 2,
        skippedCount: 0,
        failedCount: 1,
        totalReclaimedBytes: 6_144
      )
    )
    let bus = WorkspaceMutationBus()
    let recorder = ProtectionBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let store = PrivacyStore(
      engine: engine,
      initialReport: PrivacyScanReport(findings: [cacheFinding, cookieFinding, failedFinding]),
      autoScanOnAppear: false,
      mutationBus: bus
    )
    store.selectAllCleanable()
    store.requestCleanConfirmation()
    await store.confirmClean()

    let expectedRemoved = WorkspacePathMatcher.normalize(removedCachePath)
    #expect(engine.recordedReconciledPaths.count == 1)
    let reconciledPaths = WorkspacePathMatcher.normalizeSet(engine.recordedReconciledPaths[0])
    #expect(reconciledPaths == [expectedRemoved])
    #expect(
      recorder.snapshot.contains(
        .filesRemoved(
          source: .privacy,
          itemIDs: [],
          paths: [expectedRemoved],
          movedToTrash: false
        )
      )
    )
    #expect(recorder.snapshot.contains(.privacyCleaned(source: .privacy)))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .privacy)))
  }

  /// 验证隐私清理按 cleanedCount 与 failedCount 精确门控 privacyCleaned 与 activityRecorded 事件。
  @Test("Privacy clean gates privacyCleaned and activityRecorded by cleanedCount and failedCount")
  func privacyCleanConditionalPrivacyAndActivityBroadcasts() async {
    let cookieFinding = PrivacyFinding(
      id: "f:cookies",
      category: .browserCookies,
      browser: .chrome,
      title: "Chrome Cookies",
      subtitle: "cookies",
      targetPath: "/tmp/nonexistent-cookie.db",
      sizeBytes: 2_048,
      itemCount: 10
    )
    let recentFinding = PrivacyFinding(
      id: "f:recent",
      category: .systemRecentItems,
      title: "Recent Items",
      subtitle: "recent",
      targetPath: "/tmp/nonexistent-recent.sfl",
      sizeBytes: 512,
      itemCount: 1
    )
    let bus = WorkspaceMutationBus()
    let recorder = ProtectionBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let skippedEngine = PrivacyTccRegressionEngine()
    skippedEngine.setCustomCleanReport(
      PrivacyCleanReport(
        outcomes: [
          PrivacyCleanOutcome(
            findingID: "f:cookies",
            succeeded: false,
            skippedReason: "Browser running"
          )
        ],
        cleanedCount: 0,
        skippedCount: 1,
        failedCount: 0
      )
    )
    let skippedStore = PrivacyStore(
      engine: skippedEngine,
      initialReport: PrivacyScanReport(findings: [cookieFinding]),
      autoScanOnAppear: false,
      mutationBus: bus
    )
    skippedStore.toggleSelection(for: cookieFinding)
    skippedStore.requestCleanConfirmation()
    await skippedStore.confirmClean()
    #expect(skippedEngine.recordedReconciledPaths.isEmpty)
    #expect(recorder.snapshot.isEmpty)

    recorder.clear()
    let failedOnlyEngine = PrivacyTccRegressionEngine()
    failedOnlyEngine.setCustomCleanReport(
      PrivacyCleanReport(
        outcomes: [
          PrivacyCleanOutcome(findingID: "f:recent", succeeded: false, error: "EPERM")
        ],
        cleanedCount: 0,
        skippedCount: 0,
        failedCount: 1
      )
    )
    let failedOnlyStore = PrivacyStore(
      engine: failedOnlyEngine,
      initialReport: PrivacyScanReport(findings: [recentFinding]),
      autoScanOnAppear: false,
      mutationBus: bus
    )
    failedOnlyStore.toggleSelection(for: recentFinding)
    failedOnlyStore.requestCleanConfirmation()
    await failedOnlyStore.confirmClean()
    #expect(!recorder.snapshot.contains(.privacyCleaned(source: .privacy)))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .privacy)))
  }

  /// 验证浏览器进程退出事件自动刷新隐私报告以解除运行中锁态，非浏览器进程不触发多余刷新。
  @Test("PrivacyStore refreshes on browser processTerminated and ignores unrelated processes")
  func privacyStoreRefreshesOnBrowserTermination() async {
    let lockedReport = MockOhMyMacEngine.makeSamplePrivacyReport(runningBrowsers: [.chrome])
    let unlockedReport = MockOhMyMacEngine.makeSamplePrivacyReport(runningBrowsers: [])
    let engine = PrivacyTccRegressionEngine()
    engine.setCustomScanReports([unlockedReport])

    let bus = WorkspaceMutationBus()
    let store = PrivacyStore(
      engine: engine,
      initialReport: lockedReport,
      autoScanOnAppear: false,
      mutationBus: bus
    )
    #expect(store.runningBrowsers == [.chrome])

    bus.publish(
      .processTerminated(
        source: .performance,
        pid: 42,
        bundleID: "com.apple.TextEdit",
        processName: "TextEdit"
      )
    )
    for _ in 0..<10 {
      await Task.yield()
    }
    #expect(engine.recordedScanCalls == 0)
    #expect(store.runningBrowsers == [.chrome])

    bus.publish(
      .processTerminated(
        source: .performance,
        pid: 99,
        bundleID: "com.google.Chrome",
        processName: "Google Chrome"
      )
    )
    for _ in 0..<30 where !store.runningBrowsers.isEmpty {
      await Task.yield()
    }
    #expect(engine.recordedScanCalls == 1)
    #expect(store.runningBrowsers.isEmpty)
  }

  /// 验证 ProtectionStore 刷新重置脏标记、响应 `.app` 文件删除并在单条 TCC 撤销失败或抛错时广播 activityRecorded。
  @Test("ProtectionStore handles .app removal, resets needsTccRefresh, emits failed activity")
  func protectionStoreTccSyncAndFailedRevocationActivity() async throws {
    let engine = PrivacyTccRegressionEngine()
    let bus = WorkspaceMutationBus()
    let recorder = ProtectionBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let auditCounter = Mutex(0)
    let sampleReport = MockOhMyMacEngine.makeSampleGlobalAuditReport()
    let store = ProtectionStore(
      engine: engine,
      initialMode: .malware,
      initialReport: sampleReport,
      autoScanOnAppear: false,
      mutationBus: bus,
      auditProvider: {
        auditCounter.withLock { $0 += 1 }
        return sampleReport
      }
    )

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: ["/Users/demo/Library/Caches/unrelated.dat"],
        movedToTrash: true
      )
    )
    #expect(!store.needsTccRefresh)

    bus.publish(
      .filesRemoved(
        source: .spaceLens,
        itemIDs: [],
        paths: ["/Applications/OldUtility.APP"],
        movedToTrash: true
      )
    )
    #expect(store.needsTccRefresh)
    #expect(auditCounter.withLock { $0 } == 0)

    await store.refresh()
    #expect(!store.needsTccRefresh)
    #expect(auditCounter.withLock { $0 } == 1)

    store.workspaceMode = .permissions
    bus.publish(
      .filesRemoved(
        source: .shredder,
        itemIDs: [],
        paths: ["/Applications/ShreddedApp.app"],
        movedToTrash: false
      )
    )
    for _ in 0..<30 where auditCounter.withLock({ $0 }) < 2 {
      await Task.yield()
    }
    #expect(auditCounter.withLock { $0 } == 2)
    #expect(!store.needsTccRefresh)

    let targetEntry = try #require(
      sampleReport.entries.first {
        $0.clientBundleID == "us.zoom.xos" && $0.service == "kTCCServiceCamera"
      }
    )

    recorder.clear()
    engine.setRevokeBehavior(.returnFalse)
    let falseOK = await store.revokePermission(entry: targetEntry)
    #expect(!falseOK)
    #expect(recorder.snapshot.contains(.activityRecorded(source: .protection)))

    recorder.clear()
    engine.setRevokeBehavior(.throwError("tccutil crashed"))
    let throwOK = await store.revokePermission(entry: targetEntry)
    #expect(!throwOK)
    #expect(recorder.snapshot.contains(.activityRecorded(source: .protection)))
  }
}
