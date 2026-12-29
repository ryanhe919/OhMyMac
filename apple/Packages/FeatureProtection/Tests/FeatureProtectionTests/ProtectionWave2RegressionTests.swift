// 覆盖 FeatureProtection 恶意软件状态总线广播、规则库防回退、已消失目标对账与路径规范化去重的回归测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureProtection

/// 线程安全捕获总线事件序列供跨模块同步回归测试断言。
final class ProtectionBusRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private var events: [WorkspaceMutationEvent] = []

  /// 初始化空事件记录器。
  init() {}

  /// 追加一条捕获到的跨模块变更事件。
  func append(_ event: WorkspaceMutationEvent) {
    lock.withLock { events.append(event) }
  }

  /// 返回当前捕获的全部事件快照。
  var snapshot: [WorkspaceMutationEvent] {
    lock.withLock { events }
  }

  /// 清空已捕获的历史事件以便分段断言。
  func clear() {
    lock.withLock { events.removeAll() }
  }
}

/// 包装模拟引擎以记录路径对账调用并可注入文件不存在错误与门控扫描。
final class MalwareRegressionEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  let base: MockOhMyMacEngine
  private var reconciledPathsList: [[String]] = []
  private var missingAlertIDs: Set<String> = []
  private var missingQuarantinePaths: Set<String> = []
  private var scanStartedContinuation: CheckedContinuation<Void, Never>?
  private var scanReleaseContinuation: CheckedContinuation<Void, Never>?
  private var holdNextScan = false
  private var scanHasStarted = false

  /// 初始化恶意软件回归测试用可编程引擎代理。
  init(base: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)) {
    self.base = base
  }

  /// 启用或关闭下一次扫描门控挂起以便在扫描进行中投递外部总线事件。
  func setHoldNextScan(_ hold: Bool) {
    lock.withLock {
      holdNextScan = hold
      scanHasStarted = false
    }
  }

  /// 等待挂起的恶意软件扫描进入执行态。
  func waitForScanStart() async {
    let alreadyStarted = lock.withLock { scanHasStarted }
    if alreadyStarted { return }
    await withCheckedContinuation { cont in
      lock.withLock {
        if scanHasStarted {
          cont.resume()
        } else {
          scanStartedContinuation = cont
        }
      }
    }
  }

  /// 放行当前挂起的恶意软件扫描。
  func releaseHeldScan() {
    let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
      let pending = scanReleaseContinuation
      scanReleaseContinuation = nil
      holdNextScan = false
      return pending
    }
    cont?.resume()
  }

  /// 标记指定路径在隔离时模拟文件已提前不存在错误。
  func markQuarantineAlreadyGone(path: String) {
    lock.withLock { _ = missingQuarantinePaths.insert(path) }
  }

  /// 标记指定实时告警在隔离时先标记消失并抛出文件不存在错误。
  func markAlertAlreadyGone(alertID: String) {
    lock.withLock { _ = missingAlertIDs.insert(alertID) }
  }

  /// 返回累计记录的全部 `reconcileRemovedPaths` 路径批次。
  var recordedReconciledPaths: [[String]] {
    lock.withLock { reconciledPathsList }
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
  /// 委托基础引擎校验可移除路径。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 委托基础引擎分析应用占用。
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
  /// 委托基础引擎查询恶意软件状态总览。
  func malwareStatus() throws -> MalwareStatusOverview { try base.malwareStatus() }
  /// 委托基础引擎读取最近扫描报告。
  func lastMalwareScanReport() -> MalwareScanReport? { base.lastMalwareScanReport() }
  /// 委托基础引擎读取隔离区条目。
  func listQuarantineEntries() throws -> [QuarantineEntry] { try base.listQuarantineEntries() }
  /// 委托基础引擎读取白名单列表。
  func listMalwareWhitelist() throws -> [MalwareWhitelistEntry] {
    try base.listMalwareWhitelist()
  }
  /// 委托基础引擎添加白名单条目。
  func addMalwareWhitelist(
    matchKind: MalwareWhitelistMatchKind,
    value: String,
    note: String?
  ) throws -> MalwareWhitelistEntry {
    try base.addMalwareWhitelist(matchKind: matchKind, value: value, note: note)
  }
  /// 委托基础引擎移除白名单条目。
  func removeMalwareWhitelist(id: String) throws -> Bool {
    try base.removeMalwareWhitelist(id: id)
  }
  /// 委托基础引擎还原隔离条目。
  func restoreQuarantineEntry(
    entryID: String,
    addToWhitelist: Bool
  ) throws -> QuarantineActionOutcome {
    try base.restoreQuarantineEntry(entryID: entryID, addToWhitelist: addToWhitelist)
  }
  /// 委托基础引擎永久销毁隔离条目。
  func destroyQuarantineEntry(
    entryID: String,
    confirmed: Bool
  ) throws -> QuarantineActionOutcome {
    try base.destroyQuarantineEntry(entryID: entryID, confirmed: confirmed)
  }
  /// 委托基础引擎远程更新规则库。
  func updateMalwareRulesFromURL(_ url: String) async throws -> MalwareRuleUpdateResult {
    try await base.updateMalwareRulesFromURL(url)
  }
  /// 委托基础引擎本地导入签名规则包。
  func importMalwareRuleBundleFile(path: String) throws -> MalwareRuleUpdateResult {
    try base.importMalwareRuleBundleFile(path: path)
  }
  /// 委托基础引擎读取实时防护配置。
  func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    try base.realtimeProtectionConfig()
  }
  /// 委托基础引擎读取实时防护状态。
  func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    try base.realtimeProtectionStatus()
  }
  /// 委托基础引擎读取实时威胁告警。
  func listRealtimeAlerts(limit: UInt32, activeOnly: Bool) throws -> [RealtimeMalwareAlert] {
    try base.listRealtimeAlerts(limit: limit, activeOnly: activeOnly)
  }
  /// 委托基础引擎确认忽略实时告警。
  func acknowledgeRealtimeAlert(alertID: String) throws -> Bool {
    try base.acknowledgeRealtimeAlert(alertID: alertID)
  }
  /// 委托基础引擎执行增量扫描。
  func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    try await base.scanMalwareIncremental(request, operationID: operationID)
  }

  /// 执行可选门控的恶意软件查杀扫描。
  func scanMalware(
    _ request: MalwareScanRequest,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> MalwareScanReport {
    let shouldHold = lock.withLock { holdNextScan }
    if shouldHold {
      await withCheckedContinuation { cont in
        let started = lock.withLock { () -> CheckedContinuation<Void, Never>? in
          scanHasStarted = true
          scanReleaseContinuation = cont
          let waiter = scanStartedContinuation
          scanStartedContinuation = nil
          return waiter
        }
        started?.resume()
      }
    }
    return try await base.scanMalware(request, operationID: operationID, onProgress: onProgress)
  }

  /// 执行威胁隔离，若路径被标记为已消失则抛出标准文件不存在错误。
  func quarantineMalwareFile(_ request: QuarantineFileRequest) throws -> QuarantineEntry {
    let isMissing = lock.withLock { missingQuarantinePaths.contains(request.filePath) }
    if isMissing {
      throw NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    }
    return try base.quarantineMalwareFile(request)
  }

  /// 执行实时告警隔离，若告警被标记为已消失则先解除告警并抛出文件不存在错误。
  func quarantineRealtimeAlert(alertID: String) throws -> QuarantineEntry {
    let isMissing = lock.withLock { missingAlertIDs.contains(alertID) }
    if isMissing {
      _ = try? base.acknowledgeRealtimeAlert(alertID: alertID)
      throw NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    }
    return try base.quarantineRealtimeAlert(alertID: alertID)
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

/// 覆盖 Wave 2 恶意软件总线事件、规则库版本保持、已消失对账与路径规范化的回归测试套件。
@MainActor
@Suite("Regression: FeatureProtection Malware & Realtime Sync")
struct MalwareWave2RegressionTests {
  /// 验证实时告警隔离成功与已消失场景均广播 filesRemoved、malwareStateChanged 与 activityRecorded，且忽略/加白/增量扫描均广播状态变更。
  @Test("Realtime alert quarantine, dismiss, whitelist, and incremental scan broadcast full events")
  func realtimeAlertAndIncrementalBroadcasts() async throws {
    let engine = MalwareRegressionEngine()
    let bus = WorkspaceMutationBus()
    let recorder = ProtectionBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let store = MalwareStore(engine: engine, autoLoadOnAppear: false, mutationBus: bus)
    await store.refreshFromEngine(refreshRuleStatus: true)
    await store.refreshRealtimeProtectionState()
    let alerts = store.activeRealtimeAlerts
    #expect(alerts.count == 2)

    recorder.clear()
    await store.quarantineRealtimeAlert(alerts[0])
    let expectedFirstPath = WorkspacePathMatcher.normalize(alerts[0].threat.filePath)
    #expect(
      recorder.snapshot.contains(
        .filesRemoved(
          source: .malware,
          itemIDs: [],
          paths: [expectedFirstPath],
          movedToTrash: false
        )
      )
    )
    #expect(
      recorder.snapshot.contains(
        .malwareStateChanged(source: .malware, removedPaths: [expectedFirstPath])
      )
    )
    #expect(recorder.snapshot.contains(.activityRecorded(source: .malware)))

    recorder.clear()
    let goneAlert = alerts[1]
    engine.markAlertAlreadyGone(alertID: goneAlert.id)
    await store.quarantineRealtimeAlert(goneAlert)
    let expectedGonePath = WorkspacePathMatcher.normalize(goneAlert.threat.filePath)
    #expect(
      engine.recordedReconciledPaths.contains { batch in
        WorkspacePathMatcher.normalizeSet(batch).contains(expectedGonePath)
      }
    )
    #expect(
      recorder.snapshot.contains(
        .filesRemoved(
          source: .malware,
          itemIDs: [],
          paths: [expectedGonePath],
          movedToTrash: false
        )
      )
    )
    #expect(
      recorder.snapshot.contains(
        .malwareStateChanged(source: .malware, removedPaths: [expectedGonePath])
      )
    )
    #expect(recorder.snapshot.contains(.activityRecorded(source: .malware)))

    let extraAlert = RealtimeMalwareAlert(
      id: "rta-extra-1",
      threat: MockOhMyMacEngine.makeSampleMalwareThreats()[2],
      source: .fsEventsRealtime,
      detectedAtEpochSecs: 1_766_550_100
    )
    let extraAlertTwo = RealtimeMalwareAlert(
      id: "rta-extra-2",
      threat: MockOhMyMacEngine.makeSampleMalwareThreats()[0],
      source: .fsEventsRealtime,
      detectedAtEpochSecs: 1_766_550_200
    )
    engine.base.realtimeProtectionMock.configure(alerts: [extraAlert, extraAlertTwo])
    await store.refreshRealtimeProtectionState()

    recorder.clear()
    await store.dismissRealtimeAlert(extraAlert)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))

    recorder.clear()
    await store.whitelistAndDismissRealtimeAlert(extraAlertTwo)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))

    recorder.clear()
    await store.runIncrementalScan()
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))
  }

  /// 验证查杀扫描、隔离区还原、永久销毁、白名单移除、规则更新广播事件及规则版本号永不被旧扫描报告回滚。
  @Test("Core malware mutations broadcast events, reconcile alreadyGone, and preserve newer ruleDb")
  func coreMutationsBroadcastAndPreventRuleDbRollback() async throws {
    let engine = MalwareRegressionEngine()
    let bus = WorkspaceMutationBus()
    let recorder = ProtectionBusRecorder()
    let token = bus.subscribe(owner: recorder) { event in recorder.append(event) }
    defer { bus.unsubscribe(token) }

    let store = MalwareStore(engine: engine, autoLoadOnAppear: false, mutationBus: bus)
    await store.refreshVaultAndStatus(refreshRuleStatus: true)

    recorder.clear()
    await store.startScan()
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))
    let initialVersion = store.statusOverview.ruleDb.version

    recorder.clear()
    store.ruleUpdateURLInput = "https://rules.ohmymac.dev/v1/bundle.json"
    await store.updateRulesFromURL()
    #expect(store.statusOverview.ruleDb.version == initialVersion + 1)
    #expect(store.report?.ruleDb.version == initialVersion + 1)
    #expect(store.effectiveRuleDb.version == initialVersion + 1)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .malware)))

    recorder.clear()
    store.ruleBundlePathInput = "/tmp/signed-rules.json"
    await store.importRuleBundleFile()
    #expect(store.statusOverview.ruleDb.version == initialVersion + 2)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .malware)))

    let entryToRestore = try #require(store.quarantineEntries.first)
    recorder.clear()
    await store.restoreQuarantineEntry(entryToRestore, addToWhitelist: false)
    #expect(store.statusOverview.ruleDb.version == initialVersion + 2)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .malware)))

    let entryToDestroy = try #require(store.quarantineEntries.first)
    recorder.clear()
    let destroyed = await store.confirmPermanentDestroy(
      entry: entryToDestroy,
      typedPhrase: "destroy"
    )
    #expect(destroyed)
    #expect(store.statusOverview.ruleDb.version == initialVersion + 2)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))
    #expect(recorder.snapshot.contains(.activityRecorded(source: .malware)))

    let whitelistEntry = try #require(store.whitelistEntries.first)
    recorder.clear()
    await store.removeWhitelistEntry(whitelistEntry)
    #expect(recorder.snapshot.contains(.malwareStateChanged(source: .malware, removedPaths: [])))

    let goneThreat = try #require(store.report?.threats.first)
    engine.markQuarantineAlreadyGone(path: goneThreat.filePath)
    await store.confirmQuarantineSelected(targets: [goneThreat])
    let normalizedGone = WorkspacePathMatcher.normalize(goneThreat.filePath)
    #expect(
      engine.recordedReconciledPaths.contains { batch in
        WorkspacePathMatcher.normalizeSet(batch).contains(normalizedGone)
      }
    )
  }

  /// 验证扫描中到达的外部删除与后台扫描事件不会被静默丢弃，无报告时仍同步实时状态且路径规范化正确去重。
  @Test("Queues external bus events during scan, syncs when report is nil, and normalizes paths")
  func busQueueingNilReportSyncAndPathNormalization() async throws {
    let engine = MalwareRegressionEngine()
    let bus = WorkspaceMutationBus()
    let store = MalwareStore(engine: engine, autoLoadOnAppear: false, mutationBus: bus)

    let sampleThreats = MockOhMyMacEngine.makeSampleMalwareThreats()
    let targetPath = sampleThreats[1].filePath

    engine.setHoldNextScan(true)
    let scanTask = Task { @MainActor in
      await store.startScan()
    }
    await engine.waitForScanStart()
    #expect(store.isScanning)

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: [targetPath],
        movedToTrash: true
      )
    )
    engine.releaseHeldScan()
    await scanTask.value

    #expect(store.report?.threats.contains { $0.filePath == targetPath } == false)

    let nilReportEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let nilBus = WorkspaceMutationBus()
    let nilStore = MalwareStore(
      engine: nilReportEngine,
      initialRealtimeAlerts: MockOhMyMacEngine.makeSampleRealtimeAlerts(),
      autoLoadOnAppear: false,
      mutationBus: nilBus
    )
    #expect(nilStore.report == nil)
    #expect(nilStore.activeRealtimeAlerts.count == 2)
    let alertPath = nilStore.activeRealtimeAlerts[0].threat.filePath
    nilReportEngine.realtimeProtectionMock.markAlertsResolved(
      filePath: alertPath,
      sha256Hex: "",
      quarantined: false
    )
    nilBus.publish(
      .filesRemoved(source: .deepCleanup, itemIDs: [], paths: [alertPath], movedToTrash: true)
    )
    for _ in 0..<25 where nilStore.activeRealtimeAlerts.count == 2 {
      await Task.yield()
    }
    #expect(nilStore.activeRealtimeAlerts.count == 1)

    let reportThreat = MalwareThreat(
      id: "thr-private-tmp",
      ruleID: "R1",
      ruleName: "TmpThreat",
      family: "Test",
      severity: .high,
      layer: .yaraRule,
      filePath: "/private/tmp/shared-threat.sh",
      sha256Hex: String(repeating: "1", count: 64),
      description: "test",
      canQuarantine: true
    )
    let alertThreat = MalwareThreat(
      id: "thr-tmp-alias",
      ruleID: "R1",
      ruleName: "TmpThreat",
      family: "Test",
      severity: .high,
      layer: .yaraRule,
      filePath: "/tmp/shared-threat.sh/",
      sha256Hex: String(repeating: "1", count: 64),
      description: "test",
      canQuarantine: true
    )
    let dedupStore = MalwareStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: MalwareScanReport(threats: [reportThreat]),
      initialRealtimeAlerts: [
        RealtimeMalwareAlert(
          id: "rta-dedup",
          threat: alertThreat,
          source: .fsEventsRealtime,
          detectedAtEpochSecs: 1_766_550_000
        )
      ],
      autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(dedupStore.threatCount == 1)
    #expect(dedupStore.quarantinableThreatCount == 1)
  }
}
