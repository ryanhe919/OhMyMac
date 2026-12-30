// 验证隐私痕迹清理状态容器的异步代际护栏、运行中浏览器防勾选、Cookie 白名单、冻结快照与活跃锁。

import FeatureProtection
import Foundation
import OhMyMacCore
import Testing

/// 提供无固定休眠的确定性异步门控原语，用于精确编排并发扫描与清理时序测试。
private actor PrivacySignalGate {
  private var waiters: [CheckedContinuation<Void, Never>] = []
  private var isOpen = false

  /// 挂起当前调用方直至门控打开。
  func wait() async {
    if isOpen { return }
    await withCheckedContinuation { continuation in
      waiters.append(continuation)
    }
  }

  /// 打开门控并唤醒全部等待中的协程。
  func open() {
    isOpen = true
    let pending = waiters
    waiters.removeAll()
    for continuation in pending {
      continuation.resume()
    }
  }
}

/// 包装模拟引擎并注入受控扫描/清理门控以零休眠验证并发代际淘汰与执行期锁定行为。
private final class GatedPrivacyEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let base: MockOhMyMacEngine
  private let lock = NSLock()
  private var scanGates: [PrivacySignalGate]
  private var scanStartedSignals: [PrivacySignalGate]
  private var scanReports: [PrivacyScanReport]
  private var scanIndex = 0
  private let cleanStartedGate: PrivacySignalGate?
  private let cleanReleaseGate: PrivacySignalGate?

  /// 初始化支持按调用次序精确阻塞扫描与清理流程的测试引擎代理。
  init(
    base: MockOhMyMacEngine,
    scanGates: [PrivacySignalGate] = [],
    scanStartedSignals: [PrivacySignalGate] = [],
    scanReports: [PrivacyScanReport] = [],
    cleanStartedGate: PrivacySignalGate? = nil,
    cleanReleaseGate: PrivacySignalGate? = nil
  ) {
    self.base = base
    self.scanGates = scanGates
    self.scanStartedSignals = scanStartedSignals
    self.scanReports = scanReports
    self.cleanStartedGate = cleanStartedGate
    self.cleanReleaseGate = cleanReleaseGate
  }

  /// 转发引擎健康状态查询。
  func health() -> CoreHealthInfo { base.health() }

  /// 转发缓存软件清单查询。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }

  /// 转发软件扫描接口。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }

  /// 转发路径删除安全校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }

  /// 转发应用存储分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }

  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }

  /// 转发 Homebrew 过期检测。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }

  /// 转发 Homebrew 升级。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await base.runBrewUpgrade(
      operationID: operationID,
      tokens: tokens,
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发操作取消请求。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }

  /// 转发白名单列表读取。
  func listCookieWhitelist() throws -> [String] {
    try base.listCookieWhitelist()
  }

  /// 转发白名单域名新增。
  func addCookieWhitelistDomain(_ domain: String) throws -> [String] {
    try base.addCookieWhitelistDomain(domain)
  }

  /// 转发白名单域名移除。
  func removeCookieWhitelistDomain(_ domain: String) throws -> [String] {
    try base.removeCookieWhitelistDomain(domain)
  }

  /// 按注入门控与报告序列执行受控隐私扫描。
  func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    let entry: (gate: PrivacySignalGate?, started: PrivacySignalGate?, report: PrivacyScanReport?) =
      lock.withLock {
        let idx = scanIndex
        scanIndex += 1
        let gate = idx < scanGates.count ? scanGates[idx] : nil
        let started = idx < scanStartedSignals.count ? scanStartedSignals[idx] : nil
        let report = idx < scanReports.count ? scanReports[idx] : nil
        return (gate, started, report)
      }
    if let started = entry.started {
      await started.open()
    }
    if let gate = entry.gate {
      await gate.wait()
    }
    if let report = entry.report {
      return report
    }
    return try await base.scanPrivacyTraces(operationID: operationID)
  }

  /// 按注入门控执行受控隐私清理。
  func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport {
    if let started = cleanStartedGate {
      await started.open()
    }
    if let release = cleanReleaseGate {
      await release.wait()
    }
    return try await base.cleanPrivacyTraces(
      findingIDs: findingIDs,
      dryRun: dryRun,
      operationID: operationID
    )
  }
}

/// 隐私痕迹清理主线程状态容器核心单元测试套件。
@MainActor
@Suite("Unit: FeatureProtection Privacy Traces Store")
struct PrivacyTracesUnitTests {
  /// 验证运行中浏览器条目绝对不可被手动勾选或全选，并触发安全提示。
  @Test("Running browsers are strictly blocked from manual selection and selectAllCleanable")
  func runningBrowserSelectionStrictlyBlocked() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let report = MockOhMyMacEngine.makeSamplePrivacyReport(runningBrowsers: [.chrome])
    let store = PrivacyStore(
      engine: engine, initialReport: report, autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus())

    let chromeFinding = report.findings.first { $0.browser == .chrome }
    let arcFinding = report.findings.first { $0.browser == .arc }
    #expect(chromeFinding != nil)
    #expect(arcFinding != nil)

    if let chromeFinding {
      store.toggleSelection(for: chromeFinding)
      #expect(!store.selectedFindingIDs.contains(chromeFinding.id))
      #expect(store.lastNotice != nil)
    }

    store.selectAllCleanable()
    #expect(!store.selectedFindings.isEmpty)
    #expect(store.selectedFindings.allSatisfy { !$0.browserRunning && $0.isSelectable })
    if let chromeFinding {
      #expect(!store.selectedFindingIDs.contains(chromeFinding.id))
    }
    if let arcFinding {
      #expect(store.selectedFindingIDs.contains(arcFinding.id))
    }
  }

  /// 验证并发刷新扫描时单调代际护栏严格丢弃晚到的过期扫描结果。
  @Test("Monotonic generation guard discards stale out-of-order privacy scan results")
  func monotonicGenerationGuardDiscardsStaleScan() async {
    let base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let staleGate = PrivacySignalGate()
    let staleStarted = PrivacySignalGate()
    let freshStarted = PrivacySignalGate()

    let staleReport = PrivacyScanReport(
      findings: [
        PrivacyFinding(
          id: "stale:item",
          category: .systemRecentItems,
          title: "Stale Finding",
          subtitle: "stale",
          sizeBytes: 999,
          itemCount: 1
        )
      ],
      totalSizeBytes: 999,
      totalItemCount: 1
    )
    let freshReport = PrivacyScanReport(
      findings: [
        PrivacyFinding(
          id: "fresh:item",
          category: .wifiHistory,
          title: "Fresh-WiFi",
          subtitle: "en0",
          ssid: "Fresh-WiFi",
          wifiInterface: "en0",
          itemCount: 1
        )
      ],
      totalItemCount: 1
    )

    let gated = GatedPrivacyEngine(
      base: base,
      scanGates: [staleGate],
      scanStartedSignals: [staleStarted, freshStarted],
      scanReports: [staleReport, freshReport]
    )
    let store = PrivacyStore(
      engine: gated, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())

    let firstTask = Task { @MainActor in
      await store.refresh()
    }
    await staleStarted.wait()

    let secondTask = Task { @MainActor in
      await store.refresh()
    }
    await freshStarted.wait()
    await secondTask.value
    #expect(store.report?.findings.map(\.id) == ["fresh:item"])

    await staleGate.open()
    await firstTask.value
    #expect(store.report?.findings.map(\.id) == ["fresh:item"])
    #expect(!store.isScanning)
  }

  /// 验证确认清理冻结选中快照、锁定并发编辑、向 ProtectionStore 传播活跃态并在完成后刷新结果。
  @Test("Confirm clean freezes snapshot, propagates hasActiveOperations, and refreshes report")
  func confirmCleanFreezesSnapshotLocksMutationsAndPropagatesActiveState() async {
    let base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let cleanStarted = PrivacySignalGate()
    let cleanRelease = PrivacySignalGate()
    let gated = GatedPrivacyEngine(
      base: base,
      cleanStartedGate: cleanStarted,
      cleanReleaseGate: cleanRelease
    )
    let initial = MockOhMyMacEngine.makeSamplePrivacyReport(runningBrowsers: [.chrome])
    let privacyStore = PrivacyStore(
      engine: gated,
      initialReport: initial,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    let protectionStore = ProtectionStore(
      engine: gated,
      initialMode: .privacy,
      privacyStore: privacyStore,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    guard
      let arcFinding = initial.findings.first(where: { $0.browser == .arc }),
      let recentFinding = initial.findings.first(where: { $0.category == .systemRecentItems })
    else {
      Issue.record("Missing expected fixture findings")
      return
    }

    privacyStore.toggleSelection(for: arcFinding)
    privacyStore.requestCleanConfirmation()
    #expect(privacyStore.isConfirmCleanSheetPresented)
    #expect(privacyStore.frozenCleanFindings.map(\.id) == [arcFinding.id])

    privacyStore.toggleSelection(for: recentFinding)
    #expect(!privacyStore.selectedFindingIDs.contains(recentFinding.id))

    let cleanTask = Task { @MainActor in
      await privacyStore.confirmClean()
    }
    await cleanStarted.wait()

    #expect(privacyStore.isCleaning)
    #expect(protectionStore.hasActiveOperations)

    await cleanRelease.open()
    await cleanTask.value

    #expect(!privacyStore.isCleaning)
    #expect(!protectionStore.hasActiveOperations)
    #expect(!privacyStore.isConfirmCleanSheetPresented)
    #expect(privacyStore.lastCleanReport?.cleanedCount == 1)
    #expect(privacyStore.report?.findings.contains { $0.id == arcFinding.id } == false)
    #expect(base.privacyMock.cleanSnapshot().ids == [arcFinding.id])
  }

  /// 验证 Cookie 白名单规范化新增、持久化移除、非法域名校验以及分类与关键词筛选行为。
  @Test("Cookie whitelist CRUD, validation errors, category filters, and FDA callback work")
  func cookieWhitelistCrudFiltersAndFdaCallback() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    var fdaOpened = false
    let report = MockOhMyMacEngine.makeSamplePrivacyReport(
      safariFdaRestricted: true,
      runningBrowsers: [.chrome]
    )
    let store = PrivacyStore(
      engine: engine,
      initialReport: report,
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus(), fullDiskAccessOpener: { fdaOpened = true }
    )

    #expect(store.safariFdaRestricted)
    store.openFullDiskAccessSettings()
    #expect(fdaOpened)

    let addedInvalid = await store.addWhitelistDomain("*.invalid.com")
    #expect(!addedInvalid)
    #expect(store.whitelistError != nil)

    let addedValid = await store.addWhitelistDomain("  .OpenAI.com ")
    #expect(addedValid)
    #expect(store.cookieWhitelist.contains("openai.com"))
    #expect(store.whitelistError == nil)

    await store.removeWhitelistDomain("openai.com")
    #expect(!store.cookieWhitelist.contains("openai.com"))

    store.filter = .wifi
    #expect(!store.wifiFindings.isEmpty)
    #expect(store.browserGroups.isEmpty)
    #expect(store.recentItemFindings.isEmpty)

    store.filter = .recentItems
    #expect(!store.recentItemFindings.isEmpty)
    #expect(store.wifiFindings.isEmpty)

    store.clearFilters()
    store.searchText = "firefox"
    #expect(store.browserGroups.map(\.browser) == [.firefox])
  }

  /// 验证确认弹窗打开期锁定并发刷新、取消在途扫描、空白名单不回退旧值以及失败清理严重度与内联错误。
  @Test(
    "Mutation lock blocks refresh, confirmation cancels scan, empty whitelist stays empty, and failure sets error severity"
  )
  func scanCleanRaceEmptyWhitelistAndErrorSeverity() async {
    let base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let scanStarted = PrivacySignalGate()
    let scanRelease = PrivacySignalGate()
    let emptyWhitelistReport = PrivacyScanReport(
      findings: MockOhMyMacEngine.makeSamplePrivacyReport(runningBrowsers: []).findings,
      cookieWhitelist: [],
      runningBrowsers: []
    )
    let gated = GatedPrivacyEngine(
      base: base,
      scanGates: [scanRelease],
      scanStartedSignals: [scanStarted],
      scanReports: [emptyWhitelistReport, emptyWhitelistReport]
    )
    let store = PrivacyStore(
      engine: gated,
      initialReport: MockOhMyMacEngine.makeSamplePrivacyReport(
        runningBrowsers: [],
        cookieWhitelist: ["github.com"]
      ),
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    let inFlightScan = Task { @MainActor in
      await store.refresh()
    }
    await scanStarted.wait()
    #expect(store.isScanning)

    if let first = store.cleanableFindings.first {
      store.toggleSelection(for: first)
      store.requestCleanConfirmation()
    }
    #expect(!store.isScanning)
    #expect(store.isConfirmCleanSheetPresented)

    store.openWhitelistEditor()
    #expect(!store.isWhitelistSheetPresented)
    await store.refresh()
    #expect(store.isConfirmCleanSheetPresented)

    await scanRelease.open()
    await inFlightScan.value

    store.cancelCleanConfirmation()
    await store.refresh()
    #expect(store.cookieWhitelist.isEmpty)

    let failEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let initial = MockOhMyMacEngine.makeSamplePrivacyReport(runningBrowsers: [])
    let target = initial.findings.first { $0.category == .systemRecentItems }
    #expect(target != nil)
    if let target {
      failEngine.privacyMock.setForcedFailure(findingID: target.id, reason: "EACCES")
      let failStore = PrivacyStore(
        engine: failEngine,
        initialReport: initial,
        autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
      )
      failStore.toggleSelection(for: target)
      failStore.requestCleanConfirmation()
      await failStore.confirmClean()
      #expect(failStore.noticeSeverity == .error)
      #expect(failStore.lastCleanReport?.failedCount == 1)
    }

    let throwEngine = MockOhMyMacEngine(scenario: .error("disk full"), simulatedDelayMs: 0)
    let throwStore = PrivacyStore(
      engine: throwEngine,
      initialReport: initial,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    if let first = throwStore.cleanableFindings.first {
      throwStore.toggleSelection(for: first)
      throwStore.requestCleanConfirmation()
      await throwStore.confirmClean()
      #expect(throwStore.isConfirmCleanSheetPresented)
      #expect(throwStore.lastError != nil)
      #expect(!throwStore.isCleaning)
    }
  }
}
