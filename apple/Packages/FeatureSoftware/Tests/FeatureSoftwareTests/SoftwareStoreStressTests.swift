// 软件管理状态容器高容量压力测试，验证两千五百条规模筛选排序搜索与并发刷新取消一致性。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Synchronization
import Testing

/// 记录并发刷新、空间扫描、升级与取消行为的线程安全模拟引擎。
private final class StressConcurrencyEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  /// 模拟引擎内部受互斥锁保护的可变运行状态。
  private struct State: Sendable {
    var items: [SoftwareItem]
    var outdated: [BrewOutdatedEntry]
    var shouldFailNextScan = false
    var activeScans = 0
    var maxConcurrentScans = 0
    var totalScanCalls = 0
    var totalSpaceCalls = 0
    var totalOutdatedCalls = 0
    var cancelledOperationIDs: Set<String> = []
    var scanDelayMs: UInt64 = 12
    var upgradeStepDelayMs: UInt64 = 8
    var upgradeSteps: Int = 8
  }

  private let state: Mutex<State>

  /// 创建线程安全的并发压力测试引擎实例。
  init(items: [SoftwareItem], outdated: [BrewOutdatedEntry] = []) {
    self.state = Mutex(State(items: items, outdated: outdated))
  }

  /// 更新下一次扫描返回的软件列表及可选失败注入标记。
  func configureScan(items: [SoftwareItem], shouldFail: Bool = false) {
    state.withLock {
      $0.items = items
      $0.shouldFailNextScan = shouldFail
    }
  }

  /// 配置升级任务的模拟步数与步间延迟毫秒数。
  func configureUpgradeTiming(steps: Int, stepDelayMs: UInt64) {
    state.withLock {
      $0.upgradeSteps = steps
      $0.upgradeStepDelayMs = stepDelayMs
    }
  }

  /// 读取并发刷新与取消统计指标快照。
  func metricsSnapshot() -> (maxConcurrentScans: Int, totalScanCalls: Int, cancelledCount: Int) {
    state.withLock { ($0.maxConcurrentScans, $0.totalScanCalls, $0.cancelledOperationIDs.count) }
  }

  /// 返回默认健康状态信息。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 声明测试环境中 Homebrew 可用。
  func isHomebrewInstalled() -> Bool { true }

  /// 声明测试环境中 mas 工具可用。
  func isMasInstalled() -> Bool { true }

  /// 返回当前配置的软件列表快照。
  func cachedSoftware() -> [SoftwareItem] {
    state.withLock { $0.items }
  }

  /// 模拟异步扫描并统计并发重入深度以验证单活门控。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    let (delayMs, shouldFail, snapshot) = state.withLock { s -> (UInt64, Bool, [SoftwareItem]) in
      s.activeScans += 1
      s.maxConcurrentScans = max(s.maxConcurrentScans, s.activeScans)
      s.totalScanCalls += 1
      let fail = s.shouldFailNextScan
      s.shouldFailNextScan = false
      return (s.scanDelayMs, fail, s.items)
    }
    defer {
      state.withLock { $0.activeScans = max(0, $0.activeScans - 1) }
    }
    onProgress?(
      ScanProgressEvent(
        stage: "scanning", message: "scanning", completedSteps: 1, totalSteps: 2,
        discoveredCount: UInt32(snapshot.count)))
    if delayMs > 0 { try? await Task.sleep(for: .milliseconds(delayMs)) }
    if shouldFail { throw OhMyMacEngineError.operationFailed("injected scan error") }
    onProgress?(
      ScanProgressEvent(
        stage: "completed", message: "completed", completedSteps: 2, totalSteps: 2,
        discoveredCount: UInt32(snapshot.count)))
    return snapshot
  }

  /// 允许测试路径执行移除校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空的应用存储分解报告。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
  }

  /// 模拟并发安全的全局空间扫描并统计调用次数。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    let delayMs = state.withLock { s -> UInt64 in
      s.totalSpaceCalls += 1
      return s.scanDelayMs
    }
    if delayMs > 0 { try? await Task.sleep(for: .milliseconds(delayMs)) }
    return GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [],
      orphanGroups: [], quickCleanItems: [])
  }

  /// 返回模拟的过期软件条目并累计调用次数。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    let (delayMs, entries) = state.withLock { s -> (UInt64, [BrewOutdatedEntry]) in
      s.totalOutdatedCalls += 1
      return (s.scanDelayMs, s.outdated)
    }
    if delayMs > 0 { try? await Task.sleep(for: .milliseconds(delayMs)) }
    return entries
  }

  /// 模拟分阶段升级执行并在收到取消信号时快速退出。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let (steps, stepDelayMs) = state.withLock { ($0.upgradeSteps, $0.upgradeStepDelayMs) }
    let token = tokens.first ?? "pkg"
    for step in 1...max(steps, 1) {
      let cancelled = state.withLock { $0.cancelledOperationIDs.contains(operationID) }
      if cancelled || Task.isCancelled { return false }
      onLog?(
        OperationLogEvent(
          operationID: operationID,
          stream: step == 1 ? "stdout" : "progress",
          line: step == 1 ? "==> Downloading \(token)" : "正在下载 \(token) (\(step)/\(steps))",
          progress: Double(step) / Double(max(steps, 1))
        )
      )
      if stepDelayMs > 0 { try? await Task.sleep(for: .milliseconds(stepDelayMs)) }
    }
    return state.withLock { !$0.cancelledOperationIDs.contains(operationID) } && !Task.isCancelled
  }

  /// 记录取消的操作标识并返回成功。
  func cancelOperation(operationID: String) -> Bool {
    state.withLock { _ = $0.cancelledOperationIDs.insert(operationID) }
    return true
  }
}

/// 面向两千五百条规模数据与并发刷新取消一致性的企业级压力测试套件。
@MainActor
@Suite("Stress: FeatureSoftware High-Volume", .serialized)
struct SoftwareStoreStressTests {
  private static let totalItemCount = 2_500  // 高容量压测合成软件条目总数
  private static let latencyBudgetSeconds: Double = 2.0  // 综合筛选排序搜索压测严格耗时上限秒数
  private static let concurrencyRounds = 8  // 并发刷新与重入校验轮数
  private static let cancellationRounds = 6  // 升级取消与恢复一致性校验轮数

  /// 在两千五百条全来源多渠道样本上压测筛选、排序、搜索、键盘遍历与更新聚合耗时和精确性。
  @Test(
    "2,500 synthetic items sustain filtering, sorting, search, navigation, and aggregation under 2s"
  )
  func highVolumeFilterSortSearchNavigationAndAggregation() throws {
    let corpus = SyntheticCorpusBuilder.build(count: Self.totalItemCount)
    #expect(corpus.items.count == Self.totalItemCount)

    let store = makeTestStore(
      items: corpus.items,
      options: StoreFixtureOptions(updateStatuses: corpus.updateStatuses)
    )

    let clock = ContinuousClock()
    let elapsed = try clock.measure {
      Self.exerciseMultiRoundFiltering(store: store, corpus: corpus)
      Self.exerciseAllFourSortOrders(store: store, corpus: corpus)
      Self.exerciseHighFrequencySearches(store: store)
      try Self.exerciseKeyboardTraversal(store: store)
      Self.exerciseUpdateAggregation(store: store, corpus: corpus)
    }

    let elapsedSeconds =
      Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
    #expect(elapsedSeconds < Self.latencyBudgetSeconds)
  }

  /// 压测多轮并发刷新、空间扫描、更新检测与错误注入后的状态单活与选择一致性。
  @Test(
    "Multi-round concurrent refreshes coalesce cleanly with no overlapping scans or stale state")
  func concurrentRefreshCoalescingAndStateConsistency() async {
    let baseCorpus = SyntheticCorpusBuilder.build(count: 200)
    let engine = StressConcurrencyEngine(items: baseCorpus.items)
    let store = makeTestStore(items: baseCorpus.items, engine: engine)

    var expectedSuccessfulRefreshes = 0
    for round in 0..<Self.concurrencyRounds {
      let shouldFail = round == 3
      let sliceCount = 80 + (round * 15)
      let roundItems = Array(baseCorpus.items.prefix(sliceCount))
      engine.configureScan(items: roundItems, shouldFail: shouldFail)

      store.selectedItemID = baseCorpus.items.last?.id
      store.batchSelectedAppIDs = Set(baseCorpus.items.suffix(20).map(\.id))

      var tasks: [Task<Void, Never>] = []
      for _ in 0..<6 {
        tasks.append(Task { @MainActor in await store.refresh(triggerBackgroundEnrichment: false) })
      }
      tasks.append(Task { @MainActor in await store.loadGlobalSpace(force: true) })
      tasks.append(Task { @MainActor in await store.checkUpdates() })
      for _ in 0..<4 {
        tasks.append(
          Task { @MainActor in
            _ = store.filteredItems.count
            _ = store.count(for: .all)
            store.reconcileSelection()
          })
      }
      for task in tasks { await task.value }

      if shouldFail {
        #expect(store.lastError != nil)
      } else {
        expectedSuccessfulRefreshes += 1
        #expect(store.lastError == nil)
        #expect(store.items.count == sliceCount)
        let currentIDs = Set(store.items.map(\.id))
        if let selected = store.selectedItemID { #expect(currentIDs.contains(selected)) }
        #expect(store.batchSelectedAppIDs.isSubset(of: currentIDs))
      }
      #expect(!store.isScanning)
      #expect(!store.isCheckingUpdates)
      #expect(!store.isScanningSpace)
    }

    let metrics = engine.metricsSnapshot()
    #expect(metrics.maxConcurrentScans == 1)
    #expect(metrics.totalScanCalls == Self.concurrencyRounds)
    #expect(store.refreshCount == expectedSuccessfulRefreshes)
  }

  /// 压测多轮并发升级、快速取消及随后正常升级恢复的状态收敛一致性。
  @Test("Multi-round concurrent upgrade cancellations leave clean idle state and recover cleanly")
  func concurrentUpgradeCancellationAndRecoveryConsistency() async {
    let items: [SoftwareItem] = (0..<6).map { idx in
      SoftwareItem(
        id: "brew:formula:pkg-\(idx)", name: "pkg-\(idx)", version: "1.0.0",
        source: .homebrewFormula, installPath: "/opt/homebrew/Cellar/pkg-\(idx)",
        brewToken: "pkg-\(idx)", installedOnRequest: true)
    }
    let statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = Dictionary(
      uniqueKeysWithValues: items.map { item in
        (
          item.id,
          .updateAvailable(
            latestVersion: "2.0.0", channel: .homebrewFormula,
            execution: .brewUpgrade(token: item.brewToken ?? item.name, isCask: false))
        )
      }
    )
    let engine = StressConcurrencyEngine(items: items)
    let store = makeTestStore(
      items: items, engine: engine, options: StoreFixtureOptions(updateStatuses: statuses))

    for round in 0..<Self.cancellationRounds {
      let isCancelRound = round % 2 == 0
      engine.configureUpgradeTiming(
        steps: isCancelRound ? 20 : 2, stepDelayMs: isCancelRound ? 8 : 2)
      let batch = isCancelRound ? items : Array(items.prefix(2))
      let upgradeTask = Task { @MainActor in await store.upgradeItems(batch) }

      if isCancelRound {
        await waitUntil { store.activeOperationID != nil }
        #expect(store.isUpgrading)
        var cancelTasks: [Task<Void, Never>] = [
          Task { @MainActor in await store.upgradeItems(batch) }
        ]
        for _ in 0..<3 {
          cancelTasks.append(Task { @MainActor in store.cancelActiveUpgrade() })
        }
        for task in cancelTasks { await task.value }
      }

      await upgradeTask.value
      #expect(!store.isUpgrading)
      #expect(store.activeOperationID == nil)
      #expect(store.activeUpgradeItemID == nil)
      #expect(store.activeUpgradeStatusText == nil)
      #expect(store.upgradeTokensInProgress.isEmpty)
      #expect(store.pendingSudoPrompt == nil)
      #expect(store.upgradeItemStates.isEmpty)
      if !isCancelRound { #expect(store.upgradeCompletedCount == batch.count) }
    }

    let metrics = engine.metricsSnapshot()
    #expect(metrics.cancelledCount >= Self.cancellationRounds / 2)
    #expect(!store.hasActiveOperations)
  }

  /// 多轮切换全部来源筛选与快捷洞察筛选并断言结果数量与归属精确。
  private static func exerciseMultiRoundFiltering(store: SoftwareStore, corpus: SyntheticCorpus) {
    for _ in 0..<3 {
      store.showFormulaDependencies = false
      store.quickInsight = .none
      store.searchText = ""
      for filter in SoftwareFilter.allCases {
        store.selectedFilter = filter
        let expected = corpus.countByFilter[filter] ?? 0
        #expect(store.count(for: filter) == expected)
        #expect(store.filteredItems.count == expected)
      }
      store.selectedFilter = .all
      store.quickInsight = .updatable
      #expect(store.filteredItems.count == corpus.countByChannel[.allOutdated])
      store.quickInsight = .largeOrUnused
      #expect(store.filteredItems.count == corpus.largeOrUnusedCount)
      store.quickInsight = .none
      store.showFormulaDependencies = true
      store.selectedFilter = .brewFormula
      #expect(store.count(for: .all) == corpus.items.count)
      #expect(
        store.filteredItems.count
          == (corpus.countByFilter[.brewFormula] ?? 0) + corpus.transitiveCount)
    }
    store.showFormulaDependencies = false
    store.clearFilters()
  }

  /// 多轮切换四种排序模式并校验全量两千余条数据的排序不变量。
  private static func exerciseAllFourSortOrders(store: SoftwareStore, corpus: SyntheticCorpus) {
    store.clearFilters()
    for _ in 0..<2 {
      store.sortOrder = .nameAscending
      let byName = store.filteredItems
      #expect(byName.count == corpus.visibleCount)
      for idx in 1..<byName.count {
        #expect(
          byName[idx - 1].name.localizedCaseInsensitiveCompare(byName[idx].name)
            != .orderedDescending)
      }

      store.sortOrder = .sourceThenName
      let bySource = store.filteredItems
      #expect(bySource.count == corpus.visibleCount)
      for idx in 1..<bySource.count {
        #expect(bySource[idx - 1].source.rawValue <= bySource[idx].source.rawValue)
      }

      store.sortOrder = .sizeDescending
      let bySize = store.filteredItems
      #expect(bySize.count == corpus.visibleCount)
      assertSizeDescendingInvariant(bySize, in: store)

      store.sortOrder = .updateFirst
      let byUpdate = store.filteredItems
      let expectedOutdated = corpus.countByChannel[.allOutdated] ?? 0
      #expect(byUpdate.count == corpus.visibleCount)
      #expect(
        byUpdate.prefix(expectedOutdated).allSatisfy {
          store.updateStatus(for: $0).isUpdateAvailable
        })
      #expect(
        byUpdate.dropFirst(expectedOutdated).allSatisfy {
          !store.updateStatus(for: $0).isUpdateAvailable
        })
    }
  }

  /// 校验体积降序排列满足已知体积不递增且未知体积严格排在零字节之后。
  private static func assertSizeDescendingInvariant(
    _ items: [SoftwareItem],
    in store: SoftwareStore
  ) {
    var seenUnknown = false
    var previousKnown: UInt64 = UInt64.max
    for item in items {
      if let bytes = store.totalBytes(for: item) {
        #expect(!seenUnknown)
        #expect(bytes <= previousKnown)
        previousKnown = bytes
      } else {
        seenUnknown = true
      }
    }
    #expect(seenUnknown)
    #expect(previousKnown == 0)
  }

  /// 执行多轮高频关键词搜索并验证各字段命中计数与空命中结果。
  private static func exerciseHighFrequencySearches(store: SoftwareStore) {
    store.clearFilters()
    store.sortOrder = .nameAscending
    let queries: [(String, Int)] = [
      ("App-0042", 1),
      ("com.stress.vendor007", 9),
      ("/Applications/Group03/", 90),
      ("v12.4.0", 90),
      ("cask-0104", 1),
      ("formula-0016", 1),
      ("  APP-1200  ", 1),
      ("no-such-match-99999", 0),
      ("", 2_250),
    ]
    for _ in 0..<3 {
      for (query, expectedCount) in queries {
        store.searchText = query
        #expect(store.filteredItems.count == expectedCount)
      }
    }
    store.searchText = ""
  }

  /// 在高容量过滤切片上执行键盘上下遍历与焦点收敛校验。
  private static func exerciseKeyboardTraversal(store: SoftwareStore) throws {
    store.clearFilters()
    store.sortOrder = .nameAscending
    store.searchText = "/Applications/Group03/"
    let slice = store.filteredItems
    #expect(slice.count == 90)

    store.selectedItemID = nil
    let firstID = try #require(store.moveSelection(by: 1))
    #expect(firstID == slice[0].id)

    for step in 1..<25 {
      #expect(store.moveSelection(by: 1) == slice[step].id)
    }
    #expect(store.moveSelection(by: 200) == slice[slice.count - 1].id)
    #expect(store.moveSelection(by: -1) == slice[slice.count - 2].id)
    #expect(store.moveSelection(by: -500) == slice[0].id)

    store.batchSelectedAppIDs = Set(slice.prefix(15).map(\.id))
    store.selectedFilter = .appStore
    store.reconcileSelection()
    let visibleIDs = Set(store.filteredItems.map(\.id))
    #expect(store.batchSelectedAppIDs.isSubset(of: visibleIDs))
    store.clearFilters()

    let fullList = store.filteredItems
    #expect(fullList.count == 2_250)
    let focusedIndex = try #require(fullList.firstIndex(where: { $0.id == store.focusedItemID }))
    store.selectedItemID = nil
    #expect(store.moveSelection(by: 1) == fullList[focusedIndex + 1].id)
    #expect(store.moveSelection(by: 100) == fullList[focusedIndex + 101].id)
    #expect(store.moveSelection(by: 5_000) == fullList[fullList.count - 1].id)
    #expect(store.moveSelection(by: -5_000) == fullList[0].id)
  }

  /// 校验全量更新渠道聚合计数、可纳管应用数与总磁盘体积计算精确性。
  private static func exerciseUpdateAggregation(store: SoftwareStore, corpus: SyntheticCorpus) {
    for _ in 0..<3 {
      #expect(store.outdatedCount == corpus.countByChannel[.allOutdated])
      #expect(store.largeOrUnusedCount == corpus.largeOrUnusedCount)
      #expect(store.totalInventoryBytes == corpus.totalInventoryBytes)
      #expect(store.adoptableUpToDateItems.count == corpus.adoptableCount)
      for channel in UpdateChannelFilter.allCases {
        #expect(store.updaterItems(for: channel).count == (corpus.countByChannel[channel] ?? 0))
      }
    }
  }
}
