// 覆盖性能工作区进程排序决胜、自动刷新、跨模块总线同步、浏览器管家失败路径与 AI 复核辅助逻辑的单元测试。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeaturePerformance

/// 覆盖进程边界、跨模块总线同步、浏览器管家错误路径、格式化与 AI 复核支持的单元测试套件。
@MainActor
@Suite("Coverage: FeaturePerformance Processes, Sync, BrowserCare & AI Support")
struct PerformanceProcessSyncAndAICoverageTests {
  /// 验证进程在 CPU、内存与无响应优先三种排序下的决胜逻辑及多字段搜索匹配。
  @Test("Process sorting tie-breakers and multi-field search match deterministically")
  func processTieBreakersAndSearchFields() {
    let tieProcs = [
      ProcessSample(
        pid: 300, ppid: 1, name: "Alpha", executablePath: "/opt/bin/alpha-tool",
        bundleID: "com.alpha.tool", userName: "alice",
        cpuPercentTenths: 100, memoryBytes: 200_000_000, cpuTimeSecs: 5, isHung: true
      ),
      ProcessSample(
        pid: 200, ppid: 1, name: "Beta", executablePath: "/opt/bin/beta",
        bundleID: "com.beta.tool", userName: "bob",
        cpuPercentTenths: 100, memoryBytes: 200_000_000, cpuTimeSecs: 5, isHung: true
      ),
      ProcessSample(
        pid: 250, ppid: 1, name: "Gamma", executablePath: "/opt/bin/gamma",
        bundleID: "com.gamma.tool", userName: "carol",
        cpuPercentTenths: 100, memoryBytes: 400_000_000, cpuTimeSecs: 5, isHung: false
      ),
      ProcessSample(
        pid: 260, ppid: 1, name: "Delta", executablePath: "/opt/bin/delta",
        bundleID: "com.delta.tool", userName: "dave",
        cpuPercentTenths: 50, memoryBytes: 400_000_000, cpuTimeSecs: 5, isHung: false
      ),
      ProcessSample(
        pid: 270, ppid: 1, name: "Epsilon", executablePath: "/opt/bin/eps",
        bundleID: "com.eps.tool", userName: "eve",
        cpuPercentTenths: 100, memoryBytes: 400_000_000, cpuTimeSecs: 5, isHung: false
      ),
    ]
    let snapshot = ProcessSnapshot(processes: tieProcs, totalProcessCount: UInt32(tieProcs.count))
    let store = PerformanceStore(
      engine: ProgrammablePerformanceEngine(),
      initialProcessSnapshot: snapshot,
      mutationBus: WorkspaceMutationBus(),
      runningAppOverlayProvider: { [:] }
    )

    store.processSortOrder = .cpu
    #expect(store.filteredProcesses.map(\.pid) == [250, 270, 200, 300, 260])

    store.processSortOrder = .memory
    #expect(store.filteredProcesses.map(\.pid) == [250, 270, 260, 200, 300])

    store.processSortOrder = .hungFirst
    #expect(store.filteredProcesses.map(\.pid) == [200, 300, 250, 270, 260])

    store.processSearchText = "260"
    #expect(store.filteredProcesses.map(\.pid) == [260])
    store.processSearchText = "carol"
    #expect(store.filteredProcesses.map(\.pid) == [250])
    store.processSearchText = "com.beta.tool"
    #expect(store.filteredProcesses.map(\.pid) == [200])
    store.processSearchText = "alpha-tool"
    #expect(store.filteredProcesses.map(\.pid) == [300])
  }

  /// 验证进程采样抛错、自动刷新启停切换、受保护进程二次校验拒绝以及终止失败和抛错处理。
  @Test("Process sampling error, auto-refresh toggle, protected guard, and terminate failures")
  func processAutoRefreshAndTerminationErrors() async throws {
    let engine = ProgrammablePerformanceEngine()
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let worker = ProcessSample(
      pid: 300, ppid: 1, name: "Alpha", userName: "alice",
      cpuPercentTenths: 100, memoryBytes: 200_000_000, cpuTimeSecs: 5
    )
    let store = PerformanceStore(
      engine: engine,
      initialProcessSnapshot: ProcessSnapshot(processes: [worker], totalProcessCount: 1),
      mutationBus: bus,
      runningAppOverlayProvider: { [:] }
    )

    engine.setSampleError(OhMyMacEngineError.operationFailed("sample failed"))
    await store.refreshProcesses()
    #expect(store.processError == "sample failed")
    engine.setSampleError(nil)

    store.toggleProcessAutoRefresh()
    #expect(store.autoRefreshProcesses)
    for _ in 0..<40 where engine.recordedProcessSamples() < 2 {
      try await Task.sleep(for: .milliseconds(10))
    }
    store.toggleProcessAutoRefresh()
    #expect(!store.autoRefreshProcesses)

    let protected = ProcessSample(
      pid: 1, ppid: 0, name: "launchd", userName: "root",
      cpuPercentTenths: 1, memoryBytes: 1_024, cpuTimeSecs: 1, isSystemProtected: true
    )
    let quitReq = PendingProcessQuitRequest(process: protected, signal: .forceKill)
    #expect(quitReq.id == "1:force_kill")
    await store.confirmTerminateProcess(quitReq)
    #expect(store.processError != nil)

    engine.setTerminateOverride(
      result: ProcessActionResult(
        pid: 300, processName: "Alpha", succeeded: false, message: "EPERM"
      )
    )
    events.removeAll()
    await store.confirmTerminateProcess(
      PendingProcessQuitRequest(process: worker, signal: .forceKill)
    )
    #expect(store.processError == "EPERM")
    #expect(events.contains(.activityRecorded(source: .performance)))

    engine.setTerminateOverride(error: OhMyMacEngineError.operationFailed("kill crashed"))
    await store.confirmTerminateProcess(
      PendingProcessQuitRequest(process: worker, signal: .forceKill)
    )
    #expect(store.processError == "kill crashed")

    store.processNotice = "done"
    store.dismissProcessNotice()
    #expect(store.processNotice == nil)
  }

  /// 验证跨模块总线同步（文件删除剪枝、启动项脏标记、忙碌维护延迟刷新、浏览器联动与自源忽略）。
  @Test("WorkspaceMutationBus sync handles external pruning, stale flags, and self-source ignore")
  func workspaceBusSyncAndStaleRefreshBehavior() async throws {
    let engine = ProgrammablePerformanceEngine()
    let bus = WorkspaceMutationBus()
    let itemA = GlobalStartupItem(
      id: "agent-a",
      label: "com.example.a",
      displayName: "Agent A",
      kind: .userLaunchAgent,
      plistPath: "/private/tmp/agent-a.plist",
      isEnabled: true
    )
    let itemNoPlist = GlobalStartupItem(
      id: "login-b",
      label: "com.example.b",
      displayName: "Login B",
      kind: .loginItem,
      plistPath: nil,
      isEnabled: true
    )
    let initialOverview = await engine.maintenanceOverview()
    let store = PerformanceStore(
      engine: engine,
      initialOverview: initialOverview,
      initialStartupInventory: GlobalStartupInventory(
        loginItems: [itemNoPlist],
        backgroundItems: [itemA]
      ),
      initialBrowserCareOverview: MockOhMyMacEngine.makeSampleBrowserCareOverview(),
      mutationBus: bus
    )

    bus.publish(
      .filesRemoved(
        source: .performance, itemIDs: [], paths: ["/tmp/agent-a.plist"], movedToTrash: true
      )
    )
    #expect(store.startupInventory.backgroundItems.count == 1)

    bus.publish(
      .filesRemoved(
        source: .deepCleanup, itemIDs: [], paths: ["/tmp/agent-a.plist"], movedToTrash: true
      )
    )
    #expect(store.startupInventory.backgroundItems.isEmpty)
    #expect(store.startupInventory.loginItems.count == 1)

    bus.publish(.launchItemsChanged(source: .performance, plistPaths: []))
    #expect(!store.needsStartupRefresh)
    bus.publish(.launchItemsChanged(source: .software, plistPaths: ["/tmp/other.plist"]))
    #expect(store.needsStartupRefresh)
    await store.refreshStartupIfStale()
    #expect(!store.needsStartupRefresh)
    #expect(engine.recordedStartupScans() == 1)
    await store.refreshStartupIfStale()
    #expect(engine.recordedStartupScans() == 1)

    let overviewBefore = engine.recordedOverviewFetches()
    store.isRunning = true
    bus.publish(.maintenanceCompleted(source: .performance))
    #expect(!store.needsOverviewRefresh)
    bus.publish(.maintenanceCompleted(source: .menuBar))
    #expect(store.needsOverviewRefresh)
    await store.refreshOverviewIfStale()
    #expect(store.needsOverviewRefresh)
    store.isRunning = false
    await store.refreshOverviewIfStale()
    #expect(!store.needsOverviewRefresh)
    #expect(engine.recordedOverviewFetches() == overviewBefore + 1)

    bus.publish(.browserCareChanged(source: .performance))
    let browserBefore = engine.recordedBrowserOverviews()
    bus.publish(.browserCareChanged(source: .menuBar))
    for _ in 0..<50 where engine.recordedBrowserOverviews() == browserBefore {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.recordedBrowserOverviews() == browserBefore + 1)
  }

  /// 验证浏览器管家预设枚举、闲置分钟切换异步刷新、显式计数确认以及动作与宿主注册卸载失败路径。
  @Test("Browser Care presets, idle setter, explicit count, and action/host failure handling")
  func browserCarePresetsAndErrorPaths() async throws {
    for preset in BrowserCareIdlePreset.allCases {
      #expect(preset.id == preset.rawValue)
      #expect(!preset.displayName.isEmpty)
    }
    let req = PendingBrowserCareDomainCloseRequest(
      domain: "example.com", browser: .chrome, closableCount: 4
    )
    #expect(req.id == "chrome:example.com")
    let allReq = PendingBrowserCareDomainCloseRequest(
      domain: "example.com", browser: nil, closableCount: 2
    )
    #expect(allReq.id == "all:example.com")

    let engine = ProgrammablePerformanceEngine()
    let store = PerformanceStore(
      engine: engine,
      initialMode: .browserCare,
      initialBrowserCareOverview: MockOhMyMacEngine.makeSampleBrowserCareOverview(),
      mutationBus: WorkspaceMutationBus()
    )
    let beforeIdleRefresh = engine.recordedBrowserOverviews()
    store.setBrowserCareIdleMinutes(60)
    #expect(store.browserCareIdleMinutes == 60)
    for _ in 0..<50 where engine.recordedBrowserOverviews() == beforeIdleRefresh {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.recordedBrowserOverviews() == beforeIdleRefresh + 1)

    store.requestCloseDomainTabs(domain: "custom.dev", browser: .arc, closableCount: 7)
    #expect(store.pendingCloseDomainRequest?.closableCount == 7)
    store.cancelCloseDomainTabs()

    engine.setBrowserActionOverride(
      result: BrowserCareActionResult(
        succeeded: false, action: .closeDuplicates, affectedTabs: 0,
        skippedProtectedTabs: 0, summary: "failed", error: "bridge offline"
      )
    )
    await store.closeDuplicateBrowserTabs()
    #expect(store.browserCareError == "bridge offline")
    store.dismissBrowserCareError()
    #expect(store.browserCareError == nil)

    engine.setBrowserActionOverride(error: OhMyMacEngineError.operationFailed("socket broken"))
    await store.discardInactiveBrowserTabs()
    #expect(store.browserCareError == "socket broken")

    engine.setBrowserHostErrors(
      register: OhMyMacEngineError.operationFailed("reg err"),
      unregister: OhMyMacEngineError.operationFailed("unreg err")
    )
    let regOK = await store.registerBrowserCareHost(
      extensionID: "abcdefghijklmnopabcdefghijklmnop", browsers: [.chrome]
    )
    #expect(!regOK)
    #expect(store.browserCareError == "reg err")

    let unregOK = await store.unregisterBrowserCareHost(browsers: [.chrome])
    #expect(!unregOK)
    #expect(store.browserCareError == "unreg err")

    store.browserCareNotice = "ok"
    store.dismissBrowserCareNotice()
    #expect(store.browserCareNotice == nil)
  }

  /// 验证基础容器属性、内存比例边界、卷移除回退、横幅关闭与性能格式化工具覆盖全部枚举分支。
  @Test("Store properties, RAM ratio boundaries, volume fallback, and formatting helpers")
  func storePropertiesVolumeFallbackAndFormatting() async {
    for mode in PerformanceMode.allCases { #expect(mode.id == mode.rawValue) }
    for filter in StartupItemFilter.allCases { #expect(filter.id == filter.rawValue) }
    for order in ProcessSortOrder.allCases { #expect(order.id == order.rawValue) }
    for risk in MaintenanceRiskLevel.allCases {
      #expect(!PerformanceFormatting.riskSymbol(risk).isEmpty)
    }
    #expect(!PerformanceFormatting.formatBytes(0).isEmpty)
    #expect(!PerformanceFormatting.formatBytes(2_048_000).isEmpty)

    let engine = ProgrammablePerformanceEngine()
    let zeroRamStore = PerformanceStore(
      engine: engine,
      initialOverview: MaintenanceOverview(ramTotalBytes: 0, ramAvailableBytes: 0),
      mutationBus: WorkspaceMutationBus()
    )
    #expect(zeroRamStore.ramAvailableRatio == 0)

    engine.setCustomOverview(
      MaintenanceOverview(
        tasks: [],
        volumes: [
          MaintenanceVolumeOption(
            path: "/", name: "Macintosh HD", indexingStatus: "enabled", isStartupDisk: true
          )
        ],
        ramTotalBytes: 1_000,
        ramAvailableBytes: 1_500
      )
    )
    zeroRamStore.selectedVolumePath = "/Volumes/RemovedUSB"
    await zeroRamStore.refreshOverview()
    #expect(zeroRamStore.selectedVolumePath == "/")
    #expect(zeroRamStore.ramAvailableRatio == 1.0)

    zeroRamStore.lastReport = MaintenanceRunReport(results: [])
    zeroRamStore.dismissLastReportBanner()
    #expect(zeroRamStore.lastReport == nil)
  }

  /// 验证性能 AI 复核支持的色调映射、提供商标题、启动项优先排序截断与全风险标签分类。
  @Test("PerformanceAIReviewSupport tones, caption, prioritization, and risk labels")
  func performanceAIReviewMappingAndPrioritization() {
    #expect(PerformanceAIReviewSupport.verdictTone(for: .safeToProceed) == .safe)
    #expect(PerformanceAIReviewSupport.verdictTone(for: .reviewCarefully) == .caution)
    #expect(PerformanceAIReviewSupport.verdictTone(for: .recommendKeep) == .keep)
    #expect(PerformanceAIReviewSupport.verdictTone(for: .suspicious) == .suspicious)
    #expect(PerformanceAIReviewSupport.verdictTone(for: .uncertain) == .uncertain)

    let verdict = AIReviewVerdict(
      itemID: "id-1",
      verdict: .safeToProceed,
      confidence: 0.9,
      summary: "ok",
      rationale: "ok",
      suggestedAction: "ok",
      provider: .openAIAPI,
      modelID: "gpt-4o-mini",
      reviewedAtEpochSecs: 1_775_000_000
    )
    #expect(PerformanceAIReviewSupport.providerCaption(for: verdict).contains("gpt-4o-mini"))

    let startupBatch: [GlobalStartupItem] = (0..<40).map { idx in
      let label = String(format: "com.test.%02d", idx)
      return GlobalStartupItem(
        id: "item-\(idx)",
        label: label,
        displayName: "Item \(idx)",
        kind: .userLaunchAgent,
        isEnabled: true,
        isRunning: idx == 2,
        isOrphaned: idx == 38,
        isAppleSystem: idx == 0,
        requiresAdmin: idx == 3
      )
    }
    let prioritized = PerformanceAIReviewSupport.prioritizedStartupItems(from: startupBatch)
    #expect(prioritized.count == PerformanceAIReviewSupport.maxBatchItems)
    #expect(prioritized.first?.id == "item-38")

    #expect(
      PerformanceAIReviewSupport.makeStartupItemInput(startupBatch[0]).riskOrConfidenceLabel
        == "apple system protected"
    )
    #expect(
      PerformanceAIReviewSupport.makeStartupItemInput(startupBatch[3]).riskOrConfidenceLabel
        == "caution startup review"
    )
    #expect(
      PerformanceAIReviewSupport.makeStartupItemInput(startupBatch[2]).riskOrConfidenceLabel
        == "startup review"
    )

    let hungProc = ProcessSample(
      pid: 555, ppid: 1, name: "HungApp", userName: "other",
      cpuPercentTenths: 500, memoryBytes: 100_000, cpuTimeSecs: 20, isGuiApp: true, isHung: true
    )
    let normalProc = ProcessSample(
      pid: 556, ppid: 1, name: "NormalApp", userName: "root",
      cpuPercentTenths: 20, memoryBytes: 50_000, cpuTimeSecs: 10, isGuiApp: false, isHung: false
    )
    #expect(
      PerformanceAIReviewSupport.makeProcessInput(hungProc, currentUserName: "alice")
        .riskOrConfidenceLabel == "caution hung review"
    )
    #expect(
      PerformanceAIReviewSupport.makeProcessInput(normalProc, currentUserName: "alice")
        .riskOrConfidenceLabel == "caution review"
    )
  }

  /// 验证性能 AI 复核五档计数聚合以及空列表、已配置与未配置无回调三种触发分支行为。
  @Test("PerformanceAIReviewSupport counts all 5 verdicts and handles all triggerReview branches")
  func performanceAIReviewBatchCountsAndTriggerBranches() async throws {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-all-5", updatedAtEpochSecs: 1_775_000_000)
    ])
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: AllVerdictsPerformanceAIService(verdicts: [
        "k1": .safeToProceed,
        "k2": .reviewCarefully,
        "k3": .recommendKeep,
        "k4": .suspicious,
        "k5": .uncertain,
      ]),
      mutationBus: WorkspaceMutationBus()
    )
    let reviewInputs = ["k1", "k2", "k3", "k4", "k5"].map {
      AIReviewItemInput(
        id: $0, title: $0, subtitle: $0, categoryLabel: "test",
        riskOrConfidenceLabel: "caution", actionSummary: "test"
      )
    }
    PerformanceAIReviewSupport.triggerReview(
      coordinator: coordinator, configActions: nil, items: []
    )
    PerformanceAIReviewSupport.triggerReview(
      coordinator: coordinator, configActions: nil, items: reviewInputs
    )
    for _ in 0..<80
    where coordinator.verdict(for: "k5", in: .performanceStartupAndProcesses) == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let counts = PerformanceAIReviewSupport.batchCounts(
      for: ["k1", "k2", "k3", "k4", "k5", "missing"],
      coordinator: coordinator
    )
    #expect(
      counts == PerformanceAIReviewCounts(safe: 1, caution: 1, keep: 1, suspicious: 1, uncertain: 1)
    )
    #expect(counts.total == 5)

    let unconfigured = AIReviewCoordinator.makeMock(
      configured: false, mutationBus: WorkspaceMutationBus()
    )
    PerformanceAIReviewSupport.triggerReview(
      coordinator: unconfigured, configActions: nil, items: Array(reviewInputs.prefix(1))
    )
    for _ in 0..<80 where unconfigured.domainError(for: .performanceStartupAndProcesses) == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(unconfigured.domainError(for: .performanceStartupAndProcesses) != nil)
  }
}
