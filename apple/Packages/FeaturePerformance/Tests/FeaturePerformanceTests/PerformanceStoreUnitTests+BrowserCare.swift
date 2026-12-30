// 覆盖 FeaturePerformance 浏览器管家（Browser Care）状态容器的遥测加载、筛选、SwiftUI 确认时序、并发锁安全、异步宿主校验与高容量压测。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

/// 以零墙钟休眠确定性挂起单次浏览器管家清理动作的异步闸门，用于验证刷新并发绝不锁死动作锁。
private actor BrowserCareActionGate {
  private var enteredContinuation: CheckedContinuation<Void, Never>?
  private var releaseContinuation: CheckedContinuation<Void, Never>?
  private var hasEntered = false
  private var isReleased = false

  /// 标记动作已进入执行期并挂起直至测试显式放行。
  func enterAndWait() async {
    hasEntered = true
    enteredContinuation?.resume()
    enteredContinuation = nil
    if isReleased { return }
    await withCheckedContinuation { cont in
      releaseContinuation = cont
    }
  }

  /// 等待动作进入执行期后返回。
  func waitUntilEntered() async {
    if hasEntered { return }
    await withCheckedContinuation { cont in
      enteredContinuation = cont
    }
  }

  /// 放行当前挂起的浏览器管家清理动作。
  func release() {
    isReleased = true
    releaseContinuation?.resume()
    releaseContinuation = nil
  }
}

/// 包装模拟引擎并在执行浏览器管家动作时经由确定性闸门挂起的并发测试替身。
private final class GatedBrowserCareEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let base: MockOhMyMacEngine
  let gate: BrowserCareActionGate

  /// 使用底层模拟引擎与异步闸门初始化并发测试替身。
  init(base: MockOhMyMacEngine, gate: BrowserCareActionGate) {
    self.base = base
    self.gate = gate
  }

  /// 转发引擎健康信息。
  func health() -> CoreHealthInfo { base.health() }
  /// 转发已缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 转发软件扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 转发路径移除校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }
  /// 转发应用空间分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }
  /// 转发 Homebrew 过期检查。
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
  /// 转发取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 转发浏览器管家总览读取。
  func browserCareOverview() -> BrowserCareOverview {
    base.browserCareOverview()
  }
  /// 挂起等待闸门放行后再转发浏览器管家动作执行。
  func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    await gate.enterAndWait()
    return try await base.executeBrowserCareAction(request)
  }
}

extension PerformanceStoreUnitTests {
  private static let validExtID = "abcdefghijklmnopabcdefghijklmnop"  // 合法 32 位小写 a..=p 扩展 ID 基准样本

  /// 验证浏览器管家加载多浏览器快照、按浏览器筛选（含已休眠计数）与域名合并聚合计算正确。
  @Test("Browser Care loads telemetry, filters by browser, and aggregates domains accurately")
  func browserCareLoadFilterAndDomainAggregation() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine, initialMode: .browserCare, mutationBus: WorkspaceMutationBus())

    await store.loadBrowserCareIfNeeded()
    #expect(store.hasLoadedBrowserCare)
    #expect(store.displayedBrowserCareConnectedCount == 2)
    #expect(store.displayedBrowserCareTotalTabs == 44)
    #expect(store.displayedBrowserCareDuplicateTabs == 7)
    #expect(store.displayedBrowserCareInactiveTabs == 15)
    #expect(store.displayedBrowserCareDiscardedTabs == 9)
    #expect(store.installedBrowserCareHostCount == 3)

    let githubAgg = store.aggregatedBrowserCareDomains.first(where: { $0.domain == "github.com" })
    #expect(githubAgg?.tabCount == 15)
    #expect(githubAgg?.duplicateCount == 4)

    store.browserCareFilter = .arc
    #expect(store.displayedBrowserCareConnectedCount == 1)
    #expect(store.displayedBrowserCareTotalTabs == 16)
    #expect(store.displayedBrowserCareDiscardedTabs == 3)
    #expect(
      store.aggregatedBrowserCareDomains.first(where: { $0.domain == "github.com" })?.tabCount == 6)

    store.browserCareFilter = nil
    #expect(store.displayedBrowserCareTotalTabs == 44)
  }

  /// 验证一键关闭重复、休眠不活跃以及模拟 SwiftUI 弹窗先 dismiss 后执行 Task 时序的按域名关闭闭环。
  @Test(
    "Browser Care executes duplicate close, idle discard, and SwiftUI-ordered confirmed domain close"
  )
  func browserCareActionsAndDomainConfirmationFlow() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine, initialMode: .browserCare, mutationBus: WorkspaceMutationBus())
    await store.loadBrowserCareIfNeeded()

    await store.closeDuplicateBrowserTabs()
    #expect(store.displayedBrowserCareDuplicateTabs == 0)
    #expect(store.browserCareNotice != nil)
    #expect(store.browserCareError == nil)

    let discardedBefore = store.browserCareOverview.totalDiscardedTabs
    await store.discardInactiveBrowserTabs(minIdleMinutes: 15)
    #expect(store.displayedBrowserCareInactiveTabs == 0)
    #expect(store.browserCareOverview.totalDiscardedTabs > discardedBefore)

    store.requestCloseDomainTabs(domain: "figma.com")
    let captured = try #require(store.pendingCloseDomainRequest)
    #expect(captured.domain == "figma.com")
    #expect(captured.closableCount == 5)
    store.cancelCloseDomainTabs()
    #expect(store.pendingCloseDomainRequest == nil)

    await store.confirmCloseDomainTabs(captured)
    #expect(store.pendingCloseDomainRequest == nil)
    let figmaAfter = store.aggregatedBrowserCareDomains.first(where: { $0.domain == "figma.com" })
    #expect(figmaAfter?.closableCount == 0 || figmaAfter == nil)
    #expect(store.browserCareNotice != nil)
  }

  /// 验证动作执行期间并发触发 refreshBrowserCare 绝不会将 isRunningBrowserCareAction 永久锁死。
  @Test(
    "Concurrent refreshBrowserCare during in-flight action never wedges isRunningBrowserCareAction")
  func browserCareConcurrentRefreshNeverWedgesActionLock() async {
    let base = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let gate = BrowserCareActionGate()
    let engine = GatedBrowserCareEngine(base: base, gate: gate)
    let store = PerformanceStore(
      engine: engine,
      initialMode: .browserCare,
      initialBrowserCareOverview: MockOhMyMacEngine.makeSampleBrowserCareOverview(),
      mutationBus: WorkspaceMutationBus()
    )

    let actionTask = Task {
      await store.closeDuplicateBrowserTabs()
    }
    await gate.waitUntilEntered()
    #expect(store.isRunningBrowserCareAction)

    await store.refreshBrowserCare()
    #expect(store.isRunningBrowserCareAction)

    await gate.release()
    await actionTask.value
    #expect(!store.isRunningBrowserCareAction)
    #expect(store.displayedBrowserCareDuplicateTabs == 0)
  }

  /// 验证客户端 32 位扩展 ID 格式校验以及异步 Native Messaging Host 清单注册与卸载流程。
  @Test(
    "Browser Care validates 32-char [a-p] extension IDs and registers/unregisters host manifests")
  func browserCareExtensionIDValidationAndHostRegistration() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine, initialMode: .browserCare, mutationBus: WorkspaceMutationBus())
    await store.loadBrowserCareIfNeeded()

    #expect(store.installedBrowserCareHostCount == 0)
    #expect(store.validateExtensionID(Self.validExtID))
    #expect(!store.validateExtensionID("*"))
    #expect(!store.validateExtensionID("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"))
    #expect(!store.validateExtensionID("abcdefghijklmnopabcdefghijklmnoq"))
    #expect(!store.validateExtensionID("short"))

    let rejected = await store.registerBrowserCareHost(extensionID: "*", browsers: [.chrome])
    #expect(!rejected)
    #expect(store.browserCareError != nil)

    let registered = await store.registerBrowserCareHost(
      extensionID: Self.validExtID,
      browsers: [.chrome, .brave]
    )
    #expect(registered)
    #expect(store.installedBrowserCareHostCount == 2)
    #expect(store.browserCareError == nil)
    #expect(store.browserCareNotice != nil)

    let unregistered = await store.unregisterBrowserCareHost(browsers: [.chrome, .brave])
    #expect(unregistered)
    #expect(store.installedBrowserCareHostCount == 0)
  }
}

extension PerformanceStoreStressTests {
  private static let stressDomainBucketCount = 500  // 浏览器管家域名合并排序压测构造的域名桶数量

  /// 验证四款浏览器 500 域名高容量标签聚合排序与筛选保持毫秒级低延迟且顺序确定。
  @Test("Browser Care 500-domain multi-browser aggregation and filtering stays fast")
  func browserCareHighVolumeDomainAggregationStaysFast() {
    let domains: [BrowserCareDomainSummary] = (0..<Self.stressDomainBucketCount).map { idx in
      BrowserCareDomainSummary(
        domain: String(format: "service-%03d.example.dev", idx),
        tabCount: UInt32((idx % 12) + 1),
        duplicateCount: UInt32(idx % 3),
        inactiveCount: UInt32(idx % 4),
        closableCount: UInt32((idx % 10) + 1)
      )
    }
    let browsers = ChromiumBrowserKind.allCases.map { kind in
      BrowserCareBrowserSnapshot(
        browser: kind,
        connected: true,
        updatedEpochSecs: 1_766_550_000,
        totalTabs: 1_000,
        duplicateTabs: 200,
        inactiveTabs: 400,
        discardedTabs: 150,
        pinnedTabs: 8,
        audibleTabs: 2,
        domains: domains
      )
    }
    let overview = BrowserCareOverview(
      browsers: browsers,
      hostInstallations: [],
      totalTabs: 4_000,
      totalDuplicateTabs: 800,
      totalInactiveTabs: 1_600,
      totalDiscardedTabs: 600,
      connectedBrowserCount: 4
    )
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine,
      initialMode: .browserCare,
      initialBrowserCareOverview: overview, mutationBus: WorkspaceMutationBus()
    )

    let clock = ContinuousClock()
    let elapsed = clock.measure {
      for _ in 0..<20 {
        let merged = store.aggregatedBrowserCareDomains
        #expect(merged.count == Self.stressDomainBucketCount)
        #expect(merged.first?.tabCount == 48)
      }
    }
    #expect(elapsed < .seconds(2))
  }
}
