// 覆盖 FeaturePerformance 浏览器管家（Browser Care）状态容器的遥测加载、筛选、二次确认清理、宿主校验与高容量压测。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

extension PerformanceStoreUnitTests {
  private static let validExtID = "abcdefghijklmnopabcdefghijklmnop"  // 合法 32 位小写 a..=p 扩展 ID 基准样本

  /// 验证浏览器管家加载多浏览器快照、按浏览器筛选与域名合并聚合计算正确。
  @Test("Browser Care loads telemetry, filters by browser, and aggregates domains accurately")
  func browserCareLoadFilterAndDomainAggregation() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine, initialMode: .browserCare)

    await store.loadBrowserCareIfNeeded()
    #expect(store.hasLoadedBrowserCare)
    #expect(store.displayedBrowserCareConnectedCount == 2)
    #expect(store.displayedBrowserCareTotalTabs == 44)
    #expect(store.displayedBrowserCareDuplicateTabs == 7)
    #expect(store.displayedBrowserCareInactiveTabs == 15)
    #expect(store.installedBrowserCareHostCount == 3)

    let githubAgg = store.aggregatedBrowserCareDomains.first(where: { $0.domain == "github.com" })
    #expect(githubAgg?.tabCount == 15)
    #expect(githubAgg?.duplicateCount == 4)

    store.browserCareFilter = .arc
    #expect(store.displayedBrowserCareConnectedCount == 1)
    #expect(store.displayedBrowserCareTotalTabs == 16)
    #expect(
      store.aggregatedBrowserCareDomains.first(where: { $0.domain == "github.com" })?.tabCount == 6)

    store.browserCareFilter = nil
    #expect(store.displayedBrowserCareTotalTabs == 44)
  }

  /// 验证一键关闭重复标签、休眠不活跃标签以及按域名批量关闭的显式二次确认闭环。
  @Test("Browser Care executes duplicate close, idle discard, and confirmed domain close safely")
  func browserCareActionsAndDomainConfirmationFlow() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine, initialMode: .browserCare)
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
    #expect(store.pendingCloseDomainRequest?.domain == "figma.com")
    #expect(store.pendingCloseDomainRequest?.closableCount == 5)
    store.cancelCloseDomainTabs()
    #expect(store.pendingCloseDomainRequest == nil)

    store.requestCloseDomainTabs(domain: "figma.com")
    await store.confirmCloseDomainTabs()
    #expect(store.pendingCloseDomainRequest == nil)
    let figmaAfter = store.aggregatedBrowserCareDomains.first(where: { $0.domain == "figma.com" })
    #expect(figmaAfter?.closableCount == 0 || figmaAfter == nil)
    #expect(store.browserCareNotice != nil)
  }

  /// 验证客户端 32 位扩展 ID 格式校验以及 Native Messaging Host 清单注册与卸载流程。
  @Test(
    "Browser Care validates 32-char [a-p] extension IDs and registers/unregisters host manifests")
  func browserCareExtensionIDValidationAndHostRegistration() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine, initialMode: .browserCare)
    await store.loadBrowserCareIfNeeded()

    #expect(store.installedBrowserCareHostCount == 0)
    #expect(store.validateExtensionID(Self.validExtID))
    #expect(!store.validateExtensionID("*"))
    #expect(!store.validateExtensionID("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"))
    #expect(!store.validateExtensionID("abcdefghijklmnopabcdefghijklmnoq"))
    #expect(!store.validateExtensionID("short"))

    let rejected = store.registerBrowserCareHost(extensionID: "*", browsers: [.chrome])
    #expect(!rejected)
    #expect(store.browserCareError != nil)

    let registered = store.registerBrowserCareHost(
      extensionID: Self.validExtID,
      browsers: [.chrome, .brave]
    )
    #expect(registered)
    #expect(store.installedBrowserCareHostCount == 2)
    #expect(store.browserCareError == nil)
    #expect(store.browserCareNotice != nil)

    let unregistered = store.unregisterBrowserCareHost(browsers: [.chrome, .brave])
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
      initialBrowserCareOverview: overview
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
