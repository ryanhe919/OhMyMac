// 覆盖 FeatureMenuBar 浏览器管家（Browser Care）懒加载摘要、一键清理动作、离线回退与主窗口深度跳转单元测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

@MainActor
extension MenuBarStoreUnitTests {
  /// 验证菜单栏伴侣加载浏览器管家快照并能一键执行重复标签清理与不活跃标签休眠。
  @Test("MenuBarStore loads Browser Care overview and runs duplicate close and idle discard")
  func menuBarBrowserCareLoadAndQuickActions() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    let loadedBefore = store.hasLoadedBrowserCare
    #expect(!loadedBefore)
    await store.loadBrowserCareIfNeeded()
    let loadedAfter = store.hasLoadedBrowserCare
    let initialOverview = store.browserCareOverview
    #expect(loadedAfter)
    #expect(initialOverview.connectedBrowserCount == 2)
    #expect(initialOverview.totalDuplicateTabs == 7)
    #expect(initialOverview.totalInactiveTabs == 15)

    let closed = await store.closeDuplicateBrowserTabsFromMenuBar()
    let afterDuplicates = store.browserCareOverview
    let afterDupTone = store.feedbackBanner?.tone
    #expect(closed)
    #expect(afterDuplicates.totalDuplicateTabs == 0)
    #expect(afterDupTone == .success)

    let slept = await store.discardInactiveBrowserTabsFromMenuBar()
    let afterSleep = store.browserCareOverview
    let afterSleepTone = store.feedbackBanner?.tone
    let activeMutation = store.hasActiveMutation
    #expect(slept)
    #expect(afterSleep.totalInactiveTabs == 0)
    #expect(afterSleepTone == .success)
    #expect(!activeMutation)
  }

  /// 验证无在线浏览器扩展时菜单栏触发浏览器管家清理返回温和警告提示而不抛出未处理异常。
  @Test("MenuBarStore publishes warning feedback when Browser Care extension is offline")
  func menuBarBrowserCareOfflineFallbackFeedback() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: MenuBarStubHardwareCollector(overlay: MacOSHardwareOverlay())
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      mutationBus: WorkspaceMutationBus()
    )

    await store.loadBrowserCareNow()
    let connectedCount = store.browserCareOverview.connectedBrowserCount
    #expect(connectedCount == 0)

    let ok = await store.closeDuplicateBrowserTabsFromMenuBar()
    let tone = store.feedbackBanner?.tone
    #expect(!ok)
    #expect(tone == .warning)
  }

  /// 验证菜单栏浏览器管家深链接目标 AppNavigationTarget.browserCare 可经偏好通知通道往返投递。
  @Test("AppNavigationTarget.browserCare round-trips cleanly through MenuBarPreferences")
  func menuBarBrowserCareNavigationTargetRoundTrip() {
    let suiteName = "dev.ohmymac.tests.menubar.bc.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName) ?? .standard
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let prefs = MenuBarPreferences(userDefaults: defaults)
    #expect(AppNavigationTarget(rawTarget: "browser_care") == .browserCare)
    prefs.postNavigationRequest(target: .browserCare)
    #expect(prefs.consumePendingNavigationTarget() == .browserCare)
    #expect(prefs.consumePendingNavigationTarget() == nil)
  }
}
