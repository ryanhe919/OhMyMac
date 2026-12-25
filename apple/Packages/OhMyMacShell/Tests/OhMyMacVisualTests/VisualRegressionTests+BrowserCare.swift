// 浏览器管家（Browser Care）工作区、空引导态、宿主配置弹窗与菜单栏内存详情联动卡片的视觉回归验证（reg_180..reg_189）。

import CoreGraphics
import FeatureMenuBar
import FeaturePerformance
import FeatureSmartCare
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// 供浏览器管家菜单栏视觉回归测试使用的确定性硬件覆盖桩。
private struct VisualBrowserCareHardwareStub: HardwareMetricsOverlayCollecting {
  let overlay: MacOSHardwareOverlay

  /// 返回空硬件增量覆盖以确保像素渲染绝对确定。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay { overlay }
}

extension VisualRegressionTests {
  private static let browserCareSheetSize =  // 宿主配置弹窗回归尺寸
    CGSize(width: 560, height: 610)
  private static let browserCareMenuBarSize = CGSize(  // 菜单栏伴侣内存详情页回归尺寸
    width: MenuBarPopoverView.popoverWidth,
    height: MenuBarPopoverView.popoverHeight
  )

  /// 校验浏览器管家已连接状态在浅色与深色模式下的对比度及空引导态完整性（reg_180..reg_182）。
  @Test("Browser Care populated light/dark contrast and empty onboarding state")
  func browserCarePopulatedContrastAndEmptyOnboarding() throws {
    let outDir = try prepareOutputDirectory()
    let populatedEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_browser_care_populated",
      lightSpec: VisualCaptureSpec(
        id: "browser_care_populated_light",
        category: "integrity",
        filename: "reg_180_browser_care_populated_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "browser_care_populated_dark",
        category: "integrity",
        filename: "reg_181_browser_care_populated_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeBrowserCareRootView(
        engine: populatedEngine,
        overview: MockOhMyMacEngine.makeSampleBrowserCareOverview()
      )
    }

    let emptyEngine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    _ = try captureAndVerify(
      makeBrowserCareRootView(
        engine: emptyEngine,
        overview: MockOhMyMacEngine.makeEmptyBrowserCareOverview()
      ),
      spec: VisualCaptureSpec(
        id: "browser_care_empty_light",
        category: "integrity",
        filename: "reg_182_browser_care_empty_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )
  }

  /// 校验浏览器管家在中英文语言切换下的像素差异（reg_183..reg_184）。
  @Test("Browser Care bilingual zh-Hans vs en pixel diff")
  func browserCareBilingualDiff() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let sample = MockOhMyMacEngine.makeSampleBrowserCareOverview()

    let zhSpec = VisualCaptureSpec(
      id: "l10n_browser_care_zh_hans",
      category: "localization",
      filename: "reg_183_browser_care_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_browser_care_en",
      category: "localization",
      filename: "reg_184_browser_care_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeBrowserCareRootView(engine: engine, overview: sample),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeBrowserCareRootView(engine: engine, overview: sample),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)
    _ = try VisualRegressionReportAccumulator.shared.record(
      comparison: VisualRegressionComparisonRecord(
        id: "localization_browser_care_zh_vs_en",
        kind: "localizationDiff",
        lhsFilename: zhSpec.filename,
        rhsFilename: enSpec.filename,
        hammingDistance: VisualRegressionAnalyzer.hammingDistance(
          zhRes.metrics.dHash,
          enRes.metrics.dHash
        ),
        pixelDiffRatio: l10nDiff,
        luminanceDelta: abs(zhRes.metrics.meanLuminance - enRes.metrics.meanLuminance)
      ),
      in: outDir
    )
  }

  /// 校验浏览器管家在深色模式连续两次离屏渲染中的零指纹漂移确定性（reg_185..reg_186）。
  @Test("Browser Care deterministic zero dHash drift in dark mode")
  func browserCareDeterministicZeroDrift() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let sample = MockOhMyMacEngine.makeSampleBrowserCareOverview()

    let pass1Spec = VisualCaptureSpec(
      id: "det_browser_care_pass1",
      category: "determinism",
      filename: "reg_185_browser_care_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_browser_care_pass2",
      category: "determinism",
      filename: "reg_186_browser_care_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeBrowserCareRootView(engine: engine, overview: sample),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeBrowserCareRootView(engine: engine, overview: sample),
      spec: pass2Spec,
      in: outDir
    )
    let detDistance = VisualRegressionAnalyzer.hammingDistance(
      pass1.metrics.dHash,
      pass2.metrics.dHash
    )
    let detDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: pass1.url,
      rhsURL: pass2.url
    )
    #expect(detDistance == 0)
    #expect(detDiff < Self.maxDeterministicPixelDiffRatio)
    _ = try VisualRegressionReportAccumulator.shared.record(
      comparison: VisualRegressionComparisonRecord(
        id: "determinism_browser_care_dark",
        kind: "determinism",
        lhsFilename: pass1Spec.filename,
        rhsFilename: pass2Spec.filename,
        hammingDistance: detDistance,
        pixelDiffRatio: detDiff,
        luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
      ),
      in: outDir
    )
  }

  /// 校验浏览器管家窄窗口断点、Native Messaging 宿主配置弹窗与菜单栏内存详情联动卡片（reg_187..reg_189）。
  @Test("Browser Care 920x600 breakpoint, host setup sheet, and MenuBar memory detail card")
  func browserCareBreakpointHostSheetAndMenuBarCard() async throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let sample = MockOhMyMacEngine.makeSampleBrowserCareOverview()

    _ = try captureAndVerify(
      makeBrowserCareRootView(engine: engine, overview: sample),
      spec: VisualCaptureSpec(
        id: "browser_care_bp_920x600",
        category: "responsive",
        filename: "reg_187_browser_care_bp_920x600.png",
        size: CGSize(width: 920, height: 600),
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let perfStore = PerformanceStore(
      engine: engine,
      initialMode: .browserCare,
      initialBrowserCareOverview: sample
    )
    _ = try captureAndVerify(
      BrowserCareHostSetupSheet(
        store: perfStore,
        initialExtensionID: MockOhMyMacEngine.sampleBrowserCareExtensionID,
        onClose: {}
      ),
      spec: VisualCaptureSpec(
        id: "browser_care_host_setup_sheet_dark",
        category: "integrity",
        filename: "reg_188_browser_care_host_setup_sheet_dark.png",
        size: Self.browserCareSheetSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: VisualBrowserCareHardwareStub(overlay: MacOSHardwareOverlay())
    )
    coordinator.setSamplingMode(.activePopover)
    _ = await coordinator.refreshNow()

    let menuBarStore = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      initialSelectedCard: .memory
    )
    await menuBarStore.loadTopProcessesNow()
    await menuBarStore.loadBrowserCareNow()

    _ = try captureAndVerify(
      MenuBarPopoverView(store: menuBarStore),
      spec: VisualCaptureSpec(
        id: "menubar_memory_browser_care_light",
        category: "integrity",
        filename: "reg_189_menubar_memory_browser_care_light.png",
        size: Self.browserCareMenuBarSize,
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )
  }

  /// 构建确定性浏览器管家主窗口根视图以保证零漂移离屏像素回归。
  private func makeBrowserCareRootView(
    engine: MockOhMyMacEngine,
    overview: BrowserCareOverview
  ) -> RootSplitView {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:bc:n1",
          title: "浏览器管家就绪",
          detail: "检测到可清理的重复标签页与休眠候选标签。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "browser_care"
        )
      ],
      autoLoadPersisted: false
    )
    let performanceStore = PerformanceStore(
      engine: engine,
      initialOverview: MockOhMyMacEngine.sampleMaintenanceOverview,
      initialMode: .browserCare,
      initialStartupInventory: MockOhMyMacEngine.sampleStartupInventory,
      initialProcessSnapshot: MockOhMyMacEngine.sampleProcessSnapshot,
      initialBrowserCareOverview: overview,
      runningAppOverlayProvider: { [:] }
    )
    return RootSplitView(
      engine: engine,
      initialSection: .performance,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      performanceStore: performanceStore
    )
  }
}
