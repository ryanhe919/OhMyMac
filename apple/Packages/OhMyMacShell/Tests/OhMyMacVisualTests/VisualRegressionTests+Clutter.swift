// 个人杂乱文件整理主工作区的浅深色对比度、双语像素差异、确定性与响应式断点视觉回归验证。

import FeatureClutter
import FeaturePerformance
import FeatureSmartCare
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension VisualRegressionTests {
  /// 校验杂乱整理下载归类主工作区在浅色与深色模式下的像素完整性及显著亮度对比度。
  @Test("My Clutter dashboard light/dark contrast and render integrity")
  func clutterDashboardThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_clutter",
      lightSpec: VisualCaptureSpec(
        id: "core_clutter_light",
        category: "integrity",
        filename: "reg_60_clutter_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_clutter_dark",
        category: "integrity",
        filename: "reg_61_clutter_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeClutterRootView(engine: engine, tab: .downloads)
    }
  }

  /// 校验杂乱整理工作区在中英文切换下的像素差异率以及深色模式下的确定性零漂移渲染。
  @Test("My Clutter bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func clutterBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_clutter_zh_hans",
      category: "localization",
      filename: "reg_62_clutter_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_clutter_en",
      category: "localization",
      filename: "reg_63_clutter_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeClutterRootView(engine: engine, tab: .downloads),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeClutterRootView(engine: engine, tab: .downloads),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_clutter_zh_vs_en",
      kind: "localizationDiff",
      lhsFilename: zhSpec.filename,
      rhsFilename: enSpec.filename,
      hammingDistance: VisualRegressionAnalyzer.hammingDistance(
        zhRes.metrics.dHash,
        enRes.metrics.dHash
      ),
      pixelDiffRatio: l10nDiff,
      luminanceDelta: abs(zhRes.metrics.meanLuminance - enRes.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: l10nRecord, in: outDir)

    let pass1Spec = VisualCaptureSpec(
      id: "det_clutter_pass1",
      category: "determinism",
      filename: "reg_64_clutter_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_clutter_pass2",
      category: "determinism",
      filename: "reg_65_clutter_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeClutterRootView(engine: engine, tab: .downloads),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeClutterRootView(engine: engine, tab: .downloads),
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

    let detRecord = VisualRegressionComparisonRecord(
      id: "determinism_clutter_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验杂乱整理主工作区在四个响应式窗口断点下的精确尺寸与非空有效渲染。
  @Test("My Clutter dashboard responsive breakpoints render exact frames")
  func clutterResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "clutter_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_clutter_%@.png", 66 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeClutterRootView(engine: engine, tab: .downloads),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 校验重复文件、大旧文件与 AI 杂乱三个子标签页在浅深色模式下的对比度与渲染完整性。
  @Test("My Clutter duplicates, large&old, and AI clutter tabs render cleanly")
  func clutterSecondaryTabsVisualIntegrity() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_clutter_duplicates",
      lightSpec: VisualCaptureSpec(
        id: "core_clutter_duplicates_light",
        category: "integrity",
        filename: "reg_70_clutter_duplicates_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_clutter_duplicates_dark",
        category: "integrity",
        filename: "reg_71_clutter_duplicates_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeClutterRootView(engine: engine, tab: .duplicates)
    }

    try verifyLightDarkPair(
      pairID: "contrast_clutter_large_old",
      lightSpec: VisualCaptureSpec(
        id: "core_clutter_large_old_light",
        category: "integrity",
        filename: "reg_72_clutter_large_old_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_clutter_large_old_dark",
        category: "integrity",
        filename: "reg_73_clutter_large_old_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeClutterRootView(engine: engine, tab: .largeOld)
    }

    try verifyLightDarkPair(
      pairID: "contrast_clutter_ai",
      lightSpec: VisualCaptureSpec(
        id: "core_clutter_ai_light",
        category: "integrity",
        filename: "reg_74_clutter_ai_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_clutter_ai_dark",
        category: "integrity",
        filename: "reg_75_clutter_ai_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeClutterRootView(engine: engine, tab: .aiClutter)
    }
  }

  /// 构建确定性个人杂乱文件整理主窗口根视图用于零漂移视觉回归测试。
  private func makeClutterRootView(
    engine: MockOhMyMacEngine,
    tab: ClutterTab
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
          id: "det:clutter:n1",
          title: "杂乱整理就绪",
          detail: "已归类下载目录并锁定每组重复文件主副本。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "clutter"
        )
      ],
      autoLoadPersisted: false
    )
    let clutterStore = ClutterStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      initialTab: tab,
      initialVolumes: MockOhMyMacEngine.sampleClutterVolumes
    )
    return RootSplitView(
      engine: engine,
      initialSection: .clutter,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      clutterStore: clutterStore,
      performanceStore: PerformanceStore(
        engine: engine,
        initialOverview: MockOhMyMacEngine.sampleMaintenanceOverview
      )
    )
  }
}
