// 扩展与插件工作区的浅深色对比度、双语像素差异、确定性与响应式断点视觉回归验证。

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
  /// 校验扩展与插件主工作区在浅色与深色模式下的像素完整性及显著亮度对比度。
  @Test("Extensions manager dashboard light/dark contrast and render integrity")
  func extensionsDashboardThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_extensions",
      lightSpec: VisualCaptureSpec(
        id: "core_extensions_light",
        category: "integrity",
        filename: "reg_50_extensions_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_extensions_dark",
        category: "integrity",
        filename: "reg_51_extensions_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeExtensionsRootView(engine: engine)
    }
  }

  /// 校验扩展与插件工作区在中英文语言切换下的像素差异率及深色模式确定性零漂移渲染。
  @Test("Extensions bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func extensionsBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_extensions_zh_hans",
      category: "localization",
      filename: "reg_52_extensions_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_extensions_en",
      category: "localization",
      filename: "reg_53_extensions_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeExtensionsRootView(engine: engine),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeExtensionsRootView(engine: engine),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_extensions_zh_vs_en",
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
      id: "det_extensions_pass1",
      category: "determinism",
      filename: "reg_54_extensions_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_extensions_pass2",
      category: "determinism",
      filename: "reg_55_extensions_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeExtensionsRootView(engine: engine),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeExtensionsRootView(engine: engine),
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
      id: "determinism_extensions_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验扩展与插件工作区在四个响应式窗口断点下的精确尺寸与非空有效渲染。
  @Test("Extensions manager responsive breakpoints render exact frames")
  func extensionsResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "extensions_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_extensions_%@.png", 56 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeExtensionsRootView(engine: engine),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 构建确定性扩展与插件工作区根视图用于零漂移视觉回归测试。
  private func makeExtensionsRootView(engine: MockOhMyMacEngine) -> RootSplitView {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:ext:n1",
          title: "扩展盘点完成",
          detail: "已发现 14 项系统与浏览器扩展。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "software"
        )
      ],
      autoLoadPersisted: false
    )
    let softwareStore = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialMode: .extensions,
      initialExtensionInventory: MockOhMyMacEngine.makeSampleExtensionInventory()
    )
    return RootSplitView(
      engine: engine,
      initialSection: .software,
      smartCareStore: smartCareStore,
      softwareStore: softwareStore,
      performanceStore: PerformanceStore(
        engine: engine,
        initialOverview: MockOhMyMacEngine.sampleMaintenanceOverview
      )
    )
  }
}
