// 相似图片卡片分组视图与并排高清对比面板的浅深色对比度、双语差异、确定性与响应式断点视觉回归测试。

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
  /// 校验相似图片卡片分组视图与展开并排高清对比面板在浅色与深色模式下的像素完整性及显著对比度。
  @Test("Similar Images group grid and side-by-side comparison light/dark contrast")
  func similarImagesThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_similar_images_grid",
      lightSpec: VisualCaptureSpec(
        id: "core_similar_images_grid_light",
        category: "integrity",
        filename: "reg_84_similar_images_grid_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_similar_images_grid_dark",
        category: "integrity",
        filename: "reg_85_similar_images_grid_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSimilarImagesRootView(engine: engine, openComparison: false)
    }

    try verifyLightDarkPair(
      pairID: "contrast_similar_images_compare",
      lightSpec: VisualCaptureSpec(
        id: "core_similar_images_compare_light",
        category: "integrity",
        filename: "reg_86_similar_images_compare_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_similar_images_compare_dark",
        category: "integrity",
        filename: "reg_87_similar_images_compare_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSimilarImagesRootView(engine: engine, openComparison: true)
    }
  }

  /// 校验相似图片并排对比界面在中英文切换下的像素差异率及深色模式确定性零漂移渲染。
  @Test("Similar Images bilingual zh-Hans vs en diff and deterministic zero dHash drift")
  func similarImagesBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_similar_images_zh_hans",
      category: "localization",
      filename: "reg_88_similar_images_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_similar_images_en",
      category: "localization",
      filename: "reg_89_similar_images_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeSimilarImagesRootView(engine: engine, openComparison: true),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeSimilarImagesRootView(engine: engine, openComparison: true),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_similar_images_zh_vs_en",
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
      id: "det_similar_images_pass1",
      category: "determinism",
      filename: "reg_90_similar_images_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_similar_images_pass2",
      category: "determinism",
      filename: "reg_91_similar_images_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeSimilarImagesRootView(engine: engine, openComparison: true),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeSimilarImagesRootView(engine: engine, openComparison: true),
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
      id: "determinism_similar_images_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验相似图片工作区在四个响应式窗口断点下的精确尺寸与非空渲染稳定性。
  @Test("Similar Images responsive breakpoints render exact frames cleanly")
  func similarImagesResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "similar_images_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_similar_images_%@.png", 92 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeSimilarImagesRootView(engine: engine, openComparison: index == 0 || index == 3),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 构建确定性相似图片主工作区根视图供零漂移视觉回归测试使用。
  private func makeSimilarImagesRootView(
    engine: MockOhMyMacEngine,
    openComparison: Bool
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
          id: "det:similar:n1",
          title: "相似图片分析完成",
          detail: "已通过 Apple Vision 特征向量完成相似照片分组并锁定唯一推荐主图。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "clutter"
        )
      ],
      autoLoadPersisted: false
    )
    let similarReport = MockOhMyMacEngine.makeSampleSimilarImagesReport(sensitivity: .balanced)
    let clutterStore = ClutterStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      initialSimilarReport: similarReport,
      initialTab: .similarImages,
      initialVolumes: MockOhMyMacEngine.sampleClutterVolumes
    )
    if openComparison, let group = similarReport.groups.first {
      clutterStore.openSimilarComparison(groupID: group.id)
    }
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
