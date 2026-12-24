// 空间透镜气泡图、矩形树图与列表视图的浅深色对比度、双语差异、确定性与响应式断点视觉回归验证。

import FeatureSmartCare
import FeatureSoftware
import FeatureSpaceLens
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension VisualRegressionTests {
  /// 校验空间透镜气泡图主工作区在浅色与深色模式下的像素完整性及显著亮度对比度。
  @Test("Space Lens bubble map light/dark contrast and render integrity")
  func spaceLensBubbleMapLightDarkContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_space_lens_bubble",
      lightSpec: VisualCaptureSpec(
        id: "core_space_lens_bubble_light",
        category: "integrity",
        filename: "reg_70_space_lens_bubble_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_space_lens_bubble_dark",
        category: "integrity",
        filename: "reg_71_space_lens_bubble_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSpaceLensRootView(engine: engine, viewMode: .bubbleMap)
    }
  }

  /// 校验空间透镜气泡图在中英双语切换下的像素差异率及深色模式连续渲染零指纹漂移。
  @Test("Space Lens bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func spaceLensBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_space_lens_zh_hans",
      category: "localization",
      filename: "reg_72_space_lens_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_space_lens_en",
      category: "localization",
      filename: "reg_73_space_lens_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeSpaceLensRootView(engine: engine, viewMode: .bubbleMap),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeSpaceLensRootView(engine: engine, viewMode: .bubbleMap),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_space_lens_zh_vs_en",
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
      id: "det_space_lens_pass1",
      category: "determinism",
      filename: "reg_74_space_lens_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_space_lens_pass2",
      category: "determinism",
      filename: "reg_75_space_lens_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeSpaceLensRootView(engine: engine, viewMode: .bubbleMap),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeSpaceLensRootView(engine: engine, viewMode: .bubbleMap),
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
      id: "determinism_space_lens_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验空间透镜工作区在四个响应式窗口断点下的精确尺寸与非空有效渲染。
  @Test("Space Lens dashboard responsive breakpoints render exact frames")
  func spaceLensResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "space_lens_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_space_lens_%@.png", 76 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeSpaceLensRootView(engine: engine, viewMode: .bubbleMap),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 校验空间透镜矩形树图与列表模式在浅色和深色模式下的对比度与渲染完整性。
  @Test("Space Lens treemap and list modes render with light/dark contrast")
  func spaceLensTreemapAndListContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_space_lens_treemap",
      lightSpec: VisualCaptureSpec(
        id: "core_space_lens_treemap_light",
        category: "integrity",
        filename: "reg_80_space_lens_treemap_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_space_lens_treemap_dark",
        category: "integrity",
        filename: "reg_81_space_lens_treemap_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSpaceLensRootView(engine: engine, viewMode: .treemap)
    }

    try verifyLightDarkPair(
      pairID: "contrast_space_lens_list",
      lightSpec: VisualCaptureSpec(
        id: "core_space_lens_list_light",
        category: "integrity",
        filename: "reg_82_space_lens_list_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_space_lens_list_dark",
        category: "integrity",
        filename: "reg_83_space_lens_list_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSpaceLensRootView(engine: engine, viewMode: .list)
    }
  }

  /// 构建带有预置扫描结果、多级待清理队列与选定焦点节点的确定性空间透镜状态容器。
  private func makeDeterministicSpaceLensStore(
    engine: MockOhMyMacEngine,
    viewMode: SpaceLensViewMode
  ) -> SpaceLensStore {
    let level = MockOhMyMacEngine.sampleSpaceLensRootLevel()
    let queueItems = [
      SpaceLensQueueItem(
        name: "2025-Raw-Backup.tar.zst",
        path: "/Users/demo/2025-Raw-Backup.tar.zst",
        parentPath: "/Users/demo",
        kind: .file,
        sizeBytes: 9_800_000_000,
        itemCount: 1
      ),
      SpaceLensQueueItem(
        name: "Xcode_26_Beta.xip",
        path: "/Users/demo/Downloads/Xcode_26_Beta.xip",
        parentPath: "/Users/demo/Downloads",
        kind: .file,
        sizeBytes: 16_400_000_000,
        itemCount: 1
      ),
    ]
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: MockOhMyMacEngine.sampleSpaceLensRootPath,
      initialSummary: MockOhMyMacEngine.sampleSpaceLensSummary,
      initialLevel: level,
      initialViewMode: viewMode,
      initialQueue: queueItems
    )
    store.selectedNodeID = level.nodes.first?.id
    return store
  }

  /// 构建确定性空间透镜主窗口根视图用于零漂移视觉回归截图校验。
  private func makeSpaceLensRootView(
    engine: MockOhMyMacEngine,
    viewMode: SpaceLensViewMode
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
          id: "det:space:n1",
          title: "空间透镜已就绪",
          detail: "已完成 248.4 GB 主目录空间扫描。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "space_lens"
        )
      ],
      autoLoadPersisted: false
    )
    return RootSplitView(
      engine: engine,
      initialSection: .spaceLens,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      spaceLensStore: makeDeterministicSpaceLensStore(engine: engine, viewMode: viewMode)
    )
  }
}
