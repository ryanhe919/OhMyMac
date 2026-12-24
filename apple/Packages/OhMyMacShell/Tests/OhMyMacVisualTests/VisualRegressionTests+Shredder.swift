// 文件粉碎机主工作区、空拖放态与高危双因子确认弹窗的浅深色对比度、双语差异、确定性与响应式断点视觉回归验证。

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
  /// 校验文件粉碎机已填充工作区在浅色与深色模式下的像素完整性及显著亮度对比度。
  @Test("Shredder workspace light/dark contrast and render integrity")
  func shredderWorkspaceLightDarkContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_shredder_workspace",
      lightSpec: VisualCaptureSpec(
        id: "core_shredder_light",
        category: "integrity",
        filename: "reg_90_shredder_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_shredder_dark",
        category: "integrity",
        filename: "reg_91_shredder_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeShredderRootView(engine: engine, targets: MockOhMyMacEngine.sampleShredTargets)
    }
  }

  /// 校验文件粉碎机工作区在中英双语切换下的像素差异率及深色模式连续渲染零指纹漂移。
  @Test("Shredder workspace bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func shredderBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_shredder_zh_hans",
      category: "localization",
      filename: "reg_92_shredder_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_shredder_en",
      category: "localization",
      filename: "reg_93_shredder_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeShredderRootView(engine: engine, targets: MockOhMyMacEngine.sampleShredTargets),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeShredderRootView(engine: engine, targets: MockOhMyMacEngine.sampleShredTargets),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_shredder_zh_vs_en",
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
      id: "det_shredder_pass1",
      category: "determinism",
      filename: "reg_94_shredder_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_shredder_pass2",
      category: "determinism",
      filename: "reg_95_shredder_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeShredderRootView(engine: engine, targets: MockOhMyMacEngine.sampleShredTargets),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeShredderRootView(engine: engine, targets: MockOhMyMacEngine.sampleShredTargets),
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
      id: "determinism_shredder_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验文件粉碎机工作区在四个响应式窗口断点下的精确尺寸与非空有效渲染。
  @Test("Shredder workspace responsive breakpoints render exact frames")
  func shredderResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "shredder_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_shredder_%@.png", 96 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeShredderRootView(engine: engine, targets: MockOhMyMacEngine.sampleShredTargets),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 校验文件粉碎机高危双因子确认弹窗及空拖放态在浅深色模式下的对比度与渲染完整性。
  @Test("Shredder confirm sheet and empty dropzone render with light/dark contrast")
  func shredderConfirmSheetAndEmptyDropzoneContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let sheetSize = CGSize(width: 620, height: 600)

    try verifyLightDarkPair(
      pairID: "contrast_shredder_confirm_sheet",
      lightSpec: VisualCaptureSpec(
        id: "core_shredder_confirm_light",
        category: "integrity",
        filename: "reg_100_shredder_confirm_light.png",
        size: sheetSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_shredder_confirm_dark",
        category: "integrity",
        filename: "reg_101_shredder_confirm_dark.png",
        size: sheetSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      let shredderStore = ShredderStore(
        engine: engine,
        initialTargets: MockOhMyMacEngine.sampleShredTargets,
        initialOverwriteMode: .threePassRandom
      )
      shredderStore.apfsDisclaimerAcknowledged = true
      shredderStore.confirmationInput = "SHRED"
      return ZStack {
        UnifiedAppBackdrop()
        ShredderConfirmSheet(store: shredderStore)
          .padding(20)
      }
      .frame(width: sheetSize.width, height: sheetSize.height)
    }

    try verifyLightDarkPair(
      pairID: "contrast_shredder_empty_dropzone",
      lightSpec: VisualCaptureSpec(
        id: "core_shredder_empty_light",
        category: "integrity",
        filename: "reg_102_shredder_empty_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_shredder_empty_dark",
        category: "integrity",
        filename: "reg_103_shredder_empty_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeShredderRootView(engine: engine, targets: [])
    }
  }

  /// 构建确定性文件粉碎机主窗口根视图用于零漂移视觉回归截图校验。
  private func makeShredderRootView(
    engine: MockOhMyMacEngine,
    targets: [ShredTargetInspection]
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
          id: "det:shredder:n1",
          title: "文件粉碎机已就绪",
          detail: "支持拖入敏感文件并执行高危二次确认后永久覆写。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "space_lens"
        )
      ],
      autoLoadPersisted: false
    )
    let shredderStore = ShredderStore(
      engine: engine,
      initialTargets: targets,
      initialOverwriteMode: .singlePassRandom
    )
    let spaceLensStore = SpaceLensStore(
      engine: engine,
      initialRootPath: MockOhMyMacEngine.sampleSpaceLensRootPath,
      initialWorkspaceMode: .shredder,
      shredderStore: shredderStore,
      initialSummary: MockOhMyMacEngine.sampleSpaceLensSummary,
      initialLevel: MockOhMyMacEngine.sampleSpaceLensRootLevel()
    )
    return RootSplitView(
      engine: engine,
      initialSection: .spaceLens,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      spaceLensStore: spaceLensStore
    )
  }
}
