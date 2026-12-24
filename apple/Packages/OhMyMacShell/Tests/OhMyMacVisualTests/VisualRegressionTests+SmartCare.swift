// 重构侧边栏、智能养护首页、我的活动趋势图、助手抽屉与通知中心的视觉回归验证扩展。

import FeatureSmartCare
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension VisualRegressionTests {
  /// 校验智能养护首页与我的活动页在浅色与深色模式下的像素完整性与显著亮度对比度。
  @Test("Smart Care dashboard and My Activity light/dark contrast and render integrity")
  func smartCareAndMyActivityThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_smart_care",
      lightSpec: VisualCaptureSpec(
        id: "core_smart_care_light",
        category: "integrity",
        filename: "reg_17_smart_care_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_smart_care_dark",
        category: "integrity",
        filename: "reg_18_smart_care_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSmartCareRootView(engine: engine, section: .smartCare)
    }

    try verifyLightDarkPair(
      pairID: "contrast_my_activity",
      lightSpec: VisualCaptureSpec(
        id: "core_my_activity_light",
        category: "integrity",
        filename: "reg_19_my_activity_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_my_activity_dark",
        category: "integrity",
        filename: "reg_20_my_activity_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSmartCareRootView(engine: engine, section: .myActivity)
    }

    let assistantStore = makeDeterministicSmartCareStore(engine: engine)
    assistantStore.isAssistantPresented = true
    _ = try captureAndVerify(
      RootSplitView(
        engine: engine,
        initialSection: .smartCare,
        smartCareStore: assistantStore,
        softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false)
      ),
      spec: VisualCaptureSpec(
        id: "core_assistant_drawer_dark",
        category: "integrity",
        filename: "reg_21_assistant_drawer_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )

    _ = try captureAndVerify(
      NotificationCenterPopover(
        store: makeDeterministicSmartCareStore(engine: engine),
        onNavigateSection: { _ in },
        onDismiss: {}
      ),
      spec: VisualCaptureSpec(
        id: "core_notifications_popover_light",
        category: "integrity",
        filename: "reg_22_notifications_popover_light.png",
        size: CGSize(width: 356, height: 320),
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )
  }

  /// 校验智能养护与重构侧边栏在中英文切换下的像素差异率及确定性渲染零漂移。
  @Test("Smart Care bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func smartCareBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_smart_care_zh_hans",
      category: "localization",
      filename: "reg_23_smart_care_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_smart_care_en",
      category: "localization",
      filename: "reg_24_smart_care_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .smartCare),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .smartCare),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_smart_care_zh_vs_en",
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
      id: "det_smart_care_pass1",
      category: "determinism",
      filename: "reg_25_smart_care_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_smart_care_pass2",
      category: "determinism",
      filename: "reg_26_smart_care_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .smartCare),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .smartCare),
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
      id: "determinism_smart_care_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验我的活动页在中英文切换下的像素差异率以及深色模式下的确定性零漂移渲染。
  @Test("My Activity bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func myActivityBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_my_activity_zh_hans",
      category: "localization",
      filename: "reg_35_my_activity_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_my_activity_en",
      category: "localization",
      filename: "reg_36_my_activity_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .myActivity),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .myActivity),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_my_activity_zh_vs_en",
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
      id: "det_my_activity_pass1",
      category: "determinism",
      filename: "reg_37_my_activity_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_my_activity_pass2",
      category: "determinism",
      filename: "reg_38_my_activity_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .myActivity),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeSmartCareRootView(engine: engine, section: .myActivity),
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
      id: "determinism_my_activity_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验智能养护与我的活动页在四个响应式窗口断点下的精确尺寸与非空渲染。
  @Test("Smart Care and My Activity responsive breakpoints render exact frames")
  func smartCareAndMyActivityResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let smartCareSpec = VisualCaptureSpec(
        id: "smart_care_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_smart_care_%@.png", 27 + index, breakpoint.id),
        size: breakpoint.size,
        dark: true,
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeSmartCareRootView(engine: engine, section: .smartCare),
        spec: smartCareSpec,
        in: outDir
      )

      let activitySpec = VisualCaptureSpec(
        id: "my_activity_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_my_activity_%@.png", 31 + index, breakpoint.id),
        size: breakpoint.size,
        dark: false,
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeSmartCareRootView(engine: engine, section: .myActivity),
        spec: activitySpec,
        in: outDir
      )
    }
  }

  /// 构建确定性时间戳与预置数据的智能养护状态容器用于零漂移视觉回归测试。
  private func makeDeterministicSmartCareStore(engine: MockOhMyMacEngine) -> SmartCareStore {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    return SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:n1",
          title: "智能养护扫描完成",
          detail: "健康评分 82 分，发现 12 项待处理（可释放 6.45 GB）。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: false,
          targetSection: "smart_care"
        ),
        SmartCareNotification(
          id: "det:n2",
          title: "发现 3 项可用更新",
          detail: "前往应用管理查看可升级软件与更新渠道。",
          category: .updatesFound,
          createdAt: fixedDate.addingTimeInterval(-3600),
          isRead: true,
          targetSection: "software"
        ),
      ],
      autoLoadPersisted: false
    )
  }

  /// 构建确定性智能养护或我的活动主窗口根视图。
  private func makeSmartCareRootView(
    engine: MockOhMyMacEngine,
    section: AppSection
  ) -> RootSplitView {
    RootSplitView(
      engine: engine,
      initialSection: section,
      smartCareStore: makeDeterministicSmartCareStore(engine: engine),
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false)
    )
  }
}
