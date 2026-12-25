// 隐私痕迹清理工作台的浅深色对比度、Safari FDA 受限横幅、中英双语差异、确定性与响应式断点视觉回归验证。

import FeaturePerformance
import FeatureProtection
import FeatureSmartCare
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension VisualRegressionTests {
  /// 校验隐私清理工作台（含运行中浏览器保护告警）与 Safari FDA 受限横幅的浅深色对比度与像素完整性。
  @Test("Protection privacy traces and Safari FDA banner light/dark contrast")
  func protectionPrivacyThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_protection_privacy_populated",
      lightSpec: VisualCaptureSpec(
        id: "core_protection_privacy_light",
        category: "integrity",
        filename: "reg_120_protection_privacy_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_protection_privacy_dark",
        category: "integrity",
        filename: "reg_121_protection_privacy_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makePrivacyRootView(
        engine: engine,
        safariRestricted: false,
        language: .chineseSimplified
      )
    }

    try verifyLightDarkPair(
      pairID: "contrast_protection_privacy_safari_fda",
      lightSpec: VisualCaptureSpec(
        id: "core_protection_privacy_fda_light",
        category: "integrity",
        filename: "reg_122_protection_privacy_fda_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_protection_privacy_fda_dark",
        category: "integrity",
        filename: "reg_123_protection_privacy_fda_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makePrivacyRootView(
        engine: engine,
        safariRestricted: true,
        language: .chineseSimplified
      )
    }

    try verifyLightDarkPair(
      pairID: "contrast_protection_privacy_recent_items",
      lightSpec: VisualCaptureSpec(
        id: "core_protection_privacy_recent_light",
        category: "integrity",
        filename: "reg_132_protection_privacy_recent_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_protection_privacy_recent_dark",
        category: "integrity",
        filename: "reg_133_protection_privacy_recent_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makePrivacyRootView(
        engine: engine,
        safariRestricted: false,
        language: .chineseSimplified,
        filter: .recentItems
      )
    }
  }

  /// 校验隐私痕迹清理工作台在中英双语切换下产生可度量的真实界面像素差异。
  @Test("Protection privacy traces bilingual zh-Hans vs en produces measurable pixel diff")
  func protectionPrivacyBilingualPixelDiff() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_protection_privacy_zh_hans",
      category: "localization",
      filename: "reg_124_protection_privacy_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_protection_privacy_en",
      category: "localization",
      filename: "reg_125_protection_privacy_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makePrivacyRootView(engine: engine, safariRestricted: false, language: .chineseSimplified),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makePrivacyRootView(engine: engine, safariRestricted: false, language: .english),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_protection_privacy_zh_vs_en",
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
  }

  /// 校验隐私痕迹清理工作台在深色模式下连续两次渲染保持零感知指纹漂移。
  @Test("Protection privacy traces dark mode renders deterministically with zero dHash drift")
  func protectionPrivacyDeterministicZeroDrift() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let pass1Spec = VisualCaptureSpec(
      id: "det_protection_privacy_pass1",
      category: "determinism",
      filename: "reg_126_protection_privacy_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_protection_privacy_pass2",
      category: "determinism",
      filename: "reg_127_protection_privacy_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makePrivacyRootView(engine: engine, safariRestricted: false, language: .chineseSimplified),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makePrivacyRootView(engine: engine, safariRestricted: false, language: .chineseSimplified),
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
      id: "determinism_protection_privacy_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验隐私痕迹清理工作台在四个响应式窗口断点（920x600..1140x720）下的帧尺寸与布局稳定性。
  @Test("Protection privacy traces responsive breakpoints render exact frames cleanly")
  func protectionPrivacyResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "protection_privacy_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%03d_protection_privacy_%@.png", 128 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makePrivacyRootView(
          engine: engine,
          safariRestricted: index == 1,
          language: .chineseSimplified
        ),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 构建确定性安全与隐私工作区（选中隐私清理标签页）主窗口根视图供视觉回归测试使用。
  private func makePrivacyRootView(
    engine: MockOhMyMacEngine,
    safariRestricted: Bool,
    language: AppLanguage,
    filter: PrivacyFilterMode = .all
  ) -> RootSplitView {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    let (auditReport, privacyReport) = LocalizationStore.shared.withTemporaryLanguage(language) {
      (
        MockOhMyMacEngine.makeSampleGlobalAuditReport(),
        MockOhMyMacEngine.makeSamplePrivacyReport(
          safariFdaRestricted: safariRestricted,
          runningBrowsers: [.chrome]
        )
      )
    }
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:priv:n1",
          title: "隐私痕迹扫描就绪",
          detail: "已保护 3 个 Cookie 白名单域名，并锁定运行中的 Chrome 浏览器。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "protection"
        )
      ],
      autoLoadPersisted: false
    )
    let privacyStore = PrivacyStore(
      engine: engine,
      initialFilter: filter,
      initialReport: privacyReport,
      autoScanOnAppear: false
    )
    let protectionStore = ProtectionStore(
      engine: engine,
      initialMode: .privacy,
      initialReport: auditReport,
      privacyStore: privacyStore,
      autoScanOnAppear: false
    )
    return RootSplitView(
      engine: engine,
      initialSection: .protection,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      performanceStore: PerformanceStore(
        engine: engine,
        initialOverview: MockOhMyMacEngine.sampleMaintenanceOverview
      ),
      protectionStore: protectionStore
    )
  }
}
