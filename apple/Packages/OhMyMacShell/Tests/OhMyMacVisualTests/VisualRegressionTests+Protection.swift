// 安全与隐私全局应用权限审计中心的浅深色对比度、双向视图、FDA 引导、双语差异、确定性与响应式断点视觉回归验证。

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
  /// 校验按权限类型、按应用程序及缺少 FDA 受限横幅三种核心视图的浅深色对比度与像素完整性。
  @Test(
    "Protection permissions audit byPermission, byApplication, and FDA banner light/dark contrast")
  func protectionAuditThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_protection_by_permission",
      lightSpec: VisualCaptureSpec(
        id: "core_protection_by_permission_light",
        category: "integrity",
        filename: "reg_104_protection_by_permission_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_protection_by_permission_dark",
        category: "integrity",
        filename: "reg_105_protection_by_permission_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeProtectionRootView(
        engine: engine,
        grouping: .byPermission,
        restricted: false,
        language: .chineseSimplified
      )
    }

    try verifyLightDarkPair(
      pairID: "contrast_protection_by_application",
      lightSpec: VisualCaptureSpec(
        id: "core_protection_by_application_light",
        category: "integrity",
        filename: "reg_106_protection_by_application_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_protection_by_application_dark",
        category: "integrity",
        filename: "reg_107_protection_by_application_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeProtectionRootView(
        engine: engine,
        grouping: .byApplication,
        restricted: false,
        language: .chineseSimplified
      )
    }

    try verifyLightDarkPair(
      pairID: "contrast_protection_fda_restricted",
      lightSpec: VisualCaptureSpec(
        id: "core_protection_fda_restricted_light",
        category: "integrity",
        filename: "reg_108_protection_fda_restricted_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_protection_fda_restricted_dark",
        category: "integrity",
        filename: "reg_109_protection_fda_restricted_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeProtectionRootView(
        engine: engine,
        grouping: .byApplication,
        restricted: true,
        language: .chineseSimplified
      )
    }
  }

  /// 校验安全与隐私权限审计中心在中英文语言切换下产生显著像素差异。
  @Test("Protection permissions audit bilingual zh-Hans vs en produces measurable pixel diff")
  func protectionBilingualPixelDiff() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_protection_zh_hans",
      category: "localization",
      filename: "reg_110_protection_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_protection_en",
      category: "localization",
      filename: "reg_111_protection_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeProtectionRootView(
        engine: engine,
        grouping: .byApplication,
        restricted: false,
        language: .chineseSimplified
      ),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeProtectionRootView(
        engine: engine,
        grouping: .byApplication,
        restricted: false,
        language: .english
      ),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_protection_zh_vs_en",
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

  /// 校验安全与隐私权限审计中心在深色模式下连续两次渲染的确定性零指纹漂移。
  @Test("Protection permissions audit dark mode renders deterministically with zero dHash drift")
  func protectionDeterministicZeroDrift() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let pass1Spec = VisualCaptureSpec(
      id: "det_protection_pass1",
      category: "determinism",
      filename: "reg_112_protection_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_protection_pass2",
      category: "determinism",
      filename: "reg_113_protection_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeProtectionRootView(
        engine: engine,
        grouping: .byPermission,
        restricted: false,
        language: .chineseSimplified
      ),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeProtectionRootView(
        engine: engine,
        grouping: .byPermission,
        restricted: false,
        language: .chineseSimplified
      ),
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
      id: "determinism_protection_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验安全与隐私全局权限审计中心在四个响应式窗口断点下的精确尺寸与双向布局稳定性。
  @Test("Protection permissions audit responsive breakpoints render exact frames cleanly")
  func protectionResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let grouping: PermissionsGroupingMode =
        index.isMultiple(of: 2) ? .byPermission : .byApplication
      let spec = VisualCaptureSpec(
        id: "protection_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%03d_protection_%@.png", 114 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makeProtectionRootView(
          engine: engine,
          grouping: grouping,
          restricted: index == 1,
          language: .chineseSimplified
        ),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 构建确定性安全与隐私权限审计主窗口根视图供零漂移视觉回归测试使用。
  private func makeProtectionRootView(
    engine: MockOhMyMacEngine,
    grouping: PermissionsGroupingMode,
    restricted: Bool,
    language: AppLanguage
  ) -> RootSplitView {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    let auditReport = LocalizationStore.shared.withTemporaryLanguage(language) {
      restricted
        ? MockOhMyMacEngine.makeRestrictedSystemDBAuditReport()
        : MockOhMyMacEngine.makeSampleGlobalAuditReport()
    }
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:prot:n1",
          title: "全机应用权限审计就绪",
          detail: "已发现 2 款高危权限组合应用与 1 款已卸载应用遗留授权。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "protection"
        )
      ],
      autoLoadPersisted: false
    )
    let protectionStore = ProtectionStore(
      engine: engine,
      initialGrouping: grouping,
      initialReport: auditReport,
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
