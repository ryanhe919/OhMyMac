// 实时恶意软件监控工作台、活跃告警横幅、告警详情隔离弹窗与设置分区的浅深色、双语及 920x600 紧凑断点视觉回归验证（reg_210..reg_217）。

import CoreGraphics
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
  private static let realtimeWideCanvasSize = CGSize(width: 1_320, height: 840)  // 宽屏告警回归尺寸
  private static let realtimeCompactCanvasSize = CGSize(width: 920, height: 600)  // 紧凑断点回归尺寸
  private static let realtimeDetailSheetSize = CGSize(width: 560, height: 470)  // 告警详情弹窗回归尺寸
  private static let realtimeSettingsSectionSize =  // 设置页实时防护分区独立回归尺寸
    CGSize(width: 500, height: 450)

  /// 校验实时监控激活态与活跃威胁横幅在 1320x840 浅深色对比、英文双语像素差异与 920x600 紧凑断点（reg_210..reg_213）。
  @Test("Realtime malware banner 1320x840 light/dark, EN bilingual diff, and 920x600 compact")
  func realtimeMalwareBannerContrastBilingualAndCompact() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_realtime_malware_banner",
      lightSpec: VisualCaptureSpec(
        id: "realtime_malware_banner_light_zh",
        category: "integrity",
        filename: "reg_210_realtime_malware_banner_light_zh.png",
        size: Self.realtimeWideCanvasSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "realtime_malware_banner_dark_zh",
        category: "integrity",
        filename: "reg_211_realtime_malware_banner_dark_zh.png",
        size: Self.realtimeWideCanvasSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeRealtimeMalwareRootView(engine: engine, language: .chineseSimplified)
    }

    let zhURL = outDir.appendingPathComponent("reg_210_realtime_malware_banner_light_zh.png")
    let enSpec = VisualCaptureSpec(
      id: "l10n_realtime_malware_banner_en",
      category: "localization",
      filename: "reg_212_realtime_malware_banner_light_en.png",
      size: Self.realtimeWideCanvasSize,
      dark: false,
      language: .english
    )
    let enResult = try captureAndVerify(
      makeRealtimeMalwareRootView(engine: engine, language: .english),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(lhsURL: zhURL, rhsURL: enResult.url)
    #expect(l10nDiff > 0.0)
    let zhMetrics = try VisualRegressionAnalyzer.analyze(pngURL: zhURL)
    _ = try VisualRegressionReportAccumulator.shared.record(
      comparison: VisualRegressionComparisonRecord(
        id: "localization_realtime_malware_banner_zh_vs_en",
        kind: "localizationDiff",
        lhsFilename: "reg_210_realtime_malware_banner_light_zh.png",
        rhsFilename: enSpec.filename,
        hammingDistance: VisualRegressionAnalyzer.hammingDistance(
          zhMetrics.dHash,
          enResult.metrics.dHash
        ),
        pixelDiffRatio: l10nDiff,
        luminanceDelta: abs(zhMetrics.meanLuminance - enResult.metrics.meanLuminance)
      ),
      in: outDir
    )

    #expect(MacLayout(size: Self.realtimeCompactCanvasSize).narrow)
    _ = try captureAndVerify(
      makeRealtimeMalwareRootView(engine: engine, language: .english),
      spec: VisualCaptureSpec(
        id: "responsive_realtime_malware_compact_920x600_en",
        category: "responsive",
        filename: "reg_213_realtime_malware_compact_920x600_en.png",
        size: Self.realtimeCompactCanvasSize,
        dark: false,
        language: .english
      ),
      in: outDir
    )
  }

  /// 校验实时威胁告警详情与一键隔离弹窗及 MacSettingsView 实时防护分区的浅深色双语视觉回归（reg_214..reg_217）。
  @Test("Realtime alert detail sheet and MacSettingsView realtime section (reg_214..reg_217)")
  func realtimeAlertDetailSheetAndSettingsSection() throws {
    let outDir = try prepareOutputDirectory()
    let sampleAlert = MockOhMyMacEngine.makeSampleRealtimeAlerts()[0]

    try verifyLightDarkPair(
      pairID: "contrast_realtime_alert_detail_sheet",
      lightSpec: VisualCaptureSpec(
        id: "realtime_alert_detail_sheet_light_zh",
        category: "integrity",
        filename: "reg_214_realtime_alert_detail_sheet_light_zh.png",
        size: Self.realtimeDetailSheetSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "realtime_alert_detail_sheet_dark_en",
        category: "integrity",
        filename: "reg_215_realtime_alert_detail_sheet_dark_en.png",
        size: Self.realtimeDetailSheetSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      RealtimeAlertDetailSheet(
        alert: sampleAlert,
        isExecuting: false,
        errorMessage: nil,
        onQuarantine: {},
        onWhitelistAndDismiss: {},
        onRevealFinder: {},
        onClose: {}
      )
      .frame(maxWidth: .infinity, maxHeight: .infinity)
      .background(UnifiedAppBackdrop())
    }

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let coordinator = RealtimeProtectionCoordinator(
      engine: engine,
      initialConfig: RealtimeProtectionConfig(
        enabled: true,
        periodicFrequency: .daily,
        autoNotify: true
      ),
      initialStatus: MockOhMyMacEngine.makeSampleRealtimeStatus(),
      initialAlerts: MockOhMyMacEngine.makeSampleRealtimeAlerts(),
      sleep: { _ in throw CancellationError() }
    )

    try verifyLightDarkPair(
      pairID: "contrast_settings_realtime_protection",
      lightSpec: VisualCaptureSpec(
        id: "settings_realtime_protection_light_zh",
        category: "integrity",
        filename: "reg_216_settings_realtime_protection_light_zh.png",
        size: Self.realtimeSettingsSectionSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "settings_realtime_protection_dark_en",
        category: "integrity",
        filename: "reg_217_settings_realtime_protection_dark_en.png",
        size: Self.realtimeSettingsSectionSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      VStack(alignment: .leading, spacing: 0) {
        SettingsRealtimeProtectionSection(coordinator: coordinator)
        Spacer(minLength: 0)
      }
      .padding(.horizontal, 22)
      .padding(.vertical, 18)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
      .foregroundStyle(OhMyMacTheme.ink)
      .font(.system(size: 13))
      .background(OhMyMacTheme.panel)
    }
  }

  /// 构建包含活跃实时监控与实时威胁告警横幅的确定性安全与隐私主窗口视图。
  private func makeRealtimeMalwareRootView(
    engine: MockOhMyMacEngine,
    language: AppLanguage
  ) -> RootSplitView {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    let auditReport = LocalizationStore.shared.withTemporaryLanguage(language) {
      MockOhMyMacEngine.makeSampleGlobalAuditReport()
    }
    let malwareStore = MalwareStore(
      engine: engine,
      initialMode: .quick,
      initialReport: MockOhMyMacEngine.makeSampleMalwareReport(mode: .quick, clean: false),
      initialQuarantineEntries: MockOhMyMacEngine.makeSampleQuarantineEntries(),
      initialWhitelistEntries: MockOhMyMacEngine.makeSampleMalwareWhitelist(),
      initialRealtimeConfig: RealtimeProtectionConfig(
        enabled: true,
        periodicFrequency: .daily,
        autoNotify: true
      ),
      initialRealtimeStatus: MockOhMyMacEngine.makeSampleRealtimeStatus(),
      initialRealtimeAlerts: MockOhMyMacEngine.makeSampleRealtimeAlerts(),
      autoLoadOnAppear: false
    )
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:rt:n1",
          title: "实时恶意软件监控运行中",
          detail: "已通过 macOS FSEvents 监听 6 个高危路径。",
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
      initialMode: .malware,
      initialReport: auditReport,
      malwareStore: malwareStore,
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
