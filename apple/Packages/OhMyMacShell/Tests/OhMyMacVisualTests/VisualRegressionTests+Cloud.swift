// 云盘清理工作台的浅深色对比度、空态、中英双语差异、确定性、响应式断点与驱逐/删除确认弹窗视觉回归验证。

import FeatureCloudEmail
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
  private static let cloudSheetWindowSize = CGSize(width: 580, height: 560)  // 云盘确认弹窗离屏渲染窗口尺寸

  /// 校验云盘工作台填充态（含多云盘与待上传保护徽章）与空态在浅深色下的像素完整性与亮度对比度。
  @Test("Cloud cleanup populated and empty states render with crisp light/dark contrast")
  func cloudCleanupPopulatedAndEmptyThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let populatedEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let emptyEngine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_cloud_populated",
      lightSpec: VisualCaptureSpec(
        id: "core_cloud_populated_light",
        category: "integrity",
        filename: "reg_160_cloud_populated_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_cloud_populated_dark",
        category: "integrity",
        filename: "reg_161_cloud_populated_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeCloudRootView(
        engine: populatedEngine,
        isEmpty: false,
        language: .chineseSimplified
      )
    }

    try verifyLightDarkPair(
      pairID: "contrast_cloud_empty",
      lightSpec: VisualCaptureSpec(
        id: "core_cloud_empty_light",
        category: "integrity",
        filename: "reg_162_cloud_empty_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_cloud_empty_dark",
        category: "integrity",
        filename: "reg_163_cloud_empty_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeCloudRootView(
        engine: emptyEngine,
        isEmpty: true,
        language: .chineseSimplified
      )
    }
  }

  /// 校验云盘工作台在中英双语切换下产生可度量的真实像素差异并在深色模式下保持零指纹漂移。
  @Test("Cloud cleanup bilingual zh-Hans vs en diff and dark mode zero dHash drift")
  func cloudCleanupBilingualAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_cloud_zh_hans",
      category: "localization",
      filename: "reg_164_cloud_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_cloud_en",
      category: "localization",
      filename: "reg_165_cloud_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeCloudRootView(engine: engine, isEmpty: false, language: .chineseSimplified),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeCloudRootView(engine: engine, isEmpty: false, language: .english),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_cloud_zh_vs_en",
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
      id: "det_cloud_pass1",
      category: "determinism",
      filename: "reg_166_cloud_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_cloud_pass2",
      category: "determinism",
      filename: "reg_167_cloud_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makeCloudRootView(engine: engine, isEmpty: false, language: .chineseSimplified),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeCloudRootView(engine: engine, isEmpty: false, language: .chineseSimplified),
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
      id: "determinism_cloud_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验云盘工作台在 920x600 与 1140x720 两个响应式断点下的布局与帧尺寸完整性。
  @Test("Cloud cleanup responsive breakpoints render cleanly at 920x600 and 1140x720")
  func cloudCleanupResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let narrowSpec = VisualCaptureSpec(
      id: "cloud_bp_920x600",
      category: "responsive",
      filename: "reg_168_cloud_bp_920x600.png",
      size: CGSize(width: 920, height: 600),
      dark: false,
      language: .chineseSimplified
    )
    _ = try captureAndVerify(
      makeCloudRootView(engine: engine, isEmpty: false, language: .chineseSimplified),
      spec: narrowSpec,
      in: outDir
    )

    let standardSpec = VisualCaptureSpec(
      id: "cloud_bp_1140x720",
      category: "responsive",
      filename: "reg_169_cloud_bp_1140x720.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    _ = try captureAndVerify(
      makeCloudRootView(engine: engine, isEmpty: false, language: .chineseSimplified),
      spec: standardSpec,
      in: outDir
    )
  }

  /// 校验安全驱逐确认弹窗与云端同步彻底删除确认弹窗的视觉区分与完整渲染。
  @Test("Cloud cleanup Evict Local Copy vs Delete Everywhere confirm sheets render distinctly")
  func cloudCleanupConfirmationSheets() throws {
    let outDir = try prepareOutputDirectory()
    let sampleItems = MockOhMyMacEngine.makeSampleCloudReport().items
    let evictConfirmation = CloudEvictConfirmation(
      rows: [
        CloudEvictionPreflightRow(
          item: sampleItems[0],
          check: CloudEvictionSafetyCheck(
            path: sampleItems[0].path,
            canEvict: true,
            blockReason: nil,
            physicalBytes: sampleItems[0].physicalBytes
          )
        ),
        CloudEvictionPreflightRow(
          item: sampleItems[2],
          check: CloudEvictionSafetyCheck(
            path: sampleItems[2].path,
            canEvict: true,
            blockReason: nil,
            physicalBytes: sampleItems[2].physicalBytes
          )
        ),
        CloudEvictionPreflightRow(
          item: sampleItems[5],
          check: CloudEvictionSafetyCheck(
            path: sampleItems[5].path,
            canEvict: false,
            blockReason: .notUploaded,
            physicalBytes: sampleItems[5].physicalBytes
          )
        ),
      ]
    )
    let evictSheetSpec = VisualCaptureSpec(
      id: "cloud_evict_sheet_light",
      category: "integrity",
      filename: "reg_170_cloud_evict_sheet_light.png",
      size: Self.cloudSheetWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let evictResult = try captureAndVerify(
      CloudEvictConfirmSheet(
        confirmation: evictConfirmation,
        isMutating: false,
        errorMessage: nil,
        onConfirm: {},
        onCancel: {}
      )
      .padding(20)
      .frame(
        width: Self.cloudSheetWindowSize.width,
        height: Self.cloudSheetWindowSize.height
      )
      .background(UnifiedAppBackdrop()),
      spec: evictSheetSpec,
      in: outDir
    )

    let deleteConfirmation = CloudDeleteConfirmation(
      items: [sampleItems[0], sampleItems[1], sampleItems[3]]
    )
    let deleteSheetSpec = VisualCaptureSpec(
      id: "cloud_delete_sheet_dark",
      category: "integrity",
      filename: "reg_171_cloud_delete_sheet_dark.png",
      size: Self.cloudSheetWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let deleteResult = try captureAndVerify(
      CloudDeleteConfirmSheet(
        confirmation: deleteConfirmation,
        isMutating: false,
        errorMessage: nil,
        onConfirm: { _ in },
        onCancel: {}
      )
      .padding(20)
      .frame(
        width: Self.cloudSheetWindowSize.width,
        height: Self.cloudSheetWindowSize.height
      )
      .background(UnifiedAppBackdrop()),
      spec: deleteSheetSpec,
      in: outDir
    )

    let sheetDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: evictResult.url,
      rhsURL: deleteResult.url
    )
    #expect(sheetDiff > 0.1)
  }

  /// 构建确定性云盘清理工作区主窗口根视图供视觉回归测试使用。
  private func makeCloudRootView(
    engine: MockOhMyMacEngine,
    isEmpty: Bool,
    language: AppLanguage
  ) -> RootSplitView {
    let fixedDate = Date(timeIntervalSince1970: 1_766_550_000)
    let report = LocalizationStore.shared.withTemporaryLanguage(language) {
      isEmpty ? CloudScanReport() : MockOhMyMacEngine.makeSampleCloudReport()
    }
    var safetyChecks: [String: CloudEvictionSafetyCheck] = [:]
    if let safeItem = report.items.first(where: { $0.id == "cloud:icloud_drive:sample01" }) {
      safetyChecks[safeItem.path] = CloudEvictionSafetyCheck(
        path: safeItem.path,
        canEvict: true,
        blockReason: nil,
        physicalBytes: safeItem.physicalBytes
      )
    }
    if let pendingItem = report.items.first(where: { $0.id == "cloud:icloud_drive:sample06" }) {
      safetyChecks[pendingItem.path] = CloudEvictionSafetyCheck(
        path: pendingItem.path,
        canEvict: false,
        blockReason: .notUploaded,
        physicalBytes: pendingItem.physicalBytes
      )
    }
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: isEmpty
        ? MockOhMyMacEngine.emptySmartCareReport
        : MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: isEmpty
        ? MockOhMyMacEngine.emptyHealthScore
        : MockOhMyMacEngine.sampleHealthScore,
      initialActivities: isEmpty ? [] : MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [
        SmartCareNotification(
          id: "det:cloud:n1",
          title: "云盘空间分析就绪",
          detail: "已完成零回拉元数据扫描，可安全驱逐本地 iCloud 副本。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "cloud"
        )
      ],
      autoLoadPersisted: false
    )
    let cloudStore = CloudCleanupStore(
      engine: engine,
      initialReport: report,
      initialSafetyChecks: safetyChecks,
      initialAvailabilityFilter: .allIncludingCloudOnly,
      autoScanOnAppear: false
    )
    if let firstItem = report.items.first {
      cloudStore.toggleSelection(for: firstItem)
    }
    return RootSplitView(
      engine: engine,
      initialSection: .cloudCleanup,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      cloudStore: cloudStore,
      performanceStore: PerformanceStore(
        engine: engine,
        initialOverview: MockOhMyMacEngine.sampleMaintenanceOverview
      )
    )
  }
}
