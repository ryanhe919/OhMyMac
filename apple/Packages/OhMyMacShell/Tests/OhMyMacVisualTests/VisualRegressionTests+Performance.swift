// 性能维护主工作区与更新侧边栏的浅深色对比度、双语像素差异、确定性与响应式断点视觉回归验证。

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
  /// 校验性能维护工作区与更新侧边栏在浅色与深色模式下的像素完整性及显著亮度对比度。
  @Test("Performance dashboard and updated sidebar light/dark contrast and render integrity")
  func performanceDashboardThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_performance",
      lightSpec: VisualCaptureSpec(
        id: "core_performance_light",
        category: "integrity",
        filename: "reg_39_performance_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_performance_dark",
        category: "integrity",
        filename: "reg_40_performance_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makePerformanceRootView(engine: engine)
    }
  }

  /// 校验性能维护工作区在中英文语言切换下的像素差异率以及深色模式下的确定性零漂移渲染。
  @Test("Performance bilingual zh-Hans vs en pixel diff and deterministic zero dHash drift")
  func performanceBilingualDiffAndDeterminism() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_performance_zh_hans",
      category: "localization",
      filename: "reg_41_performance_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_performance_en",
      category: "localization",
      filename: "reg_42_performance_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makePerformanceRootView(engine: engine),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makePerformanceRootView(engine: engine),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhRes.url,
      rhsURL: enRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_performance_zh_vs_en",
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
      id: "det_performance_pass1",
      category: "determinism",
      filename: "reg_43_performance_det_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_performance_pass2",
      category: "determinism",
      filename: "reg_44_performance_det_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass1 = try captureAndVerify(
      makePerformanceRootView(engine: engine),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makePerformanceRootView(engine: engine),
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
      id: "determinism_performance_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验性能维护主工作区在四个响应式窗口断点下的精确尺寸与非空有效渲染。
  @Test("Performance dashboard responsive breakpoints render exact frames")
  func performanceResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: "performance_\(breakpoint.id)",
        category: "responsive",
        filename: String(format: "reg_%02d_performance_%@.png", 45 + index, breakpoint.id),
        size: breakpoint.size,
        dark: index.isMultiple(of: 2),
        language: .chineseSimplified
      )
      _ = try captureAndVerify(
        makePerformanceRootView(engine: engine),
        spec: spec,
        in: outDir
      )
    }
  }

  /// 校验登录与后台项以及资源大户子视图在浅深色模式下的对比度与确定性渲染完整性。
  @Test("Performance startup items and heavy consumers tabs render with light/dark contrast")
  func performanceStartupAndProcessTabsVisualIntegrity() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    try verifyLightDarkPair(
      pairID: "contrast_performance_startup_items",
      lightSpec: VisualCaptureSpec(
        id: "core_performance_startup_light",
        category: "integrity",
        filename: "reg_49_performance_startup_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_performance_startup_dark",
        category: "integrity",
        filename: "reg_50_performance_startup_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makePerformanceRootView(engine: engine, mode: .startupItems)
    }

    try verifyLightDarkPair(
      pairID: "contrast_performance_processes",
      lightSpec: VisualCaptureSpec(
        id: "core_performance_processes_light",
        category: "integrity",
        filename: "reg_51_performance_processes_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_performance_processes_dark",
        category: "integrity",
        filename: "reg_52_performance_processes_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makePerformanceRootView(engine: engine, mode: .processes)
    }
  }

  /// 构建确定性时间戳、回执与流式日志抽屉状态的性能维护状态容器。
  private func makeDeterministicPerformanceStore(
    engine: MockOhMyMacEngine,
    mode: PerformanceMode = .maintenance
  ) -> PerformanceStore {
    let report = MaintenanceRunReport(
      results: [
        MaintenanceTaskResult(
          taskID: .speedUpMail,
          status: .succeeded,
          summary: "已完成 Mail 索引压缩，释放 42.6 MB",
          detail: "通过 SQLite VACUUM 重建并通过 PRAGMA integrity_check 完整性校验。",
          beforeMetric: "索引大小 186.4 MB",
          afterMetric: "索引大小 143.8 MB",
          reclaimedBytes: 42_600_000,
          durationMs: 112
        ),
        MaintenanceTaskResult(
          taskID: .freeUpRam,
          status: .blocked,
          summary: "需要管理员权限执行 purge",
          detail: "请在终端运行 `sudo /usr/sbin/purge`。",
          beforeMetric: "可用 12.88 GB / 总计 34.36 GB",
          afterMetric: "可用 12.88 GB / 总计 34.36 GB",
          durationMs: 28,
          requiresAdminElevation: true
        ),
      ],
      succeededCount: 1,
      failedCount: 0,
      blockedCount: 1,
      totalReclaimedBytes: 42_600_000,
      durationMs: 140,
      completedAtEpochSecs: 1_766_550_005
    )
    let logs = [
      MaintenanceLogEvent(
        id: "det-log-1",
        operationID: "det-maint-op",
        taskID: .speedUpMail,
        stream: "status",
        line: "已创建 0700 同卷私有备份，正在执行 SQLite VACUUM…",
        timestampEpochSecs: 1_766_550_001
      ),
      MaintenanceLogEvent(
        id: "det-log-2",
        operationID: "det-maint-op",
        taskID: .speedUpMail,
        stream: "stdout",
        line: "PRAGMA integrity_check => ok (186.4 MB -> 143.8 MB)",
        timestampEpochSecs: 1_766_550_002
      ),
    ]
    return PerformanceStore(
      engine: engine,
      initialOverview: MockOhMyMacEngine.sampleMaintenanceOverview,
      initialReport: report,
      initialLogEvents: logs,
      initialLogDrawerExpanded: true,
      initialMode: mode,
      initialStartupInventory: MockOhMyMacEngine.sampleStartupInventory,
      initialProcessSnapshot: MockOhMyMacEngine.sampleProcessSnapshot,
      runningAppOverlayProvider: { [:] }
    )
  }

  /// 构建确定性性能维护主窗口根视图用于零漂移视觉回归测试。
  private func makePerformanceRootView(
    engine: MockOhMyMacEngine,
    mode: PerformanceMode = .maintenance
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
          id: "det:perf:n1",
          title: "系统维护就绪",
          detail: "4 项安全维护例程可一键执行。",
          category: .scanCompleted,
          createdAt: fixedDate,
          isRead: true,
          targetSection: "performance"
        )
      ],
      autoLoadPersisted: false
    )
    return RootSplitView(
      engine: engine,
      initialSection: .performance,
      smartCareStore: smartCareStore,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      performanceStore: makeDeterministicPerformanceStore(engine: engine, mode: mode)
    )
  }
}
