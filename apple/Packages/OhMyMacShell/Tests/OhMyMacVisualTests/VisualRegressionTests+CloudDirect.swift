// 第三方云盘 OAuth 2.0 直连清理工作区（reg_220..reg_229）的宽窄屏、浅深色、双语、空态与确认弹窗视觉回归测试。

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
  private static let cloudDirectWideSize = CGSize(width: 1320, height: 840)  // 云端直连宽屏渲染画布尺寸
  private static let cloudDirectNarrowSize = CGSize(width: 920, height: 600)  // 云端直连窄屏断点画布尺寸
  private static let cloudDirectSheetSize = CGSize(width: 580, height: 560)  // 云端直连配置与确认弹窗画布尺寸

  /// 校验云端直连宽屏工作区（大文件浅色中文、重复文件深色中文、陈旧文件浅色英文）的像素完整性与双语/主题差异。
  @Test(
    "Cloud Direct wide dashboard renders Large, Duplicates, and Stale tabs across themes and locales"
  )
  func cloudDirectWideDashboardTabsAndThemes() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let largeLightSpec = VisualCaptureSpec(
      id: "cloud_direct_large_light_zh",
      category: "integrity",
      filename: "reg_220_cloud_direct_large_light_zh.png",
      size: Self.cloudDirectWideSize,
      dark: false,
      language: .chineseSimplified
    )
    let largeLight = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: true,
        tab: .largeFiles,
        language: .chineseSimplified
      ),
      spec: largeLightSpec,
      in: outDir
    )

    let dupDarkSpec = VisualCaptureSpec(
      id: "cloud_direct_duplicates_dark_zh",
      category: "integrity",
      filename: "reg_221_cloud_direct_duplicates_dark_zh.png",
      size: Self.cloudDirectWideSize,
      dark: true,
      language: .chineseSimplified
    )
    let dupDark = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: true,
        tab: .duplicates,
        language: .chineseSimplified,
        selectDuplicates: true
      ),
      spec: dupDarkSpec,
      in: outDir
    )
    #expect(largeLight.metrics.meanLuminance - dupDark.metrics.meanLuminance > 0.25)

    let staleEnSpec = VisualCaptureSpec(
      id: "cloud_direct_stale_light_en",
      category: "localization",
      filename: "reg_222_cloud_direct_stale_light_en.png",
      size: Self.cloudDirectWideSize,
      dark: false,
      language: .english
    )
    let staleEn = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: true,
        tab: .staleFiles,
        language: .english
      ),
      spec: staleEnSpec,
      in: outDir
    )
    let diffRatio = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: largeLight.url,
      rhsURL: staleEn.url
    )
    #expect(diffRatio > 0.01)
  }

  /// 校验云端直连在 920×600 窄屏断点下的英文浅色与中文深色响应式布局无截断、无溢出。
  @Test("Cloud Direct narrow 920x600 renders cleanly in English Light and Chinese Dark")
  func cloudDirectNarrowResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let narrowEnLightSpec = VisualCaptureSpec(
      id: "cloud_direct_narrow_en_light",
      category: "responsive",
      filename: "reg_223_cloud_direct_narrow_en_light.png",
      size: Self.cloudDirectNarrowSize,
      dark: false,
      language: .english
    )
    let enLight = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: true,
        tab: .largeFiles,
        language: .english
      ),
      spec: narrowEnLightSpec,
      in: outDir
    )

    let narrowZhDarkSpec = VisualCaptureSpec(
      id: "cloud_direct_narrow_zh_dark",
      category: "responsive",
      filename: "reg_224_cloud_direct_narrow_zh_dark.png",
      size: Self.cloudDirectNarrowSize,
      dark: true,
      language: .chineseSimplified
    )
    let zhDark = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: true,
        tab: .duplicates,
        language: .chineseSimplified,
        selectDuplicates: true
      ),
      spec: narrowZhDarkSpec,
      in: outDir
    )
    #expect(enLight.metrics.meanLuminance - zhDark.metrics.meanLuminance > 0.25)
  }

  /// 校验云端回收站标签页与全部未连接引导空态的渲染质量与视觉区分度。
  @Test("Cloud Direct Trash tab and Disconnected onboarding state render cleanly")
  func cloudDirectTrashTabAndOnboardingState() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let trashSpec = VisualCaptureSpec(
      id: "cloud_direct_trash_light_zh",
      category: "integrity",
      filename: "reg_225_cloud_direct_trash_light_zh.png",
      size: Self.cloudDirectWideSize,
      dark: false,
      language: .chineseSimplified
    )
    let trashRes = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: true,
        tab: .cloudTrash,
        language: .chineseSimplified
      ),
      spec: trashSpec,
      in: outDir
    )

    let onboardingSpec = VisualCaptureSpec(
      id: "cloud_direct_onboarding_light_en",
      category: "integrity",
      filename: "reg_226_cloud_direct_onboarding_light_en.png",
      size: Self.cloudDirectWideSize,
      dark: false,
      language: .english
    )
    let onboardingRes = try captureAndVerify(
      makeCloudDirectRootView(
        engine: engine,
        connected: false,
        tab: .largeFiles,
        language: .english
      ),
      spec: onboardingSpec,
      in: outDir
    )

    let diff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: trashRes.url,
      rhsURL: onboardingRes.url
    )
    #expect(diff > 0.05)
  }

  /// 校验 OAuth BYO 配置弹窗（中浅/英深）与可逆移入云端回收站确认弹窗的像素渲染与对比度。
  @Test("Cloud OAuth BYO setup sheets and reversible Cloud Trash confirm sheet render cleanly")
  func cloudDirectSetupAndTrashConfirmSheets() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: false)

    let setupLightSpec = VisualCaptureSpec(
      id: "cloud_direct_setup_light_zh",
      category: "integrity",
      filename: "reg_227_cloud_oauth_setup_light_zh.png",
      size: Self.cloudDirectSheetSize,
      dark: false,
      language: .chineseSimplified
    )
    let setupLight = try captureAndVerify(
      CloudOAuthSetupSheet(
        initialProvider: .oneDrive,
        statusProvider: { service.oauthClientStatus(for: $0) },
        isConnecting: false,
        errorMessage: nil,
        onSaveBYO: { _, _ in true },
        onClearBYO: { _ in },
        onConnect: { _ in },
        onClose: {}
      )
      .padding(20)
      .frame(
        width: Self.cloudDirectSheetSize.width,
        height: Self.cloudDirectSheetSize.height
      )
      .background(UnifiedAppBackdrop()),
      spec: setupLightSpec,
      in: outDir
    )

    let setupDarkSpec = VisualCaptureSpec(
      id: "cloud_direct_setup_dark_en",
      category: "integrity",
      filename: "reg_228_cloud_oauth_setup_dark_en.png",
      size: Self.cloudDirectSheetSize,
      dark: true,
      language: .english
    )
    let setupDark = try captureAndVerify(
      CloudOAuthSetupSheet(
        initialProvider: .googleDrive,
        statusProvider: { service.oauthClientStatus(for: $0) },
        isConnecting: false,
        errorMessage: nil,
        onSaveBYO: { _, _ in true },
        onClearBYO: { _ in },
        onConnect: { _ in },
        onClose: {}
      )
      .padding(20)
      .frame(
        width: Self.cloudDirectSheetSize.width,
        height: Self.cloudDirectSheetSize.height
      )
      .background(UnifiedAppBackdrop()),
      spec: setupDarkSpec,
      in: outDir
    )
    #expect(setupLight.metrics.meanLuminance - setupDark.metrics.meanLuminance > 0.25)

    let sampleReports = MockRemoteCloudService.makeAllSampleReports()
    let trashItems = [
      sampleReports[.googleDrive]?.duplicateGroups.first?.redundantFiles.first,
      sampleReports[.oneDrive]?.duplicateGroups.first?.redundantFiles.first,
      sampleReports[.dropbox]?.duplicateGroups.first?.redundantFiles.first,
    ].compactMap { $0 }
    let trashConfirm = RemoteCloudTrashConfirmation(items: trashItems)

    let trashSheetSpec = VisualCaptureSpec(
      id: "cloud_direct_trash_sheet_light_zh",
      category: "integrity",
      filename: "reg_229_remote_cloud_trash_confirm_light_zh.png",
      size: Self.cloudDirectSheetSize,
      dark: false,
      language: .chineseSimplified
    )
    _ = try captureAndVerify(
      RemoteCloudTrashConfirmSheet(
        confirmation: trashConfirm,
        isMutating: false,
        errorMessage: nil,
        onConfirm: {},
        onCancel: {}
      )
      .padding(20)
      .frame(
        width: Self.cloudDirectSheetSize.width,
        height: Self.cloudDirectSheetSize.height
      )
      .background(UnifiedAppBackdrop()),
      spec: trashSheetSpec,
      in: outDir
    )
  }

  /// 构建预设好云端直连模式与确定性夹具的主窗口根视图供视觉回归测试使用。
  private func makeCloudDirectRootView(
    engine: MockOhMyMacEngine,
    connected: Bool,
    tab: RemoteCloudFindingsTab,
    language: AppLanguage,
    selectDuplicates: Bool = false
  ) -> RootSplitView {
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: connected)
    if !connected {
      service.setOfficialClientID(nil, for: .dropbox)
      _ = service.clearBYOClientID(for: .dropbox)
    }
    let reports = connected ? MockRemoteCloudService.makeAllSampleReports() : [:]
    let accounts: [RemoteCloudAccountSnapshot] = RemoteCloudProvider.allCases.map { provider in
      let config = service.oauthClientStatus(for: provider)
      let report = reports[provider]
      return RemoteCloudAccountSnapshot(
        provider: provider,
        isConnected: connected,
        authMode: connected ? (provider == .googleDrive ? .official : .byo) : config.effectiveMode,
        accountEmail: report?.quota.accountEmail ?? "",
        accountDisplayName: report?.quota.accountDisplayName ?? "",
        quota: report?.quota,
        clientConfig: config,
        lastScannedEpochSecs: connected ? MockRemoteCloudService.fixedEpochSecs : nil
      )
    }
    let remoteStore = LocalizationStore.shared.withTemporaryLanguage(language) {
      let store = RemoteCloudStore(
        engine: engine,
        service: service,
        initialAccounts: accounts,
        initialReports: reports,
        initialTab: tab,
        autoLoadOnAppear: false
      )
      if selectDuplicates {
        store.selectRedundantDuplicatesKeepNewest()
      }
      return store
    }
    let cloudStore = CloudCleanupStore(
      engine: engine,
      remoteStore: remoteStore,
      initialWorkspaceMode: .cloudDirect,
      initialReport: MockOhMyMacEngine.makeSampleCloudReport(),
      autoScanOnAppear: false
    )
    let smartCareStore = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      initialHealthScore: MockOhMyMacEngine.sampleHealthScore,
      initialActivities: MockOhMyMacEngine.sampleActivityEvents,
      initialSummary: try? engine.activitySummary(),
      initialNotifications: [],
      autoLoadPersisted: false
    )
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
