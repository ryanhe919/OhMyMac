// AI 模型配置中心、快捷接入弹窗、偏好设置同步分区与分栏容器断点的浅深色双语及确定性视觉回归测试（reg_250..reg_261）。

import CoreGraphics
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension VisualRegressionTests {
  private static let aiDashboardSize = CGSize(width: 920, height: 760)  // AI 模型配置中心单页回归尺寸
  private static let aiQuickSetupSize = CGSize(width: 560, height: 470)  // 快捷配置弹窗画布回归尺寸
  private static let aiSettingsSectionSize = CGSize(width: 500, height: 320)  // 偏好设置 AI 分区回归尺寸
  private static let aiNarrowRootSize = CGSize(width: 920, height: 600)  // AI 分栏工作区窄屏断点尺寸
  private static let aiDeterministicEpoch: Int64 = 1_766_550_000  // 视觉回归测试使用的固定时间戳
  private static let aiFixedTimeZone =  // 视觉回归测试固定时区
    TimeZone(secondsFromGMT: 0) ?? .current

  /// 校验已配置与未配置两种状态的 AIModelsDashboardView 浅深色对比、双语差异与零漂移确定性（reg_250..reg_254）。
  @Test("AIModelsDashboardView configured & unconfigured states light/dark bilingual determinism")
  func aiModelsDashboardVisualRegression() async throws {
    let outDir = try prepareOutputDirectory()
    let configured = await makeDeterministicAICoordinator(configured: true, includeSession: true)
    let unconfigured = await makeDeterministicAICoordinator(
      configured: false, includeSession: false)

    try verifyLightDarkPair(
      pairID: "contrast_ai_dashboard_configured",
      lightSpec: VisualCaptureSpec(
        id: "ai_dashboard_configured_light_zh",
        category: "integrity",
        filename: "reg_250_ai_dashboard_configured_light_zh.png",
        size: Self.aiDashboardSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "ai_dashboard_configured_dark_zh",
        category: "integrity",
        filename: "reg_251_ai_dashboard_configured_dark_zh.png",
        size: Self.aiDashboardSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      AIModelsDashboardView(coordinator: configured, timeZone: Self.aiFixedTimeZone)
        .padding(.horizontal, 24)
        .background(UnifiedAppBackdrop())
    }

    let enConfigured = try captureAndVerify(
      AIModelsDashboardView(coordinator: configured, timeZone: Self.aiFixedTimeZone)
        .padding(.horizontal, 24)
        .background(UnifiedAppBackdrop()),
      spec: VisualCaptureSpec(
        id: "ai_dashboard_configured_light_en",
        category: "localization",
        filename: "reg_252_ai_dashboard_configured_light_en.png",
        size: Self.aiDashboardSize,
        dark: false,
        language: .english
      ),
      in: outDir
    )
    let zhConfiguredURL = outDir.appendingPathComponent(
      "reg_250_ai_dashboard_configured_light_zh.png"
    )
    let zhEnDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhConfiguredURL,
      rhsURL: enConfigured.url
    )
    #expect(zhEnDiff > 0.0)

    let pass1 = try captureAndVerify(
      AIModelsDashboardView(coordinator: unconfigured, timeZone: Self.aiFixedTimeZone)
        .padding(.horizontal, 24)
        .background(UnifiedAppBackdrop()),
      spec: VisualCaptureSpec(
        id: "ai_dashboard_unconfigured_dark_zh",
        category: "determinism",
        filename: "reg_253_ai_dashboard_unconfigured_dark_zh.png",
        size: Self.aiDashboardSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )
    let pass2 = try captureAndVerify(
      AIModelsDashboardView(coordinator: unconfigured, timeZone: Self.aiFixedTimeZone)
        .padding(.horizontal, 24)
        .background(UnifiedAppBackdrop()),
      spec: VisualCaptureSpec(
        id: "ai_dashboard_unconfigured_dark_zh_pass2",
        category: "determinism",
        filename: "reg_254_ai_dashboard_unconfigured_dark_zh_pass2.png",
        size: Self.aiDashboardSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )
    #expect(VisualRegressionAnalyzer.hammingDistance(pass1.metrics.dHash, pass2.metrics.dHash) == 0)
    let repeatDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: pass1.url,
      rhsURL: pass2.url
    )
    #expect(repeatDiff < Self.maxDeterministicPixelDiffRatio)
  }

  /// 校验 AIProviderQuickSetupSheet 与 SettingsAIReviewSection 的浅深色对比度及中英文视觉差异（reg_255..reg_259）。
  @Test("AIProviderQuickSetupSheet and SettingsAIReviewSection light/dark bilingual verification")
  func aiQuickSetupAndSettingsSectionVisualRegression() async throws {
    let outDir = try prepareOutputDirectory()
    let unconfigured = await makeDeterministicAICoordinator(
      configured: false, includeSession: false)
    let configured = await makeDeterministicAICoordinator(configured: true, includeSession: false)

    try verifyLightDarkPair(
      pairID: "contrast_ai_quick_setup_sheet",
      lightSpec: VisualCaptureSpec(
        id: "ai_quick_setup_light_zh",
        category: "integrity",
        filename: "reg_255_ai_quick_setup_light_zh.png",
        size: Self.aiQuickSetupSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "ai_quick_setup_dark_en",
        category: "integrity",
        filename: "reg_256_ai_quick_setup_dark_en.png",
        size: Self.aiQuickSetupSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      AIProviderQuickSetupSheet(
        coordinator: unconfigured,
        onOpenFullPage: {},
        onClose: {}
      )
      .frame(width: Self.aiQuickSetupSize.width, height: Self.aiQuickSetupSize.height)
      .background(UnifiedAppBackdrop())
    }

    try verifyLightDarkPair(
      pairID: "contrast_settings_ai_review",
      lightSpec: VisualCaptureSpec(
        id: "settings_ai_review_light_zh",
        category: "integrity",
        filename: "reg_257_settings_ai_review_light_zh.png",
        size: Self.aiSettingsSectionSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "settings_ai_review_dark_zh",
        category: "integrity",
        filename: "reg_258_settings_ai_review_dark_zh.png",
        size: Self.aiSettingsSectionSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      VStack(alignment: .leading, spacing: 0) {
        SettingsAIReviewSection(coordinator: configured, onOpenAIConfig: {})
        Spacer(minLength: 0)
      }
      .padding(.horizontal, 22)
      .padding(.vertical, 16)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
      .foregroundStyle(OhMyMacTheme.ink)
      .font(.system(size: 13))
      .background(OhMyMacTheme.panel)
    }

    let settingsEn = try captureAndVerify(
      VStack(alignment: .leading, spacing: 0) {
        SettingsAIReviewSection(coordinator: configured, onOpenAIConfig: {})
        Spacer(minLength: 0)
      }
      .padding(.horizontal, 22)
      .padding(.vertical, 16)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
      .foregroundStyle(OhMyMacTheme.ink)
      .font(.system(size: 13))
      .background(OhMyMacTheme.panel),
      spec: VisualCaptureSpec(
        id: "settings_ai_review_light_en",
        category: "localization",
        filename: "reg_259_settings_ai_review_light_en.png",
        size: Self.aiSettingsSectionSize,
        dark: false,
        language: .english
      ),
      in: outDir
    )
    let settingsZhURL = outDir.appendingPathComponent("reg_257_settings_ai_review_light_zh.png")
    let settingsDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: settingsZhURL,
      rhsURL: settingsEn.url
    )
    #expect(settingsDiff > 0.0)
  }

  /// 校验 RootSplitView 挂载 `.aiAssistant` 工作区在标准宽度与窄屏断点下的渲染完整性（reg_260..reg_261）。
  @Test("RootSplitView renders aiAssistant section cleanly at standard and narrow breakpoints")
  func rootSplitViewAIAssistantBreakpoints() async throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let coordinator = await makeDeterministicAICoordinator(configured: true, includeSession: false)

    _ = try captureAndVerify(
      RootSplitView(
        engine: engine,
        initialSection: .aiAssistant,
        aiReviewCoordinator: coordinator
      ),
      spec: VisualCaptureSpec(
        id: "root_ai_assistant_standard_light_zh",
        category: "responsive",
        filename: "reg_260_root_ai_assistant_standard_light_zh.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )

    _ = try captureAndVerify(
      RootSplitView(
        engine: engine,
        initialSection: .aiAssistant,
        aiReviewCoordinator: coordinator
      ),
      spec: VisualCaptureSpec(
        id: "root_ai_assistant_narrow_dark_en",
        category: "responsive",
        filename: "reg_261_root_ai_assistant_narrow_dark_en.png",
        size: Self.aiNarrowRootSize,
        dark: true,
        language: .english
      ),
      in: outDir
    )
  }

  /// 构造零网络零钥匙串且时间戳完全固定的确定性 AI 复核协调器测试实例。
  private func makeDeterministicAICoordinator(
    configured: Bool,
    includeSession: Bool
  ) async -> AIReviewCoordinator {
    let fixedEpoch = Self.aiDeterministicEpoch
    let configStore = InMemoryAIProviderConfigStore()
    let initialKeys: [AIProviderKind: AIAPIKeyCredential] =
      configured
      ? [
        .openAIAPI: AIAPIKeyCredential(
          apiKey: "sk-mock-deterministic-998877",
          updatedAtEpochSecs: fixedEpoch
        )
      ]
      : [:]
    let credentialStore = InMemoryAICredentialStore(apiKeys: initialKeys)
    let codexOAuth = OpenAICodexOAuthClient(
      credentialStore: credentialStore,
      nowProvider: { fixedEpoch }
    )
    let mockService = MockAIReviewService(nowProvider: { fixedEpoch })
    let coordinator = AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credentialStore,
      codexOAuthClient: codexOAuth,
      service: mockService,
      nowProvider: { fixedEpoch }
    )
    if configured && includeSession {
      let sampleItems = [
        AIReviewItemInput(
          id: "cache-1",
          title: "Xcode DerivedData Cache",
          path: "~/Library/Developer/Xcode/DerivedData",
          sizeBytes: 2_400_000_000,
          categoryLabel: "Developer Cache"
        ),
        AIReviewItemInput(
          id: "keep-1",
          title: "Personal Photos Library",
          path: "~/Pictures/Photos Library.photoslibrary",
          sizeBytes: 18_500_000_000,
          categoryLabel: "User Data"
        ),
      ]
      _ = await coordinator.review(domain: .deepCleanup, items: sampleItems)
    }
    return coordinator
  }
}
