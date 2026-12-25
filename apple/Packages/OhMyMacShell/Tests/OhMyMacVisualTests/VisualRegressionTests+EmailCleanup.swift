// 邮箱智能清理工作区（reg_240..reg_249）的宽窄屏、浅深色、双语、空态、接入配置与确认弹窗视觉回归测试。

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
  private static let mailWideSize = CGSize(width: 1320, height: 840)  // 邮箱清理宽屏渲染画布尺寸
  private static let mailNarrowSize = CGSize(width: 920, height: 600)  // 邮箱清理窄屏断点画布尺寸
  private static let mailSheetSize = CGSize(width: 600, height: 600)  // 邮箱配置与确认弹窗渲染画布尺寸

  /// 校验邮箱清理宽屏工作区（旧促销浅色中文、大附件展开深色中文、自动通知浅色英文）的像素完整性与主题差异。
  @Test("Email Cleanup wide dashboard renders Promotions, Large Attachments, and Automated tabs")
  func emailCleanupWideDashboardTabsAndThemes() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let promoLightSpec = VisualCaptureSpec(
      id: "email_cleanup_promo_light_zh",
      category: "integrity",
      filename: "reg_240_email_cleanup_promo_light_zh.png",
      size: Self.mailWideSize,
      dark: false,
      language: .chineseSimplified
    )
    let promoLight = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: true,
        category: .oldPromotions,
        language: .chineseSimplified
      ),
      spec: promoLightSpec,
      in: outDir
    )

    let attachDarkSpec = VisualCaptureSpec(
      id: "email_cleanup_attachments_dark_zh",
      category: "integrity",
      filename: "reg_241_email_cleanup_attachments_dark_zh.png",
      size: Self.mailWideSize,
      dark: true,
      language: .chineseSimplified
    )
    let attachDark = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: true,
        category: .largeAttachments,
        language: .chineseSimplified,
        expandFirstSender: true
      ),
      spec: attachDarkSpec,
      in: outDir
    )
    #expect(promoLight.metrics.meanLuminance - attachDark.metrics.meanLuminance > 0.25)

    let autoEnSpec = VisualCaptureSpec(
      id: "email_cleanup_automated_light_en",
      category: "localization",
      filename: "reg_242_email_cleanup_automated_light_en.png",
      size: Self.mailWideSize,
      dark: false,
      language: .english
    )
    let autoEn = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: true,
        category: .automatedEmails,
        language: .english
      ),
      spec: autoEnSpec,
      in: outDir
    )
    let diffRatio = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: promoLight.url,
      rhsURL: autoEn.url
    )
    #expect(diffRatio > 0.01)
  }

  /// 校验邮箱清理在 920×600 窄屏断点下的英文浅色与中文深色两行分类折行布局零侧边栏截断。
  @Test("Email Cleanup narrow 920x600 renders cleanly in English Light and Chinese Dark")
  func emailCleanupNarrowResponsiveBreakpoints() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let narrowEnSpec = VisualCaptureSpec(
      id: "email_cleanup_narrow_en_light",
      category: "responsive",
      filename: "reg_243_email_cleanup_narrow_en_light.png",
      size: Self.mailNarrowSize,
      dark: false,
      language: .english
    )
    let enLight = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: true,
        category: .oldPromotions,
        language: .english
      ),
      spec: narrowEnSpec,
      in: outDir
    )

    let narrowZhDarkSpec = VisualCaptureSpec(
      id: "email_cleanup_narrow_zh_dark",
      category: "responsive",
      filename: "reg_244_email_cleanup_narrow_zh_dark.png",
      size: Self.mailNarrowSize,
      dark: true,
      language: .chineseSimplified
    )
    let zhDark = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: true,
        category: .draftsAndTrash,
        language: .chineseSimplified,
        expandFirstSender: true
      ),
      spec: narrowZhDarkSpec,
      in: outDir
    )
    #expect(enLight.metrics.meanLuminance - zhDark.metrics.meanLuminance > 0.25)
  }

  /// 校验遗忘未读分类视图与零账号引导空态的视觉呈现与明显像素差异。
  @Test("Email Cleanup Forgotten Emails tab and Empty Onboarding state render cleanly")
  func emailCleanupDraftsTrashAndEmptyOnboarding() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)

    let forgottenSpec = VisualCaptureSpec(
      id: "email_cleanup_forgotten_light_zh",
      category: "integrity",
      filename: "reg_245_email_cleanup_forgotten_light_zh.png",
      size: Self.mailWideSize,
      dark: false,
      language: .chineseSimplified
    )
    let forgottenRes = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: true,
        category: .forgottenEmails,
        language: .chineseSimplified,
        expandFirstSender: true
      ),
      spec: forgottenSpec,
      in: outDir
    )

    let emptySpec = VisualCaptureSpec(
      id: "email_cleanup_onboarding_light_en",
      category: "integrity",
      filename: "reg_246_email_cleanup_onboarding_light_en.png",
      size: Self.mailWideSize,
      dark: false,
      language: .english
    )
    let emptyRes = try captureAndVerify(
      makeEmailCleanupRootView(
        engine: engine,
        populated: false,
        category: .oldPromotions,
        language: .english
      ),
      spec: emptySpec,
      in: outDir
    )

    let diff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: forgottenRes.url,
      rhsURL: emptyRes.url
    )
    #expect(diff > 0.05)
  }

  /// 校验添加邮箱配置弹窗（IMAPS 应用密码浅色中文、Gmail BYO OAuth 深色英文）与可逆移入废纸篓确认弹窗。
  @Test("Email Account Setup sheets and Reversible Cleanup Confirm sheet render cleanly")
  func emailCleanupSetupAndConfirmSheets() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let presets = engine.listMailProviderPresets()

    let setupIMAPSpec = VisualCaptureSpec(
      id: "email_setup_imap_light_zh",
      category: "integrity",
      filename: "reg_247_email_setup_imap_light_zh.png",
      size: Self.mailSheetSize,
      dark: false,
      language: .chineseSimplified
    )
    let setupLight = try captureAndVerify(
      MailAccountSetupSheet(
        initialPreset: .iCloud,
        presets: presets,
        isConnecting: false,
        errorMessage: nil,
        onSubmit: { _, _, _ in },
        onClose: {}
      )
      .padding(20)
      .frame(width: Self.mailSheetSize.width, height: Self.mailSheetSize.height)
      .background(UnifiedAppBackdrop()),
      spec: setupIMAPSpec,
      in: outDir
    )

    let setupBYOSpec = VisualCaptureSpec(
      id: "email_setup_gmail_byo_dark_en",
      category: "integrity",
      filename: "reg_248_email_setup_gmail_byo_dark_en.png",
      size: Self.mailSheetSize,
      dark: true,
      language: .english
    )
    let setupDark = try captureAndVerify(
      MailAccountSetupSheet(
        initialPreset: .gmailOAuthByo,
        presets: presets,
        isConnecting: false,
        errorMessage: nil,
        onSubmit: { _, _, _ in },
        onClose: {}
      )
      .padding(20)
      .frame(width: Self.mailSheetSize.width, height: Self.mailSheetSize.height)
      .background(UnifiedAppBackdrop()),
      spec: setupBYOSpec,
      in: outDir
    )
    #expect(setupLight.metrics.meanLuminance - setupDark.metrics.meanLuminance > 0.25)

    let seeded = MockMailCleanupService.makeSampleAccountsAndReports()
    let sampleItems: [MailScopedMessage] = seeded.profiles.flatMap {
      profile -> [MailScopedMessage] in
      guard let report = seeded.reports[profile.id],
        let firstNonTrash = report.senderGroups
          .flatMap(\.messages)
          .first(where: { !$0.isInTrash })
      else {
        return []
      }
      return [
        MailScopedMessage(
          accountID: profile.id,
          accountEmail: profile.email,
          provider: profile.provider,
          message: firstNonTrash
        )
      ]
    }
    #expect(sampleItems.allSatisfy { !$0.message.isInTrash })
    let confirmSnapshot = MailCleanupConfirmation(action: .moveToTrash, items: sampleItems)

    let confirmSheetSpec = VisualCaptureSpec(
      id: "email_confirm_trash_light_zh",
      category: "integrity",
      filename: "reg_249_email_confirm_trash_light_zh.png",
      size: Self.mailSheetSize,
      dark: false,
      language: .chineseSimplified
    )
    _ = try captureAndVerify(
      MailCleanupActionConfirmSheet(
        confirmation: confirmSnapshot,
        isMutating: false,
        errorMessage: nil,
        onConfirm: {},
        onCancel: {}
      )
      .padding(20)
      .frame(width: Self.mailSheetSize.width, height: Self.mailSheetSize.height)
      .background(UnifiedAppBackdrop()),
      spec: confirmSheetSpec,
      in: outDir
    )
  }

  /// 构建预设好邮箱清理工作区模式与确定性多账号样本的主窗口根视图供视觉回归使用。
  private func makeEmailCleanupRootView(
    engine: MockOhMyMacEngine,
    populated: Bool,
    category: MailCategory,
    language: AppLanguage,
    expandFirstSender: Bool = false
  ) -> RootSplitView {
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: populated)
    let seeded = MockMailCleanupService.makeSampleAccountsAndReports()
    let accounts: [MailAccountSnapshot] =
      populated
      ? seeded.profiles.map { profile in
        let report = seeded.reports[profile.id]
        return MailAccountSnapshot(
          profile: profile,
          hasStoredCredential: true,
          lastScannedEpochSecs: MockMailCleanupService.fixedEpochSecs,
          scannedMessageCount: report?.totalScannedMessages ?? 0,
          reclaimableBytes: report?.totalReclaimableBytes ?? 0,
          unsubscribableSenderCount: report?.unsubscribableSenderCount ?? 0
        )
      }
      : []
    let reports = populated ? seeded.reports : [:]

    let mailStore = LocalizationStore.shared.withTemporaryLanguage(language) {
      let store = MailCleanupStore(
        engine: engine,
        service: service,
        initialAccounts: accounts,
        initialReports: reports,
        initialCategory: category,
        autoLoadOnAppear: false
      )
      if expandFirstSender, let firstRow = store.filteredSenderGroups.first {
        store.toggleSenderExpanded(firstRow.id)
      }
      return store
    }
    let cloudStore = CloudCleanupStore(
      engine: engine,
      mailStore: mailStore,
      initialWorkspaceMode: .emailCleanup,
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
