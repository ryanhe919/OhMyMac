// 中英文本地化资源键一致性校验与双语界面渲染测试。

import AppKit
import FeatureCleanup
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension OhMyMacVisualTests {
  /// 校验中英文本地化键一致性并渲染双语界面截图。
  @Test("OhMyMacUI strings parity and live English / Chinese UI visual verification")
  func multilingualUIAndParityVerification() throws {
    _ = NSApplication.shared
    try verifyUILocalizationParity()

    let outDir = Self.outputDirectory
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    let engine = MockOhMyMacEngine(scenario: .populated)
    let fdaDenied = FullDiskAccessStatus(
      isGranted: false,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )

    try LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
      try captureChineseLocalizationScreens(engine: engine, fdaDenied: fdaDenied, in: outDir)
    }

    try LocalizationStore.shared.withTemporaryLanguage(.english) {
      try captureEnglishLocalizationScreens(engine: engine, fdaDenied: fdaDenied, in: outDir)
    }
  }

  /// 校验中英文界面资源表键集合完整一致且无空文案。
  private func verifyUILocalizationParity() throws {
    let zhUI = try #require(UILocalizer.stringsTable(forLanguageCode: "zh-Hans"))
    let enUI = try #require(UILocalizer.stringsTable(forLanguageCode: "en"))
    #expect(!zhUI.isEmpty)
    #expect(Set(zhUI.keys) == Set(enUI.keys))
    for (key, value) in zhUI {
      #expect(!value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty zh UI: \(key)")
      #expect(
        !(enUI[key]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true),
        "Empty en UI: \(key)")
    }
  }

  /// 渲染简体中文语言环境下的核心页面截图。
  private func captureChineseLocalizationScreens(
    engine: MockOhMyMacEngine,
    fdaDenied: FullDiskAccessStatus,
    in outDir: URL
  ) throws {
    try capture(
      MacSettingsView(health: engine.health(), initialFDAStatus: fdaDenied),
      filename: "61_settings_zh_light.png",
      size: CGSize(width: 500, height: 640),
      dark: false,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: engine,
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: engine,
          autoRefreshOnAppear: false,
          initialSelection: MockOhMyMacEngine.sampleItems.first?.id
        )
      ),
      filename: "68_software_zh_light.png",
      size: CGSize(width: 1140, height: 720),
      dark: false,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: engine,
        initialSection: .deepCleanup,
        cleanupStore: CleanupStore(
          engine: engine,
          initialReport: MockOhMyMacEngine.sampleCleanupReport,
          initialSelection: MockOhMyMacEngine.sampleCleanupItems[2].id
        )
      ),
      filename: "69_deep_cleanup_zh_dark.png",
      size: CGSize(width: 1140, height: 720),
      dark: true,
      in: outDir
    )
    try capture(
      FullDiskAccessGuideView(initialStatus: fdaDenied, onRefreshStatus: { fdaDenied }),
      filename: "70_fda_guide_zh_light.png",
      size: CGSize(width: 660, height: 558),
      dark: false,
      in: outDir
    )
    let sampleRelease = AppUpdateManager.sampleAvailableRelease
    try capture(
      AppUpdateSheetView(
        updateManager: AppUpdateManager.makePreview(
          status: .readyToInstall(
            release: sampleRelease,
            prepared: AppUpdateManager.samplePreparedUpdate
          ),
          availableRelease: sampleRelease,
          showBanner: true
        ),
        onClose: {}
      ),
      filename: "71_app_update_ready_zh_light.png",
      size: CGSize(width: 560, height: 470),
      dark: false,
      in: outDir
    )
  }

  /// 渲染英文语言环境下的核心页面与更新弹窗截图。
  private func captureEnglishLocalizationScreens(
    engine: MockOhMyMacEngine,
    fdaDenied: FullDiskAccessStatus,
    in outDir: URL
  ) throws {
    try capture(
      MacSettingsView(health: engine.health(), initialFDAStatus: fdaDenied),
      filename: "62_settings_en_light.png",
      size: CGSize(width: 500, height: 640),
      dark: false,
      in: outDir
    )
    try capture(
      MacSettingsView(health: engine.health(), initialFDAStatus: fdaDenied),
      filename: "63_settings_en_dark.png",
      size: CGSize(width: 500, height: 640),
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: engine,
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: engine,
          autoRefreshOnAppear: false,
          initialSelection: MockOhMyMacEngine.sampleItems.first?.id
        )
      ),
      filename: "64_software_en_dark.png",
      size: CGSize(width: 1140, height: 720),
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: engine,
        initialSection: .deepCleanup,
        cleanupStore: CleanupStore(
          engine: engine,
          initialReport: MockOhMyMacEngine.sampleCleanupReport,
          initialSelection: MockOhMyMacEngine.sampleCleanupItems[2].id
        )
      ),
      filename: "65_deep_cleanup_en_dark.png",
      size: CGSize(width: 1140, height: 720),
      dark: true,
      in: outDir
    )
    let sampleRelease = AppUpdateManager.sampleAvailableRelease
    try capture(
      AppUpdateSheetView(
        updateManager: AppUpdateManager.makePreview(
          status: .updateAvailable(sampleRelease),
          availableRelease: sampleRelease,
          showBanner: true
        ),
        onClose: {}
      ),
      filename: "66_app_update_sheet_en_dark.png",
      size: CGSize(width: 540, height: 520),
      dark: true,
      in: outDir
    )
    try capture(
      AppUpdateSheetView(
        updateManager: AppUpdateManager.makePreview(
          status: .readyToInstall(
            release: sampleRelease,
            prepared: AppUpdateManager.samplePreparedUpdate
          ),
          availableRelease: sampleRelease,
          showBanner: true
        ),
        onClose: {}
      ),
      filename: "72_app_update_ready_en_dark.png",
      size: CGSize(width: 560, height: 470),
      dark: true,
      in: outDir
    )
    try capture(
      FullDiskAccessGuideView(initialStatus: fdaDenied, onRefreshStatus: { fdaDenied }),
      filename: "67_fda_guide_en_light.png",
      size: CGSize(width: 660, height: 558),
      dark: false,
      in: outDir
    )
  }
}
