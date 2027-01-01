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
    try captureRichMarkdownUpdateSheet(
      filename: "73_app_update_markdown_zh_light.png",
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
    try captureRichMarkdownUpdateSheet(
      filename: "74_app_update_markdown_en_dark.png",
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

  /// 渲染包含完整 GitHub Release Markdown 结构的更新弹窗截图。
  private func captureRichMarkdownUpdateSheet(
    filename: String,
    dark: Bool,
    in outDir: URL
  ) throws {
    let richMarkdownRelease = makeRichMarkdownRelease()
    try capture(
      AppUpdateSheetView(
        updateManager: AppUpdateManager.makePreview(
          status: .updateAvailable(richMarkdownRelease),
          availableRelease: richMarkdownRelease,
          showBanner: true
        ),
        onClose: {}
      ),
      filename: filename,
      size: CGSize(width: 620, height: 820),
      dark: dark,
      in: outDir
    )
  }

  /// 构造包含标题、行内代码、有序列表、提示框、代码块与 GitHub 链接的富文本更新日志样例。
  private func makeRichMarkdownRelease() -> UpdateReleaseInfo {
    let base = AppUpdateManager.sampleAvailableRelease
    let richNotes = """
      ### 安装包信息 (Apple Silicon `arm64`)

      - **文件**：`OhMyMac-1.1.5-arm64.dmg`
      - **SHA-256**：`e8eee8ef6e90df09fe156e82827b51332e2ed6a5152dacbc96fab402291ad70d`
      - **签名模式**：`apple-development`

      ### 安装与更新说明
      1. 在 **OhMyMac** 内可直接检测并下载本版本 `.dmg`（应用会自动校验 SHA-256）。
      2. 打开 `.dmg` 后，将 `OhMyMac.app` 拖入 `Applications` 覆盖即可完成升级。

      > [!TIP]
      > 首次安装若触发 Gatekeeper 提示，可在终端执行下方命令：

      ```zsh
      xattr -dr com.apple.quarantine /Applications/OhMyMac.app
      ```

      ## What's Changed
      * fix(core,rust,apple): close cross-module stale-data gaps by @ryanhe919 in https://github.com/ryanhe919/OhMyMac/pull/88

      | 模块 | 变更摘要 | 架构 |
      | :--- | :--- | :---: |
      | `OhMyMacUI` | 新增原生 Markdown 更新日志渲染器 | `arm64` |

      **Full Changelog**: https://github.com/ryanhe919/OhMyMac/compare/v1.1.4...v1.1.5
      """
    return UpdateReleaseInfo(
      tagName: "v1.1.5",
      version: SemanticVersion(major: 1, minor: 1, patch: 5),
      title: "OhMyMac v1.1.5",
      releaseNotes: richNotes,
      publishedAt: base.publishedAt,
      htmlURL: base.htmlURL,
      isPrerelease: false,
      dmgAsset: base.dmgAsset,
      sha256Asset: base.sha256Asset
    )
  }
}
