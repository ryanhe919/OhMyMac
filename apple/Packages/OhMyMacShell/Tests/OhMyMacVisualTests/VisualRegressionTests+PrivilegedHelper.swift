// 偏好设置页特权 XPC 助手分区的浅深色对比度、自动 askpass 回退、已签名激活、待批准态与双语视觉回归验证（reg_202..reg_207）。

import CoreGraphics
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// 为视觉回归测试提供确定性代码签名快照的静态探测桩。
private struct VisualSigningProbeStub: AppCodeSigningProbing {
  let snapshot: AppCodeSigningSnapshot

  /// 返回预设的确定性代码签名与内置清单状态快照。
  func probeCurrentApp() -> AppCodeSigningSnapshot {
    snapshot
  }
}

/// 为视觉回归测试提供确定性 SMAppService 守护进程状态的静态控制桩。
private struct VisualDaemonControllerStub: PrivilegedDaemonServiceControlling {
  let status: PrivilegedDaemonServiceStatus

  /// 返回预设的确定性守护进程注册状态。
  func currentStatus() -> PrivilegedDaemonServiceStatus {
    status
  }

  /// 空操作注册桩。
  func register() throws {}

  /// 空操作卸载桩。
  func unregister() throws {}

  /// 空操作打开登录项设置桩。
  @MainActor
  func openLoginItemsSettings() {}
}

extension VisualRegressionTests {
  private static let helperCardCanvasSize = CGSize(width: 500, height: 390)  // 特权助手独立分区视觉回归尺寸
  private static let settingsMountedCanvasSize =  // 设置页挂载特权助手完整回归尺寸
    CGSize(width: 500, height: 1_180)

  /// 校验未签名自动 askpass 回退态在浅深色模式下的对比度与中英双语像素差异（reg_202、reg_203、reg_206）。
  @Test("SettingsPrivilegedHelperSection fallback light/dark contrast and bilingual diff")
  func privilegedHelperFallbackContrastAndBilingual() throws {
    let outDir = try prepareOutputDirectory()
    let fallbackManager = makeVisualHelperManager(signed: false, daemonStatus: .notRegistered)

    try verifyLightDarkPair(
      pairID: "contrast_privileged_helper_fallback",
      lightSpec: VisualCaptureSpec(
        id: "privileged_helper_fallback_light",
        category: "integrity",
        filename: "reg_202_privileged_helper_fallback_light.png",
        size: Self.helperCardCanvasSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "privileged_helper_fallback_dark",
        category: "integrity",
        filename: "reg_203_privileged_helper_fallback_dark.png",
        size: Self.helperCardCanvasSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeFramedHelperSection(manager: fallbackManager)
    }

    let zhURL = outDir.appendingPathComponent("reg_202_privileged_helper_fallback_light.png")
    let enSpec = VisualCaptureSpec(
      id: "l10n_privileged_helper_en",
      category: "localization",
      filename: "reg_206_privileged_helper_en_light.png",
      size: Self.helperCardCanvasSize,
      dark: false,
      language: .english
    )
    let enResult = try captureAndVerify(
      makeFramedHelperSection(manager: fallbackManager),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(lhsURL: zhURL, rhsURL: enResult.url)
    #expect(l10nDiff > 0.0)
    let zhMetrics = try VisualRegressionAnalyzer.analyze(pngURL: zhURL)
    _ = try VisualRegressionReportAccumulator.shared.record(
      comparison: VisualRegressionComparisonRecord(
        id: "localization_privileged_helper_zh_vs_en",
        kind: "localizationDiff",
        lhsFilename: "reg_202_privileged_helper_fallback_light.png",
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
  }

  /// 校验已签名激活态、系统设置待批准态及 MacSettingsView 完整挂载视图的视觉回归（reg_204、reg_205、reg_207）。
  @Test(
    "SettingsPrivilegedHelperSection active, approval-required, and mounted MacSettingsView states")
  func privilegedHelperActiveApprovalAndSettingsMount() throws {
    let outDir = try prepareOutputDirectory()
    let activeManager = makeVisualHelperManager(signed: true, daemonStatus: .enabled)
    let approvalManager = makeVisualHelperManager(signed: true, daemonStatus: .requiresApproval)

    let activeResult = try captureAndVerify(
      makeFramedHelperSection(manager: activeManager),
      spec: VisualCaptureSpec(
        id: "privileged_helper_active_light",
        category: "integrity",
        filename: "reg_204_privileged_helper_active_light.png",
        size: Self.helperCardCanvasSize,
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let fallbackURL = outDir.appendingPathComponent("reg_202_privileged_helper_fallback_light.png")
    if FileManager.default.fileExists(atPath: fallbackURL.path) {
      let stateDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
        lhsURL: fallbackURL,
        rhsURL: activeResult.url
      )
      #expect(stateDiff > 0.01)
    }

    _ = try captureAndVerify(
      makeFramedHelperSection(manager: approvalManager),
      spec: VisualCaptureSpec(
        id: "privileged_helper_approval_dark",
        category: "integrity",
        filename: "reg_205_privileged_helper_approval_dark.png",
        size: Self.helperCardCanvasSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let fdaStatus = FullDiskAccessStatus(
      isGranted: true,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )
    _ = try captureAndVerify(
      MacSettingsView(
        engine: engine,
        health: engine.health(),
        initialFDAStatus: fdaStatus,
        privilegedHelperManager: activeManager
      ),
      spec: VisualCaptureSpec(
        id: "settings_privileged_helper_mounted_dark",
        category: "integrity",
        filename: "reg_207_settings_privileged_helper_mounted_dark.png",
        size: Self.settingsMountedCanvasSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )
  }

  /// 构造包含统一偏好设置面板底色与内边距的独立特权助手分区画布视图。
  private func makeFramedHelperSection(manager: PrivilegedHelperManager) -> some View {
    VStack(alignment: .leading, spacing: 0) {
      SettingsPrivilegedHelperSection(manager: manager)
      Spacer(minLength: 0)
    }
    .padding(.horizontal, 22)
    .padding(.vertical, 18)
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    .foregroundStyle(OhMyMacTheme.ink)
    .font(.system(size: 13))
    .background(OhMyMacTheme.panel)
  }

  /// 构造确定性签名与守护进程状态的特权助手管理器以消除宿主机环境差异。
  private func makeVisualHelperManager(
    signed: Bool,
    daemonStatus: PrivilegedDaemonServiceStatus
  ) -> PrivilegedHelperManager {
    let snapshot = AppCodeSigningSnapshot(
      isSignedWithDeveloperID: signed,
      isAdHocSigned: !signed,
      teamID: signed ? "A1B2C3D4E5" : nil,
      bundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      hasEmbeddedDaemonPlist: true,
      hasEmbeddedHelperBinary: true
    )
    return PrivilegedHelperManager(
      codeSigningProbe: VisualSigningProbeStub(snapshot: snapshot),
      daemonController: VisualDaemonControllerStub(status: daemonStatus)
    )
  }
}
