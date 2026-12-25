// 屏幕清洁模式防反光全屏蒙层与 Liquid Glass 启动弹窗的明暗对比度、双语差异与确定性零漂移视觉回归验证。

import CoreGraphics
import Foundation
import OhMyMacCore
import SwiftUI
import Testing

@testable import OhMyMacShell

/// 供屏幕清洁视觉回归测试使用的无副作用权限状态桩。
private struct VisualScreenCleaningPermissionStub: ScreenCleaningPermissionChecking {
  let status: ScreenCleaningPermissionStatus

  /// 返回预设的权限状态快照。
  func currentStatus() -> ScreenCleaningPermissionStatus { status }

  /// 空实现以防止测试触发真实系统授权弹窗。
  func requestAccessibilityPermission() {}

  /// 返回预设的输入监控授权结果而不触发系统弹窗。
  @discardableResult
  func requestInputMonitoringPermission() -> Bool { status.inputMonitoringGranted }

  /// 空实现以防止测试拉起系统设置应用。
  @MainActor
  func openAccessibilitySettings() {}

  /// 空实现以防止测试拉起系统设置应用。
  @MainActor
  func openInputMonitoringSettings() {}
}

/// 供屏幕清洁视觉回归测试使用的无副作用拦截器桩。
private final class VisualScreenCleaningInterceptorStub: ScreenCleaningInputInterceptor,
  @unchecked Sendable
{
  var isActive: Bool { false }

  /// 空实现以避免视觉测试触碰宿主机事件流。
  func start(
    onEscapeHoldStateChanged: @escaping @Sendable (Bool) -> Void,
    onTapInterrupted: @escaping @Sendable (ScreenCleaningEndReason) -> Void
  ) throws {}

  /// 空实现响应停止调用。
  func stop() {}
}

/// 供屏幕清洁视觉回归测试使用的确定性多显示器列表桩。
@MainActor
private final class VisualScreenCleaningDisplayStub: ScreenCleaningDisplayProviding {
  /// 视觉测试显示器观察者占位令牌。
  private final class Token: NSObject {}

  let displays: [ScreenCleaningDisplayDescriptor]

  /// 使用固定显示器列表初始化视觉测试显示器桩。
  init(displays: [ScreenCleaningDisplayDescriptor]) {
    self.displays = displays
  }

  /// 返回固定多显示器描述符列表。
  func currentDisplays() -> [ScreenCleaningDisplayDescriptor] { displays }

  /// 返回空观察者占位令牌。
  func observeDisplayChanges(_ handler: @escaping @MainActor () -> Void) -> AnyObject { Token() }

  /// 空实现响应观察者注销。
  func stopObserving(_ token: AnyObject) {}
}

extension VisualRegressionTests {
  private static let screenCleaningSheetSize = CGSize(width: 490, height: 540)  // 屏幕清洁启动面板逻辑点尺寸

  /// 校验屏幕清洁全屏防反光蒙层的倒计时态、长按 Esc 65% 进度环与中英双语差异。
  @Test("ScreenCleaningOverlayView countdown, 65% Esc hold ring, and bilingual pixel diff")
  func screenCleaningOverlayVisualRegression() throws {
    let outDir = try prepareOutputDirectory()
    let idleHoldSnapshot = ScreenCleaningSessionSnapshot(
      durationSecs: 120,
      remainingSecs: 118,
      escapeHoldProgress: 0.0,
      displayCount: 2,
      isEventTapActive: true
    )
    let midHoldSnapshot = ScreenCleaningSessionSnapshot(
      durationSecs: 120,
      remainingSecs: 114,
      escapeHoldProgress: 0.65,
      displayCount: 2,
      isEventTapActive: true
    )

    let activeSpec = VisualCaptureSpec(
      id: "screen_cleaning_overlay_active_zh",
      category: "integrity",
      filename: "reg_120_screen_cleaning_overlay_active_zh.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let holdZhSpec = VisualCaptureSpec(
      id: "screen_cleaning_overlay_esc65_zh",
      category: "integrity",
      filename: "reg_121_screen_cleaning_overlay_esc65_zh.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let holdEnSpec = VisualCaptureSpec(
      id: "screen_cleaning_overlay_esc65_en",
      category: "localization",
      filename: "reg_122_screen_cleaning_overlay_esc65_en.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .english
    )

    let activeRes = try captureAndVerify(
      ScreenCleaningOverlayView(snapshot: idleHoldSnapshot),
      spec: activeSpec,
      in: outDir
    )
    let holdZhRes = try captureAndVerify(
      ScreenCleaningOverlayView(snapshot: midHoldSnapshot),
      spec: holdZhSpec,
      in: outDir
    )
    let holdEnRes = try captureAndVerify(
      ScreenCleaningOverlayView(snapshot: midHoldSnapshot),
      spec: holdEnSpec,
      in: outDir
    )

    #expect(activeRes.metrics.meanLuminance < 0.20)
    #expect(holdZhRes.metrics.meanLuminance < 0.20)
    let holdProgressDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: activeRes.url,
      rhsURL: holdZhRes.url
    )
    #expect(holdProgressDiff > 0.0)

    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: holdZhRes.url,
      rhsURL: holdEnRes.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_screen_cleaning_overlay_zh_vs_en",
      kind: "localizationDiff",
      lhsFilename: holdZhSpec.filename,
      rhsFilename: holdEnSpec.filename,
      hammingDistance: VisualRegressionAnalyzer.hammingDistance(
        holdZhRes.metrics.dHash,
        holdEnRes.metrics.dHash
      ),
      pixelDiffRatio: l10nDiff,
      luminanceDelta: abs(holdZhRes.metrics.meanLuminance - holdEnRes.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: l10nRecord, in: outDir)
  }

  /// 校验屏幕清洁全屏防反光蒙层连续两次渲染的确定性零指纹漂移。
  @Test("ScreenCleaningOverlayView renders deterministically with zero dHash drift")
  func screenCleaningOverlayDeterministicZeroDrift() throws {
    let outDir = try prepareOutputDirectory()
    let midHoldSnapshot = ScreenCleaningSessionSnapshot(
      durationSecs: 120,
      remainingSecs: 114,
      escapeHoldProgress: 0.65,
      displayCount: 2,
      isEventTapActive: true
    )
    let pass1Spec = VisualCaptureSpec(
      id: "det_screen_cleaning_overlay_pass1",
      category: "determinism",
      filename: "reg_123a_screen_cleaning_overlay_det_pass1.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_screen_cleaning_overlay_pass2",
      category: "determinism",
      filename: "reg_123b_screen_cleaning_overlay_det_pass2.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )

    let pass1 = try captureAndVerify(
      ScreenCleaningOverlayView(snapshot: midHoldSnapshot),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      ScreenCleaningOverlayView(snapshot: midHoldSnapshot),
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
      id: "determinism_screen_cleaning_overlay",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: detDistance,
      pixelDiffRatio: detDiff,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 校验屏幕清洁启动面板在权限就绪与需授权两种状态下的浅深色对比度及双语差异。
  @Test("ScreenCleaningSheetView light/dark contrast across ready and permission-required states")
  func screenCleaningSheetThemeContrastAndLocalization() throws {
    let outDir = try prepareOutputDirectory()

    try verifyLightDarkPair(
      pairID: "contrast_screen_cleaning_sheet_ready",
      lightSpec: VisualCaptureSpec(
        id: "screen_cleaning_sheet_ready_light",
        category: "integrity",
        filename: "reg_124_screen_cleaning_sheet_ready_light.png",
        size: Self.screenCleaningSheetSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "screen_cleaning_sheet_ready_dark",
        category: "integrity",
        filename: "reg_125_screen_cleaning_sheet_ready_dark.png",
        size: Self.screenCleaningSheetSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeScreenCleaningSheetView(
        accessibilityGranted: true,
        inputMonitoringGranted: true
      )
    }

    try verifyLightDarkPair(
      pairID: "contrast_screen_cleaning_sheet_permission_required",
      lightSpec: VisualCaptureSpec(
        id: "screen_cleaning_sheet_denied_light",
        category: "integrity",
        filename: "reg_126_screen_cleaning_sheet_denied_light.png",
        size: Self.screenCleaningSheetSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "screen_cleaning_sheet_denied_dark",
        category: "integrity",
        filename: "reg_127_screen_cleaning_sheet_denied_dark.png",
        size: Self.screenCleaningSheetSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeScreenCleaningSheetView(
        accessibilityGranted: false,
        inputMonitoringGranted: false
      )
    }

    let zhSpec = VisualCaptureSpec(
      id: "l10n_screen_cleaning_sheet_zh",
      category: "localization",
      filename: "reg_128_screen_cleaning_sheet_zh_light.png",
      size: Self.screenCleaningSheetSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_screen_cleaning_sheet_en",
      category: "localization",
      filename: "reg_129_screen_cleaning_sheet_en_light.png",
      size: Self.screenCleaningSheetSize,
      dark: false,
      language: .english
    )
    let zhRes = try captureAndVerify(
      makeScreenCleaningSheetView(
        accessibilityGranted: false,
        inputMonitoringGranted: true
      ),
      spec: zhSpec,
      in: outDir
    )
    let enRes = try captureAndVerify(
      makeScreenCleaningSheetView(
        accessibilityGranted: false,
        inputMonitoringGranted: true
      ),
      spec: enSpec,
      in: outDir
    )
    let diff = try VisualRegressionAnalyzer.pixelDiffRatio(lhsURL: zhRes.url, rhsURL: enRes.url)
    #expect(diff > 0.0)
  }

  /// 验证蒙层生命周期状态容器的光标隐藏与恢复计数严格平衡且 drainAll 具备幂等性。
  @Test("OverlayTeardownState balances cursor hide/unhide and drains idempotently")
  func overlayTeardownStateCursorBalanceAndIdempotentDrain() {
    let state = OverlayTeardownState()
    #expect(state.markCursorHiddenIfNeeded())
    #expect(!state.markCursorHiddenIfNeeded())

    let firstDrain = state.drainAll()
    #expect(firstDrain.windows.isEmpty)
    #expect(firstDrain.cursorUnhideCount == 1)

    let secondDrain = state.drainAll()
    #expect(secondDrain.windows.isEmpty)
    #expect(secondDrain.cursorUnhideCount == 0)

    #expect(state.markCursorHiddenIfNeeded())
    #expect(state.drainAll().cursorUnhideCount == 1)
  }

  /// 构造确定性屏幕清洁模式启动面板视图供视觉回归渲染测试使用。
  private func makeScreenCleaningSheetView(
    accessibilityGranted: Bool,
    inputMonitoringGranted: Bool
  ) -> ScreenCleaningSheetView {
    let permissions = VisualScreenCleaningPermissionStub(
      status: ScreenCleaningPermissionStatus(
        accessibilityGranted: accessibilityGranted,
        inputMonitoringGranted: inputMonitoringGranted
      )
    )
    let displays = VisualScreenCleaningDisplayStub(displays: [
      ScreenCleaningDisplayDescriptor(
        id: 1,
        name: "Built-in Retina Display",
        frame: CGRect(x: 0, y: 0, width: 1512, height: 982)
      ),
      ScreenCleaningDisplayDescriptor(
        id: 2,
        name: "Studio Display",
        frame: CGRect(x: 1512, y: 0, width: 2560, height: 1440)
      ),
    ])
    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: VisualScreenCleaningInterceptorStub(),
      displayProvider: displays
    )
    return ScreenCleaningSheetView(coordinator: coordinator, onClose: {})
  }
}
