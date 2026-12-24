// 完全磁盘访问权限悬浮引导的步骤模型、共享状态与高亮蒙层视图。

import Observation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 完全磁盘访问权限悬浮向导的渐进式步骤定义。
public enum FDACoachStep: Int, CaseIterable, Identifiable, Sendable {
  case openFullDiskAccessPane = 0
  case addApp = 1
  case enableToggle = 2
  case relaunch = 3
  case granted = 4

  public var id: Int { rawValue }

  public var shortLabel: String {
    switch self {
    case .openFullDiskAccessPane: L10n.tr("fda.coach.step.openPane")
    case .addApp: L10n.tr("fda.coach.step.addApp")
    case .enableToggle: L10n.tr("fda.coach.step.enable")
    case .relaunch: L10n.tr("fda.coach.step.relaunch")
    case .granted: L10n.tr("fda.coach.step.granted")
    }
  }

  /// 返回当前系统权限入口模式对应的引导步骤序列。
  public static func guideSteps(requiresManualDrillDown: Bool) -> [FDACoachStep] {
    if requiresManualDrillDown {
      return [.openFullDiskAccessPane, .addApp, .enableToggle, .relaunch]
    }
    return [.addApp, .enableToggle, .relaunch]
  }
}

/// 同步悬浮引导面板与高亮蒙层的可观察会话状态。
@MainActor
@Observable
public final class FDACoachSession {
  public var currentStep: FDACoachStep
  public var fdaStatus: FullDiskAccessStatus
  public let requiresManualDrillDown: Bool
  public var showSpotlightOverlay: Bool
  public var dockEdge: MacOSHostServices.DockEdge
  public var isSystemSettingsVisible: Bool
  public var isCheckingStatus = false
  public var hasDraggedApp = false

  /// 初始化权限引导会话状态。
  public init(
    fdaStatus: FullDiskAccessStatus = MacOSHostServices.fullDiskAccessStatus(),
    requiresManualDrillDown: Bool = MacOSHostServices.requiresManualFullDiskAccessDrillDown,
    initialStep: FDACoachStep? = nil,
    showSpotlightOverlay: Bool = true,
    dockEdge: MacOSHostServices.DockEdge = .trailingOfTarget,
    isSystemSettingsVisible: Bool = true
  ) {
    self.fdaStatus = fdaStatus
    self.requiresManualDrillDown = requiresManualDrillDown
    if let initialStep {
      self.currentStep = initialStep
    } else if fdaStatus.isGranted {
      self.currentStep = .granted
    } else {
      self.currentStep = requiresManualDrillDown ? .openFullDiskAccessPane : .addApp
    }
    self.showSpotlightOverlay = showSpotlightOverlay
    self.dockEdge = dockEdge
    self.isSystemSettingsVisible = isSystemSettingsVisible
  }

  public var guideSteps: [FDACoachStep] {
    FDACoachStep.guideSteps(requiresManualDrillDown: requiresManualDrillDown)
  }

  /// 返回指定步骤在当前引导序列中的展示序号。
  public func stepNumber(for step: FDACoachStep) -> Int {
    guard let idx = guideSteps.firstIndex(of: step) else { return guideSteps.count }
    return idx + 1
  }

  /// 将当前引导进度推进至下一个步骤。
  public func advanceStep() {
    guard let idx = guideSteps.firstIndex(of: currentStep), idx + 1 < guideSteps.count else {
      return
    }
    currentStep = guideSteps[idx + 1]
  }

  /// 将当前引导进度回退至上一个步骤。
  public func previousStep() {
    if currentStep == .granted {
      currentStep = guideSteps.first ?? .addApp
      return
    }
    guard let idx = guideSteps.firstIndex(of: currentStep), idx > 0 else {
      return
    }
    currentStep = guideSteps[idx - 1]
  }
}

/// 覆盖在系统设置窗口之上的点击穿透式高亮框视图。
public struct SystemSettingsSpotlightOverlayView: View {
  @Bindable var session: FDACoachSession
  let glowPadding: CGFloat
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  /// 初始化系统设置窗口高亮蒙层视图。
  public init(session: FDACoachSession, glowPadding: CGFloat = 16) {
    self.session = session
    self.glowPadding = glowPadding
  }

  public var body: some View {
    GeometryReader { proxy in
      let width = max(proxy.size.width - glowPadding * 2, 320)
      let height = max(proxy.size.height - glowPadding * 2, 260)
      let sidebar = min(max(width * 0.30, 195), 235)
      let detailX = glowPadding + sidebar + 14
      let detailWidth = max(width - sidebar - 30, 180)
      let list = CGRect(
        x: detailX, y: glowPadding + 88,
        width: detailWidth, height: max(height - 154, 110))

      ZStack(alignment: .topLeading) {
        switch session.currentStep {
        case .openFullDiskAccessPane:
          outline(CGRect(x: detailX, y: glowPadding + 52, width: detailWidth, height: 82))
        case .addApp:
          outline(list)
          outline(
            CGRect(x: detailX, y: glowPadding + height - 50, width: 64, height: 32), dashed: true)
        case .enableToggle:
          outline(CGRect(x: list.maxX - 72, y: list.minY, width: 68, height: list.height))
        case .relaunch:
          let dialogWidth = min(detailWidth * 0.82, 320)
          outline(
            CGRect(
              x: glowPadding + (width - dialogWidth) / 2, y: glowPadding + 84,
              width: dialogWidth, height: 176))
        case .granted:
          outline(
            CGRect(x: glowPadding, y: glowPadding, width: width, height: height),
            tint: OhMyMacTheme.safeEmerald)
        }
      }
      .animation(reduceMotion ? nil : .easeOut(duration: 0.17), value: session.currentStep)
    }
    .allowsHitTesting(false)
    .accessibilityHidden(true)
  }

  /// 绘制指定区域的高亮边框轮廓。
  private func outline(_ rect: CGRect, tint: Color = OhMyMacTheme.accentBlue, dashed: Bool = false)
    -> some View
  {
    RoundedRectangle(cornerRadius: dashed ? 9 : 14, style: .continuous)
      .strokeBorder(tint, style: StrokeStyle(lineWidth: 2, dash: dashed ? [6, 4] : []))
      .shadow(color: tint.opacity(0.15), radius: 4)
      .frame(width: rect.width, height: rect.height)
      .position(x: rect.midX, y: rect.midY)
  }
}
