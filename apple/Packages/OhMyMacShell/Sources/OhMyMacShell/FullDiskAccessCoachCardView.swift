// 完全磁盘访问权限悬浮引导卡片视图，展示分步授权指引与快捷操作。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 停靠在系统设置旁的悬浮权限引导卡片视图。
public struct FullDiskAccessCoachCardView: View {
  @Bindable var session: FDACoachSession
  let onOpenSettings: () -> Void
  let onCheckNow: () -> Void
  let onRelaunch: () -> Void
  let onClose: () -> Void

  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

  /// 初始化悬浮权限引导卡片视图。
  public init(
    session: FDACoachSession,
    onOpenSettings: @escaping () -> Void = { MacOSHostServices.openFullDiskAccessSettings() },
    onCheckNow: @escaping () -> Void = {},
    onRelaunch: @escaping () -> Void = { MacOSHostServices.relaunchCurrentApp() },
    onClose: @escaping () -> Void = {}
  ) {
    self.session = session
    self.onOpenSettings = onOpenSettings
    self.onCheckNow = onCheckNow
    self.onRelaunch = onRelaunch
    self.onClose = onClose
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      header
      if session.currentStep == .granted {
        MacArtwork.crystal.view(72).frame(maxWidth: .infinity).padding(.vertical, 26)
      } else {
        progress.padding(.vertical, 8)
      }

      VStack(alignment: .leading, spacing: 6) {
        Text(title).font(.system(size: 19, weight: .semibold))
          .accessibilityAddTraits(.isHeader)
        Text(instruction)
          .foregroundStyle(OhMyMacTheme.detail)
          .lineSpacing(3)
          .fixedSize(horizontal: false, vertical: true)
        stepContent.padding(.top, 9)
      }
      .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: session.currentStep)
      Spacer(minLength: 10)

      MacControlGroup {
        HStack {
          if session.currentStep != session.guideSteps.first && session.currentStep != .granted {
            Button(L10n.tr("fda.coach.previous")) { session.previousStep() }.buttonStyle(
              MacButtonStyle())
          }
          Spacer()
          if session.currentStep == .granted {
            Button(L10n.tr("common.done"), action: onClose).buttonStyle(MacButtonStyle(.primary))
          } else if session.currentStep == .relaunch {
            Button(L10n.tr("fda.coach.relaunchApp"), action: onRelaunch)
              .buttonStyle(MacButtonStyle(.primary))
              .disabled(session.fdaStatus.appBundleURL.pathExtension != "app")
          } else {
            Button(L10n.tr("fda.coach.next")) { session.advanceStep() }.buttonStyle(
              MacButtonStyle(.primary))
          }
        }
      }
      .padding(.bottom, 14)

      if session.currentStep != .granted {
        MacRule()
        HStack(spacing: 8) {
          Text(
            session.isSystemSettingsVisible
              ? L10n.tr("fda.coach.waiting") : L10n.tr("fda.coach.settingsClosed")
          )
          .font(.system(size: 12))
          .foregroundStyle(OhMyMacTheme.detail)
          Spacer()
          MacControlGroup {
            HStack(spacing: 6) {
              Button(L10n.tr("fda.coach.reopenSettings"), action: onOpenSettings)
              Button(
                session.isCheckingStatus
                  ? L10n.tr("fda.guide.checking") : L10n.tr("fda.guide.recheck"),
                action: onCheckNow
              )
              .disabled(session.isCheckingStatus)
            }
            .buttonStyle(MacButtonStyle(.link))
          }
        }
        .padding(.top, 9)
      }
    }
    .padding(.top, 14).padding(.horizontal, 16).padding(.bottom, 12)
    .frame(width: 356, height: 392)
    .font(.system(size: 13))
    .foregroundStyle(OhMyMacTheme.ink)
    .macGlassPanel(cornerRadius: 26)
  }

  private var header: some View {
    HStack(spacing: 9) {
      MacArtwork.mark.view(26)
      Text(L10n.tr("fda.coach.title")).fontWeight(.semibold)
      if session.currentStep != .granted {
        Text("\(session.stepNumber(for: session.currentStep)) / \(session.guideSteps.count)")
          .font(.system(size: 12).monospacedDigit()).foregroundStyle(OhMyMacTheme.detail)
      }
      Spacer()
      MacControlGroup(spacing: 6) {
        HStack(spacing: 8) {
          MacIconButton(
            session.showSpotlightOverlay
              ? L10n.tr("fda.coach.hideHighlight") : L10n.tr("fda.coach.showHighlight"),
            symbol: session.showSpotlightOverlay ? "viewfinder.circle.fill" : "viewfinder.circle",
            style: .accessory
          ) { session.showSpotlightOverlay.toggle() }
          MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close, action: onClose)
            .keyboardShortcut(.cancelAction)
        }
      }
    }
  }

  private var progress: some View {
    HStack(spacing: 4) {
      ForEach(session.guideSteps) { step in
        Button {
          session.currentStep = step
        } label: {
          Capsule()
            .fill(
              step.rawValue <= session.currentStep.rawValue
                ? OhMyMacTheme.primaryButton : OhMyMacTheme.edge
            )
            .frame(height: 4)
            .frame(height: 24)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(step.shortLabel)
        .accessibilityLabel(
          L10n.tr("fda.coach.stepAccessibility", session.stepNumber(for: step), step.shortLabel)
        )
        .accessibilityAddTraits(step == session.currentStep ? .isSelected : [])
      }
    }
  }

  private var title: String {
    switch session.currentStep {
    case .openFullDiskAccessPane: L10n.tr("fda.coach.title.openPane")
    case .addApp: L10n.tr("fda.coach.title.addApp")
    case .enableToggle: L10n.tr("fda.coach.title.enable")
    case .relaunch: L10n.tr("fda.coach.title.relaunch")
    case .granted: L10n.tr("fda.coach.title.granted")
    }
  }

  private var instruction: String {
    switch session.currentStep {
    case .openFullDiskAccessPane: L10n.tr("fda.coach.desc.openPane")
    case .addApp: L10n.tr("fda.coach.desc.addApp")
    case .enableToggle: L10n.tr("fda.coach.desc.enable")
    case .relaunch: L10n.tr("fda.coach.desc.relaunch")
    case .granted: L10n.tr("fda.coach.desc.granted")
    }
  }

  @ViewBuilder
  private var stepContent: some View {
    switch session.currentStep {
    case .openFullDiskAccessPane:
      exampleRow {
        Image(systemName: "checkmark.shield").foregroundStyle(OhMyMacTheme.accentBlue)
        Text("Full Disk Access")
        Spacer()
        Image(systemName: "chevron.right")
      }
    case .addApp:
      exampleRow {
        MacArtwork.mark.view(34)
        Text("\(session.fdaStatus.appDisplayName).app").lineLimit(1)
        Spacer()
        Image(systemName: session.hasDraggedApp ? "arrow.up.doc" : "circle.grid.2x2.fill")
          .foregroundStyle(OhMyMacTheme.detail)
      }
      .contentShape(Rectangle())
      .onDrag {
        session.hasDraggedApp = true
        return NSItemProvider(object: session.fdaStatus.appBundleURL as NSURL)
      }
      .help(L10n.tr("fda.coach.dragHelp", session.fdaStatus.appPath))
      AccessPathActions(status: session.fdaStatus)
    case .enableToggle:
      exampleRow {
        MacArtwork.mark.view(32)
        Text("OhMyMac")
        Spacer()
        AccessSwitchIllustration()
      }
      .accessibilityElement(children: .ignore)
      .accessibilityLabel(L10n.tr("fda.switchLabel"))
    case .relaunch:
      exampleRow {
        Image(systemName: "arrow.clockwise")
        Text(L10n.tr("fda.coach.relaunchRow"))
      }
    case .granted:
      EmptyView()
    }
  }

  /// 渲染步骤内的示意内容卡片行。
  private func exampleRow<Content: View>(@ViewBuilder content: () -> Content) -> some View {
    let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
    return HStack(spacing: 10) { content() }
      .padding(.horizontal, 13)
      .frame(maxWidth: .infinity, minHeight: 56, alignment: .leading)
      .background {
        if reduceTransparency {
          shape.fill(OhMyMacTheme.paper)
        } else {
          shape.fill(.thinMaterial)
        }
      }
      .overlay(shape.strokeBorder(OhMyMacTheme.edge, lineWidth: 0.8))
  }
}
