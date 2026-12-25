// 偏好设置页常驻菜单栏伴侣配置分区，集中管理菜单栏图标显隐、关闭主窗口后台保活与开机自启设置。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 偏好设置中的菜单栏伴侣、后台常驻与系统登录项（SMAppService）配置视图。
struct SettingsMenuBarSection: View {
  @Bindable var preferences: MenuBarPreferences

  var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("menubar.settings.sectionTitle"))
        Spacer()
        Text(preferences.launchAtLoginStatus.displayName)
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(statusBadgeColor)
      }

      MacGroup {
        VStack(spacing: 0) {
          toggleRow(
            title: L10n.tr("menubar.settings.showCompanion"),
            hint: L10n.tr("menubar.settings.showCompanionHint"),
            isOn: $preferences.isMenuBarCompanionEnabled,
            disabled: false
          )
          MacRule()
          toggleRow(
            title: L10n.tr("menubar.settings.keepRunning"),
            hint: L10n.tr("menubar.settings.keepRunningHint"),
            isOn: $preferences.keepRunningWhenMainWindowClosed,
            disabled: !preferences.isMenuBarCompanionEnabled
          )
          MacRule()
          toggleRow(
            title: L10n.tr("menubar.settings.launchAtLogin"),
            hint: L10n.tr("menubar.settings.launchAtLoginHint"),
            isOn: launchAtLoginBinding,
            disabled: false
          )

          if preferences.launchAtLoginStatus == .requiresApproval {
            MacRule()
            approvalRow
          }

          if let error = preferences.lastLaunchAtLoginError, !error.isEmpty {
            MacRule()
            Text(error)
              .font(.system(size: 11))
              .foregroundStyle(Theme.dangerCoral)
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(.vertical, 8)
          }
        }
      }
    }
    .onAppear {
      preferences.refreshLaunchAtLoginStatus()
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      preferences.refreshLaunchAtLoginStatus()
    }
  }

  private var launchAtLoginBinding: Binding<Bool> {
    Binding(
      get: { preferences.isLaunchAtLoginEnabled },
      set: { enabled in
        _ = preferences.setLaunchAtLoginEnabled(enabled)
      }
    )
  }

  private var statusBadgeColor: Color {
    switch preferences.launchAtLoginStatus {
    case .enabled: return Theme.safeEmerald
    case .requiresApproval: return Theme.brewAmber
    case .disabled, .notFound, .unavailable: return Theme.detail
    }
  }

  private var approvalRow: some View {
    HStack(spacing: 10) {
      Text(L10n.tr("menubar.settings.requiresApprovalNotice"))
        .font(.system(size: 11))
        .foregroundStyle(Theme.brewAmber)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 6)
      Button(L10n.tr("menubar.settings.openLoginItems")) {
        preferences.openLoginItemsSettings()
      }
      .buttonStyle(MacButtonStyle(.secondary))
    }
    .padding(.vertical, 9)
  }

  /// 渲染带主标题、说明文案与原生开关的偏好设置行。
  private func toggleRow(
    title: String,
    hint: String,
    isOn: Binding<Bool>,
    disabled: Bool
  ) -> some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .fontWeight(.medium)
          .foregroundStyle(disabled ? Theme.detail : Theme.ink)
        Text(hint)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(title, isOn: isOn)
        .labelsHidden()
        .toggleStyle(.switch)
        .disabled(disabled)
    }
    .padding(.vertical, 9)
  }
}
