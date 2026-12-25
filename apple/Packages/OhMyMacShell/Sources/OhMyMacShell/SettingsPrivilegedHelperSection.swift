// 偏好设置页特权 XPC 助手配置分区，展示当前签名就绪度、执行通道模式、五项白名单能力胶囊与安装卸载操作。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 偏好设置中的 SMAppService 特权 XPC 助手状态、白名单能力与 askpass 回退配置视图。
public struct SettingsPrivilegedHelperSection: View {
  private static let capabilityColumns: [GridItem] = [  // 五项白名单能力标签的三列自适应网格定义
    GridItem(.flexible(), spacing: 6),
    GridItem(.flexible(), spacing: 6),
    GridItem(.flexible(), spacing: 6),
  ]

  @Bindable private var manager: PrivilegedHelperManager

  /// 使用可观测的特权助手管理器初始化偏好设置分区视图。
  public init(manager: PrivilegedHelperManager) {
    self.manager = manager
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.helper.sectionTitle"))
        Spacer()
        Label(statusBadgeTitle, systemImage: statusBadgeSymbol)
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(statusBadgeColor)
      }

      MacGroup {
        VStack(alignment: .leading, spacing: 10) {
          headerSummaryRow
          readinessMetadataStrip
          MacRule()
          capabilitiesBlock
          if let error = manager.lastActionError, !error.isEmpty {
            MacRule()
            Text(error)
              .font(.system(size: 11))
              .foregroundStyle(Theme.dangerCoral)
              .fixedSize(horizontal: false, vertical: true)
          }
          MacRule()
          actionBarRow
        }
        .padding(.vertical, 10)
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      manager.refreshStatus()
    }
  }

  private var headerSummaryRow: some View {
    HStack(alignment: .top, spacing: 12) {
      Image(systemName: heroIconSymbol)
        .font(.system(size: 17, weight: .semibold))
        .foregroundStyle(statusBadgeColor)
        .frame(width: 38, height: 38)
        .background(
          statusBadgeColor.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
          RoundedRectangle(cornerRadius: 10, style: .continuous)
            .strokeBorder(statusBadgeColor.opacity(0.24), lineWidth: 0.6)
        }
        .accessibilityHidden(true)

      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("settings.helper.title"))
          .fontWeight(.medium)
        Text(helperDescription)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 0)
    }
  }

  private var readinessMetadataStrip: some View {
    HStack(spacing: 10) {
      metadataColumn(
        label: L10n.tr("settings.helper.signingLabel"),
        value: signingSummaryText,
        tint: manager.signingSnapshot.isSignedWithDeveloperID ? Theme.safeEmerald : Theme.brewAmber
      )
      Rectangle()
        .fill(Theme.line)
        .frame(width: 1, height: 26)
        .accessibilityHidden(true)
      metadataColumn(
        label: L10n.tr("settings.helper.routeLabel"),
        value: routeSummaryText,
        tint: manager.effectiveExecutionMode.isXPCHelperActive ? Theme.safeEmerald : Theme.detail
      )
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .background(Theme.soft, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 10, style: .continuous)
        .strokeBorder(Theme.line, lineWidth: 0.6)
    }
  }

  private var capabilitiesBlock: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 6) {
        Text(L10n.tr("settings.helper.whitelistHeader"))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer(minLength: 4)
        Label(L10n.tr("settings.helper.zeroShellNote"), systemImage: "lock.shield")
          .font(.system(size: 10.5, weight: .medium))
          .foregroundStyle(Theme.safeEmerald)
          .lineLimit(1)
      }

      LazyVGrid(columns: Self.capabilityColumns, alignment: .leading, spacing: 6) {
        ForEach(PrivilegedCapability.allCases) { capability in
          capabilityPill(capability)
        }
      }
    }
  }

  private var actionBarRow: some View {
    HStack(spacing: 8) {
      Button {
        manager.refreshStatus()
      } label: {
        HStack(spacing: 4) {
          Image(systemName: "arrow.clockwise")
          Text(L10n.tr("settings.helper.action.refresh"))
        }
      }
      .buttonStyle(MacButtonStyle(.link))

      Spacer(minLength: 8)

      switch manager.helperState {
      case .active:
        Button(L10n.tr("settings.helper.action.uninstall")) {
          manager.unregisterHelper()
        }
        .buttonStyle(MacButtonStyle(.secondary))
      case .requiresApproval:
        Button(L10n.tr("settings.helper.action.uninstall")) {
          manager.unregisterHelper()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        Button(L10n.tr("settings.helper.action.openLoginItems")) {
          manager.openLoginItemsSettings()
        }
        .buttonStyle(MacButtonStyle(.primary))
      case .notRegistered:
        Button(L10n.tr("settings.helper.action.install")) {
          manager.registerHelper()
        }
        .buttonStyle(MacButtonStyle(.primary))
      case .unsignedFallback:
        Button(L10n.tr("settings.helper.action.install")) {
          manager.registerHelper()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(!manager.canInstallHelper)
        .help(L10n.tr("settings.helper.tooltip.unsignedInstall"))
      }
    }
  }

  /// 渲染紧凑的签名就绪度或执行通道信息列。
  private func metadataColumn(label: String, value: String, tint: Color) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(label)
        .font(.system(size: 10.5))
        .foregroundStyle(Theme.detail)
      Text(value)
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(tint)
        .lineLimit(1)
        .truncationMode(.tail)
        .help(value)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  /// 渲染单项受审计白名单特权能力的胶囊标签。
  private func capabilityPill(_ capability: PrivilegedCapability) -> some View {
    HStack(spacing: 5) {
      Image(systemName: capability.systemImage)
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
      Text(capability.localizedTitle)
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)
        .truncationMode(.tail)
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 5)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.soft, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 8, style: .continuous)
        .strokeBorder(Theme.line, lineWidth: 0.6)
    }
    .help(capability.localizedTitle)
  }

  private var statusBadgeTitle: String {
    switch manager.helperState {
    case .active:
      return L10n.tr("settings.helper.badge.active")
    case .requiresApproval:
      return L10n.tr("settings.helper.badge.requiresApproval")
    case .notRegistered:
      return L10n.tr("settings.helper.badge.notRegistered")
    case .unsignedFallback:
      return L10n.tr("settings.helper.badge.askpassFallback")
    }
  }

  private var statusBadgeSymbol: String {
    switch manager.helperState {
    case .active:
      return "checkmark.shield"
    case .requiresApproval:
      return "exclamationmark.shield"
    case .notRegistered:
      return "shield.lefthalf.filled"
    case .unsignedFallback:
      return "key"
    }
  }

  private var heroIconSymbol: String {
    switch manager.helperState {
    case .active:
      return "checkmark.shield.fill"
    case .requiresApproval:
      return "exclamationmark.shield.fill"
    case .notRegistered:
      return "shield.fill"
    case .unsignedFallback:
      return "key.fill"
    }
  }

  private var statusBadgeColor: Color {
    switch manager.helperState {
    case .active:
      return Theme.safeEmerald
    case .requiresApproval, .unsignedFallback:
      return Theme.brewAmber
    case .notRegistered:
      return Theme.accentBlue
    }
  }

  private var helperDescription: String {
    switch manager.helperState {
    case .active:
      return L10n.tr("settings.helper.desc.active")
    case .requiresApproval:
      return L10n.tr("settings.helper.desc.requiresApproval")
    case .notRegistered:
      return L10n.tr("settings.helper.desc.notRegistered")
    case .unsignedFallback(let reason):
      return L10n.tr("settings.helper.desc.fallback", reason.localizedSummary)
    }
  }

  private var signingSummaryText: String {
    if manager.signingSnapshot.isSignedWithDeveloperID,
      let teamID = manager.signingSnapshot.teamID
    {
      return L10n.tr("settings.helper.signing.developerID", teamID)
    }
    return L10n.tr("settings.helper.signing.unsignedDev")
  }

  private var routeSummaryText: String {
    manager.effectiveExecutionMode.isXPCHelperActive
      ? L10n.tr("settings.helper.route.xpcHelper")
      : L10n.tr("settings.helper.route.askpass")
  }
}
