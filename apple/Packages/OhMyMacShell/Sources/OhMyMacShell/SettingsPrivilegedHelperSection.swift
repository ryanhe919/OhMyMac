// 偏好设置页特权 XPC 助手配置分区，展示当前签名就绪度、执行通道模式、已接入白名单能力胶囊与异步安装卸载操作。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 汇总特权助手单次状态派生的徽章文案、系统图标、主题色与说明描述。
private struct HelperStatePresentation {
  let badgeTitle: String
  let badgeSymbol: String
  let heroSymbol: String
  let accentColor: Color
  let description: String

  /// 根据特权助手当前生命周期状态构造完整界面视觉呈现配置。
  init(state: PrivilegedHelperState) {
    switch state {
    case .active:
      badgeTitle = L10n.tr("settings.helper.badge.active")
      badgeSymbol = "checkmark.shield"
      heroSymbol = "checkmark.shield.fill"
      accentColor = Theme.safeEmerald
      description = L10n.tr("settings.helper.desc.active")
    case .requiresApproval:
      badgeTitle = L10n.tr("settings.helper.badge.requiresApproval")
      badgeSymbol = "exclamationmark.shield"
      heroSymbol = "exclamationmark.shield.fill"
      accentColor = Theme.brewAmber
      description = L10n.tr("settings.helper.desc.requiresApproval")
    case .notRegistered:
      badgeTitle = L10n.tr("settings.helper.badge.notRegistered")
      badgeSymbol = "shield.lefthalf.filled"
      heroSymbol = "shield.fill"
      accentColor = Theme.accentBlue
      description = L10n.tr("settings.helper.desc.notRegistered")
    case .unsignedFallback(let reason):
      badgeTitle = L10n.tr("settings.helper.badge.askpassFallback")
      badgeSymbol = "key"
      heroSymbol = "key.fill"
      accentColor = Theme.brewAmber
      description = L10n.tr("settings.helper.desc.fallback", reason.localizedSummary)
    }
  }
}

/// 偏好设置中的 SMAppService 特权 XPC 助手状态、白名单能力与 askpass 回退配置视图。
public struct SettingsPrivilegedHelperSection: View {
  public static let advertisedCapabilities: [PrivilegedCapability] = [  // 已在生产工作流接线的四项白名单特权能力列表
    .flushDNS,
    .purgeRAM,
    .thinSnapshots,
    .launchctlDaemon,
  ]
  private static let capabilityColumns: [GridItem] = [  // 已接入白名单能力标签的双列自适应网格定义
    GridItem(.flexible(), spacing: 6),
    GridItem(.flexible(), spacing: 6),
  ]

  @Bindable private var manager: PrivilegedHelperManager

  /// 使用可观测的特权助手管理器初始化偏好设置分区视图。
  public init(manager: PrivilegedHelperManager) {
    self.manager = manager
  }

  public var body: some View {
    let presentation = HelperStatePresentation(state: manager.helperState)
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.helper.sectionTitle"))
        Spacer()
        Label(presentation.badgeTitle, systemImage: presentation.badgeSymbol)
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(presentation.accentColor)
      }

      MacGroup {
        VStack(alignment: .leading, spacing: 10) {
          headerSummaryRow(presentation: presentation)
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
  }

  /// 渲染带状态图标、主标题与当前通道上下文说明的头部概览行。
  private func headerSummaryRow(presentation: HelperStatePresentation) -> some View {
    HStack(alignment: .top, spacing: 12) {
      Image(systemName: presentation.heroSymbol)
        .font(.system(size: 17, weight: .semibold))
        .foregroundStyle(presentation.accentColor)
        .frame(width: 38, height: 38)
        .background(
          presentation.accentColor.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
          RoundedRectangle(cornerRadius: 10, style: .continuous)
            .strokeBorder(presentation.accentColor.opacity(0.24), lineWidth: 0.6)
        }
        .accessibilityHidden(true)

      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("settings.helper.title"))
          .fontWeight(.medium)
        Text(presentation.description)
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
        ForEach(Self.advertisedCapabilities) { capability in
          capabilityPill(capability)
        }
      }
    }
  }

  private var actionBarRow: some View {
    HStack(spacing: 8) {
      Button {
        Task { await manager.refreshStatusAsync() }
      } label: {
        HStack(spacing: 4) {
          if manager.isBusy {
            ProgressView().controlSize(.small)
          } else {
            Image(systemName: "arrow.clockwise")
          }
          Text(L10n.tr("settings.helper.action.refresh"))
        }
      }
      .buttonStyle(MacButtonStyle(.link))
      .disabled(manager.isBusy)

      Spacer(minLength: 8)

      switch manager.helperState {
      case .active:
        Button(L10n.tr("settings.helper.action.uninstall")) {
          Task { _ = await manager.unregisterHelperAsync() }
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(!manager.canUninstallHelper)
      case .requiresApproval:
        Button(L10n.tr("settings.helper.action.uninstall")) {
          Task { _ = await manager.unregisterHelperAsync() }
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(!manager.canUninstallHelper)
        Button(L10n.tr("settings.helper.action.openLoginItems")) {
          manager.openLoginItemsSettings()
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(manager.isBusy)
      case .notRegistered:
        Button(L10n.tr("settings.helper.action.install")) {
          Task { _ = await manager.registerHelperAsync() }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(!manager.canInstallHelper)
      case .unsignedFallback:
        Button(L10n.tr("settings.helper.action.install")) {
          Task { _ = await manager.registerHelperAsync() }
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
