// 菜单栏伴侣顶部后台健康告警与废纸篓 `.app` 卸载残留交互式提醒横幅视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 在菜单栏总览顶部紧凑呈现活跃健康告警与废纸篓应用卸载残留一键处置横幅的视图。
public struct MenuBarHealthAlertsBannerView: View {
  private static let maxVisibleOffers = 2  // 单次最多直接展开的废纸篓残留提议条数
  private static let maxVisibleAlerts = 3  // 单次最多直接展开的健康告警条数

  @Bindable private var store: MenuBarStore
  @Bindable private var coordinator: BackgroundDaemonCoordinator
  private let onOpenMainWindow: (AppNavigationTarget?) -> Void

  /// 使用菜单栏状态容器、共享后台守护协调器与主窗口跳转回调初始化告警横幅视图。
  public init(
    store: MenuBarStore,
    coordinator: BackgroundDaemonCoordinator,
    onOpenMainWindow: @escaping (AppNavigationTarget?) -> Void
  ) {
    self.store = store
    self.coordinator = coordinator
    self.onOpenMainWindow = onOpenMainWindow
  }

  public var body: some View {
    let offers = Array(coordinator.trashLeftoverOffers.prefix(Self.maxVisibleOffers))
    let alerts = Array(coordinator.displayedHealthAlerts.prefix(Self.maxVisibleAlerts))
    let totalCount = coordinator.totalActiveAttentionCount
    let headerTint = headerAccentColor

    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 6) {
        Image(systemName: "bell.badge.fill")
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(headerTint)
        Text(L10n.tr("menubar.daemon.alerts.title"))
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
        Spacer(minLength: 4)
        StatusBadge(
          L10n.tr("menubar.daemon.alerts.activeCount", Int64(totalCount)),
          tint: headerTint
        )
      }

      ForEach(offers) { offer in
        trashOfferRow(offer)
      }

      ForEach(alerts) { alert in
        healthAlertRow(alert)
      }
    }
    .padding(10)
    .background(
      headerTint.opacity(0.08),
      in: RoundedRectangle(cornerRadius: 12, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .strokeBorder(headerTint.opacity(0.26), lineWidth: 0.8)
    }
  }

  private var headerAccentColor: Color {
    if coordinator.displayedHealthAlerts.contains(where: { $0.severity == .critical }) {
      return Theme.dangerCoral
    }
    if coordinator.hasElevatedWarning {
      return Theme.brewAmber
    }
    return Theme.accentBlue
  }

  /// 渲染单条废纸篓 `.app` 卸载残留提议行并提供清理弹窗入口与忽略操作。
  private func trashOfferRow(_ offer: TrashAppLeftoverOffer) -> some View {
    let sizeText = MenuBarFormatters.formatDiskBytes(offer.totalLeftoverBytes)
    return HStack(spacing: 8) {
      Image(systemName: "app.badge.checkmark")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .frame(width: 22, height: 22)
        .background(Theme.accentBlue.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))

      VStack(alignment: .leading, spacing: 1) {
        Text(offer.appName)
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .help(offer.trashedAppPath)
        Text(
          L10n.tr(
            "menubar.daemon.trashOffer.subtitle",
            Int64(offer.leftoverPaths.count),
            sizeText
          )
        )
        .font(.system(size: 10.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      Button(L10n.tr("menubar.daemon.action.cleanLeftovers")) {
        store.openLeftoverConfirmSheet(for: offer)
      }
      .buttonStyle(MacButtonStyle(.primary))
      .controlSize(.small)
      .fixedSize()

      dismissButton {
        Task { await store.dismissLeftoverOffer(offer) }
      }
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 6)
    .background(
      Theme.panel.opacity(0.72), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
  }

  /// 渲染单条后台健康告警行，按告警类型提供强退无响应应用或跳转主工作区快捷按钮。
  private func healthAlertRow(_ alert: HealthAlertEvent) -> some View {
    let tint = severityTint(alert.severity)
    return HStack(spacing: 8) {
      Image(systemName: alert.kind.systemImage)
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 22, height: 22)
        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))

      VStack(alignment: .leading, spacing: 1) {
        Text(alert.localizedTitle)
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .help(alert.localizedTitle)
        Text(alert.localizedDetail)
          .font(.system(size: 10.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .help(alert.localizedDetail)
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      if alert.kind == .hungApplication {
        Button(L10n.tr("menubar.daemon.action.forceQuit")) {
          Task { await store.forceQuitHungAlert(alert) }
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .controlSize(.small)
        .fixedSize()
      } else {
        Button(L10n.tr("menubar.daemon.action.openWorkspace")) {
          onOpenMainWindow(alert.navigationTarget)
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .controlSize(.small)
        .fixedSize()
      }

      dismissButton {
        Task { await store.dismissHealthAlert(alert) }
      }
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 6)
    .background(
      Theme.panel.opacity(0.72), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
  }

  /// 渲染带悬停中文或英文提示的紧凑关闭忽略按钮。
  private func dismissButton(action: @escaping () -> Void) -> some View {
    Button(action: action) {
      Image(systemName: "xmark")
        .font(.system(size: 9, weight: .bold))
        .foregroundStyle(Theme.detail)
        .frame(width: 18, height: 18)
    }
    .buttonStyle(.plain)
    .help(L10n.tr("menubar.daemon.action.dismiss"))
    .accessibilityLabel(L10n.tr("menubar.daemon.action.dismiss"))
  }

  /// 将健康告警严重度映射为统一的语义强调色。
  private func severityTint(_ severity: HealthAlertSeverity) -> Color {
    switch severity {
    case .info: Theme.accentBlue
    case .warning: Theme.brewAmber
    case .critical: Theme.dangerCoral
    }
  }
}
