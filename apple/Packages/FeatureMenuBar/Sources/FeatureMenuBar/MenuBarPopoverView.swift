// 常驻菜单栏伴侣主下拉面板视图，整合顶部导航栏、八大交互卡片网格、二级详情页与底部快捷操作栏。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向 macOS MenuBarExtra 与视觉回归测试的常驻菜单栏伴侣 Liquid Glass 根视图。
public struct MenuBarPopoverView: View {
  public static let popoverWidth: CGFloat = 400  // 菜单栏伴侣下拉面板标准宽度
  public static let popoverHeight: CGFloat = 568  // 菜单栏伴侣下拉面板标准高度

  @Bindable private var store: MenuBarStore
  private let onOpenMainWindow: (AppNavigationTarget?) -> Void
  private let onOpenScreenCleaning: () -> Void
  private let onQuitApp: () -> Void
  @Environment(\.colorScheme) private var colorScheme

  /// 使用菜单栏状态容器及打开主窗口、屏幕清洁与退出应用回调初始化下拉面板根视图。
  public init(
    store: MenuBarStore,
    onOpenMainWindow: @escaping (AppNavigationTarget?) -> Void = { _ in },
    onOpenScreenCleaning: @escaping () -> Void = {},
    onQuitApp: @escaping () -> Void = {}
  ) {
    self.store = store
    self.onOpenMainWindow = onOpenMainWindow
    self.onOpenScreenCleaning = onOpenScreenCleaning
    self.onQuitApp = onQuitApp
  }

  public var body: some View {
    VStack(spacing: 0) {
      headerBar
        .padding(.horizontal, 14)
        .padding(.top, 12)
        .padding(.bottom, 10)

      if let banner = store.feedbackBanner {
        feedbackBannerView(banner)
          .padding(.horizontal, 14)
          .padding(.bottom, 8)
      }

      ScrollView {
        Group {
          if let selectedCard = store.selectedCard {
            detailView(for: selectedCard)
          } else {
            VStack(spacing: 10) {
              if let daemon = store.daemonCoordinator, daemon.totalActiveAttentionCount > 0 {
                MenuBarHealthAlertsBannerView(
                  store: store,
                  coordinator: daemon,
                  onOpenMainWindow: onOpenMainWindow
                )
              }
              MenuBarOverviewGridView(store: store)
            }
          }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 4)
      }
      .ohMyMacSoftScrollEdge()

      MacRule()
        .padding(.top, 6)

      footerBar
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
    .font(.system(size: 12.5))
    .foregroundStyle(Theme.ink)
    .frame(width: Self.popoverWidth, height: Self.popoverHeight)
    .background {
      ZStack {
        Theme.panel
        LinearGradient(
          colors: [
            Theme.accentBlue.opacity(colorScheme == .dark ? 0.08 : 0.05),
            Color.clear,
          ],
          startPoint: .topLeading,
          endPoint: .bottomTrailing
        )
      }
    }
    .onChange(of: store.daemonCoordinator?.trashLeftoverOffers) { _, _ in
      store.syncPendingLeftoverOfferWithDaemon()
    }
    .sheet(
      item: Binding(
        get: { store.pendingLeftoverOfferForSheet },
        set: { next in
          if next == nil { store.closeLeftoverConfirmSheet() }
        }
      )
    ) { offer in
      TrashAppLeftoversConfirmSheet(
        offer: offer,
        isCleaning: store.daemonCoordinator?.cleaningOfferID == offer.id,
        errorMessage: store.leftoverSheetError,
        onConfirm: { selectedIDs in
          Task {
            _ = await store.confirmCleanLeftovers(offer: offer, selectedArtifactIDs: selectedIDs)
          }
        },
        onCancel: {
          store.closeLeftoverConfirmSheet()
        }
      )
    }
  }

  private var headerBar: some View {
    HStack(spacing: 8) {
      if let selectedCard = store.selectedCard {
        Button {
          store.closeDetail()
        } label: {
          HStack(spacing: 4) {
            Image(systemName: "chevron.left")
              .font(.system(size: 11.5, weight: .semibold))
            Text(L10n.tr("menubar.action.back"))
              .font(.system(size: 12, weight: .medium))
          }
          .foregroundStyle(Theme.accentBlue)
        }
        .buttonStyle(.plain)

        Spacer(minLength: 4)

        HStack(spacing: 5) {
          Image(systemName: selectedCard.systemImage)
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.accentBlue)
          Text(selectedCard.title)
            .font(.system(size: 13, weight: .semibold))
            .lineLimit(1)
        }

        Spacer(minLength: 4)
      } else {
        MacArtwork.mark.view(22)
        VStack(alignment: .leading, spacing: 1) {
          Text("OhMyMac")
            .font(.system(size: 13.5, weight: .semibold))
          Text(L10n.tr("menubar.header.subtitle"))
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail)
        }
        Spacer(minLength: 4)
        let badgeTint: Color =
          switch store.statusBarIndicator.severity {
          case .healthy: Theme.safeEmerald
          case .warning: Theme.brewAmber
          case .critical: Theme.dangerCoral
          }
        StatusBadge(
          store.statusBarIndicator.hasWarning
            ? L10n.tr("menubar.header.attention")
            : L10n.tr("menubar.header.healthy"),
          tint: badgeTint
        )
      }

      MacIconButton(
        L10n.tr("menubar.action.refresh"),
        symbol: "arrow.clockwise",
        style: .quiet
      ) {
        Task { await store.refreshAll() }
      }
    }
  }

  /// 渲染可手动关闭的顶部执行反馈横幅（区分成功、警告提醒与失败错误配色）。
  private func feedbackBannerView(_ banner: MenuBarFeedbackBanner) -> some View {
    let tint: Color
    let symbol: String
    switch banner.tone {
    case .success:
      tint = Theme.safeEmerald
      symbol = "checkmark.circle.fill"
    case .warning:
      tint = Theme.brewAmber
      symbol = "exclamationmark.triangle.fill"
    case .error:
      tint = Theme.dangerCoral
      symbol = "exclamationmark.circle.fill"
    }

    return HStack(spacing: 7) {
      Image(systemName: symbol)
        .font(.system(size: 12))
        .foregroundStyle(tint)

      Text(banner.message)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.ink)
        .lineLimit(2)
        .frame(maxWidth: .infinity, alignment: .leading)

      Button {
        store.dismissFeedback()
      } label: {
        Image(systemName: "xmark")
          .font(.system(size: 9.5, weight: .bold))
          .foregroundStyle(Theme.detail)
      }
      .buttonStyle(.plain)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 7)
    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 10, style: .continuous)
        .strokeBorder(tint.opacity(0.28), lineWidth: 0.7)
    }
  }

  /// 按当前钻取的卡片类型分发渲染对应二级详情页视图。
  @ViewBuilder
  private func detailView(for card: MenuBarCardKind) -> some View {
    switch card {
    case .macintoshHD:
      MenuBarDiskDetailView(store: store, onNavigateTarget: { onOpenMainWindow($0) })
    case .protection:
      MenuBarProtectionDetailView(store: store, onNavigateTarget: { onOpenMainWindow($0) })
    case .memory:
      MenuBarMemoryDetailView(store: store, onNavigateTarget: { onOpenMainWindow($0) })
    case .cpu:
      MenuBarCpuDetailView(store: store)
    case .wifi:
      MenuBarWifiDetailView(store: store)
    case .battery:
      MenuBarBatteryDetailView(store: store)
    case .trash:
      MenuBarTrashDetailView(store: store)
    case .connectedDevices:
      MenuBarConnectedDevicesDetailView(store: store)
    }
  }

  private var footerBar: some View {
    let isCleaningActive = store.screenCleaningCoordinator?.isActive == true

    return HStack(spacing: 8) {
      Button {
        onOpenMainWindow(nil)
      } label: {
        Label(L10n.tr("menubar.footer.openApp"), systemImage: "macwindow")
      }
      .buttonStyle(MacButtonStyle(.primary, wide: true))

      Button {
        onOpenScreenCleaning()
      } label: {
        Image(systemName: "sparkles.rectangle.stack")
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(isCleaningActive ? Theme.accentBlue : Theme.ink)
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .help(L10n.tr("menubar.footer.screenCleaningTooltip"))
      .accessibilityLabel(L10n.tr("menubar.footer.screenCleaningTooltip"))

      Button {
        onQuitApp()
      } label: {
        Text(L10n.tr("menubar.footer.quit"))
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .help(L10n.tr("menubar.footer.quitTooltip"))
    }
  }
}
