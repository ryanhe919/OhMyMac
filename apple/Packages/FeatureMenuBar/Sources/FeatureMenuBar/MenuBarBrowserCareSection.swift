// 嵌入菜单栏 Memory 二级详情页的紧凑浏览器管家（Browser Care）快捷卡片，提供在线标签摘要、一键整理与主窗口深度跳转。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 在菜单栏内存详情页中展示已连接 Chromium 浏览器标签负载、重复/闲置一键整理与主窗口跳转入口。
struct MenuBarBrowserCareSection: View {
  let store: MenuBarStore
  let onNavigateTarget: (AppNavigationTarget) -> Void

  var body: some View {
    let overview = store.browserCareOverview
    let hasOnline = overview.connectedBrowserCount > 0

    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      VStack(alignment: .leading, spacing: 8) {
        HStack(spacing: 6) {
          Image(systemName: "macwindow.on.rectangle")
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(hasOnline ? Theme.accentBlue : Theme.detail)
          Text(L10n.tr("menubar.browserCare.title"))
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          if store.isLoadingBrowserCare {
            ProgressView().controlSize(.mini)
          } else {
            StatusBadge(
              hasOnline
                ? L10n.tr("menubar.browserCare.connected", Int64(overview.connectedBrowserCount))
                : L10n.tr("menubar.browserCare.offline"),
              tint: hasOnline ? Theme.safeEmerald : Theme.detail
            )
          }
        }

        if hasOnline {
          HStack(spacing: 10) {
            metricCell(
              title: L10n.tr("menubar.browserCare.tabs"),
              value: "\(overview.totalTabs)",
              tint: Theme.ink
            )
            metricCell(
              title: L10n.tr("menubar.browserCare.duplicates"),
              value: "\(overview.totalDuplicateTabs)",
              tint: overview.totalDuplicateTabs > 0 ? Theme.brewAmber : Theme.safeEmerald
            )
            metricCell(
              title: L10n.tr("menubar.browserCare.inactive"),
              value: "\(overview.totalInactiveTabs)",
              tint: overview.totalInactiveTabs > 0 ? Theme.caskViolet : Theme.safeEmerald
            )
          }

          HStack(spacing: 6) {
            Button {
              Task { _ = await store.closeDuplicateBrowserTabsFromMenuBar() }
            } label: {
              Label(
                L10n.tr("menubar.browserCare.action.closeDuplicates"),
                systemImage: "square.on.square.dashed"
              )
            }
            .buttonStyle(MacButtonStyle(.secondary, wide: true))
            .disabled(store.isRunningBrowserCareAction || overview.totalDuplicateTabs == 0)

            Button {
              Task { _ = await store.discardInactiveBrowserTabsFromMenuBar() }
            } label: {
              Label(
                L10n.tr("menubar.browserCare.action.sleepIdle"),
                systemImage: "moon.zzz"
              )
            }
            .buttonStyle(MacButtonStyle(.secondary, wide: true))
            .disabled(store.isRunningBrowserCareAction || overview.totalInactiveTabs == 0)
          }
        } else {
          Text(L10n.tr("menubar.browserCare.emptyHint"))
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }

        Button {
          onNavigateTarget(.browserCare)
        } label: {
          HStack(spacing: 4) {
            Text(L10n.tr("menubar.browserCare.action.manageInApp"))
              .font(.system(size: 11.5, weight: .medium))
            Spacer()
            Image(systemName: "arrow.up.right")
              .font(.system(size: 10, weight: .semibold))
          }
          .foregroundStyle(Theme.accentBlue)
        }
        .buttonStyle(.plain)
      }
    }
  }

  /// 渲染菜单栏卡片内的紧凑等宽数字指标列。
  private func metricCell(title: String, value: String, tint: Color) -> some View {
    VStack(alignment: .leading, spacing: 1) {
      Text(title)
        .font(.system(size: 10))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      Text(value)
        .font(.system(size: 13, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }
}
