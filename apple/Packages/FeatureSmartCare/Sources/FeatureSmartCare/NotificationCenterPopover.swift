// 应用内通知中心弹出面板，展示扫描、清理与软件更新提醒并支持已读和清空操作。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示应用内通知列表、未读指示圆点、全部已读与清空操作的弹出面板视图。
public struct NotificationCenterPopover: View {
  @Bindable private var store: SmartCareStore
  private let onNavigateSection: (String) -> Void
  private let onDismiss: () -> Void

  /// 初始化通知中心弹出面板视图及导航和关闭回调。
  public init(
    store: SmartCareStore,
    onNavigateSection: @escaping (String) -> Void,
    onDismiss: @escaping () -> Void
  ) {
    self.store = store
    self.onNavigateSection = onNavigateSection
    self.onDismiss = onDismiss
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      header
      MacRule()
      if store.notifications.isEmpty {
        emptyState
      } else {
        OhMyMacScrollView {
          VStack(spacing: 0) {
            ForEach(Array(store.notifications.enumerated()), id: \.element.id) { index, item in
              if index > 0 {
                MacRule()
              }
              notificationRow(item)
            }
          }
          .padding(.horizontal, 12)
          .padding(.vertical, 6)
        }
      }
    }
    .frame(width: 356)
    .frame(minHeight: 240, maxHeight: 420)
    .background(Theme.panel)
  }

  private var header: some View {
    HStack(spacing: 8) {
      VStack(alignment: .leading, spacing: 1) {
        Text(L10n.tr("notifications.title"))
          .font(.system(size: 13.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        if store.unreadNotificationCount > 0 {
          Text(L10n.tr("notifications.unreadCount", store.unreadNotificationCount))
            .font(.system(size: 11))
            .foregroundStyle(Theme.accentBlue)
        }
      }
      Spacer(minLength: 6)
      if store.unreadNotificationCount > 0 {
        Button(L10n.tr("notifications.markAllRead")) {
          store.markAllNotificationsRead()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
      if !store.notifications.isEmpty {
        Button(L10n.tr("notifications.clear")) {
          store.clearNotifications()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 11)
  }

  private var emptyState: some View {
    VStack(spacing: 6) {
      Image(systemName: "bell.slash")
        .font(.system(size: 24, weight: .light))
        .foregroundStyle(Theme.detail)
      Text(L10n.tr("notifications.empty.title"))
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.ink)
      Text(L10n.tr("notifications.empty.subtitle"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .multilineTextAlignment(.center)
        .padding(.horizontal, 20)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(.vertical, 28)
  }

  /// 渲染单条可点击的通知列表项并支持已读标记与目标跳转。
  private func notificationRow(_ item: SmartCareNotification) -> some View {
    Button {
      store.markNotificationRead(id: item.id)
      if let target = item.targetSection {
        onNavigateSection(target)
        onDismiss()
      }
    } label: {
      HStack(alignment: .top, spacing: 10) {
        Image(systemName: item.category.systemImage)
          .font(.system(size: 14, weight: .semibold))
          .foregroundStyle(item.category.tint)
          .frame(width: 22, height: 22)
          .padding(.top, 1)

        VStack(alignment: .leading, spacing: 3) {
          HStack(spacing: 6) {
            Text(item.title)
              .font(.system(size: 12.5, weight: item.isRead ? .medium : .semibold))
              .foregroundStyle(Theme.ink)
              .lineLimit(1)
            Spacer(minLength: 4)
            if !item.isRead {
              Circle()
                .fill(Theme.accentBlue)
                .frame(width: 7, height: 7)
            }
          }
          Text(item.detail)
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)
          Text(SmartCareFormatting.formatTimestamp(Int64(item.createdAt.timeIntervalSince1970)))
            .font(.system(size: 10).monospacedDigit())
            .foregroundStyle(Theme.detail.opacity(0.8))
        }
      }
      .padding(.vertical, 9)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
  }
}
