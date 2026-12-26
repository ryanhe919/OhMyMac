// 主窗口左侧 Liquid Glass 分组导航栏视图，集成通知中心弹出面板与智能助手入口。

import FeatureSmartCare
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 描述侧边栏导航行右侧展示的徽章或状态圆点指示样式。
private enum SidebarRowIndicator {
  case none
  case badge(text: String, prominent: Bool)
  case statusDot(Color)
}

/// 主窗口左侧导航栏，展示核心养护与系统工具分组、通知铃铛、助手入口及底部状态操作。
struct MacSidebarView: View {
  @Binding var selected: AppSection
  @Bindable var smartCareStore: SmartCareStore
  let updateBadgeCount: Int
  let cleanupBadgeText: String?
  let clutterBadgeText: String?
  let spaceLensQueueCount: Int
  let cloudBadgeText: String?
  let performanceBadgeCount: Int
  let protectionBadgeCount: Int
  let isAIConfigured: Bool
  let availableAppUpdateTag: String?
  let isAppUpdateReady: Bool
  let isScreenCleaningActive: Bool
  let onNavigateTarget: (String) -> Void
  let onOpenScreenCleaning: () -> Void
  let onOpenAppUpdate: () -> Void
  let refreshHealth: () -> Void

  @Environment(\.openSettings) private var openSettings
  @Environment(\.macLayout) private var layout
  @Environment(\.colorScheme) private var scheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Namespace private var sidebarNamespace
  @State private var hovered: AppSection?
  @State private var settingsHover = false
  @State private var appUpdateHover = false
  @State private var isShowingNotifications = false

  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      headerBar
      groupedNavigation
      Spacer(minLength: 10)
      footerSection
    }
    .buttonStyle(.plain)
    .padding(.horizontal, layout.narrow ? 6 : 9)
    .padding(.bottom, 12)
    .background { sidebarBackdrop }
  }

  private var headerBar: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 6) {
        Spacer(minLength: 0)
        screenCleaningButton
        notificationBellButton
        assistantToggleButton
      }
      .padding(.top, 10)
      .padding(.trailing, layout.narrow ? 2 : 4)

      HStack(spacing: layout.narrow ? 6 : 8) {
        MacArtwork.mark.view(layout.narrow ? 24 : 28)
        Text("OhMyMac")
          .font(.system(size: layout.narrow ? 14.5 : 15.5, weight: .semibold))
          .tracking(-0.4)
          .lineLimit(1)
          .fixedSize(horizontal: true, vertical: false)
        Spacer(minLength: 2)
      }
      .padding(.horizontal, layout.narrow ? 2 : 5)
    }
    .padding(.bottom, layout.short ? 10 : 14)
  }

  private var screenCleaningButton: some View {
    Button(action: onOpenScreenCleaning) {
      Image(systemName: isScreenCleaningActive ? "lock.fill" : "display")
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(isScreenCleaningActive ? Color.white : Theme.accentBlue)
        .frame(width: 24, height: 24)
        .background(
          isScreenCleaningActive ? Theme.accentBlue : Theme.accentBlue.opacity(0.13),
          in: Circle()
        )
    }
    .help(L10n.tr("sidebar.screenCleaningTooltip"))
    .accessibilityLabel(L10n.tr("sidebar.screenCleaningTooltip"))
  }

  private var notificationBellButton: some View {
    let unread = smartCareStore.unreadNotificationCount
    return Button {
      isShowingNotifications.toggle()
    } label: {
      ZStack(alignment: .topTrailing) {
        Image(systemName: unread > 0 ? "bell.badge.fill" : "bell")
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(unread > 0 ? Theme.accentBlue : Theme.detail)
          .frame(width: 24, height: 24)
          .background(Theme.line.opacity(0.65), in: Circle())
        if unread > 0 {
          Circle()
            .fill(Theme.dangerCoral)
            .frame(width: 6, height: 6)
            .offset(x: 1, y: -1)
        }
      }
    }
    .help(L10n.tr("sidebar.notificationsTooltip"))
    .accessibilityLabel(L10n.tr("sidebar.notificationsTooltip"))
    .popover(isPresented: $isShowingNotifications, arrowEdge: .trailing) {
      NotificationCenterPopover(
        store: smartCareStore,
        onNavigateSection: { target in
          onNavigateTarget(target)
        },
        onDismiss: {
          isShowingNotifications = false
        }
      )
    }
  }

  private var assistantToggleButton: some View {
    let active = smartCareStore.isAssistantPresented
    return Button {
      if reduceMotion {
        smartCareStore.isAssistantPresented.toggle()
      } else {
        withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
          smartCareStore.isAssistantPresented.toggle()
        }
      }
    } label: {
      Image(systemName: "sparkle")
        .font(.system(size: 12.5, weight: .semibold))
        .foregroundStyle(active ? Color.white : Theme.caskViolet)
        .frame(width: 24, height: 24)
        .background(active ? Theme.caskViolet : Theme.caskViolet.opacity(0.14), in: Circle())
    }
    .help(L10n.tr("sidebar.assistantTooltip"))
    .accessibilityLabel(L10n.tr("sidebar.assistantTooltip"))
  }

  private var groupedNavigation: some View {
    ScrollView(.vertical, showsIndicators: false) {
      MacControlGroup(spacing: layout.short ? 2 : 3) {
        VStack(alignment: .leading, spacing: layout.short ? 10 : 13) {
          ForEach(AppSectionGroup.allCases) { group in
            VStack(alignment: .leading, spacing: layout.short ? 2 : 3.5) {
              Text(group.title)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(Theme.detail.opacity(0.85))
                .padding(.horizontal, layout.narrow ? 8 : 12)
                .padding(.bottom, 2)

              ForEach(group.sections) { section in
                sectionButton(for: section)
              }
            }
          }
        }
      }
    }
  }

  private var footerSection: some View {
    VStack(spacing: 0) {
      if let availableAppUpdateTag {
        Button(action: onOpenAppUpdate) {
          row(
            isAppUpdateReady
              ? L10n.tr("sidebar.updateReady")
              : L10n.tr("sidebar.newVersion"),
            isAppUpdateReady
              ? "arrow.triangle.2.circlepath.circle.fill"
              : "arrow.down.circle.fill",
            active: false,
            hover: appUpdateHover,
            indicator: .badge(text: availableAppUpdateTag, prominent: true)
          )
        }
        .onHover { appUpdateHover = $0 }
        .help(
          isAppUpdateReady
            ? L10n.tr("sidebar.updateReadyTooltip", availableAppUpdateTag)
            : L10n.tr("sidebar.newVersionTooltip", availableAppUpdateTag)
        )
        .padding(.bottom, 4)
      }

      Button {
        refreshHealth()
        selected = .diagnostics
      } label: {
        HStack(spacing: layout.narrow ? 9 : 14) {
          Circle()
            .fill(Color(red: 0.09, green: 0.72, blue: 0.44))
            .frame(width: 7, height: 7)
            .background(Circle().fill(Color.green.opacity(0.10)).padding(-3))
          Text(L10n.tr("sidebar.coreHealthy")).font(.system(size: 12))
            .lineLimit(1)
            .minimumScaleFactor(0.86)
          Image(systemName: "chevron.right").font(.system(size: 9)).foregroundStyle(Theme.detail)
        }
        .padding(.leading, layout.narrow ? 10 : 17)
        .padding(.bottom, 4)
        .frame(maxWidth: .infinity, minHeight: layout.short ? 32 : 37, alignment: .leading)
        .contentShape(Rectangle())
      }
      .help(L10n.tr("sidebar.viewDiagnostics"))

      Button {
        openSettings()
      } label: {
        row(L10n.tr("sidebar.settings"), "gearshape", active: false, hover: settingsHover)
      }
      .onHover { settingsHover = $0 }
      .help(L10n.tr("sidebar.openSettingsTooltip"))
    }
  }

  /// 构建单个侧边栏工作区导航按钮并配置徽章与选中态动画。
  private func sectionButton(for section: AppSection) -> some View {
    let active = selected == section
    let indicator = rowIndicator(for: section)
    return Button {
      if section == .diagnostics { refreshHealth() }
      if section == .myActivity { smartCareStore.refreshActivities() }
      if reduceMotion {
        selected = section
      } else {
        withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
          selected = section
        }
      }
    } label: {
      row(
        section.title,
        section.systemImage,
        active: active,
        hover: hovered == section,
        indicator: indicator
      )
    }
    .accessibilityAddTraits(active ? .isSelected : [])
    .onHover { hovered = $0 ? section : (hovered == section ? nil : hovered) }
  }

  /// 根据目标分区当前业务状态解析侧边栏右侧徽章文本或状态圆点样式。
  private func rowIndicator(for section: AppSection) -> SidebarRowIndicator {
    switch section {
    case .smartCare:
      if smartCareStore.report != nil {
        return .badge(text: "\(smartCareStore.healthScore.score)", prominent: false)
      }
      return .none
    case .deepCleanup:
      return cleanupBadgeText.map { .badge(text: $0, prominent: false) } ?? .none
    case .protection:
      return protectionBadgeCount > 0
        ? .badge(text: "\(protectionBadgeCount)", prominent: false) : .none
    case .clutter:
      return clutterBadgeText.map { .badge(text: $0, prominent: false) } ?? .none
    case .spaceLens:
      return spaceLensQueueCount > 0
        ? .badge(text: "\(spaceLensQueueCount)", prominent: true) : .none
    case .cloudCleanup:
      return cloudBadgeText.map { .badge(text: $0, prominent: false) } ?? .none
    case .performance:
      return performanceBadgeCount > 0
        ? .badge(text: "\(performanceBadgeCount)", prominent: false) : .none
    case .software:
      return updateBadgeCount > 0
        ? .badge(text: "\(updateBadgeCount)", prominent: true) : .none
    case .myActivity:
      let count = smartCareStore.activitySummary.totalEvents
      return count > 0 ? .badge(text: "\(count)", prominent: false) : .none
    case .aiAssistant:
      return .statusDot(isAIConfigured ? Theme.safeEmerald : Theme.brewAmber)
    case .diagnostics:
      return .none
    }
  }

  /// 渲染侧边栏单行导航或操作条目。
  @ViewBuilder
  private func row(
    _ title: String,
    _ symbol: String,
    active: Bool,
    hover: Bool,
    indicator: SidebarRowIndicator = .none
  ) -> some View {
    let content = HStack(spacing: layout.narrow ? 6 : 8) {
      Image(systemName: symbol).font(.system(size: layout.narrow ? 14 : 15, weight: .medium))
        .foregroundStyle(active ? Theme.accentBlue : Theme.detail)
        .frame(width: layout.narrow ? 16 : 18).accessibilityHidden(true)
      Text(title)
        .font(.system(size: layout.narrow ? 12 : 13, weight: active ? .semibold : .medium))
        .foregroundStyle(active ? Theme.sidebarLabel : Theme.ink)
        .lineLimit(1)
        .allowsTightening(true)
        .minimumScaleFactor(0.8)
        .truncationMode(.tail)
        .layoutPriority(1)
      switch indicator {
      case .none:
        EmptyView()
      case .badge(let badge, let prominentBadge):
        Spacer(minLength: 2)
        Text(badge)
          .font(.system(size: layout.narrow ? 10 : 10.5, weight: .semibold).monospacedDigit())
          .foregroundStyle(prominentBadge ? Color.white : Theme.detail)
          .lineLimit(1)
          .fixedSize()
          .padding(.horizontal, layout.narrow ? 5 : 6)
          .frame(height: 18)
          .background(prominentBadge ? Theme.primaryButton : Theme.line, in: Capsule())
      case .statusDot(let color):
        Spacer(minLength: 2)
        Circle()
          .fill(color)
          .frame(width: 6, height: 6)
          .padding(.trailing, 3)
          .accessibilityHidden(true)
      }
    }
    .padding(.horizontal, layout.narrow ? 7 : 9)
    .frame(maxWidth: .infinity, minHeight: layout.short ? 31 : 34, alignment: .leading)
    .contentShape(Capsule())

    if active {
      if #available(macOS 26.0, *), !reduceTransparency {
        content
          .glassEffect(.regular.interactive(!reduceMotion), in: Capsule())
          .glassEffectID("sidebar-active", in: sidebarNamespace)
      } else {
        content.background(
          Theme.sidebarSelection.opacity(scheme == .dark ? 0.4 : 0.75),
          in: Capsule()
        )
      }
    } else {
      content.background(hover ? Theme.line : .clear, in: Capsule())
    }
  }

  @ViewBuilder
  private var sidebarBackdrop: some View {
    if #available(macOS 26.0, *) {
      let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(12)), isUniform: true)
      shape.fill(Theme.sidebar)
        .overlay { if !reduceTransparency { refraction.clipShape(shape) } }
        .overlay(shape.stroke(Theme.edge, lineWidth: 1).clipShape(shape))
        .shadow(color: .black.opacity(scheme == .dark ? 0.15 : 0.045), radius: 9, y: 4)
    } else {
      let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
      shape.fill(Theme.sidebar)
        .overlay { if !reduceTransparency { refraction.clipShape(shape) } }
        .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.5))
        .shadow(color: .black.opacity(scheme == .dark ? 0.15 : 0.045), radius: 9, y: 4)
    }
  }

  private var refraction: some View {
    GeometryReader { proxy in
      let dark = scheme == .dark
      let size = proxy.size
      ZStack {
        RadialGradient(
          colors: [Color.indigo.opacity(dark ? 0.20 : 0.12), .clear],
          center: UnitPoint(x: 1, y: 0.69), startRadius: 0, endRadius: 250
        )
        RadialGradient(
          colors: [Color.blue.opacity(dark ? 0.33 : 0.24), .clear],
          center: .bottomLeading, startRadius: 0, endRadius: 310
        )
        Circle()
          .fill(
            LinearGradient(
              colors: [.white.opacity(dark ? 0.04 : 0.36), .clear], startPoint: .top,
              endPoint: .center)
          )
          .frame(width: 460, height: 460)
          .position(x: size.width + 18, y: size.height * 0.67 + 230)
        Circle()
          .stroke(Color.white.opacity(dark ? 0.035 : 0.20), lineWidth: 1)
          .background(Circle().fill(Color.cyan.opacity(0.035)))
          .frame(width: 456, height: 456)
          .position(x: size.width - 230, y: size.height * 0.57 + 228)
      }
      .frame(width: size.width, height: size.height)
    }
    .allowsHitTesting(false)
  }
}
