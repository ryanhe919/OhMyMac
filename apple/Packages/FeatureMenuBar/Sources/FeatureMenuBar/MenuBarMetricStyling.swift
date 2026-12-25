// 集中提供菜单栏总览卡片与二级详情页共用的状态文案、语义配色与 Wi-Fi/电池展示解析工具。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 统一映射磁盘、内存、CPU、Wi-Fi 与电池状态的本地化文案与主题语义色。
enum MenuBarMetricStyling {
  /// 将 SMART 健康状态映射为紧凑本地化徽章文本。
  static func smartStatusText(_ status: SmartHealthStatus) -> String {
    switch status {
    case .verified: return L10n.tr("menubar.disk.smart.verified")
    case .failing: return L10n.tr("menubar.disk.smart.failing")
    case .unsupported, .unknown: return L10n.tr("menubar.disk.smart.unknown")
    }
  }

  /// 返回 SMART 健康状态对应的语义主题色。
  static func smartStatusTint(_ status: SmartHealthStatus) -> Color {
    switch status {
    case .verified: return Theme.safeEmerald
    case .failing: return Theme.dangerCoral
    case .unsupported, .unknown: return Theme.detail
    }
  }

  /// 将内存压力枚举转化为本地化标签文案。
  static func pressureText(_ level: MemoryPressureLevel) -> String {
    switch level {
    case .normal: return L10n.tr("menubar.memory.pressure.normal")
    case .warning: return L10n.tr("menubar.memory.pressure.warning")
    case .critical: return L10n.tr("menubar.memory.pressure.critical")
    case .unknown: return L10n.tr("menubar.memory.pressure.unknown")
    }
  }

  /// 返回内存压力等级对应的语义主题色。
  static func pressureTint(_ level: MemoryPressureLevel) -> Color {
    switch level {
    case .normal: return Theme.safeEmerald
    case .warning: return Theme.brewAmber
    case .critical: return Theme.dangerCoral
    case .unknown: return Theme.detail
    }
  }

  /// 返回 CPU 散热压力档位对应的语义主题色。
  static func thermalTint(_ level: MenuBarThermalLevel) -> Color {
    switch level {
    case .nominal: return Theme.accentBlue
    case .warm: return Theme.brewAmber
    case .hot: return Theme.dangerCoral
    }
  }

  /// 解析 Wi-Fi 当前连接标题，并在无定位权限隐藏 SSID 时优雅展示零弹窗隐私提示。
  static func resolvedWifiLabel(
    _ net: NetworkMetricsSnapshot?,
    includeInterfaceFallback: Bool
  ) -> String {
    guard let net, net.linkUp else {
      return L10n.tr("menubar.wifi.disconnected")
    }
    if let ssid = net.wifiSsid, !ssid.isEmpty {
      return ssid
    }
    if net.wifiSsidHiddenNoLocationPermission {
      return L10n.tr("menubar.wifi.connectedLocationPrivacy")
    }
    if includeInterfaceFallback, let iface = net.interfaceName, !iface.isEmpty {
      return L10n.tr("menubar.wifi.connectedInterface", iface)
    }
    return L10n.tr("menubar.wifi.connected")
  }

  /// 解析电池充放电或外接电源状态的本地化描述文案。
  static func batteryStatusText(_ battery: BatteryMetricsSnapshot?) -> String {
    if battery?.isCharging == true {
      return L10n.tr("menubar.battery.charging")
    }
    if battery?.isPluggedIn == true {
      return L10n.tr("menubar.battery.pluggedIn")
    }
    return L10n.tr("menubar.battery.onBattery")
  }
}

/// 具备玻璃材质表面、悬停高亮与钻取箭头的菜单栏交互监控卡片外壳。
struct MenuBarInteractiveCard<Content: View>: View {
  let title: String
  let systemImage: String
  let tint: Color
  let height: CGFloat
  let action: () -> Void
  let content: Content

  @State private var isHovered = false

  /// 初始化菜单栏监控卡片外壳的标题、图标、着色、高度、点击动作与正文内容。
  init(
    title: String,
    systemImage: String,
    tint: Color,
    height: CGFloat,
    action: @escaping () -> Void,
    @ViewBuilder content: () -> Content
  ) {
    self.title = title
    self.systemImage = systemImage
    self.tint = tint
    self.height = height
    self.action = action
    self.content = content()
  }

  var body: some View {
    Button(action: action) {
      GlassSurfaceCard(
        padding: 11,
        cornerRadius: 14,
        tint: isHovered ? tint : nil,
        isHighlighted: isHovered
      ) {
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 6) {
            Image(systemName: systemImage)
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(tint)
              .frame(width: 22, height: 22)
              .background(
                tint.opacity(0.14),
                in: RoundedRectangle(cornerRadius: 7, style: .continuous)
              )

            Text(title)
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
              .truncationMode(.tail)
              .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Image(systemName: "chevron.right")
              .font(.system(size: 9.5, weight: .semibold))
              .foregroundStyle(Theme.detail.opacity(0.65))
          }

          content
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
      }
      .frame(height: height)
      .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
    .buttonStyle(.plain)
    .onHover { hovering in
      isHovered = hovering
    }
    .accessibilityLabel(title)
  }
}
