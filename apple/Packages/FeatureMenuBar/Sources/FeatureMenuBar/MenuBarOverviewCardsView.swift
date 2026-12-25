// 渲染菜单栏伴侣下拉面板的八大可点击监控摘要卡片（支持笔记本八卡与台式机自动隐藏电池七卡平衡排版）。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载八大（台式机自动隐藏电池后七大）交互式 Liquid Glass 监控卡片的网格总览视图。
struct MenuBarOverviewGridView: View {
  let store: MenuBarStore

  private let columns = [
    GridItem(.flexible(), spacing: 10),
    GridItem(.flexible(), spacing: 10),
  ]

  var body: some View {
    let cards = store.visibleCards
    let hasTrailingFullWidthCard = cards.count % 2 == 1
    let pairedCards = hasTrailingFullWidthCard ? Array(cards.dropLast()) : cards
    let trailingCard = hasTrailingFullWidthCard ? cards.last : nil

    VStack(spacing: 10) {
      LazyVGrid(columns: columns, spacing: 10) {
        ForEach(pairedCards) { card in
          cardTile(for: card, isFullWidth: false)
        }
      }
      if let trailingCard {
        cardTile(for: trailingCard, isFullWidth: true)
      }
    }
  }

  /// 为指定监控卡片构建可点击、带悬停高亮的玻璃摘要卡片。
  private func cardTile(for kind: MenuBarCardKind, isFullWidth: Bool) -> some View {
    MenuBarInteractiveCard(
      title: resolvedTitle(for: kind),
      systemImage: resolvedSymbol(for: kind),
      tint: cardTint(for: kind),
      height: isFullWidth ? 84 : 104,
      action: { store.openDetail(kind) },
      content: { cardContent(for: kind, isFullWidth: isFullWidth) }
    )
  }

  /// 按监控卡片类别渲染对应的实时数值、迷你进度条或波形图摘要内容。
  @ViewBuilder
  private func cardContent(for kind: MenuBarCardKind, isFullWidth: Bool) -> some View {
    switch kind {
    case .macintoshHD:
      diskCardBody
    case .protection:
      protectionCardBody
    case .memory:
      memoryCardBody
    case .cpu:
      cpuCardBody
    case .wifi:
      wifiCardBody
    case .battery:
      batteryCardBody
    case .trash:
      trashCardBody
    case .connectedDevices:
      devicesCardBody(isFullWidth: isFullWidth)
    }
  }

  private var diskCardBody: some View {
    let disk = store.snapshot?.disk
    let total = max(UInt64(1), disk?.totalBytes ?? 1)
    let used = disk?.usedBytes ?? 0
    let purgeable = min(disk?.purgeableBytes ?? 0, used)
    let solidUsed = used &- purgeable
    let availText = MenuBarFormatters.formatDiskBytes(disk?.availableBytes ?? 0)
    let totalText = MenuBarFormatters.formatDiskBytes(disk?.totalBytes ?? 0)
    let tempText = MenuBarFormatters.formatTemperature(disk?.temperatureCelsius)
    let smartBadge = smartStatusText(disk?.smartStatus ?? .unknown)

    return VStack(alignment: .leading, spacing: 6) {
      HStack(alignment: .firstTextBaseline, spacing: 4) {
        Text(availText)
          .font(.system(size: 17, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .lineLimit(1)
          .minimumScaleFactor(0.78)
        Text(L10n.tr("menubar.card.disk.freeSuffix"))
          .font(.system(size: 10.5, weight: .medium))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
        Spacer(minLength: 0)
      }

      MenuBarSegmentedBar(
        segments: [
          MenuBarProgressSegment(
            id: "solid",
            fraction: Double(solidUsed) / Double(total),
            color: Theme.accentBlue
          ),
          MenuBarProgressSegment(
            id: "purgeable",
            fraction: Double(purgeable) / Double(total),
            color: Theme.caskViolet.opacity(0.85)
          ),
        ],
        height: 5
      )

      HStack(spacing: 4) {
        Text(smartBadge)
          .font(.system(size: 10, weight: .medium))
          .foregroundStyle(
            disk?.smartStatus == .failing ? Theme.dangerCoral : Theme.safeEmerald
          )
          .lineLimit(1)
        Spacer(minLength: 2)
        Text(tempText ?? totalText)
          .font(.system(size: 10, weight: .medium))
          .monospacedDigit()
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
      }
    }
  }

  private var protectionCardBody: some View {
    let summary = store.protectionSummary
    let headline: String = {
      if !summary.isLoaded {
        return L10n.tr("menubar.card.protection.ready")
      }
      if summary.highRiskAppCount > 0 {
        return L10n.tr("menubar.card.protection.highRiskCount", Int64(summary.highRiskAppCount))
      }
      return L10n.tr("menubar.card.protection.protected")
    }()
    let subtitle = L10n.tr("menubar.card.protection.threatDbPlanned")

    return VStack(alignment: .leading, spacing: 5) {
      Text(headline)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(summary.highRiskAppCount > 0 ? Theme.brewAmber : Theme.ink)
        .lineLimit(1)
        .minimumScaleFactor(0.82)

      Text(L10n.tr("menubar.card.protection.grantsSummary", Int64(summary.totalAllowedGrants)))
        .font(.system(size: 10.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)

      Text(subtitle)
        .font(.system(size: 9.5, weight: .medium))
        .foregroundStyle(Theme.storeIndigo)
        .lineLimit(1)
        .truncationMode(.tail)
        .help(subtitle)
    }
  }

  private var memoryCardBody: some View {
    let mem = store.snapshot?.memory
    let total = max(UInt64(1), mem?.totalBytes ?? 1)
    let usedText = MenuBarFormatters.formatMemoryBytes(mem?.usedBytes ?? 0)
    let totalText = MenuBarFormatters.formatMemoryBytes(mem?.totalBytes ?? 0)
    let pressure = mem?.pressure ?? .unknown

    return VStack(alignment: .leading, spacing: 6) {
      HStack(alignment: .firstTextBaseline, spacing: 4) {
        Text(usedText)
          .font(.system(size: 17, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .lineLimit(1)
          .minimumScaleFactor(0.78)
        Text("/ \(totalText)")
          .font(.system(size: 10.5, weight: .medium))
          .monospacedDigit()
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
        Spacer(minLength: 0)
      }

      MenuBarSegmentedBar(
        segments: [
          MenuBarProgressSegment(
            id: "active",
            fraction: Double(mem?.activeBytes ?? 0) / Double(total),
            color: Theme.accentBlue
          ),
          MenuBarProgressSegment(
            id: "wired",
            fraction: Double(mem?.wiredBytes ?? 0) / Double(total),
            color: Theme.brewAmber
          ),
          MenuBarProgressSegment(
            id: "compressed",
            fraction: Double(mem?.compressedBytes ?? 0) / Double(total),
            color: Theme.caskViolet
          ),
        ],
        height: 5
      )

      HStack(spacing: 4) {
        Text(pressureBadgeText(pressure))
          .font(.system(size: 10, weight: .semibold))
          .foregroundStyle(pressureColor(pressure))
          .lineLimit(1)
        Spacer(minLength: 2)
        Text(L10n.tr("menubar.card.memory.pressureLabel"))
          .font(.system(size: 10))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
      }
    }
  }

  private var cpuCardBody: some View {
    let cpu = store.snapshot?.cpu
    let usage = cpu?.totalUsagePercent ?? 0
    let historyValues = store.metricsCoordinator.cpuHistory.samples.map {
      Double($0.totalUsagePercent)
    }
    let tempText = MenuBarFormatters.formatTemperature(cpu?.temperatureCelsius)
    let thermal = MenuBarFormatters.classifyThermalLevel(
      temperatureCelsius: cpu?.temperatureCelsius,
      usagePercent: usage
    )

    return VStack(alignment: .leading, spacing: 5) {
      HStack(alignment: .firstTextBaseline, spacing: 4) {
        Text(String(format: "%.0f%%", usage))
          .font(.system(size: 17, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .lineLimit(1)
        Spacer(minLength: 2)
        Text(tempText ?? thermal.displayName)
          .font(.system(size: 10.5, weight: .medium))
          .monospacedDigit()
          .foregroundStyle(thermalColor(thermal))
          .lineLimit(1)
      }

      MenuBarSparklineView(
        values: historyValues.isEmpty ? [Double(usage), Double(usage)] : historyValues,
        maxValue: 100.0,
        tint: thermalColor(thermal)
      )
      .frame(height: 28)
    }
  }

  private var wifiCardBody: some View {
    let net = store.snapshot?.network
    let ssidDisplay = resolvedWifiLabel(net)
    let downRate = MenuBarFormatters.formatTransferRate(net?.downloadBytesPerSec ?? 0)
    let upRate = MenuBarFormatters.formatTransferRate(net?.uploadBytesPerSec ?? 0)

    return VStack(alignment: .leading, spacing: 5) {
      Text(ssidDisplay)
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(net?.linkUp == true ? Theme.ink : Theme.detail)
        .lineLimit(2)
        .fixedSize(horizontal: false, vertical: true)
        .help(ssidDisplay)

      Spacer(minLength: 0)

      HStack(spacing: 6) {
        HStack(spacing: 2) {
          Image(systemName: "arrow.down")
            .font(.system(size: 9, weight: .bold))
          Text(downRate)
            .font(.system(size: 10, weight: .semibold))
            .monospacedDigit()
        }
        .foregroundStyle(Theme.accentBlue)
        .lineLimit(1)
        .minimumScaleFactor(0.8)

        Spacer(minLength: 2)

        HStack(spacing: 2) {
          Image(systemName: "arrow.up")
            .font(.system(size: 9, weight: .bold))
          Text(upRate)
            .font(.system(size: 10, weight: .semibold))
            .monospacedDigit()
        }
        .foregroundStyle(Theme.safeEmerald)
        .lineLimit(1)
        .minimumScaleFactor(0.8)
      }
    }
  }

  private var batteryCardBody: some View {
    let bat = store.snapshot?.battery
    let percent = bat?.chargePercent ?? 0
    let health = bat?.maxCapacityPercent
    let statusText: String = {
      if bat?.isCharging == true {
        return L10n.tr("menubar.battery.charging")
      }
      if bat?.isPluggedIn == true {
        return L10n.tr("menubar.battery.pluggedIn")
      }
      return L10n.tr("menubar.battery.onBattery")
    }()

    return VStack(alignment: .leading, spacing: 6) {
      HStack(alignment: .firstTextBaseline, spacing: 4) {
        Text("\(percent)%")
          .font(.system(size: 17, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .lineLimit(1)
        Spacer(minLength: 2)
        if let health {
          Text(L10n.tr("menubar.card.battery.healthShort", Int64(health.rounded())))
            .font(.system(size: 10, weight: .medium))
            .monospacedDigit()
            .foregroundStyle(health < 80 ? Theme.brewAmber : Theme.safeEmerald)
            .lineLimit(1)
        }
      }

      MenuBarSegmentedBar(
        segments: [
          MenuBarProgressSegment(
            id: "charge",
            fraction: Double(percent) / 100.0,
            color: percent <= 20 ? Theme.dangerCoral : Theme.safeEmerald
          )
        ],
        height: 5
      )

      Text(statusText)
        .font(.system(size: 10.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
    }
  }

  private var trashCardBody: some View {
    let bytes = store.snapshot?.trashTotalBytes ?? 0
    let isEmpty = bytes == 0

    return VStack(alignment: .leading, spacing: 6) {
      Text(isEmpty ? L10n.tr("menubar.trash.empty") : MenuBarFormatters.formatDiskBytes(bytes))
        .font(.system(size: 17, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(isEmpty ? Theme.detail : Theme.ink)
        .lineLimit(1)
        .minimumScaleFactor(0.78)

      Text(
        isEmpty
          ? L10n.tr("menubar.card.trash.cleanHint")
          : L10n.tr("menubar.card.trash.reclaimableHint")
      )
      .font(.system(size: 10.5))
      .foregroundStyle(isEmpty ? Theme.safeEmerald : Theme.brewAmber)
      .lineLimit(1)
      .truncationMode(.tail)
    }
  }

  /// 渲染外置磁盘与蓝牙外设总览内容（在台式机七卡模式下自动采用横向紧凑布局）。
  private func devicesCardBody(isFullWidth: Bool) -> some View {
    let diskCount = store.externalDisks.count
    let btDevices = store.bluetoothDevices
    let totalCount = diskCount + btDevices.count

    return Group {
      if isFullWidth {
        HStack(spacing: 12) {
          Text(
            totalCount == 0
              ? L10n.tr("menubar.devices.noneConnected")
              : L10n.tr(
                "menubar.card.devices.countSummary", Int64(diskCount), Int64(btDevices.count))
          )
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(totalCount == 0 ? Theme.detail : Theme.ink)
          .lineLimit(1)

          Spacer(minLength: 4)

          if let firstBt = btDevices.first, let pct = firstBt.batteryPercent {
            StatusBadge(
              "\(firstBt.name) \(pct)%",
              systemImage: "battery.75percent",
              tint: pct <= 20 ? Theme.dangerCoral : Theme.safeEmerald,
              maxWidth: 130
            )
          }
        }
      } else {
        VStack(alignment: .leading, spacing: 5) {
          Text(
            totalCount == 0
              ? L10n.tr("menubar.devices.noneConnected")
              : L10n.tr("menubar.card.devices.totalCount", Int64(totalCount))
          )
          .font(.system(size: 15, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .foregroundStyle(totalCount == 0 ? Theme.detail : Theme.ink)
          .lineLimit(1)

          if let firstBt = btDevices.first, let pct = firstBt.batteryPercent {
            Text("\(firstBt.name) · \(pct)%")
              .font(.system(size: 10.5, weight: .medium))
              .monospacedDigit()
              .foregroundStyle(pct <= 20 ? Theme.dangerCoral : Theme.safeEmerald)
              .lineLimit(1)
              .truncationMode(.tail)
          } else {
            Text(
              L10n.tr("menubar.card.devices.countSummary", Int64(diskCount), Int64(btDevices.count))
            )
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
          }
        }
      }
    }
  }

  /// 解析当前卡片展示标题（启动卷优先展示真实卷名称）。
  private func resolvedTitle(for kind: MenuBarCardKind) -> String {
    if kind == .macintoshHD, let name = store.snapshot?.disk.volumeName, !name.isEmpty {
      return name
    }
    return kind.title
  }

  /// 根据电池充电状态等动态数据返回最贴切的系统图标名称。
  private func resolvedSymbol(for kind: MenuBarCardKind) -> String {
    if kind == .battery {
      if store.snapshot?.battery.isCharging == true {
        return "battery.100percent.bolt"
      }
      let pct = store.snapshot?.battery.chargePercent ?? 75
      if pct <= 20 { return "battery.25percent" }
      if pct >= 90 { return "battery.100percent" }
      return "battery.75percent"
    }
    if kind == .wifi && store.snapshot?.network.linkUp == false {
      return "wifi.slash"
    }
    return kind.systemImage
  }

  /// 为每类监控卡片分配统一的语义强调主题色。
  private func cardTint(for kind: MenuBarCardKind) -> Color {
    switch kind {
    case .macintoshHD: return Theme.accentBlue
    case .protection: return Theme.storeIndigo
    case .memory: return Theme.caskViolet
    case .cpu: return Theme.accentBlue
    case .wifi: return Theme.safeEmerald
    case .battery: return Theme.safeEmerald
    case .trash: return Theme.brewAmber
    case .connectedDevices: return Theme.storeIndigo
    }
  }

  /// 将 SMART 健康状态枚举转化为紧凑本地化状态文本。
  private func smartStatusText(_ status: SmartHealthStatus) -> String {
    switch status {
    case .verified: return L10n.tr("menubar.disk.smart.verified")
    case .failing: return L10n.tr("menubar.disk.smart.failing")
    case .unsupported, .unknown: return L10n.tr("menubar.disk.smart.unknown")
    }
  }

  /// 将内存压力枚举转化为本地化标签文本。
  private func pressureBadgeText(_ level: MemoryPressureLevel) -> String {
    switch level {
    case .normal: return L10n.tr("menubar.memory.pressure.normal")
    case .warning: return L10n.tr("menubar.memory.pressure.warning")
    case .critical: return L10n.tr("menubar.memory.pressure.critical")
    case .unknown: return L10n.tr("menubar.memory.pressure.unknown")
    }
  }

  /// 返回内存压力等级对应的语义颜色。
  private func pressureColor(_ level: MemoryPressureLevel) -> Color {
    switch level {
    case .normal: return Theme.safeEmerald
    case .warning: return Theme.brewAmber
    case .critical: return Theme.dangerCoral
    case .unknown: return Theme.detail
    }
  }

  /// 返回 CPU 散热压力档位对应的语义颜色。
  private func thermalColor(_ level: MenuBarThermalLevel) -> Color {
    switch level {
    case .nominal: return Theme.accentBlue
    case .warm: return Theme.brewAmber
    case .hot: return Theme.dangerCoral
    }
  }

  /// 解析 Wi-Fi 卡片的 SSID 展示文案（未授权定位隐私时优雅显示隐私提示且零弹窗）。
  private func resolvedWifiLabel(_ net: NetworkMetricsSnapshot?) -> String {
    guard let net, net.linkUp else {
      return L10n.tr("menubar.wifi.disconnected")
    }
    if let ssid = net.wifiSsid, !ssid.isEmpty {
      return ssid
    }
    if net.wifiSsidHiddenNoLocationPermission {
      return L10n.tr("menubar.wifi.connectedLocationPrivacy")
    }
    if let iface = net.interfaceName, !iface.isEmpty {
      return L10n.tr("menubar.wifi.connectedInterface", iface)
    }
    return L10n.tr("menubar.wifi.connected")
  }
}

/// 具备玻璃材质表面、悬停高亮与钻取箭头的菜单栏交互监控卡片外壳。
private struct MenuBarInteractiveCard<Content: View>: View {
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
