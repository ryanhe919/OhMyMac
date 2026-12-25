// 实现菜单栏伴侣二级详情页（第二组）：Wi-Fi 网络测速、Battery 电池、Trash 二次确认清倒与 Connected Devices 外置设备。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示 Wi-Fi 接口详情、定位隐私降级 SSID、信号强度条、实时吞吐走势与按需网络测速的二级详情页。
struct MenuBarWifiDetailView: View {
  let store: MenuBarStore

  var body: some View {
    let net = store.snapshot?.network
    let samples = store.metricsCoordinator.networkHistory.samples
    let downSeries = samples.map { Double($0.downloadBytesPerSec) }
    let upSeries = samples.map { Double($0.uploadBytesPerSec) }
    let rssiFraction = MenuBarFormatters.wifiSignalFraction(rssiDbm: net?.wifiRssiDbm)
    let isTesting = store.metricsCoordinator.isRunningSpeedTest
    let ssidTitle = MenuBarMetricStyling.resolvedWifiLabel(net, includeInterfaceFallback: false)

    VStack(spacing: 10) {
      GlassSurfaceCard(padding: 13, cornerRadius: 14) {
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text(ssidTitle)
              .font(.system(size: 14, weight: .semibold))
              .lineLimit(1)
              .truncationMode(.tail)
              .help(ssidTitle)
            Spacer(minLength: 6)
            StatusBadge(
              net?.linkUp == true
                ? L10n.tr("menubar.wifi.online") : L10n.tr("menubar.wifi.disconnected"),
              tint: net?.linkUp == true ? Theme.safeEmerald : Theme.detail
            )
          }

          MenuBarDualSparklineView(
            primaryValues: downSeries.isEmpty
              ? [Double(net?.downloadBytesPerSec ?? 0), Double(net?.downloadBytesPerSec ?? 0)]
              : downSeries,
            secondaryValues: upSeries.isEmpty
              ? [Double(net?.uploadBytesPerSec ?? 0), Double(net?.uploadBytesPerSec ?? 0)]
              : upSeries
          )
          .frame(height: 46)

          VStack(spacing: 5) {
            MenuBarMetricRow(
              L10n.tr("menubar.wifi.interface"),
              value: net?.interfaceName ?? "—"
            )
            MenuBarMetricRow(
              L10n.tr("menubar.wifi.localIP"),
              value: net?.localIP ?? "—"
            )
            MenuBarMetricRow(
              L10n.tr("menubar.wifi.liveThroughput"),
              value:
                "↓ \(MenuBarFormatters.formatTransferRate(net?.downloadBytesPerSec ?? 0))  ↑ \(MenuBarFormatters.formatTransferRate(net?.uploadBytesPerSec ?? 0))"
            )
            if let rssi = net?.wifiRssiDbm {
              VStack(alignment: .leading, spacing: 4) {
                MenuBarMetricRow(L10n.tr("menubar.wifi.signal"), value: "\(rssi) dBm")
                MenuBarSegmentedBar(
                  segments: [
                    MenuBarProgressSegment(
                      id: "rssi",
                      fraction: rssiFraction,
                      color: rssiFraction > 0.55 ? Theme.safeEmerald : Theme.brewAmber
                    )
                  ],
                  height: 5
                )
              }
            }
          }
        }
      }

      speedTestCard(isTesting: isTesting)
    }
  }

  /// 渲染按需测速结果摘要卡片及开始/取消测速操作按钮（重试失败时始终同时披露最新错误）。
  private func speedTestCard(isTesting: Bool) -> some View {
    GlassSurfaceCard(padding: 13, cornerRadius: 14) {
      VStack(alignment: .leading, spacing: 9) {
        HStack {
          Text(L10n.tr("menubar.wifi.speedTestTitle"))
            .font(.system(size: 12, weight: .semibold))
          Spacer()
          if isTesting {
            ProgressView().controlSize(.small)
          }
        }

        if let result = store.metricsCoordinator.lastSpeedTestResult {
          HStack(spacing: 10) {
            speedMetricBlock(
              title: L10n.tr("menubar.wifi.download"),
              value: MenuBarFormatters.formatMbps(result.downloadMbps),
              tint: Theme.accentBlue
            )
            speedMetricBlock(
              title: L10n.tr("menubar.wifi.upload"),
              value: MenuBarFormatters.formatMbps(result.uploadMbps),
              tint: Theme.safeEmerald
            )
            if let rpm = result.responsivenessRpm {
              speedMetricBlock(
                title: L10n.tr("menubar.wifi.rpm"),
                value: "\(rpm) RPM",
                tint: Theme.storeIndigo
              )
            }
          }
        } else if store.metricsCoordinator.lastSpeedTestError == nil {
          Text(L10n.tr("menubar.wifi.speedTestHint"))
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
        }

        if let err = store.metricsCoordinator.lastSpeedTestError, !err.isEmpty {
          Text(err)
            .font(.system(size: 11))
            .foregroundStyle(Theme.dangerCoral)
            .fixedSize(horizontal: false, vertical: true)
        }

        Button {
          Task { await store.toggleSpeedTest() }
        } label: {
          Label(
            isTesting
              ? L10n.tr("menubar.wifi.action.cancelSpeedTest")
              : L10n.tr("menubar.wifi.action.runSpeedTest"),
            systemImage: isTesting ? "xmark.circle.fill" : "speedometer"
          )
        }
        .buttonStyle(MacButtonStyle(isTesting ? .destructive : .primary, wide: true))
      }
    }
  }

  /// 渲染测速结果的单列指标展示块。
  private func speedMetricBlock(title: String, value: String, tint: Color) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(title).font(.system(size: 10)).foregroundStyle(Theme.detail).lineLimit(1)
      Text(value)
        .font(.system(size: 13, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
        .lineLimit(1)
        .minimumScaleFactor(0.8)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }
}

/// 展示笔记本内置电池健康度、循环次数、充放电功率、温度与剩余续航的二级详情页。
struct MenuBarBatteryDetailView: View {
  let store: MenuBarStore

  var body: some View {
    let bat = store.snapshot?.battery
    let percent = bat?.chargePercent ?? 0

    GlassSurfaceCard(padding: 13, cornerRadius: 14) {
      VStack(alignment: .leading, spacing: 9) {
        HStack(alignment: .firstTextBaseline) {
          Text("\(percent)%")
            .font(.system(size: 24, weight: .semibold, design: .rounded))
            .monospacedDigit()
          Spacer()
          StatusBadge(
            MenuBarMetricStyling.batteryStatusText(bat),
            tint: Theme.safeEmerald
          )
        }

        MenuBarSegmentedBar(
          segments: [
            MenuBarProgressSegment(
              id: "battery",
              fraction: Double(percent) / 100.0,
              color: percent <= 20 ? Theme.dangerCoral : Theme.safeEmerald
            )
          ],
          height: 7
        )

        VStack(spacing: 5) {
          if let health = bat?.maxCapacityPercent {
            MenuBarMetricRow(
              L10n.tr("menubar.battery.health"),
              value: String(format: "%.1f%%", health),
              valueColor: health < 80 ? Theme.brewAmber : Theme.safeEmerald
            )
          }
          if let cycles = bat?.cycleCount {
            MenuBarMetricRow(L10n.tr("menubar.battery.cycles"), value: "\(cycles)")
          }
          if let watts = bat?.powerWatts {
            MenuBarMetricRow(
              L10n.tr("menubar.battery.power"),
              value: String(format: "%.1f W", watts)
            )
          }
          if let temp = MenuBarFormatters.formatTemperature(bat?.temperatureCelsius) {
            MenuBarMetricRow(L10n.tr("menubar.battery.temperature"), value: temp)
          }
          if let remaining = MenuBarFormatters.formatTimeRemaining(bat?.timeRemainingMins) {
            MenuBarMetricRow(L10n.tr("menubar.battery.timeRemaining"), value: remaining)
          }
          if let condition = bat?.condition, !condition.isEmpty {
            MenuBarMetricRow(L10n.tr("menubar.battery.condition"), value: condition)
          }
        }
      }
    }
  }
}

/// 展示全卷废纸篓总占用、涉及卷清单并提供显式不可逆二次确认清倒流程的二级详情页。
struct MenuBarTrashDetailView: View {
  let store: MenuBarStore

  var body: some View {
    let bytes = store.displayedTrashTotalBytes
    let isEmpty = bytes == 0
    let targets = store.resolvedTrashTargets

    VStack(spacing: 10) {
      GlassSurfaceCard(padding: 13, cornerRadius: 14) {
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text(
              isEmpty ? L10n.tr("menubar.trash.empty") : MenuBarFormatters.formatDiskBytes(bytes)
            )
            .font(.system(size: 22, weight: .semibold, design: .rounded))
            .monospacedDigit()
            Spacer()
            StatusBadge(
              isEmpty
                ? L10n.tr("menubar.trash.statusEmpty")
                : L10n.tr("menubar.trash.statusReclaimable"),
              tint: isEmpty ? Theme.safeEmerald : Theme.brewAmber
            )
          }

          Text(L10n.tr("menubar.trash.detailDesc"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)

          if !targets.isEmpty {
            MacRule()
            VStack(alignment: .leading, spacing: 4) {
              Text(L10n.tr("menubar.trash.volumesSection"))
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(Theme.detail)
              ForEach(targets) { target in
                MenuBarMetricRow(target.volumeLabel, value: target.path, valueColor: Theme.detail)
              }
            }
          }
        }
      }

      if let pending = store.pendingTrashConfirmation {
        confirmationCard(for: pending)
      } else {
        Button {
          store.requestEmptyTrashConfirmation()
        } label: {
          Label(L10n.tr("menubar.trash.action.emptyTrash"), systemImage: "trash.slash.fill")
        }
        .buttonStyle(MacButtonStyle(.destructive, wide: true))
        .disabled(isEmpty || targets.isEmpty || store.isEmptyingTrash)
      }
    }
  }

  /// 渲染内联不可逆清倒废纸篓冻结快照二次确认面板（绝不允许单击直接清空）。
  private func confirmationCard(for pending: MenuBarTrashConfirmation) -> some View {
    let sizeText = MenuBarFormatters.formatDiskBytes(pending.totalBytes)
    let volumeNames = pending.targets.map(\.volumeLabel).joined(separator: " · ")

    return GlassSurfaceCard(
      padding: 13,
      cornerRadius: 14,
      tint: Theme.dangerCoral,
      isHighlighted: true
    ) {
      VStack(alignment: .leading, spacing: 9) {
        HStack(spacing: 6) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(Theme.dangerCoral)
          Text(L10n.tr("menubar.trash.confirmTitle"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.dangerCoral)
        }

        Text(L10n.tr("menubar.trash.confirmMessage", sizeText, volumeNames))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)

        HStack(spacing: 8) {
          Button(L10n.tr("common.cancel")) {
            store.cancelEmptyTrashConfirmation()
          }
          .buttonStyle(MacButtonStyle(.secondary, wide: true))
          .disabled(store.isEmptyingTrash)

          Button {
            Task { _ = await store.confirmAndEmptyTrash() }
          } label: {
            HStack(spacing: 5) {
              if store.isEmptyingTrash {
                ProgressView().controlSize(.small)
              }
              Text(
                store.isEmptyingTrash
                  ? L10n.tr("menubar.trash.action.emptying")
                  : L10n.tr("menubar.trash.action.confirmEmpty")
              )
            }
          }
          .buttonStyle(MacButtonStyle(.destructive, wide: true))
          .disabled(store.isEmptyingTrash)
        }
      }
    }
  }
}

/// 展示外置物理存储卷（容量、隐藏服务文件清理、安全弹出）与蓝牙外设电量的二级详情页。
struct MenuBarConnectedDevicesDetailView: View {
  let store: MenuBarStore

  var body: some View {
    let disks = store.externalDisks
    let btDevices = store.bluetoothDevices

    VStack(spacing: 10) {
      if disks.isEmpty && btDevices.isEmpty {
        GlassSurfaceCard(padding: 18, cornerRadius: 14) {
          VStack(spacing: 6) {
            Image(systemName: "externaldrive.badge.questionmark")
              .font(.system(size: 22))
              .foregroundStyle(Theme.detail)
            Text(L10n.tr("menubar.devices.emptyTitle"))
              .font(.system(size: 13, weight: .semibold))
            Text(L10n.tr("menubar.devices.emptySubtitle"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
              .multilineTextAlignment(.center)
          }
          .frame(maxWidth: .infinity)
        }
      }

      if !disks.isEmpty {
        VStack(alignment: .leading, spacing: 6) {
          Text(L10n.tr("menubar.devices.drivesSection"))
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(Theme.detail)
          ForEach(disks) { disk in
            externalDiskCard(disk)
          }
        }
      }

      if !btDevices.isEmpty {
        VStack(alignment: .leading, spacing: 6) {
          Text(L10n.tr("menubar.devices.bluetoothSection"))
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(Theme.detail)
          GlassSurfaceCard(padding: 12, cornerRadius: 14) {
            VStack(spacing: 9) {
              ForEach(btDevices) { device in
                bluetoothRow(device)
              }
            }
          }
        }
      }
    }
    .onChange(of: disks.compactMap(\.mountPath)) { _, _ in
      store.refreshExternalVolumePreviewsIfNeeded()
    }
  }

  /// 渲染单个外置物理存储卷的容量条、隐藏服务文件预检提示与清理/安全弹出操作按钮。
  private func externalDiskCard(_ disk: ExternalDeviceMetric) -> some View {
    let total = max(UInt64(1), disk.totalBytes ?? 1)
    let avail = disk.availableBytes ?? 0
    let used = total > avail ? total &- avail : 0
    let path = disk.mountPath ?? ""
    let preview = store.externalVolumePreviews[path]
    let isBusy = store.busyVolumePaths.contains(path)

    return GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Image(systemName: "externaldrive.fill")
            .foregroundStyle(Theme.accentBlue)
          VStack(alignment: .leading, spacing: 1) {
            TruncatedTooltipText(
              disk.name,
              font: .system(size: 12.5, weight: .semibold),
              color: Theme.ink
            )
            TruncatedTooltipText(
              path,
              font: .system(size: 10.5, design: .monospaced),
              color: Theme.detail,
              truncationMode: .middle
            )
          }
          Spacer(minLength: 4)
          if let totalBytes = disk.totalBytes {
            Text(
              "\(MenuBarFormatters.formatDiskBytes(avail)) / \(MenuBarFormatters.formatDiskBytes(totalBytes))"
            )
            .font(.system(size: 10.5, weight: .medium))
            .monospacedDigit()
            .foregroundStyle(Theme.detail)
          }
        }

        if disk.totalBytes != nil {
          MenuBarSegmentedBar(
            segments: [
              MenuBarProgressSegment(
                id: "disk-used",
                fraction: Double(used) / Double(total),
                color: Theme.accentBlue
              )
            ],
            height: 5
          )
        }

        if let preview {
          Text(
            L10n.tr(
              "menubar.devices.hiddenPreview",
              Int64(preview.candidates.count),
              MenuBarFormatters.formatDiskBytes(preview.totalBytes)
            )
          )
          .font(.system(size: 10.5))
          .foregroundStyle(Theme.detail)
        }

        HStack(spacing: 8) {
          Button {
            Task { _ = await store.cleanHiddenFiles(forVolumePath: path) }
          } label: {
            Label(L10n.tr("menubar.devices.action.cleanHidden"), systemImage: "sparkles")
          }
          .buttonStyle(MacButtonStyle(.secondary, wide: true))
          .disabled(path.isEmpty || isBusy)

          Button {
            Task { _ = await store.safeEjectVolume(at: path, displayName: disk.name) }
          } label: {
            Label(L10n.tr("menubar.devices.action.safeEject"), systemImage: "eject.fill")
          }
          .buttonStyle(MacButtonStyle(.primary, wide: true))
          .disabled(path.isEmpty || isBusy)
        }
      }
    }
  }

  /// 渲染单个蓝牙外设名称、电量进度条与百分比徽章。
  private func bluetoothRow(_ device: ExternalDeviceMetric) -> some View {
    let pct = device.batteryPercent ?? 0
    let tint = pct <= 20 ? Theme.dangerCoral : Theme.safeEmerald

    return VStack(alignment: .leading, spacing: 4) {
      HStack {
        Image(systemName: "wave.3.right")
          .font(.system(size: 11))
          .foregroundStyle(Theme.storeIndigo)
        TruncatedTooltipText(
          device.name,
          font: .system(size: 12, weight: .medium),
          color: Theme.ink
        )
        Spacer(minLength: 6)
        Text("\(pct)%")
          .font(.system(size: 11.5, weight: .semibold))
          .monospacedDigit()
          .foregroundStyle(tint)
      }
      MenuBarSegmentedBar(
        segments: [
          MenuBarProgressSegment(
            id: device.id,
            fraction: Double(pct) / 100.0,
            color: tint
          )
        ],
        height: 4
      )
    }
  }
}
