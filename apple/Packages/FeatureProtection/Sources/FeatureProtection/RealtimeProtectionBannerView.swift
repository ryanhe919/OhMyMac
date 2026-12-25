// 恶意软件查杀页顶部的实时防护状态卡、增量扫描按钮与实时威胁一键隔离告警横幅视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示轻量级实时监控开关、增量扫描快捷操作与活跃实时威胁告警横幅的组合组件。
struct RealtimeProtectionBannerView: View {
  @Bindable var store: MalwareStore
  @Environment(\.macLayout) private var layout

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      monitorStatusCard

      if !store.activeRealtimeAlerts.isEmpty {
        if store.realtimeConfig.autoNotify {
          liveAlertBanner
        } else {
          quietAlertStrip
        }
      }
    }
  }

  private var monitorStatusCard: some View {
    let active = store.realtimeStatus.isRunning
    let accent = active ? Theme.safeEmerald : Theme.detail
    let skippedCount =
      store.lastIncrementalReport?.skippedUnmodifiedCount
      ?? store.realtimeStatus.lastIncrementalSkippedUnmodified

    return GlassSurfaceCard(
      padding: 13,
      cornerRadius: 15,
      tint: active ? Theme.safeEmerald : Theme.accentBlue,
      isHighlighted: active
    ) {
      VStack(alignment: .leading, spacing: 8) {
        if layout.narrow {
          VStack(alignment: .leading, spacing: 8) {
            monitorHeaderLine(active: active, accent: accent)
            monitorControlsLine(skippedCount: skippedCount)
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        } else {
          HStack(alignment: .center, spacing: 10) {
            monitorHeaderLine(active: active, accent: accent)
            Spacer(minLength: 6)
            monitorControlsLine(skippedCount: skippedCount)
          }
        }

        monitorDetailsLine(active: active)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  /// 渲染实时防护标题图标与运行中/已暂停状态徽章。
  private func monitorHeaderLine(active: Bool, accent: Color) -> some View {
    HStack(spacing: 8) {
      Image(systemName: active ? "bolt.shield.fill" : "shield.slash.fill")
        .font(.system(size: 15, weight: .semibold))
        .foregroundStyle(accent)

      Text(L10n.tr("malware.realtime.card.title"))
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)

      StatusBadge(
        active
          ? L10n.tr("malware.realtime.card.activeBadge")
          : L10n.tr("malware.realtime.card.pausedBadge"),
        tint: active ? Theme.safeEmerald : Theme.brewAmber
      )
    }
  }

  /// 渲染增量跳过徽章、增量扫描操作按钮与实时监控主开关。
  private func monitorControlsLine(skippedCount: UInt64) -> some View {
    HStack(spacing: 8) {
      if skippedCount > 0 {
        StatusBadge(
          L10n.tr("malware.realtime.card.skippedBadge", Int64(skippedCount)),
          tint: Theme.accentBlue
        )
      }

      GlassBubbleButton(
        store.isRunningIncrementalScan
          ? L10n.tr("malware.realtime.action.scanningIncremental")
          : L10n.tr("malware.realtime.action.incrementalScan"),
        systemImage: "arrow.triangle.2.circlepath.circle",
        tint: Theme.accentBlue,
        isSpinning: store.isRunningIncrementalScan,
        isDisabled: store.hasActiveOperations
      ) {
        Task { await store.runIncrementalScan() }
      }
      .fixedSize()

      Toggle(
        L10n.tr("malware.realtime.card.title"),
        isOn: Binding(
          get: { store.realtimeConfig.enabled },
          set: { next in
            Task { await store.setRealtimeMonitoringEnabled(next) }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
      .disabled(store.hasActiveOperations)
    }
  }

  /// 渲染高危监听路径说明与事件去抖排除实时计数摘要。
  @ViewBuilder
  private func monitorDetailsLine(active: Bool) -> some View {
    if active {
      VStack(alignment: .leading, spacing: 3) {
        Text(
          L10n.tr(
            "malware.realtime.card.subtitleActive",
            Int64(store.realtimeStatus.watchedPathCount),
            store.realtimeStatus.backendName
          )
        )
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)

        Text(
          L10n.tr(
            "malware.realtime.card.statsLine",
            Int64(store.realtimeStatus.filesScanned),
            Int64(store.realtimeStatus.eventsExcluded),
            Int64(store.realtimeStatus.eventsDebounced)
          )
        )
        .font(.system(size: 11, design: .monospaced))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
        .truncationMode(.tail)
      }
    } else {
      Text(L10n.tr("malware.realtime.card.subtitlePaused"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var liveAlertBanner: some View {
    let alerts = store.activeRealtimeAlerts
    let visibleAlerts = Array(alerts.prefix(2))
    let remaining = max(0, alerts.count - visibleAlerts.count)

    return GlassSurfaceCard(
      padding: 13,
      cornerRadius: 15,
      tint: Theme.dangerCoral,
      isHighlighted: true
    ) {
      VStack(alignment: .leading, spacing: 10) {
        HStack(alignment: .top, spacing: 9) {
          Image(systemName: "exclamationmark.shield.fill")
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(Theme.dangerCoral)

          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("malware.realtime.alertBanner.title", Int64(alerts.count)))
              .font(.system(size: 13.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
            Text(L10n.tr("malware.realtime.alertBanner.subtitle"))
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
              .fixedSize(horizontal: false, vertical: true)
          }
          Spacer(minLength: 0)
        }

        VStack(spacing: 8) {
          ForEach(visibleAlerts) { alert in
            RealtimeAlertRow(
              alert: alert,
              narrow: layout.narrow,
              isLocked: store.hasActiveOperations,
              onQuarantine: {
                Task { await store.quarantineRealtimeAlert(alert) }
              },
              onInspect: {
                store.openRealtimeAlertDetail(alert)
              },
              onDismiss: {
                Task { await store.dismissRealtimeAlert(alert) }
              }
            )
          }
        }

        if remaining > 0 {
          Text(L10n.tr("malware.realtime.alertBanner.moreCount", Int64(remaining)))
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.dangerCoral)
        }
      }
    }
  }

  private var quietAlertStrip: some View {
    let alerts = store.activeRealtimeAlerts
    return GlassSurfaceCard(
      padding: 10,
      cornerRadius: 12,
      tint: Theme.brewAmber,
      isHighlighted: false
    ) {
      HStack(spacing: 8) {
        Image(systemName: "bell.slash.fill")
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)

        Text(L10n.tr("malware.realtime.quietAlert.summary", Int64(alerts.count)))
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .truncationMode(.tail)

        Spacer(minLength: 6)

        if let latest = alerts.first {
          Button(L10n.tr("malware.realtime.quietAlert.review")) {
            store.openRealtimeAlertDetail(latest)
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .disabled(store.hasActiveOperations)
          .fixedSize()
        }
      }
    }
  }
}

/// 渲染活跃实时威胁告警横幅内的单条威胁摘要与一键隔离/详情/忽略操作行。
private struct RealtimeAlertRow: View {
  let alert: RealtimeMalwareAlert
  let narrow: Bool
  let isLocked: Bool
  let onQuarantine: () -> Void
  let onInspect: () -> Void
  let onDismiss: () -> Void

  var body: some View {
    Group {
      if narrow {
        VStack(alignment: .leading, spacing: 8) {
          infoBlock
          actionsBlock
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      } else {
        HStack(alignment: .center, spacing: 10) {
          infoBlock
          Spacer(minLength: 8)
          actionsBlock
        }
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(10)
    .background(Theme.panel.opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
  }

  private var infoBlock: some View {
    VStack(alignment: .leading, spacing: 3) {
      HStack(spacing: 6) {
        StatusBadge(
          alert.threat.severity.displayName,
          tint: ProtectionFormatting.malwareSeverityTint(alert.threat.severity)
        )
        StatusBadge(alert.source.displayName, tint: Theme.accentBlue)
        Text(alert.threat.ruleName)
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .truncationMode(.tail)
          .help(alert.threat.ruleName)
      }

      Text(alert.threat.filePath)
        .font(.system(size: 11, design: .monospaced))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
        .truncationMode(.middle)
        .help(alert.threat.filePath)
    }
    .frame(minWidth: 0, alignment: .leading)
  }

  private var actionsBlock: some View {
    HStack(spacing: 6) {
      GlassBubbleButton(
        L10n.tr("malware.realtime.alert.quarantineNow"),
        systemImage: "lock.shield.fill",
        tint: Theme.dangerCoral,
        isProminent: true,
        isDisabled: isLocked || !alert.threat.canQuarantine,
        action: onQuarantine
      )
      .fixedSize()

      Button(L10n.tr("malware.realtime.alert.inspectDetails"), action: onInspect)
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isLocked)
        .fixedSize()

      Button(L10n.tr("malware.realtime.alert.dismiss"), action: onDismiss)
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isLocked)
        .fixedSize()
    }
  }
}
