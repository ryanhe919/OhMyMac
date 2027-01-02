// 呈现单项可勾选系统维护例程、风险与提权徽章、Spotlight 目标卷选择器及前后指标对比回执。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 渲染单行系统维护任务配置与执行结果对比卡片。
struct MaintenanceTaskRowView: View {
  let descriptor: MaintenanceTaskDescriptor
  let isSelected: Bool
  let isRunning: Bool
  let result: MaintenanceTaskResult?
  let volumes: [MaintenanceVolumeOption]
  @Binding var selectedVolumePath: String
  let onToggle: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      mainRow
      if descriptor.supportsVolumeSelection && !volumes.isEmpty {
        volumePickerRow
      }
      if let result {
        receiptView(result)
      }
    }
    .padding(.vertical, 12)
  }

  private var mainRow: some View {
    HStack(alignment: .top, spacing: 12) {
      Button(action: onToggle) {
        Image(systemName: isSelected ? "checkmark.square.fill" : "square")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(isSelected ? Theme.accentBlue : Theme.detail)
          .frame(width: 22, height: 22)
          .contentShape(Rectangle())
      }
      .buttonStyle(.plain)
      .disabled(isRunning)
      .accessibilityLabel(descriptor.title)

      Image(systemName: descriptor.id.systemImage)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(PerformanceFormatting.riskTint(descriptor.risk))
        .frame(width: 28, height: 28)
        .background(
          PerformanceFormatting.riskTint(descriptor.risk).opacity(0.13),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 4) {
        HStack(spacing: 6) {
          Text(descriptor.id.displayName)
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
            .truncationMode(.tail)
            .help(descriptor.title)

          StatusBadge(
            descriptor.risk.displayName,
            systemImage: PerformanceFormatting.riskSymbol(descriptor.risk),
            tint: PerformanceFormatting.riskTint(descriptor.risk)
          )

          if descriptor.requiresAdmin && descriptor.risk != .requiresAdmin {
            StatusBadge(
              L10n.tr("perf.task.adminBadge"),
              systemImage: "lock.shield",
              tint: Theme.brewAmber
            )
          }

          if let aiCoordinator,
            let verdict = aiCoordinator.verdict(
              for: PerformanceAIReviewSupport.maintenanceTaskItemID(for: descriptor),
              in: .performanceStartupAndProcesses
            )
          {
            PerformanceAIVerdictBadge(
              verdict: verdict,
              compact: true,
              isRefreshing: aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses)
            ) {
              PerformanceAIReviewSupport.triggerReview(
                coordinator: aiCoordinator,
                configActions: aiConfigActions,
                items: [PerformanceAIReviewSupport.makeMaintenanceTaskInput(descriptor)],
                contextHint: "Single macOS maintenance routine risk review"
              )
            }
          }

          Spacer(minLength: 4)

          if let result {
            StatusBadge(
              result.status.displayName,
              systemImage: PerformanceFormatting.statusSymbol(result.status),
              tint: PerformanceFormatting.statusTint(result.status)
            )
          }
        }

        Text(descriptor.summary)
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
          .fixedSize(horizontal: false, vertical: true)

        if let note = descriptor.privilegeNote {
          HStack(spacing: 4) {
            Image(systemName: "info.circle")
              .font(.system(size: 10.5))
            Text(note)
              .font(.system(size: 11))
              .lineLimit(2)
              .fixedSize(horizontal: false, vertical: true)
          }
          .foregroundStyle(Theme.detail.opacity(0.88))
          .padding(.top, 1)
        }
      }
    }
  }

  private var volumePickerRow: some View {
    let volumePaths = volumes.map(\.path)
    let options =
      volumePaths.contains(selectedVolumePath) ? volumePaths : [selectedVolumePath] + volumePaths
    return HStack(spacing: 8) {
      Image(systemName: "externaldrive")
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.detail)
      Text(L10n.tr("perf.task.targetVolume"))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.detail)
        .fixedSize()

      GlassSelectField(
        L10n.tr("perf.task.targetVolume"),
        selection: $selectedVolumePath,
        options: options,
        width: .flexible(min: 220, max: 380)
      ) { path in
        volumeOptionTitle(for: path)
      }
      .glassSelectTruncationMode(.middle)
      .disabled(isRunning)

      Spacer(minLength: 0)
    }
    .padding(.leading, 34)
  }

  /// 根据卷路径格式化目标卷选择框中的卷名称、挂载点、启动盘标记与索引状态文本。
  private func volumeOptionTitle(for path: String) -> String {
    guard let vol = volumes.first(where: { $0.path == path }) else {
      return path
    }
    let startupSuffix = vol.isStartupDisk ? " · \(L10n.tr("perf.task.startupSuffix"))" : ""
    return "\(vol.name) (\(vol.path))\(startupSuffix) [\(vol.indexingStatus)]"
  }

  /// 渲染单项维护任务的前后状态指标对比、释放量、耗时与提权提示回执。
  private func receiptView(_ result: MaintenanceTaskResult) -> some View {
    let tint = PerformanceFormatting.statusTint(result.status)
    return VStack(alignment: .leading, spacing: 6) {
      HStack(spacing: 8) {
        TruncatedTooltipText(
          result.summary,
          font: .system(size: 12, weight: .semibold),
          color: Theme.ink
        )
        Spacer(minLength: 4)
        if result.reclaimedBytes > 0 {
          StatusBadge(
            L10n.tr(
              "perf.receipt.reclaimed", PerformanceFormatting.formatBytes(result.reclaimedBytes)),
            systemImage: "arrow.down.circle.fill",
            tint: Theme.safeEmerald
          )
        }
        if result.requiresAdminElevation {
          StatusBadge(
            L10n.tr("perf.receipt.adminHint"),
            systemImage: "terminal",
            tint: Theme.brewAmber,
            maxWidth: 180
          )
        }
        Text(PerformanceFormatting.formatDurationMs(result.durationMs))
          .font(.system(size: 11, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
      }

      if result.beforeMetric != nil || result.afterMetric != nil {
        HStack(spacing: 8) {
          if let before = result.beforeMetric {
            metricPill(label: L10n.tr("perf.receipt.before"), value: before, tint: Theme.detail)
          }
          if result.beforeMetric != nil && result.afterMetric != nil {
            Image(systemName: "arrow.right")
              .font(.system(size: 10, weight: .semibold))
              .foregroundStyle(Theme.detail)
          }
          if let after = result.afterMetric {
            metricPill(label: L10n.tr("perf.receipt.after"), value: after, tint: tint)
          }
          Spacer(minLength: 0)
        }
      }

      if !result.detail.isEmpty && result.detail != result.summary {
        Text(result.detail)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
          .fixedSize(horizontal: false, vertical: true)
          .help(result.detail)
      }
    }
    .padding(10)
    .background(tint.opacity(0.07), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 11, style: .continuous)
        .strokeBorder(tint.opacity(0.20), lineWidth: 0.7)
    }
    .padding(.leading, 34)
  }

  /// 渲染单条执行前或执行后的紧凑指标胶囊。
  private func metricPill(label: String, value: String, tint: Color) -> some View {
    HStack(spacing: 4) {
      Text(label)
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(Theme.detail)
      Text(value)
        .font(.system(size: 11, weight: .medium).monospacedDigit())
        .foregroundStyle(tint)
        .lineLimit(1)
        .truncationMode(.tail)
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 3)
    .background(Theme.soft, in: Capsule())
    .help("\(label): \(value)")
  }
}
