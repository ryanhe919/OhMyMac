// 系统维护首屏仪表卡片、状态横幅与 8 大例程清单视图组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载系统维护模式下的内存仪表卡片、完成或错误横幅、8 大任务清单及流式日志抽屉。
struct PerformanceMaintenanceWorkspaceView: View {
  @Bindable var store: PerformanceStore
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var hasTriggeredAIReview = false

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 18) {
        heroCard
        if let error = store.lastError {
          errorBanner(error)
        }
        if let report = store.lastReport {
          completionBanner(report)
        }
        if let aiCoordinator, !store.overview.tasks.isEmpty {
          PerformanceAIBatchBanner(
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            itemIDs: store.overview.tasks.map(
              PerformanceAIReviewSupport.maintenanceTaskItemID(for:)
            ),
            hasTriggeredReview: hasTriggeredAIReview,
            applySafeTitle: AIReviewLabels.selectSafeItemsButton,
            onApplySafe: store.isRunning
              ? nil
              : {
                PerformanceAIReviewSupport.applyAISafeMaintenanceSelection(
                  to: store,
                  coordinator: aiCoordinator
                )
              }
          )
        }
        tasksSection
        MaintenanceLogDrawerView(store: store)
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
  }

  private var heroCard: some View {
    GlassSurfaceCard(
      padding: layout.narrow ? 16 : 20,
      cornerRadius: 20,
      tint: Theme.caskViolet,
      isHighlighted: true
    ) {
      HStack(alignment: .center, spacing: layout.narrow ? 16 : 22) {
        ramRingGauge

        VStack(alignment: .leading, spacing: 8) {
          Text(L10n.tr("perf.hero.title"))
            .font(.system(size: layout.narrow ? 17 : 19, weight: .semibold))
            .foregroundStyle(Theme.ink)
            .lineLimit(1)

          Text(L10n.tr("perf.hero.subtitle"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)

          heroMetricsRow
          heroActionsRow
          if store.isRunning {
            HStack(spacing: 8) {
              ProgressView().controlSize(.small)
              Text(L10n.tr("perf.action.running"))
                .font(.system(size: 12))
                .foregroundStyle(Theme.detail)
            }
          }
        }
        Spacer(minLength: 0)
      }
    }
  }

  private var ramRingGauge: some View {
    let diameter: CGFloat = layout.narrow ? 88 : 102
    let pct = Int((store.ramAvailableRatio * 100.0).rounded())
    let ringTint: Color =
      store.ramAvailableRatio >= 0.25 ? Theme.safeEmerald : Theme.brewAmber
    return ZStack {
      Circle()
        .stroke(Theme.line, lineWidth: 9)
      Circle()
        .trim(from: 0, to: CGFloat(store.ramAvailableRatio))
        .stroke(
          ringTint,
          style: StrokeStyle(lineWidth: 9, lineCap: .round)
        )
        .rotationEffect(.degrees(-90))
      VStack(spacing: 1) {
        Text("\(pct)%")
          .font(.system(size: layout.narrow ? 20 : 23, weight: .bold, design: .rounded))
          .monospacedDigit()
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("perf.metric.ramAvailable"))
          .font(.system(size: 10, weight: .medium))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
      }
    }
    .frame(width: diameter, height: diameter)
    .accessibilityElement(children: .combine)
  }

  private var heroMetricsRow: some View {
    HStack(spacing: layout.narrow ? 12 : 18) {
      heroMetricBadge(
        title: L10n.tr("perf.metric.ramAvailable"),
        value: PerformanceFormatting.formatMemoryBytes(store.overview.ramAvailableBytes),
        subtitle: L10n.tr(
          "perf.metric.ramTotal",
          PerformanceFormatting.formatMemoryBytes(store.overview.ramTotalBytes)
        ),
        tint: Theme.safeEmerald
      )
      heroMetricBadge(
        title: L10n.tr("perf.metric.selectedTasks"),
        value: "\(store.orderedSelectedTaskIDs.count)",
        subtitle: L10n.tr("perf.metric.selectedSubtitle", store.overview.tasks.count),
        tint: Theme.accentBlue
      )
      heroMetricBadge(
        title: L10n.tr("perf.metric.lastRun"),
        value: PerformanceFormatting.formatTimestamp(store.overview.lastRunEpochSecs),
        subtitle: nil,
        tint: Theme.caskViolet
      )
    }
  }

  private var heroActionsRow: some View {
    HStack(spacing: 10) {
      if store.isRunning {
        Button {
          store.cancelRunningTasks()
        } label: {
          HStack(spacing: 6) {
            ProgressView().controlSize(.small)
            Text(L10n.tr("perf.action.cancel"))
          }
        }
        .buttonStyle(MacButtonStyle(.destructive))
      } else {
        Button {
          store.startRunSelectedTasks()
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "gauge.with.dots.needle.67percent")
            Text(L10n.tr("perf.action.runSelected", store.orderedSelectedTaskIDs.count))
          }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(!store.hasSelectedTasks)
      }

      Button(L10n.tr("perf.action.selectSafe")) {
        store.selectSafeRecommendedTasks()
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(store.isRunning)

      if let aiCoordinator, !store.overview.tasks.isEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewShort"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: hasTriggeredAIReview
            && aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses),
          isCompact: true,
          isDisabled: store.isRunning
            || aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses)
        ) {
          hasTriggeredAIReview = true
          triggerMaintenanceReview(coordinator: aiCoordinator)
        }
      }

      Button(L10n.tr("perf.action.clearSelection")) {
        store.clearSelection()
      }
      .buttonStyle(MacButtonStyle(.link))
      .disabled(store.isRunning || !store.hasSelectedTasks)
    }
    .padding(.top, 2)
  }

  private var tasksSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      MacSectionTitle(L10n.tr("perf.section.tasks"))
      MacGroup {
        ForEach(Array(store.overview.tasks.enumerated()), id: \.element.id) { index, descriptor in
          if index > 0 {
            MacRule()
          }
          MaintenanceTaskRowView(
            descriptor: descriptor,
            isSelected: store.selectedTaskIDs.contains(descriptor.id),
            isRunning: store.isRunning,
            result: store.taskResultsByID[descriptor.id],
            volumes: store.overview.volumes,
            selectedVolumePath: $store.selectedVolumePath,
            onToggle: {
              store.toggleTaskSelection(descriptor.id)
            }
          )
        }
      }
    }
  }

  /// 渲染顶部卡片内的单个紧凑指标展示块。
  private func heroMetricBadge(
    title: String,
    value: String,
    subtitle: String?,
    tint: Color
  ) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(title)
        .font(.system(size: 10.5, weight: .medium))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      Text(value)
        .font(.system(size: 14.5, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
        .lineLimit(1)
      if let subtitle {
        Text(subtitle)
          .font(.system(size: 10.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
      }
    }
  }

  /// 渲染单次批量维护完成后的汇总提示横幅。
  private func completionBanner(_ report: MaintenanceRunReport) -> some View {
    let cancelledCount = report.results.filter { $0.status == .cancelled }.count
    let tint = bannerTint(report: report, cancelledCount: cancelledCount)
    let symbol = bannerSymbol(report: report, cancelledCount: cancelledCount)
    let baseSummary = L10n.tr(
      "perf.banner.summary",
      Int(report.succeededCount),
      Int(report.blockedCount),
      Int(report.failedCount),
      PerformanceFormatting.formatBytes(report.totalReclaimedBytes)
    )
    let summaryText =
      cancelledCount > 0
      ? baseSummary + L10n.tr("perf.banner.cancelledSuffix", cancelledCount)
      : baseSummary
    return GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: tint) {
      HStack(spacing: 10) {
        Image(systemName: symbol)
          .foregroundStyle(tint)
        Text(summaryText)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissLastReportBanner()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 根据维护结果计数返回顶部横幅对应的语义强调色。
  private func bannerTint(report: MaintenanceRunReport, cancelledCount: Int) -> Color {
    if report.failedCount > 0 { return Theme.dangerCoral }
    if report.blockedCount > 0 { return Theme.brewAmber }
    if cancelledCount > 0 { return Theme.detail }
    return Theme.safeEmerald
  }

  /// 根据维护结果计数返回顶部横幅对应的系统图标符号名。
  private func bannerSymbol(report: MaintenanceRunReport, cancelledCount: Int) -> String {
    if report.failedCount > 0 { return "xmark.octagon.fill" }
    if report.blockedCount > 0 { return "exclamationmark.triangle.fill" }
    if cancelledCount > 0 { return "slash.circle.fill" }
    return "checkmark.circle.fill"
  }

  /// 渲染维护操作异常或表单校验错误提示横幅。
  private func errorBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.dangerCoral) {
      HStack(spacing: 10) {
        Image(systemName: "exclamationmark.triangle.fill")
          .foregroundStyle(Theme.dangerCoral)
        Text(message)
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.ink)
          .lineLimit(2)
        Spacer()
      }
    }
  }

  /// 对当前系统维护例程清单发起纯元数据 AI 评估并给出安全勾选建议。
  private func triggerMaintenanceReview(coordinator: AIReviewCoordinator) {
    let inputs = store.overview.tasks.map(
      PerformanceAIReviewSupport.makeMaintenanceTaskInput(_:)
    )
    PerformanceAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint: "Evaluate macOS maintenance tasks safety, admin privilege impact, and priority"
    )
  }
}
