// 实时资源大户与无响应进程治理视图，呈现 CPU%、内存、能耗耗时、护栏徽章及安全退出控制。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载实时高 CPU、高内存与无响应图形应用进程治理工作区的主视图。
struct HeavyConsumersView: View {
  @Bindable var store: PerformanceStore
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var hasTriggeredAIReview = false

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 16) {
        metricsHeaderGrid
        controlsBar

        if let aiCoordinator, !store.filteredProcesses.isEmpty {
          PerformanceAIBatchBanner(
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            itemIDs: store.filteredProcesses.map(
              PerformanceAIReviewSupport.processItemID(for:)
            ),
            hasTriggeredReview: hasTriggeredAIReview
          )
        }

        if let notice = store.processNotice {
          noticeBanner(notice)
        }

        if let error = store.processError {
          errorBanner(error)
        }

        if store.isSamplingProcesses && !store.hasLoadedProcesses {
          loadingCard
        } else if store.filteredProcesses.isEmpty {
          GlassEmptyStateCard(
            title: L10n.tr("perf.process.empty.title"),
            subtitle: L10n.tr("perf.process.empty.subtitle"),
            systemImage: "cpu",
            tint: Theme.accentBlue,
            actionTitle: L10n.tr("perf.action.refresh"),
            actionIcon: "arrow.clockwise"
          ) {
            Task { await store.refreshProcesses() }
          }
        } else {
          processTableCard
        }
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
    .task {
      await store.loadProcessesIfNeeded()
    }
    .onDisappear {
      store.stopProcessAutoRefresh()
    }
  }

  private var metricsHeaderGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("perf.process.metric.total"),
        value: "\(store.processSnapshot.totalProcessCount)",
        subtitle: L10n.tr("perf.process.metric.sampledUnit"),
        systemImage: "list.bullet.rectangle.portrait",
        tint: Theme.accentBlue
      )

      SceneMetricCard(
        title: L10n.tr("perf.process.metric.heavyCPU"),
        value: "\(store.heavyCPUProcessCount)",
        subtitle: L10n.tr("perf.process.col.cpu"),
        systemImage: "flame.fill",
        tint: store.heavyCPUProcessCount > 0 ? Theme.dangerCoral : Theme.safeEmerald,
        isSelected: store.processSortOrder == .cpu
      ) {
        store.processSortOrder = .cpu
      }

      SceneMetricCard(
        title: L10n.tr("perf.process.metric.heavyMemory"),
        value: "\(store.heavyMemoryProcessCount)",
        subtitle: L10n.tr("perf.process.col.memory"),
        systemImage: "memorychip.fill",
        tint: store.heavyMemoryProcessCount > 0 ? Theme.brewAmber : Theme.safeEmerald,
        isSelected: store.processSortOrder == .memory
      ) {
        store.processSortOrder = .memory
      }

      SceneMetricCard(
        title: L10n.tr("perf.process.metric.hung"),
        value: "\(store.hungProcessCount)",
        subtitle: store.hungProcessCount > 0
          ? L10n.tr("perf.process.metric.hungAlert")
          : L10n.tr("perf.process.metric.responsive"),
        systemImage: "exclamationmark.octagon.fill",
        tint: store.hungProcessCount > 0 ? Theme.dangerCoral : Theme.safeEmerald,
        isSelected: store.processSortOrder == .hungFirst
      ) {
        store.processSortOrder = .hungFirst
      }
    }
  }

  private var controlsBar: some View {
    HStack(spacing: 10) {
      GlassSegmentedBar(
        selection: $store.processSortOrder,
        options: ProcessSortOrder.allCases,
        compact: layout.narrow,
        title: { $0.displayName }
      )

      Spacer(minLength: 6)

      if let aiCoordinator, !store.filteredProcesses.isEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewShort"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: hasTriggeredAIReview
            && aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses),
          isCompact: layout.narrow,
          isDisabled: store.isSamplingProcesses
            || aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses)
        ) {
          hasTriggeredAIReview = true
          triggerProcessReview(coordinator: aiCoordinator)
        }
      }

      Toggle(L10n.tr("perf.process.toggle.showProtected"), isOn: $store.showProtectedProcesses)
        .toggleStyle(.checkbox)
        .controlSize(.small)
        .font(.system(size: 12))
        .foregroundStyle(Theme.detail)
    }
  }

  private var loadingCard: some View {
    GlassSurfaceCard(padding: 24, cornerRadius: 16) {
      HStack(spacing: 10) {
        ProgressView().controlSize(.small)
        Text(L10n.tr("perf.process.status.sampling"))
          .font(.system(size: 13))
          .foregroundStyle(Theme.detail)
        Spacer()
      }
    }
  }

  private var processTableCard: some View {
    GlassSurfaceCard(padding: 0, cornerRadius: 16) {
      LazyVStack(spacing: 0) {
        ForEach(Array(store.filteredProcesses.enumerated()), id: \.element.pid) { index, process in
          if index > 0 {
            MacRule()
          }
          ProcessConsumerRowView(
            process: process,
            narrow: layout.narrow,
            onRequestQuit: { signal in
              store.requestTerminateProcess(process, signal: signal)
            }
          )
        }
      }
    }
  }

  /// 渲染进程退出执行成功反馈横幅。
  private func noticeBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
      HStack(spacing: 10) {
        Image(systemName: "checkmark.circle.fill")
          .foregroundStyle(Theme.safeEmerald)
        Text(message)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissProcessNotice()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 渲染进程采样或护栏拒绝提示横幅。
  private func errorBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.dangerCoral) {
      HStack(spacing: 10) {
        Image(systemName: "shield.lefthalf.filled")
          .foregroundStyle(Theme.dangerCoral)
        Text(message)
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.ink)
          .lineLimit(2)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissProcessError()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 对当前实时高负载进程列表批量发起纯元数据 AI 识别与安全退出建议分析。
  private func triggerProcessReview(coordinator: AIReviewCoordinator) {
    let inputs = store.filteredProcesses
      .prefix(PerformanceAIReviewSupport.maxBatchItems)
      .map(PerformanceAIReviewSupport.makeProcessInput(_:))
    PerformanceAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint: "Explain macOS processes and advise Graceful Quit vs Force Quit safety"
    )
  }
}

/// 呈现单个活跃进程的标识、无响应或保护护栏徽章、实时资源指标及退出控制按钮。
private struct ProcessConsumerRowView: View {
  let process: ProcessSample
  let narrow: Bool
  let onRequestQuit: (ProcessSignalKind) -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  private var isLockedProtected: Bool {
    process.isSystemProtected || process.isSelfProcess || process.pid <= 1
  }

  var body: some View {
    HStack(alignment: .center, spacing: 12) {
      processIcon
      identityColumn
      Spacer(minLength: 6)
      telemetryColumns
      actionButtons
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 10)
    .background(process.isHung ? Theme.dangerCoral.opacity(0.06) : Color.clear)
  }

  private var processIcon: some View {
    let symbol: String
    let tint: Color
    if process.isHung {
      symbol = "exclamationmark.octagon.fill"
      tint = Theme.dangerCoral
    } else if isLockedProtected {
      symbol = "lock.shield.fill"
      tint = Theme.detail
    } else if process.isGuiApp {
      symbol = "macwindow"
      tint = Theme.accentBlue
    } else {
      symbol = "cpu"
      tint = Theme.caskViolet
    }
    return Image(systemName: symbol)
      .font(.system(size: 14, weight: .semibold))
      .foregroundStyle(tint)
      .frame(width: 28, height: 28)
      .background(tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
  }

  private var identityColumn: some View {
    VStack(alignment: .leading, spacing: 3) {
      HStack(spacing: 6) {
        TruncatedTooltipText(
          process.name,
          font: .system(size: 13, weight: .semibold),
          color: Theme.ink
        )
        if process.isHung {
          StatusBadge(
            L10n.tr("perf.process.badge.hung"),
            systemImage: "exclamationmark.triangle.fill",
            tint: Theme.dangerCoral,
            maxWidth: 120
          )
        }
        if process.isSelfProcess {
          StatusBadge(
            L10n.tr("perf.process.badge.self"),
            systemImage: "shield.fill",
            tint: Theme.accentBlue,
            maxWidth: 120
          )
        } else if process.isSystemProtected {
          StatusBadge(
            L10n.tr("perf.process.badge.protected"),
            systemImage: "lock.shield.fill",
            tint: Theme.detail,
            maxWidth: 125
          )
        } else if process.isGuiApp {
          StatusBadge(
            L10n.tr("perf.process.badge.guiApp"),
            tint: Theme.accentBlue,
            maxWidth: 70
          )
        }
        if let aiCoordinator,
          let verdict = aiCoordinator.verdict(
            for: PerformanceAIReviewSupport.processItemID(for: process),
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
              items: [PerformanceAIReviewSupport.makeProcessInput(process)],
              contextHint: "Explain process role and quit safety"
            )
          }
        }
      }

      HStack(spacing: 8) {
        Text("PID \(String(process.pid)) · \(process.userName)")
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
        if let path = process.executablePath {
          TruncatedTooltipText(
            path,
            font: .system(size: 11),
            color: Theme.detail.opacity(0.85),
            truncationMode: .middle
          )
        }
      }
    }
  }

  private var telemetryColumns: some View {
    HStack(spacing: narrow ? 10 : 16) {
      metricColumn(
        title: L10n.tr("perf.process.col.cpu"),
        value: PerformanceFormatting.formatCPUTenths(process.cpuPercentTenths),
        tint: PerformanceFormatting.cpuLoadTint(process.cpuPercentTenths),
        width: 58
      )
      metricColumn(
        title: L10n.tr("perf.process.col.memory"),
        value: PerformanceFormatting.formatBytes(process.memoryBytes),
        tint: PerformanceFormatting.memoryLoadTint(process.memoryBytes),
        width: 72
      )
      if !narrow {
        metricColumn(
          title: L10n.tr("perf.process.col.cpuTime"),
          value: PerformanceFormatting.formatCPUTime(process.cpuTimeSecs),
          tint: Theme.detail,
          width: 68
        )
      }
    }
  }

  private var actionButtons: some View {
    HStack(spacing: 6) {
      GlassBubbleButton(
        narrow ? nil : L10n.tr("perf.process.action.gracefulQuit"),
        systemImage: "xmark.circle",
        tooltip: isLockedProtected
          ? (process.protectionReason ?? L10n.tr("perf.process.badge.protected"))
          : L10n.tr("perf.process.action.gracefulQuit"),
        isDisabled: isLockedProtected
      ) {
        onRequestQuit(.gracefulTerminate)
      }
      .fixedSize()

      GlassBubbleButton(
        narrow ? nil : L10n.tr("perf.process.action.forceQuit"),
        systemImage: "bolt.slash.fill",
        tooltip: isLockedProtected
          ? (process.protectionReason ?? L10n.tr("perf.process.badge.protected"))
          : L10n.tr("perf.process.action.forceQuit"),
        tint: Theme.dangerCoral,
        isDisabled: isLockedProtected
      ) {
        onRequestQuit(.forceKill)
      }
      .fixedSize()
    }
  }

  /// 渲染单列定宽数字对齐的实时资源指标块。
  private func metricColumn(title: String, value: String, tint: Color, width: CGFloat) -> some View
  {
    VStack(alignment: .trailing, spacing: 1) {
      Text(title)
        .font(.system(size: 10, weight: .medium))
        .foregroundStyle(Theme.detail)
      Text(value)
        .font(.system(size: 12, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
        .lineLimit(1)
    }
    .frame(width: width, alignment: .trailing)
  }
}
