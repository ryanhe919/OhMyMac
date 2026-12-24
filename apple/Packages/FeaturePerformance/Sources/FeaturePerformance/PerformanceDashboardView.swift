// 系统性能治理主工作区视图，集成 8 大维护例程、全局登录与后台项及实时资源大户进程治理。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载性能维护、登录与后台项治理及实时资源大户进程监控三合一工作区的主视图。
public struct PerformanceDashboardView: View {
  @Bindable private var store: PerformanceStore
  @Environment(\.macLayout) private var layout

  /// 初始化系统性能治理主工作区视图。
  public init(store: PerformanceStore) {
    self.store = store
  }

  public var body: some View {
    VStack(spacing: 0) {
      toolbar
      Group {
        switch store.mode {
        case .maintenance:
          maintenanceWorkspace
        case .startupItems:
          LoginAndBackgroundView(store: store)
        case .processes:
          HeavyConsumersView(store: store)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
    .task {
      await store.loadOverviewIfNeeded()
    }
    .onChange(of: store.mode) { _, newMode in
      if newMode != .processes {
        store.stopProcessAutoRefresh()
      }
    }
    .sheet(item: $store.pendingSudoPrompt) { prompt in
      PerformanceSudoSheet(
        prompt: prompt,
        onSubmit: { password in
          await store.submitSudoPassword(password)
        },
        onCancel: {
          store.cancelSudoPrompt()
        }
      )
    }
    .alert(
      L10n.tr("perf.startup.trash.title"),
      isPresented: Binding(
        get: { store.pendingTrashStartupItem != nil },
        set: { presented in
          if !presented { store.cancelTrashStartupItem() }
        }
      ),
      presenting: store.pendingTrashStartupItem
    ) { _ in
      Button(L10n.tr("perf.startup.trash.confirm"), role: .destructive) {
        Task { await store.confirmTrashStartupItem() }
      }
      Button(L10n.tr("common.cancel"), role: .cancel) {
        store.cancelTrashStartupItem()
      }
    } message: { item in
      Text(
        L10n.tr(
          "perf.startup.trash.message",
          item.displayName,
          item.shortPlistPath ?? item.label
        )
      )
    }
    .alert(
      quitAlertTitle,
      isPresented: Binding(
        get: { store.pendingQuitRequest != nil },
        set: { presented in
          if !presented { store.cancelTerminateProcess() }
        }
      ),
      presenting: store.pendingQuitRequest
    ) { request in
      Button(
        request.signal == .forceKill
          ? L10n.tr("perf.process.action.forceQuit")
          : L10n.tr("perf.process.action.gracefulQuit"),
        role: .destructive
      ) {
        Task { await store.confirmTerminateProcess() }
      }
      Button(L10n.tr("common.cancel"), role: .cancel) {
        store.cancelTerminateProcess()
      }
    } message: { request in
      Text(
        request.signal == .forceKill
          ? L10n.tr("perf.process.confirm.forceMessage", String(request.process.pid))
          : L10n.tr("perf.process.confirm.gracefulMessage", String(request.process.pid))
      )
    }
  }

  private var quitAlertTitle: String {
    guard let request = store.pendingQuitRequest else { return "" }
    return request.signal == .forceKill
      ? L10n.tr("perf.process.confirm.forceTitle", request.process.name)
      : L10n.tr("perf.process.confirm.gracefulTitle", request.process.name)
  }

  private var maintenanceWorkspace: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 18) {
        heroCard
        if let error = store.lastError {
          errorBanner(error)
        }
        if let report = store.lastReport {
          completionBanner(report)
        }
        tasksSection
        MaintenanceLogDrawerView(store: store)
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("perf.title")) {
      FixedStatusPill(mode: statusPillMode)

      MacFloatingGlassBar(
        selection: $store.mode,
        options: PerformanceMode.allCases,
        title: { $0.displayName },
        badge: { mode in
          if mode == .startupItems && store.startupOrphanCount > 0 {
            return "\(store.startupOrphanCount)"
          }
          if mode == .processes && store.hungProcessCount > 0 {
            return "\(store.hungProcessCount)"
          }
          return nil
        }
      )

      Spacer(minLength: 6)

      trailingToolbarControls
    }
  }

  @ViewBuilder
  private var trailingToolbarControls: some View {
    switch store.mode {
    case .maintenance:
      HStack(spacing: 8) {
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("perf.action.toggleLogs"),
          systemImage: "terminal",
          tooltip: L10n.tr("perf.action.toggleLogs"),
          tint: store.isLogDrawerExpanded ? Theme.accentBlue : nil,
          isProminent: store.isLogDrawerExpanded
        ) {
          withAnimation(.snappy(duration: 0.22)) {
            store.isLogDrawerExpanded.toggle()
          }
        }
        .fixedSize()

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("perf.action.refresh"),
          isDisabled: store.isRunning || store.isLoadingOverview
        ) {
          Task { await store.refreshOverview() }
        }
        .fixedSize()

        if store.isRunning {
          GlassBubbleButton(
            L10n.tr("perf.action.cancel"),
            systemImage: "xmark.circle",
            tint: Theme.dangerCoral
          ) {
            store.cancelRunningTasks()
          }
          .fixedSize()
        } else {
          GlassBubbleButton(
            L10n.tr("perf.action.runSelected", store.orderedSelectedTaskIDs.count),
            systemImage: "play.fill",
            tint: Theme.accentBlue,
            isProminent: true,
            isDisabled: !store.hasSelectedTasks
          ) {
            store.startRunSelectedTasks()
          }
          .fixedSize()
        }
      }

    case .startupItems:
      HStack(spacing: 8) {
        GlassSearchField(
          text: $store.startupSearchText,
          prompt: L10n.tr("perf.startup.searchPrompt")
        )
        .frame(width: layout.narrow ? 156 : 210)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("perf.action.refresh"),
          isSpinning: store.isLoadingStartupItems,
          isDisabled: store.isLoadingStartupItems
        ) {
          Task { await store.refreshStartupItems() }
        }
        .fixedSize()
      }

    case .processes:
      HStack(spacing: 8) {
        GlassSearchField(
          text: $store.processSearchText,
          prompt: L10n.tr("perf.process.searchPrompt")
        )
        .frame(width: layout.narrow ? 148 : 196)

        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("perf.process.toggle.autoRefresh"),
          systemImage: store.autoRefreshProcesses ? "pause.circle.fill" : "play.circle",
          tooltip: L10n.tr("perf.process.toggle.autoRefresh"),
          tint: store.autoRefreshProcesses ? Theme.safeEmerald : nil,
          isProminent: store.autoRefreshProcesses
        ) {
          store.toggleProcessAutoRefresh()
        }
        .fixedSize()

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("perf.action.refresh"),
          isSpinning: store.isSamplingProcesses,
          isDisabled: store.isSamplingProcesses
        ) {
          Task { await store.refreshProcesses() }
        }
        .fixedSize()
      }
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
        value: PerformanceFormatting.formatBytes(store.overview.ramAvailableBytes),
        subtitle: L10n.tr(
          "perf.metric.ramTotal",
          PerformanceFormatting.formatBytes(store.overview.ramTotalBytes)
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

  /// 渲染操作异常或表单校验错误提示横幅。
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

  private var statusPillMode: FixedStatusPill.Mode {
    switch store.mode {
    case .maintenance:
      return maintenanceStatusPillMode
    case .startupItems:
      if store.isLoadingStartupItems {
        return .busy(message: L10n.tr("perf.startup.status.loading"), fraction: 0.5)
      }
      return .idle(
        text: L10n.tr(
          "perf.startup.status.summary",
          store.startupTotalCount,
          store.startupOrphanCount
        ),
        tint: store.startupOrphanCount > 0 ? Theme.dangerCoral : Theme.safeEmerald
      )
    case .processes:
      if store.isSamplingProcesses {
        return .busy(message: L10n.tr("perf.process.status.sampling"), fraction: 0.5)
      }
      let heavyTotal = store.heavyCPUProcessCount + store.heavyMemoryProcessCount
      return .idle(
        text: L10n.tr(
          "perf.process.status.summary",
          Int(store.processSnapshot.totalProcessCount),
          heavyTotal
        ),
        tint: store.hungProcessCount > 0 ? Theme.dangerCoral : Theme.accentBlue
      )
    }
  }

  private var maintenanceStatusPillMode: FixedStatusPill.Mode {
    if store.isRunning {
      return .busy(message: L10n.tr("perf.status.running"), fraction: 0.45)
    }
    if let error = store.lastError {
      return .error(message: error)
    }
    if let report = store.lastReport {
      let cancelledCount = store.lastReportCancelledCount
      if cancelledCount > 0 && report.succeededCount == 0 && report.failedCount == 0
        && report.blockedCount == 0
      {
        return .idle(
          text: L10n.tr("perf.status.cancelledCount", cancelledCount),
          tint: Theme.detail
        )
      }
      return .idle(
        text: L10n.tr(
          "perf.status.completed",
          Int(report.succeededCount),
          Int(report.blockedCount)
        ),
        tint: report.failedCount > 0 ? Theme.dangerCoral : Theme.safeEmerald
      )
    }
    return .idle(
      text: L10n.tr("perf.status.idle", store.recommendedSafeCount),
      tint: Theme.caskViolet
    )
  }
}
