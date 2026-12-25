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
          PerformanceMaintenanceWorkspaceView(store: store)
        case .startupItems:
          LoginAndBackgroundView(store: store)
        case .processes:
          HeavyConsumersView(store: store)
        case .browserCare:
          BrowserCareView(store: store)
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
    .sheet(
      item: $store.pendingSudoPrompt,
      onDismiss: {
        store.cancelSudoPrompt()
      }
    ) { prompt in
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
    .sheet(isPresented: $store.isShowingBrowserCareHostSheet) {
      BrowserCareHostSetupSheet(store: store) {
        store.isShowingBrowserCareHostSheet = false
      }
    }
    .alert(
      L10n.tr("perf.browserCare.domain.confirmTitle"),
      isPresented: Binding(
        get: { store.pendingCloseDomainRequest != nil },
        set: { presented in
          if !presented { store.cancelCloseDomainTabs() }
        }
      ),
      presenting: store.pendingCloseDomainRequest
    ) { _ in
      Button(L10n.tr("perf.browserCare.domain.confirmAction"), role: .destructive) {
        Task { await store.confirmCloseDomainTabs() }
      }
      Button(L10n.tr("common.cancel"), role: .cancel) {
        store.cancelCloseDomainTabs()
      }
    } message: { request in
      Text(
        L10n.tr(
          "perf.browserCare.domain.confirmMessage",
          Int64(request.closableCount),
          request.domain
        )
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
          if mode == .browserCare && store.browserCareOverview.totalDuplicateTabs > 0 {
            return "\(store.browserCareOverview.totalDuplicateTabs)"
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

    case .browserCare:
      HStack(spacing: 8) {
        GlassBubbleButton(
          nil,
          systemImage: "puzzlepiece.extension",
          tooltip: L10n.tr("perf.browserCare.action.hostSetup")
        ) {
          store.isShowingBrowserCareHostSheet = true
        }
        .fixedSize()

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("perf.action.refresh"),
          isSpinning: store.isLoadingBrowserCare,
          isDisabled: store.isLoadingBrowserCare
        ) {
          Task { await store.refreshBrowserCare() }
        }
        .fixedSize()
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
      if let error = store.startupError {
        return .error(message: error)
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
      if let error = store.processError {
        return .error(message: error)
      }
      return .idle(
        text: L10n.tr(
          "perf.process.status.summary",
          Int(store.processSnapshot.totalProcessCount),
          store.heavyDistinctProcessCount
        ),
        tint: store.hungProcessCount > 0 ? Theme.dangerCoral : Theme.accentBlue
      )
    case .browserCare:
      if store.isLoadingBrowserCare || store.isRunningBrowserCareAction {
        return .busy(message: L10n.tr("perf.browserCare.status.loading"), fraction: 0.5)
      }
      if let error = store.browserCareError {
        return .error(message: error)
      }
      return .idle(
        text: L10n.tr(
          "perf.browserCare.status.summary",
          Int64(store.browserCareOverview.connectedBrowserCount),
          Int64(store.browserCareOverview.totalDuplicateTabs)
        ),
        tint: store.browserCareOverview.totalDuplicateTabs > 0
          ? Theme.brewAmber : Theme.safeEmerald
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
