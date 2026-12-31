// 全局登录项与后台启动项治理视图，呈现孤立残留标注、实时进程指标、在线启停与安全废纸篓移除。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载全机登录项、LaunchAgents、LaunchDaemons 与内嵌辅助项治理工作区的主视图。
struct LoginAndBackgroundView: View {
  @Bindable var store: PerformanceStore
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var hasTriggeredAIReview = false

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 16) {
        summaryMetricsGrid
        filterControlsBar

        if let aiCoordinator, !store.filteredStartupItems.isEmpty {
          PerformanceAIBatchBanner(
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            itemIDs: store.filteredStartupItems.map(
              PerformanceAIReviewSupport.startupItemID(for:)
            ),
            hasTriggeredReview: hasTriggeredAIReview
          )
        }

        if let notice = store.startupNotice {
          noticeBanner(notice)
        }

        if let error = store.startupError {
          errorBanner(error)
        }

        if store.isLoadingStartupItems && !store.hasLoadedStartupItems {
          loadingCard
        } else if store.filteredStartupItems.isEmpty {
          GlassEmptyStateCard(
            title: L10n.tr("perf.startup.empty.title"),
            subtitle: L10n.tr("perf.startup.empty.subtitle"),
            systemImage: "checklist.unchecked",
            tint: Theme.accentBlue,
            actionTitle: L10n.tr("perf.action.refresh"),
            actionIcon: "arrow.clockwise"
          ) {
            Task { await store.refreshStartupItems() }
          }
        } else {
          itemsListCard
        }
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
    .task {
      await store.loadStartupItemsIfNeeded()
      await store.refreshStartupIfStale()
    }
  }

  private var summaryMetricsGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("perf.startup.metric.login"),
        value: "\(store.startupInventory.loginItems.count)",
        subtitle: L10n.tr("perf.startup.metric.itemsUnit", store.startupInventory.loginItems.count),
        systemImage: "person.crop.circle.badge.checkmark",
        tint: Theme.accentBlue,
        isSelected: store.startupFilter == .loginItems
      ) {
        store.startupFilter = store.startupFilter == .loginItems ? .all : .loginItems
      }

      SceneMetricCard(
        title: L10n.tr("perf.startup.metric.background"),
        value: "\(store.startupInventory.backgroundItems.count)",
        subtitle: L10n.tr(
          "perf.startup.metric.itemsUnit", store.startupInventory.backgroundItems.count),
        systemImage: "bolt.circle",
        tint: Theme.caskViolet,
        isSelected: store.startupFilter == .backgroundItems
      ) {
        store.startupFilter = store.startupFilter == .backgroundItems ? .all : .backgroundItems
      }

      SceneMetricCard(
        title: L10n.tr("perf.startup.metric.orphaned"),
        value: "\(store.startupOrphanCount)",
        subtitle: store.startupOrphanCount > 0
          ? L10n.tr("perf.startup.metric.needsReview")
          : L10n.tr("perf.startup.metric.allHealthy"),
        systemImage: "exclamationmark.triangle.fill",
        tint: store.startupOrphanCount > 0 ? Theme.dangerCoral : Theme.safeEmerald,
        isSelected: store.startupFilter == .orphaned
      ) {
        store.startupFilter = store.startupFilter == .orphaned ? .all : .orphaned
      }

      SceneMetricCard(
        title: L10n.tr("perf.startup.metric.running"),
        value: "\(store.startupRunningCount)",
        subtitle: L10n.tr("perf.startup.metric.liveActive"),
        systemImage: "waveform.path.ecg",
        tint: Theme.safeEmerald,
        isSelected: store.startupFilter == .running
      ) {
        store.startupFilter = store.startupFilter == .running ? .all : .running
      }
    }
  }

  private var filterControlsBar: some View {
    HStack(spacing: 10) {
      GlassSegmentedBar(
        selection: $store.startupFilter,
        options: StartupItemFilter.allCases,
        compact: layout.narrow,
        title: { $0.displayName }
      )

      Spacer(minLength: 6)

      if let aiCoordinator, !store.filteredStartupItems.isEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewShort"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: hasTriggeredAIReview
            && aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses),
          isCompact: layout.narrow,
          isDisabled: store.isLoadingStartupItems
            || aiCoordinator.isReviewing(domain: .performanceStartupAndProcesses)
        ) {
          hasTriggeredAIReview = true
          triggerStartupReview(coordinator: aiCoordinator)
        }
      }

      GlassBubbleButton(
        layout.narrow ? nil : L10n.tr("perf.startup.action.openSystemSettings"),
        systemImage: "gearshape",
        tooltip: L10n.tr("perf.startup.action.openSystemSettings")
      ) {
        store.openLoginItemsSystemSettings()
      }
      .fixedSize()
    }
  }

  private var loadingCard: some View {
    GlassSurfaceCard(padding: 24, cornerRadius: 16) {
      HStack(spacing: 10) {
        ProgressView().controlSize(.small)
        Text(L10n.tr("perf.startup.status.loading"))
          .font(.system(size: 13))
          .foregroundStyle(Theme.detail)
        Spacer()
      }
    }
  }

  private var itemsListCard: some View {
    GlassSurfaceCard(padding: 0, cornerRadius: 16) {
      LazyVStack(spacing: 0) {
        ForEach(Array(store.filteredStartupItems.enumerated()), id: \.element.id) { index, item in
          if index > 0 {
            MacRule()
          }
          StartupItemRowView(
            item: item,
            isToggling: store.togglingStartupItemIDs.contains(item.id),
            onToggle: { enabled in
              Task { await store.toggleStartupItem(item, enabled: enabled) }
            },
            onRevealFinder: {
              store.revealStartupItemInFinder(item)
            },
            onRequestTrash: {
              store.requestTrashStartupItem(item)
            },
            onOpenSystemSettings: {
              store.openLoginItemsSystemSettings()
            }
          )
        }
      }
    }
  }

  /// 渲染启动项操作完成后的绿色状态反馈横幅。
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
          store.dismissStartupNotice()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 渲染启动项治理错误与安全护栏提示横幅。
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
        Button(L10n.tr("common.close")) {
          store.dismissStartupError()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 对当前筛选出的登录项与后台启动项批量发起纯元数据 AI 识别与安全评估。
  private func triggerStartupReview(coordinator: AIReviewCoordinator) {
    let prioritized = PerformanceAIReviewSupport.prioritizedStartupItems(
      from: store.filteredStartupItems
    )
    let inputs = prioritized.map(PerformanceAIReviewSupport.makeStartupItemInput(_:))
    PerformanceAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint:
        "Identify macOS LaunchAgents/Daemons and advise whether disabling or trashing is safe"
    )
  }
}

/// 呈现单条登录项或后台启动项的状态徽章、实时运行指标与启停移除操作行。
private struct StartupItemRowView: View {
  let item: GlobalStartupItem
  let isToggling: Bool
  let onToggle: (Bool) -> Void
  let onRevealFinder: () -> Void
  let onRequestTrash: () -> Void
  let onOpenSystemSettings: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    HStack(alignment: .center, spacing: 12) {
      iconBadge
      metadataColumn
      Spacer(minLength: 8)
      actionsColumn
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 11)
  }

  private var iconBadge: some View {
    let tint =
      item.isOrphaned ? Theme.dangerCoral : PerformanceFormatting.startupKindTint(item.kind)
    return Image(
      systemName: item.isOrphaned ? "exclamationmark.triangle.fill" : item.kind.systemImage
    )
    .font(.system(size: 14, weight: .semibold))
    .foregroundStyle(tint)
    .frame(width: 30, height: 30)
    .background(tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
  }

  private var metadataColumn: some View {
    VStack(alignment: .leading, spacing: 4) {
      HStack(spacing: 6) {
        TruncatedTooltipText(
          item.displayName,
          font: .system(size: 13, weight: .semibold),
          color: Theme.ink
        )
        StatusBadge(
          item.kind.displayName,
          tint: PerformanceFormatting.startupKindTint(item.kind),
          maxWidth: 115
        )
        if item.isOrphaned {
          StatusBadge(
            L10n.tr("perf.startup.badge.orphaned"),
            systemImage: "exclamationmark.triangle.fill",
            tint: Theme.dangerCoral,
            maxWidth: 110
          )
        }
        if item.isAppleSystem {
          StatusBadge(
            L10n.tr("perf.startup.badge.systemReadOnly"),
            systemImage: "lock.shield.fill",
            tint: Theme.detail,
            maxWidth: 130
          )
        } else if item.requiresAdmin {
          StatusBadge(
            L10n.tr("perf.task.adminBadge"),
            systemImage: "lock.shield",
            tint: Theme.brewAmber,
            maxWidth: 90
          )
        }
        if item.isRunning, let pid = item.runningPID {
          StatusBadge(
            L10n.tr("perf.startup.badge.running", String(pid)),
            systemImage: "circle.fill",
            tint: Theme.safeEmerald,
            maxWidth: 150
          )
        }
        if let aiCoordinator,
          let verdict = aiCoordinator.verdict(
            for: PerformanceAIReviewSupport.startupItemID(for: item),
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
              items: [PerformanceAIReviewSupport.makeStartupItemInput(item)],
              contextHint: "Explain what this com.vendor.* startup item does and disable safety"
            )
          }
        }
      }

      HStack(spacing: 8) {
        TruncatedTooltipText(
          item.label,
          font: .system(size: 11.5, design: .monospaced),
          color: Theme.detail
        )
        if let host = item.hostAppName, !host.isEmpty {
          TruncatedTooltipText(
            L10n.tr("perf.startup.hostPrefix", host),
            font: .system(size: 11.5),
            color: Theme.detail
          )
        }
        if item.isRunning {
          Text(
            "\(PerformanceFormatting.formatCPUTenths(item.cpuPercentTenths)) · \(PerformanceFormatting.formatMemoryBytes(item.memoryBytes))"
          )
          .font(.system(size: 11, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.safeEmerald)
          .lineLimit(1)
        }
      }

      if let pathText = item.shortPlistPath ?? item.programPath {
        TruncatedTooltipText(
          pathText,
          font: .system(size: 11),
          color: Theme.detail.opacity(0.85),
          truncationMode: .middle
        )
      }

      if let note = item.statusNote, !note.isEmpty {
        TruncatedTooltipText(
          note,
          font: .system(size: 11),
          color: item.isOrphaned ? Theme.dangerCoral : Theme.detail.opacity(0.9)
        )
      }
    }
  }

  private var actionsColumn: some View {
    HStack(spacing: 8) {
      if item.plistPath != nil || item.programPath != nil {
        GlassBubbleButton(
          nil,
          systemImage: "folder",
          tooltip: L10n.tr("perf.startup.action.revealFinder")
        ) {
          onRevealFinder()
        }
        .fixedSize()
      }

      if item.canTrashDirectly {
        GlassBubbleButton(
          nil,
          systemImage: "trash",
          tooltip: L10n.tr("perf.startup.action.moveToTrash"),
          tint: Theme.dangerCoral
        ) {
          onRequestTrash()
        }
        .fixedSize()
      }

      if item.isAppleSystem {
        StatusBadge(
          item.isEnabled
            ? L10n.tr("perf.startup.badge.enabled")
            : L10n.tr("perf.startup.badge.disabled"),
          tint: Theme.detail,
          maxWidth: 90
        )
      } else if item.canToggleDirectly {
        if isToggling {
          ProgressView()
            .controlSize(.small)
            .frame(width: 40)
        } else {
          Toggle(
            isOn: Binding(
              get: { item.isEnabled },
              set: { onToggle($0) }
            )
          ) {
            EmptyView()
          }
          .toggleStyle(.switch)
          .controlSize(.small)
          .labelsHidden()
          .accessibilityLabel(item.displayName)
        }
      } else {
        GlassBubbleButton(
          L10n.tr("perf.startup.badge.btmManaged"),
          systemImage: "arrow.up.forward.app",
          tooltip: L10n.tr("perf.startup.action.openSystemSettings")
        ) {
          onOpenSystemSettings()
        }
        .fixedSize()
      }
    }
  }
}
