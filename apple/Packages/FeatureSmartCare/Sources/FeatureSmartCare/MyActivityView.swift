// 我的活动历史分析视图，呈现累计释放指标、释放趋势图、健康评分因子与可筛选时间线。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示历史清理释放空间汇总、Swift Charts 趋势图、健康评分明细与操作时间线的视图。
public struct MyActivityView: View {
  @Bindable private var store: SmartCareStore
  @Environment(\.macLayout) private var layout

  /// 初始化我的活动分析主视图。
  public init(store: SmartCareStore) {
    self.store = store
  }

  public var body: some View {
    VStack(spacing: 0) {
      toolbar
      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 18) {
          summaryMetricsRow
          MyActivityChartSection(points: store.activityTrendPoints)
          healthBreakdownSection
          timelineSection
        }
        .padding(.vertical, 6)
        .padding(.bottom, 16)
      }
    }
    .onAppear {
      store.refreshActivities()
    }
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("myActivity.title")) {
      Spacer(minLength: 8)
      HStack(spacing: 8) {
        if !store.activities.isEmpty {
          GlassBubbleButton(
            L10n.tr("myActivity.timeline.clear"),
            systemImage: "trash",
            tint: Theme.dangerCoral
          ) {
            store.clearActivityHistory()
          }
        }
        GlassBubbleButton(
          L10n.tr("common.refresh"),
          systemImage: "arrow.clockwise",
          tint: Theme.accentBlue
        ) {
          store.refreshActivities()
        }
      }
    }
  }

  private var summaryMetricsRow: some View {
    let columns = Array(repeating: GridItem(.flexible(), spacing: 12), count: 3)
    return LazyVGrid(columns: columns, spacing: 12) {
      SceneMetricCard(
        title: L10n.tr("myActivity.metric.totalReclaimed"),
        value: SmartCareFormatting.formatBytes(store.activitySummary.totalReclaimedBytes),
        subtitle: L10n.tr(
          "myActivity.metric.processedItems",
          Int(store.activitySummary.totalItemsProcessed)
        ),
        systemImage: "externaldrive.badge.checkmark",
        tint: Theme.safeEmerald
      )

      SceneMetricCard(
        title: L10n.tr("myActivity.metric.totalRuns"),
        value: "\(store.activitySummary.totalEvents)",
        subtitle: store.activitySummary.lastActivityEpochSecs.map(
          SmartCareFormatting.formatTimestamp
        ) ?? "—",
        systemImage: "clock.arrow.circlepath",
        tint: Theme.accentBlue
      )

      SceneMetricCard(
        title: L10n.tr("myActivity.metric.healthScore"),
        value: "\(store.healthScore.score) \(L10n.tr("smartCare.score.unit"))",
        subtitle: store.healthScore.grade.displayName,
        systemImage: "heart.text.square.fill",
        tint: SmartCareFormatting.gradeTint(store.healthScore.grade)
      )
    }
  }

  private var healthBreakdownSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      MacSectionTitle(L10n.tr("smartCare.factors.sectionTitle"))
      MacGroup {
        ForEach(Array(store.healthScore.factors.enumerated()), id: \.element.id) { index, factor in
          if index > 0 {
            MacRule()
          }
          factorRow(factor)
        }
      }
    }
  }

  private var timelineSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        MacSectionTitle(L10n.tr("myActivity.timeline.title"))
        Spacer()
        Text(L10n.tr("common.itemsCount", store.filteredActivities.count))
          .font(.system(size: 11.5, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.detail)
      }

      ScrollView(.horizontal, showsIndicators: false) {
        HStack(spacing: 6) {
          ForEach(ActivityModuleFilter.allCases) { filter in
            let selected = store.selectedActivityFilter == filter
            Button {
              store.selectedActivityFilter = filter
            } label: {
              Text(filter.displayName)
                .font(.system(size: 12, weight: selected ? .semibold : .medium))
                .foregroundStyle(selected ? Theme.accentBlue : Theme.detail)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(
                  selected ? Theme.accentBlue.opacity(0.14) : Theme.line.opacity(0.7),
                  in: Capsule()
                )
            }
            .buttonStyle(.plain)
          }
        }
      }

      MacGroup {
        if store.filteredActivities.isEmpty {
          VStack(spacing: 6) {
            Image(systemName: "tray")
              .font(.system(size: 24, weight: .light))
              .foregroundStyle(Theme.detail)
            Text(L10n.tr("myActivity.timeline.emptyTitle"))
              .font(.system(size: 13.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
            Text(L10n.tr("myActivity.timeline.emptySubtitle"))
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
          }
          .frame(maxWidth: .infinity, minHeight: 112)
          .padding(.vertical, 10)
        } else {
          ForEach(Array(store.filteredActivities.enumerated()), id: \.element.id) { index, event in
            if index > 0 {
              MacRule()
            }
            activityRow(event)
          }
        }
      }
    }
  }

  /// 渲染单条健康评分影响因子明细行。
  private func factorRow(_ factor: HealthScoreFactor) -> some View {
    let tint: Color =
      factor.impact == 0
      ? Theme.safeEmerald
      : (factor.impact <= -15 ? Theme.dangerCoral : Theme.brewAmber)
    return HStack(spacing: 10) {
      VStack(alignment: .leading, spacing: 2) {
        Text(factor.title)
          .font(.system(size: 13, weight: .medium))
          .foregroundStyle(Theme.ink)
        Text(factor.detail)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
      }
      Spacer(minLength: 8)
      Text(factor.impact == 0 ? "0" : "\(factor.impact)")
        .font(.system(size: 11.5, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(tint.opacity(0.14), in: Capsule())
    }
    .padding(.vertical, 9)
  }

  /// 渲染操作历史时间线中的单条活动事件行。
  private func activityRow(_ event: ActivityEvent) -> some View {
    HStack(alignment: .center, spacing: 12) {
      ZStack {
        RoundedRectangle(cornerRadius: 9, style: .continuous)
          .fill(Theme.accentBlue.opacity(0.12))
          .frame(width: 32, height: 32)
        Image(systemName: SmartCareFormatting.activityModuleSymbol(event.module))
          .font(.system(size: 13.5, weight: .semibold))
          .foregroundStyle(Theme.accentBlue)
      }

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          Text(event.title)
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
            .truncationMode(.tail)
            .help(event.title)
          StatusBadge(
            event.status.displayName,
            tint: SmartCareFormatting.activityStatusTint(event.status)
          )
        }

        HStack(spacing: 8) {
          Text(event.module.displayName)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.detail)
          if let detail = event.detail, !detail.isEmpty {
            Text("· \(detail)")
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
              .truncationMode(.tail)
              .help(detail)
          }
        }
      }

      Spacer(minLength: 8)

      VStack(alignment: .trailing, spacing: 2) {
        if event.reclaimedBytes > 0 {
          Text(SmartCareFormatting.formatBytes(event.reclaimedBytes))
            .font(.system(size: 12.5, weight: .semibold, design: .rounded))
            .monospacedDigit()
            .foregroundStyle(Theme.safeEmerald)
        }
        HStack(spacing: 6) {
          if event.itemCount > 0 {
            Text(L10n.tr("myActivity.timeline.itemsProcessed", Int(event.itemCount)))
              .font(.system(size: 10.5))
              .foregroundStyle(Theme.detail)
          }
          if !layout.narrow {
            Text(SmartCareFormatting.formatTimestamp(event.createdAtEpochSecs))
              .font(.system(size: 10.5).monospacedDigit())
              .foregroundStyle(Theme.detail)
          }
        }
      }
    }
    .padding(.vertical, 9)
  }
}
