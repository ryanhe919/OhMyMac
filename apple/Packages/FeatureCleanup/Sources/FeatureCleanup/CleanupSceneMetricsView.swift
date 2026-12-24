// 提供深度清理模块的场景概览指标网格与首次扫描前引导概览卡片。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示总可释放空间及核心清理维度的四宫格场景指标卡片。
struct CleanupSceneMetricsView: View {
  private static let infraCategories: [CleanupCategory] = [  // 基础设施与缓存聚合统计分类
    .dockerSlimming,
    .devToolCaches,
    .xcodeAppleDev,
    .aiModelsAndCaches,
    .orphanedAppLeftovers,
    .largeOldFiles,
    .systemAndAppCaches,
  ]

  let store: CleanupStore
  let columns: Int

  var body: some View {
    LazyVGrid(
      columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: columns),
      spacing: 10
    ) {
      totalMetricCard
      staleProjectsMetricCard
      duplicatesMetricCard
      infraMetricCard
    }
  }

  private var totalMetricCard: some View {
    SceneMetricCard(
      title: L10n.tr("cleanup.card.total"),
      value: store.report == nil
        ? L10n.tr("cleanup.card.pendingScan") : formatBytes(store.totalReclaimableBytes),
      subtitle: store.selectedCount > 0
        ? L10n.tr("cleanup.card.selectedBytes", formatBytes(store.selectedBytes))
        : L10n.tr("cleanup.card.totalItems", store.allItems.count),
      systemImage: "sparkles",
      tint: OhMyMacTheme.accentBlue,
      isSelected: store.selectedFilter == .all,
      isDimmed: store.totalReclaimableBytes == 0
    ) {
      withAnimation(.snappy(duration: 0.2)) {
        store.selectedFilter = .all
      }
    }
  }

  private var staleProjectsMetricCard: some View {
    let staleSummary = store.summary(for: .staleProjectArtifacts)
    return SceneMetricCard(
      title: L10n.tr("cleanup.card.staleProjects"),
      value: store.report == nil ? "—" : formatBytes(staleSummary?.reclaimableBytes ?? 0),
      subtitle: staleProjectsSubtitle(for: staleSummary),
      systemImage: "folder.badge.gearshape",
      tint: OhMyMacTheme.storeIndigo,
      isSelected: store.selectedFilter == .category(.staleProjectArtifacts),
      isDimmed: (staleSummary?.itemCount ?? 0) == 0
    ) {
      withAnimation(.snappy(duration: 0.2)) {
        store.selectedFilter = .category(.staleProjectArtifacts)
      }
    }
  }

  private var duplicatesMetricCard: some View {
    let dupBytes = store.bytes(for: [.duplicateFiles, .oldInstallers])
    let dupCount = store.itemCount(for: [.duplicateFiles])
    let instCount = store.itemCount(for: [.oldInstallers])
    return SceneMetricCard(
      title: L10n.tr("cleanup.card.duplicatesInstallers"),
      value: store.report == nil ? "—" : formatBytes(dupBytes),
      subtitle: store.report == nil
        ? "Documents / Downloads"
        : L10n.tr("cleanup.card.dupInstSummary", dupCount, instCount),
      systemImage: "doc.on.doc.fill",
      tint: OhMyMacTheme.brewAmber,
      isSelected: store.selectedFilter == .category(.duplicateFiles)
        || store.selectedFilter == .category(.oldInstallers),
      isDimmed: (dupCount + instCount) == 0
    ) {
      withAnimation(.snappy(duration: 0.2)) {
        if store.selectedFilter == .category(.duplicateFiles) {
          store.selectedFilter = .category(.oldInstallers)
        } else {
          store.selectedFilter = .category(.duplicateFiles)
        }
      }
    }
  }

  private var infraMetricCard: some View {
    let infraBytes = store.bytes(for: Self.infraCategories)
    return SceneMetricCard(
      title: L10n.tr("cleanup.card.dockerAndCaches"),
      value: store.report == nil ? "—" : formatBytes(infraBytes),
      subtitle: infraSubtitleLabel,
      systemImage: "cube.transparent.fill",
      tint: OhMyMacTheme.caskViolet,
      isSelected: isInfraFilterSelected,
      isDimmed: infraBytes == 0
    ) {
      withAnimation(.snappy(duration: 0.2)) {
        store.selectedFilter = .category(.dockerSlimming)
      }
    }
  }

  private var infraSubtitleLabel: String {
    guard let report = store.report else { return L10n.tr("cleanup.card.otherRules") }
    if let runtime = report.dockerRuntime, report.dockerAvailable {
      return "Docker: \(runtime)"
    }
    return L10n.tr("cleanup.card.cachesFallback")
  }

  private var isInfraFilterSelected: Bool {
    if case .category(let cat) = store.selectedFilter {
      return Self.infraCategories.contains(cat)
    }
    return false
  }

  /// 生成不活跃项目构建产物卡片的副标题说明文本。
  private func staleProjectsSubtitle(for summary: CategorySummary?) -> String {
    let count = Int(summary?.itemCount ?? 0)
    let protectedCount = Int(summary?.protectedCount ?? 0)
    if protectedCount > 0 {
      return L10n.tr("cleanup.card.staleProtected", count, protectedCount)
    }
    return count == 0
      ? L10n.tr("cleanup.card.staleThreshold", Int(store.config.staleProjectDays))
      : L10n.tr("cleanup.card.staleCount", count)
  }
}

/// 展示首次深度清理扫描前的策略说明与启动入口卡片。
struct CleanupPreScanOverviewCard: View {
  let store: CleanupStore
  let onOpenSettings: () -> Void

  var body: some View {
    GlassSurfaceCard(padding: 20, cornerRadius: 18) {
      VStack(alignment: .leading, spacing: 14) {
        HStack(alignment: .center, spacing: 12) {
          Image(systemName: "sparkles")
            .font(.system(size: 22, weight: .semibold))
            .foregroundStyle(OhMyMacTheme.accentBlue)
            .frame(width: 46, height: 46)
            .background(
              OhMyMacTheme.accentBlue.opacity(0.14),
              in: RoundedRectangle(cornerRadius: 13, style: .continuous))

          VStack(alignment: .leading, spacing: 3) {
            Text(L10n.tr("cleanup.prescan.title"))
              .font(.system(size: 15.5, weight: .semibold))
            Text(L10n.tr("cleanup.prescan.subtitle"))
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
          }
          .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
        }

        LazyVGrid(
          columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
          spacing: 8
        ) {
          strategyPreviewPill(
            icon: "folder.badge.gearshape",
            title: L10n.tr("cleanup.prescan.pill1Title"),
            detail: L10n.tr("cleanup.prescan.pill1Detail"),
            tint: OhMyMacTheme.storeIndigo
          )
          strategyPreviewPill(
            icon: "doc.on.doc.fill",
            title: L10n.tr("cleanup.prescan.pill2Title"),
            detail: L10n.tr("cleanup.prescan.pill2Detail"),
            tint: OhMyMacTheme.brewAmber
          )
          strategyPreviewPill(
            icon: "cube.transparent.fill",
            title: L10n.tr("cleanup.prescan.pill3Title"),
            detail: L10n.tr("cleanup.prescan.pill3Detail"),
            tint: OhMyMacTheme.caskViolet
          )
          strategyPreviewPill(
            icon: "brain.head.profile",
            title: L10n.tr("cleanup.prescan.pill4Title"),
            detail: L10n.tr("cleanup.prescan.pill4Detail"),
            tint: OhMyMacTheme.safeEmerald
          )
        }

        HStack(spacing: 10) {
          GlassBubbleButton(
            L10n.tr("cleanup.prescan.start"),
            systemImage: "sparkles",
            tint: OhMyMacTheme.accentBlue,
            isProminent: true
          ) {
            Task { await store.scan() }
          }

          GlassBubbleButton(
            L10n.tr("cleanup.prescan.configure"),
            systemImage: "slider.horizontal.3",
            action: onOpenSettings
          )

          Spacer()

          Text(
            L10n.tr(
              "cleanup.prescan.summary",
              store.config.enabledCategories.count,
              CleanupCategory.allCases.count,
              Int(store.config.staleProjectDays)
            )
          )
          .font(.system(size: 11.5))
          .foregroundStyle(.secondary)
          .lineLimit(1)
        }
      }
    }
  }

  /// 渲染单条清理策略概览卡片。
  private func strategyPreviewPill(icon: String, title: String, detail: String, tint: Color)
    -> some View
  {
    HStack(alignment: .top, spacing: 9) {
      Image(systemName: icon)
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 26, height: 26)
        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

      VStack(alignment: .leading, spacing: 3) {
        Text(title)
          .font(.system(size: 12.5, weight: .semibold))
          .lineLimit(1)
        Text(detail)
          .font(.system(size: 11))
          .foregroundStyle(.secondary)
          .lineLimit(2)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
  }
}
