// 个人杂乱文件整理主工作区视图，集成外置卷切换、四维标签页、Quick Look 预览、指标卡与废纸篓清理入口。

import AppKit
import OhMyMacCore
import OhMyMacUI
import QuickLook
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载下载来源归类、四策略重复清理、大旧文件多维筛选与 AI 杂乱治理的主视图。
public struct ClutterDashboardView: View {
  @Bindable private var store: ClutterStore
  @Environment(\.macLayout) private var layout

  /// 初始化个人杂乱文件整理主工作区视图。
  public init(store: ClutterStore) {
    self.store = store
  }

  public var body: some View {
    VStack(spacing: 0) {
      toolbar
      controlStrip
        .padding(.bottom, 12)

      OhMyMacScrollView(trailingInset: 4) {
        VStack(alignment: .leading, spacing: 14) {
          bannersSection
          metricsGrid
          if !store.availableVolumes.isEmpty {
            externalVolumesRibbon
          }
          workspaceContent
        }
        .padding(.bottom, 22)
      }
      .ohMyMacSoftScrollEdge()
    }
    .quickLookPreview($store.previewURL)
    .task {
      if store.availableVolumes.isEmpty {
        await store.refreshVolumes()
      }
    }
  }

  private var toolbar: some View {
    let onSimilarTab = store.activeTab == .similarImages
    let isTabScanning = onSimilarTab ? store.similarState.isScanning : store.isScanning
    let isTabTrashing = store.isAnyTrashing
    let hasTabReport = onSimilarTab ? (store.similarState.report != nil) : (store.report != nil)
    let tabSelectedCount = onSimilarTab ? store.selectedSimilarCount : store.selectedCount

    return MacToolbar(L10n.tr("clutter.title")) {
      FixedStatusPill(mode: statusPillMode)
      Spacer(minLength: 8)
      HStack(spacing: 8) {
        if isTabScanning {
          GlassBubbleButton(
            L10n.tr("clutter.action.cancel"),
            systemImage: "xmark.circle",
            tint: Theme.dangerCoral
          ) {
            if onSimilarTab {
              store.cancelSimilarImagesScan()
            } else {
              store.cancelScan()
            }
          }
          .fixedSize()
        } else {
          GlassBubbleButton(
            hasTabReport ? L10n.tr("clutter.action.rescan") : L10n.tr("clutter.action.scan"),
            systemImage: "arrow.clockwise",
            tint: Theme.accentBlue,
            isProminent: !hasTabReport,
            isDisabled: isTabTrashing
          ) {
            if onSimilarTab {
              store.startSimilarImagesScan()
            } else {
              store.startScan()
            }
          }
          .fixedSize()
        }

        GlassBubbleButton(
          L10n.tr("clutter.action.trashSelected", tabSelectedCount),
          systemImage: "trash",
          tint: Theme.dangerCoral,
          isProminent: tabSelectedCount > 0,
          isDisabled: tabSelectedCount == 0 || isTabScanning || isTabTrashing
        ) {
          Task {
            if onSimilarTab {
              _ = await store.trashSelectedSimilarPhotos()
            } else {
              _ = await store.trashSelectedItems()
            }
          }
        }
        .fixedSize()
      }
    }
  }

  @ViewBuilder
  private var controlStrip: some View {
    if layout.narrow {
      VStack(alignment: .leading, spacing: 8) {
        ScrollView(.horizontal, showsIndicators: false) {
          MacFloatingGlassBar(
            selection: $store.activeTab,
            options: ClutterTab.allCases,
            title: { $0.displayName },
            badge: { tabBadge(for: $0) }
          )
        }

        HStack(spacing: 8) {
          scopeMenu
            .disabled(store.isAnyTrashing)
          Spacer(minLength: 4)
          GlassSearchField(
            text: $store.searchText,
            prompt: L10n.tr("clutter.search.prompt")
          )
          .frame(width: 210)
        }
      }
    } else {
      HStack(spacing: 10) {
        MacFloatingGlassBar(
          selection: $store.activeTab,
          options: ClutterTab.allCases,
          title: { $0.displayName },
          badge: { tabBadge(for: $0) }
        )

        Spacer(minLength: 4)

        scopeMenu
          .disabled(store.isAnyTrashing)

        GlassSearchField(
          text: $store.searchText,
          prompt: L10n.tr("clutter.search.prompt")
        )
        .frame(width: 176)
      }
    }
  }

  private var scopeMenu: some View {
    GlassBubbleMenu(
      store.scope.displayName,
      systemImage: store.scope.systemImage,
      tooltip: store.scope.displayName
    ) {
      Button {
        store.selectScope(.home)
      } label: {
        Label(L10n.tr("clutter.scope.home"), systemImage: "house.fill")
      }
      .disabled(store.isAnyTrashing)

      if !store.availableVolumes.isEmpty {
        Divider()
        ForEach(store.availableVolumes) { volume in
          Button {
            store.selectScope(.externalVolume(volume))
          } label: {
            Label(
              "\(volume.name) · \(L10n.tr("clutter.scope.volumeFree", ClutterFormatting.formatBytes(volume.availableBytes)))",
              systemImage: volume.isRemovable ? "externaldrive.fill.badge.eject" : "externaldrive"
            )
          }
          .disabled(store.isAnyTrashing)
        }
      }

      Divider()
      Button {
        chooseCustomFolder()
      } label: {
        Label(L10n.tr("clutter.scope.chooseFolder"), systemImage: "folder.badge.plus")
      }
      .disabled(store.isAnyTrashing)
    }
  }

  @ViewBuilder
  private var bannersSection: some View {
    if let summary = store.lastTrashSummary {
      let onlyAlreadyGone =
        summary.movedCount == 0 && summary.failedCount == 0 && summary.alreadyGoneCount > 0
      let alreadySuffix =
        summary.alreadyGoneCount > 0
        ? L10n.tr("sync.alreadyGone.suffix", Int64(summary.alreadyGoneCount))
        : ""
      let failedText =
        summary.failedCount > 0
        ? L10n.tr("clutter.banner.failedSuffix", summary.failedCount)
        : ""
      let bannerTint =
        onlyAlreadyGone
        ? Theme.accentBlue
        : (summary.failedCount > 0 ? Theme.brewAmber : Theme.safeEmerald)
      let bannerSymbol =
        onlyAlreadyGone
        ? "info.circle.fill"
        : (summary.failedCount > 0 ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
      let bannerText =
        onlyAlreadyGone
        ? L10n.tr("sync.alreadyGone.only", Int64(summary.alreadyGoneCount))
        : (L10n.tr(
          "clutter.banner.trashed",
          summary.movedCount,
          ClutterFormatting.formatBytes(summary.freedBytes)
        ) + alreadySuffix + failedText)
      GlassSurfaceCard(
        padding: 12,
        cornerRadius: 14,
        tint: bannerTint,
        isHighlighted: true
      ) {
        HStack(spacing: 10) {
          Image(systemName: bannerSymbol)
            .foregroundStyle(bannerTint)
          Text(bannerText)
            .font(.system(size: 12.5, weight: .medium))
          Spacer()
          MacIconButton(L10n.tr("clutter.common.close"), symbol: "xmark", style: .close) {
            store.lastTrashSummary = nil
          }
        }
      }
    }

    if let notice = store.guardNotice {
      GlassSurfaceCard(padding: 11, cornerRadius: 14, tint: Theme.brewAmber) {
        HStack(spacing: 8) {
          Image(systemName: "lock.shield.fill")
            .foregroundStyle(Theme.brewAmber)
          Text(notice)
            .font(.system(size: 12, weight: .medium))
          Spacer()
          MacIconButton(L10n.tr("clutter.common.close"), symbol: "xmark", style: .close) {
            store.guardNotice = nil
          }
        }
      }
    }

    if store.activeTab != .similarImages, let warnings = store.report?.warnings, !warnings.isEmpty {
      GlassSurfaceCard(padding: 11, cornerRadius: 14, tint: Theme.brewAmber) {
        VStack(alignment: .leading, spacing: 4) {
          Text(L10n.tr("clutter.warnings.title", warnings.count))
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.brewAmber)
          ForEach(warnings, id: \.self) { warning in
            TruncatedTooltipText(warning, font: .system(size: 11.5), color: Theme.detail)
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  private var metricsGrid: some View {
    let onSimilarTab = store.activeTab == .similarImages
    let reclaimableBytes =
      onSimilarTab ? store.totalSimilarReclaimableBytes : store.totalReclaimableBytes
    let actionableCount =
      onSimilarTab ? store.totalSimilarRedundantCount : store.totalActionableCount
    let selectedBytesValue = onSimilarTab ? store.selectedSimilarBytes : store.selectedBytes
    let selectedCountValue = onSimilarTab ? store.selectedSimilarCount : store.selectedCount
    let hasActiveReport =
      onSimilarTab ? (store.similarState.report != nil) : (store.report != nil)

    return LazyVGrid(
      columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
      spacing: 10
    ) {
      SceneMetricCard(
        title: L10n.tr("clutter.metric.reclaimable"),
        value: ClutterFormatting.formatMetricBytes(reclaimableBytes),
        subtitle: L10n.tr("clutter.metric.itemsUnit", actionableCount),
        systemImage: "sparkles",
        tint: Theme.accentBlue,
        isDimmed: !hasActiveReport
      )
      SceneMetricCard(
        title: L10n.tr("clutter.metric.selected"),
        value: ClutterFormatting.formatMetricBytes(selectedBytesValue),
        subtitle: L10n.tr("clutter.metric.selectedItems", selectedCountValue),
        systemImage: "checkmark.circle.fill",
        tint: Theme.safeEmerald,
        isDimmed: selectedCountValue == 0
      )
      SceneMetricCard(
        title: L10n.tr("clutter.metric.downloads"),
        value: "\(store.report?.downloads.count ?? 0)",
        subtitle: ClutterFormatting.formatBytes(
          store.report?.downloads.reduce(UInt64(0)) { $0 &+ $1.sizeBytes } ?? 0
        ),
        systemImage: "arrow.down.circle.fill",
        tint: Theme.storeIndigo,
        isSelected: store.activeTab == .downloads,
        isDimmed: (store.report?.downloads.count ?? 0) == 0
      ) {
        store.activeTab = .downloads
      }
      SceneMetricCard(
        title: L10n.tr("clutter.metric.duplicates"),
        value: "\(store.redundantDuplicateCount)",
        subtitle: ClutterFormatting.formatBytes(store.redundantDuplicateBytes),
        systemImage: "doc.on.doc.fill",
        tint: Theme.caskViolet,
        isSelected: store.activeTab == .duplicates,
        isDimmed: store.redundantDuplicateCount == 0
      ) {
        store.activeTab = .duplicates
      }
    }
  }

  private var externalVolumesRibbon: some View {
    ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 8) {
        ClutterFilterChip(
          L10n.tr("clutter.scope.home"),
          systemImage: "house.fill",
          isSelected: store.scope == .home,
          isDisabled: store.isAnyTrashing,
          tint: Theme.accentBlue
        ) {
          store.selectScope(.home)
        }

        ForEach(store.availableVolumes) { volume in
          let selected = store.scope == .externalVolume(volume)
          ClutterFilterChip(
            "\(volume.name) (\(volume.isRemovable ? L10n.tr("clutter.scope.removableBadge") : L10n.tr("clutter.scope.externalBadge")))",
            systemImage: volume.isRemovable
              ? "externaldrive.fill.badge.eject" : "externaldrive.fill",
            isSelected: selected,
            isDisabled: store.isAnyTrashing,
            tint: Theme.caskViolet
          ) {
            store.selectScope(.externalVolume(volume))
          }
        }
      }
    }
  }

  @ViewBuilder
  private var workspaceContent: some View {
    if store.activeTab == .similarImages {
      ClutterSimilarImagesView(store: store)
    } else if store.report == nil && !store.isScanning {
      GlassEmptyStateCard(
        title: L10n.tr("clutter.prescan.title"),
        subtitle: L10n.tr("clutter.prescan.subtitle"),
        systemImage: "tray.2.fill",
        tint: Theme.accentBlue,
        actionTitle: L10n.tr("clutter.action.scan"),
        actionIcon: "magnifyingglass"
      ) {
        store.startScan()
      }
    } else {
      switch store.activeTab {
      case .downloads:
        ClutterDownloadsView(store: store)
      case .duplicates:
        ClutterDuplicatesView(store: store)
      case .similarImages:
        ClutterSimilarImagesView(store: store)
      case .largeOld:
        ClutterLargeOldView(store: store)
      case .aiClutter:
        ClutterAiView(store: store)
      }
    }
  }

  private var statusPillMode: FixedStatusPill.Mode {
    if store.activeTab == .similarImages {
      return similarStatusPillMode
    }
    if store.isScanning {
      let progress = store.scanProgress
      let fraction =
        if let progress, progress.totalSteps > 0 {
          Double(progress.completedSteps) / Double(progress.totalSteps)
        } else {
          0.3
        }
      return .busy(
        message: progress?.message ?? L10n.tr("clutter.status.scanning"),
        fraction: fraction
      )
    }
    if store.isTrashing {
      return .busy(message: L10n.tr("clutter.status.trashing"), fraction: 0.6)
    }
    if let error = store.lastError {
      return .error(message: error)
    }
    if store.report != nil {
      return .idle(
        text: L10n.tr(
          "clutter.status.summary",
          ClutterFormatting.formatBytes(store.totalReclaimableBytes),
          store.totalActionableCount
        ),
        tint: store.totalActionableCount > 0 ? Theme.accentBlue : Theme.safeEmerald
      )
    }
    return .idle(text: L10n.tr("clutter.status.idle"), tint: Theme.detail)
  }

  private var similarStatusPillMode: FixedStatusPill.Mode {
    if store.similarState.isScanning {
      let progress = store.similarState.scanProgress
      let fraction =
        if let progress, progress.totalSteps > 0 {
          Double(progress.completedSteps) / Double(progress.totalSteps)
        } else {
          0.3
        }
      return .busy(
        message: progress?.message ?? L10n.tr("clutter.similar.status.scanning"),
        fraction: fraction
      )
    }
    if store.similarState.isTrashing {
      return .busy(message: L10n.tr("clutter.status.trashing"), fraction: 0.6)
    }
    if let error = store.similarState.lastError {
      return .error(message: error)
    }
    if let similarReport = store.similarState.report {
      return .idle(
        text: L10n.tr(
          "clutter.similar.status.summary",
          similarReport.groups.count,
          ClutterFormatting.formatBytes(similarReport.totalReclaimableBytes)
        ),
        tint: similarReport.groups.isEmpty ? Theme.safeEmerald : Theme.accentBlue
      )
    }
    return .idle(text: L10n.tr("clutter.status.idle"), tint: Theme.detail)
  }

  /// 返回每个子标签页右侧展示的紧凑数量徽标。
  private func tabBadge(for tab: ClutterTab) -> String? {
    let count: Int =
      switch tab {
      case .downloads: store.report?.downloads.count ?? 0
      case .duplicates: store.redundantDuplicateCount
      case .similarImages: store.totalSimilarRedundantCount
      case .largeOld: store.report?.largeOldFiles.count ?? 0
      case .aiClutter: store.report?.aiClutter.count ?? 0
      }
    return count > 0 ? "\(count)" : nil
  }

  /// 通过原生目录选择面板选取自定义扫描根目录并切换扫描范围。
  private func chooseCustomFolder() {
    guard !store.isAnyTrashing else { return }
    let panel = NSOpenPanel()
    panel.title = L10n.tr("clutter.scope.panelTitle")
    panel.canChooseDirectories = true
    panel.canChooseFiles = false
    panel.allowsMultipleSelection = false
    if panel.runModal() == .OK, let url = panel.url {
      store.selectScope(.customFolder(path: url.path))
    }
  }
}
