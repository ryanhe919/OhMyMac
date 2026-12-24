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
    MacToolbar(L10n.tr("clutter.title")) {
      FixedStatusPill(mode: statusPillMode)
      Spacer(minLength: 8)
      HStack(spacing: 8) {
        if store.isScanning {
          GlassBubbleButton(
            L10n.tr("clutter.action.cancel"),
            systemImage: "xmark.circle",
            tint: Theme.dangerCoral
          ) {
            store.cancelScan()
          }
          .fixedSize()
        } else {
          GlassBubbleButton(
            store.report == nil ? L10n.tr("clutter.action.scan") : L10n.tr("clutter.action.rescan"),
            systemImage: "arrow.clockwise",
            tint: Theme.accentBlue,
            isProminent: store.report == nil,
            isDisabled: store.isTrashing
          ) {
            store.startScan()
          }
          .fixedSize()
        }

        GlassBubbleButton(
          L10n.tr("clutter.action.trashSelected", store.selectedCount),
          systemImage: "trash",
          tint: Theme.dangerCoral,
          isProminent: store.selectedCount > 0,
          isDisabled: store.selectedCount == 0 || store.isScanning || store.isTrashing
        ) {
          Task {
            _ = await store.trashSelectedItems()
          }
        }
        .fixedSize()
      }
    }
  }

  private var controlStrip: some View {
    HStack(spacing: 10) {
      MacFloatingGlassBar(
        selection: $store.activeTab,
        options: ClutterTab.allCases,
        title: { $0.displayName },
        badge: { tabBadge(for: $0) }
      )

      Spacer(minLength: 4)

      scopeMenu
        .disabled(store.isTrashing)

      GlassSearchField(
        text: $store.searchText,
        prompt: L10n.tr("clutter.search.prompt")
      )
      .frame(width: layout.narrow ? 148 : 200)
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
      .disabled(store.isTrashing)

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
          .disabled(store.isTrashing)
        }
      }

      Divider()
      Button {
        chooseCustomFolder()
      } label: {
        Label(L10n.tr("clutter.scope.chooseFolder"), systemImage: "folder.badge.plus")
      }
      .disabled(store.isTrashing)
    }
  }

  @ViewBuilder
  private var bannersSection: some View {
    if let summary = store.lastTrashSummary {
      let failedText =
        summary.failedCount > 0
        ? L10n.tr("clutter.banner.failedSuffix", summary.failedCount)
        : ""
      GlassSurfaceCard(
        padding: 12,
        cornerRadius: 14,
        tint: summary.failedCount > 0 ? Theme.brewAmber : Theme.safeEmerald,
        isHighlighted: true
      ) {
        HStack(spacing: 10) {
          Image(
            systemName: summary.failedCount > 0
              ? "exclamationmark.triangle.fill" : "checkmark.circle.fill"
          )
          .foregroundStyle(summary.failedCount > 0 ? Theme.brewAmber : Theme.safeEmerald)
          Text(
            L10n.tr(
              "clutter.banner.trashed",
              summary.movedCount,
              ClutterFormatting.formatBytes(summary.freedBytes)
            ) + failedText
          )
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

    if let warnings = store.report?.warnings, !warnings.isEmpty {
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
    LazyVGrid(
      columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
      spacing: 10
    ) {
      SceneMetricCard(
        title: L10n.tr("clutter.metric.reclaimable"),
        value: ClutterFormatting.formatMetricBytes(store.totalReclaimableBytes),
        subtitle: L10n.tr("clutter.metric.itemsUnit", store.totalActionableCount),
        systemImage: "sparkles",
        tint: Theme.accentBlue,
        isDimmed: store.report == nil
      )
      SceneMetricCard(
        title: L10n.tr("clutter.metric.selected"),
        value: ClutterFormatting.formatMetricBytes(store.selectedBytes),
        subtitle: L10n.tr("clutter.metric.selectedItems", store.selectedCount),
        systemImage: "checkmark.circle.fill",
        tint: Theme.safeEmerald,
        isDimmed: store.selectedCount == 0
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
          isDisabled: store.isTrashing,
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
            isDisabled: store.isTrashing,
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
    if store.report == nil && !store.isScanning {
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
      case .largeOld:
        ClutterLargeOldView(store: store)
      case .aiClutter:
        ClutterAiView(store: store)
      }
    }
  }

  private var statusPillMode: FixedStatusPill.Mode {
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

  /// 返回每个子标签页右侧展示的紧凑数量徽标。
  private func tabBadge(for tab: ClutterTab) -> String? {
    guard let report = store.report else { return nil }
    let count: Int =
      switch tab {
      case .downloads: report.downloads.count
      case .duplicates: store.redundantDuplicateCount
      case .largeOld: report.largeOldFiles.count
      case .aiClutter: report.aiClutter.count
      }
    return count > 0 ? "\(count)" : nil
  }

  /// 通过原生目录选择面板选取自定义扫描根目录并切换扫描范围。
  private func chooseCustomFolder() {
    guard !store.isTrashing else { return }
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
