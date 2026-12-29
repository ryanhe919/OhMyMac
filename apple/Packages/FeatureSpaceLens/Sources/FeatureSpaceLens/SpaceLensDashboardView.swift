// 空间透镜主工作区视图，整合卷空间图例、面包屑导航、气泡/树图/列表视图与右侧待清理清单。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载空间透镜全功能交互流程的主仪表盘视图。
public struct SpaceLensDashboardView: View {
  @Bindable private var store: SpaceLensStore
  @Environment(\.macLayout) private var layout
  @Environment(\.fullDiskAccessActions) private var fdaActions
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  /// 使用空间透镜状态容器初始化主仪表盘视图。
  public init(store: SpaceLensStore) {
    self.store = store
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: layout.short ? 10 : 12) {
      toolbar
      if store.workspaceMode == .shredder {
        ShredderWorkspaceView(store: store.shredderStore)
      } else {
        if let summary = store.summary {
          SpaceLensLegendBarView(
            breakdown: summary.volumeBreakdown,
            isFullVolumeScan: summary.rootPath == "/"
          )
        }
        navigationAndModeRow
        feedbackBanner
        mainWorkspaceSplit
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    .focusable()
    .focusEffectDisabled()
    .onKeyPress(.space) {
      guard store.workspaceMode == .spaceLens else { return .ignored }
      return store.previewFocusedNodeInQuickLook() ? .handled : .ignored
    }
    .onAppear {
      if store.workspaceMode == .spaceLens {
        store.loadInitialScanIfNeeded()
      }
    }
    .onChange(of: store.workspaceMode) { _, nextMode in
      if nextMode == .spaceLens {
        store.loadInitialScanIfNeeded()
      }
    }
    .alert(
      L10n.tr("spaceLens.trash.confirmTitle"),
      isPresented: $store.isConfirmingTrash
    ) {
      Button(L10n.tr("common.cancel"), role: .cancel) {
        store.isConfirmingTrash = false
      }
      Button(L10n.tr("spaceLens.action.moveToTrash"), role: .destructive) {
        Task {
          await store.executeMoveQueueToTrash()
        }
      }
    } message: {
      Text(
        L10n.tr(
          "spaceLens.trash.confirmMessage",
          Int64(store.cleanQueue.count),
          SpaceLensFormatting.formatBytes(store.queuedTotalBytes)
        )
      )
    }
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("spaceLens.title")) {
      GlassSegmentedBar(
        selection: workspaceModeBinding,
        options: SpaceLensWorkspaceMode.allCases,
        compact: layout.narrow,
        title: \.displayName,
        icon: \.systemImage
      )
      .disabled(store.shredderStore.isShredding || store.isMovingToTrash)

      if !layout.narrow {
        FixedStatusPill(
          mode: store.workspaceMode == .shredder ? shredderStatusPillMode : statusPillMode
        )
      }
      Spacer(minLength: 8)
      if store.workspaceMode == .shredder {
        GlassBubbleButton(
          L10n.tr("shredder.action.addItems"),
          systemImage: "plus.circle.fill",
          tint: Theme.accentBlue,
          isProminent: true,
          isDisabled: store.shredderStore.isMutationLocked
        ) {
          store.shredderStore.pickFilesAndFolders()
        }
      } else {
        folderPickerMenu
        scanActionButton
      }
    }
  }

  private var workspaceModeBinding: Binding<SpaceLensWorkspaceMode> {
    Binding(
      get: { store.workspaceMode },
      set: { store.setWorkspaceMode($0) }
    )
  }

  private var shredderStatusPillMode: FixedStatusPill.Mode {
    let shredder = store.shredderStore
    if let err = shredder.errorMessage {
      return .error(message: err)
    }
    if shredder.isShredding {
      return .busy(
        message: L10n.tr("shredder.status.shredding"),
        fraction: shredder.shredProgressFraction
      )
    }
    if shredder.isInspecting {
      return .busy(message: L10n.tr("shredder.status.inspecting"), fraction: 0.35)
    }
    if !shredder.allowedTargets.isEmpty {
      return .idle(
        text: L10n.tr(
          "shredder.status.summary",
          Int64(shredder.allowedTargets.count),
          SpaceLensFormatting.formatBytes(shredder.totalAllowedBytes)
        ),
        tint: Theme.dangerCoral
      )
    }
    if !shredder.blockedTargets.isEmpty {
      return .idle(
        text: L10n.tr("shredder.status.blockedOnly", Int64(shredder.blockedTargets.count)),
        tint: Theme.brewAmber
      )
    }
    return .idle(text: L10n.tr("shredder.status.idleEmpty"), tint: Theme.accentBlue)
  }

  private var statusPillMode: FixedStatusPill.Mode {
    if let err = store.errorMessage {
      return .error(message: err)
    }
    if store.isScanning {
      let discovered = Int64(store.scanProgress?.discoveredCount ?? 0)
      return .busy(
        message: L10n.tr("spaceLens.status.scanning", discovered),
        fraction: store.scanProgressFraction
      )
    }
    if let summary = store.summary {
      return .idle(
        text: L10n.tr(
          "spaceLens.status.summary",
          SpaceLensFormatting.formatBytes(summary.totalScannedBytes),
          Int64(summary.totalFiles)
        ),
        tint: Theme.safeEmerald
      )
    }
    return .idle(text: L10n.tr("spaceLens.status.idleEmpty"), tint: Theme.accentBlue)
  }

  private var folderPickerMenu: some View {
    let homePath = FileManager.default.homeDirectoryForCurrentUser.path
    return GlassBubbleMenu(
      store.selectedRootDisplayName,
      systemImage: "folder.fill",
      tooltip: store.selectedRootPath
    ) {
      Button {
        store.startScan(rootPath: homePath)
      } label: {
        Label(L10n.tr("spaceLens.folder.home"), systemImage: "house")
      }
      Button {
        store.startScan(rootPath: "/")
      } label: {
        Label(L10n.tr("spaceLens.folder.startupDisk"), systemImage: "internaldrive")
      }
      Divider()
      Button {
        store.chooseCustomFolderAndScan()
      } label: {
        Label(L10n.tr("spaceLens.folder.choose"), systemImage: "folder.badge.plus")
      }
    }
    .disabled(store.isScanning || store.isMovingToTrash)
  }

  private var scanActionButton: some View {
    Group {
      if store.isScanning {
        GlassBubbleButton(
          L10n.tr("spaceLens.action.cancel"),
          systemImage: "stop.fill",
          tint: Theme.dangerCoral,
          isProminent: true
        ) {
          store.cancelScan()
        }
      } else {
        GlassBubbleButton(
          store.summary == nil
            ? L10n.tr("spaceLens.action.startScan")
            : L10n.tr("spaceLens.action.scan"),
          systemImage: "arrow.clockwise",
          tint: Theme.accentBlue,
          isProminent: true,
          isDisabled: store.isMovingToTrash
        ) {
          store.startScan()
        }
      }
    }
  }

  private var navigationAndModeRow: some View {
    HStack(spacing: 10) {
      MacIconButton(
        L10n.tr("spaceLens.action.back"),
        symbol: "chevron.left",
        style: .quiet
      ) {
        store.navigateUp()
      }
      .disabled(store.currentLevel?.parentPath == nil || store.isScanning)

      breadcrumbBar
        .frame(maxWidth: .infinity, alignment: .leading)

      GlassSegmentedBar(
        selection: $store.viewMode,
        options: SpaceLensViewMode.allCases,
        compact: layout.narrow,
        title: \.displayName,
        icon: \.systemImage
      )
    }
  }

  private var breadcrumbBar: some View {
    let crumbs = store.currentLevel?.breadcrumbs ?? []
    return ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 4) {
        ForEach(Array(crumbs.enumerated()), id: \.element.id) { index, crumb in
          let isLast = index == crumbs.count - 1
          if index > 0 {
            Image(systemName: "chevron.right")
              .font(.system(size: 9.5, weight: .semibold))
              .foregroundStyle(Theme.detail.opacity(0.65))
          }
          Button {
            if !isLast {
              store.navigate(to: crumb.path)
            }
          } label: {
            Text(crumb.name)
              .font(.system(size: 12, weight: isLast ? .semibold : .medium))
              .foregroundStyle(isLast ? Theme.ink : Theme.accentBlue)
              .lineLimit(1)
              .padding(.horizontal, 8)
              .padding(.vertical, 4)
              .background(
                isLast ? Theme.selection.opacity(0.55) : Theme.soft.opacity(0.75),
                in: Capsule()
              )
          }
          .buttonStyle(.plain)
          .help(crumb.path)
        }
      }
    }
  }

  @ViewBuilder
  private var feedbackBanner: some View {
    if let aiCoordinator,
      let aiError = aiCoordinator.domainError(
        for: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
      ),
      !aiError.isEmpty
    {
      explorerAIErrorBanner(message: aiError, coordinator: aiCoordinator)
    }
    if let notice = store.noticeMessage {
      HStack(spacing: 8) {
        Image(systemName: "info.circle.fill")
          .font(.system(size: 12))
          .foregroundStyle(Theme.accentBlue)
        Text(notice)
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .truncationMode(.tail)
        Spacer(minLength: 4)
        Button {
          store.noticeMessage = nil
        } label: {
          Image(systemName: "xmark")
            .font(.system(size: 10, weight: .bold))
            .foregroundStyle(Theme.detail)
        }
        .buttonStyle(.plain)
      }
      .padding(.horizontal, 12)
      .padding(.vertical, 6)
      .background(Theme.selection.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
    } else if let restricted = store.summary?.restrictedDirCount, restricted > 0 {
      HStack(spacing: 8) {
        Image(systemName: "lock.trianglebadge.exclamationmark.fill")
          .font(.system(size: 12))
          .foregroundStyle(Theme.brewAmber)
        Text(L10n.tr("spaceLens.restricted.notice", Int64(restricted)))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.tail)
        Spacer(minLength: 4)
        if let fdaActions {
          Button {
            fdaActions.openGuide()
          } label: {
            Text(L10n.tr("spaceLens.restricted.grantFDA"))
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(Theme.accentBlue)
          }
          .buttonStyle(.plain)
        }
      }
      .padding(.horizontal, 12)
      .padding(.vertical, 6)
      .background(Theme.brewAmber.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
    }
  }

  /// 渲染空间透镜单节点与当前层级 AI 识别失败时的可关闭错误提示条。
  private func explorerAIErrorBanner(
    message: String,
    coordinator: AIReviewCoordinator
  ) -> some View {
    HStack(spacing: 8) {
      Image(systemName: "exclamationmark.triangle.fill")
        .font(.system(size: 12))
        .foregroundStyle(Theme.dangerCoral)
      TruncatedTooltipText(
        message,
        font: .system(size: 11.5, weight: .medium),
        color: Theme.ink
      )
      Spacer(minLength: 4)
      if !coordinator.isActiveProviderConfigured, let aiConfigActions {
        Button {
          aiConfigActions.openQuickSetup()
        } label: {
          Text(AIReviewLabels.quickSetupButton)
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(Theme.accentBlue)
        }
        .buttonStyle(.plain)
      }
      Button {
        coordinator.clearVerdicts(
          in: .spaceLens,
          scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
        )
      } label: {
        Image(systemName: "xmark")
          .font(.system(size: 10, weight: .bold))
          .foregroundStyle(Theme.detail)
      }
      .buttonStyle(.plain)
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 6)
    .background(Theme.dangerCoral.opacity(0.11), in: RoundedRectangle(cornerRadius: 10))
  }

  private var mainWorkspaceSplit: some View {
    HStack(spacing: 12) {
      visualizationStage
        .frame(maxWidth: .infinity, maxHeight: .infinity)

      SpaceLensCleanQueueSidebar(store: store)
        .frame(width: layout.narrow ? 236 : 268)
        .frame(maxHeight: .infinity)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  @ViewBuilder
  private var visualizationStage: some View {
    if store.summary == nil {
      GlassEmptyStateCard(
        title: L10n.tr("spaceLens.empty.title"),
        subtitle: L10n.tr("spaceLens.empty.subtitle"),
        systemImage: "circle.hexagongrid.fill",
        tint: Theme.accentBlue,
        actionTitle: L10n.tr("spaceLens.action.startScan"),
        actionIcon: "magnifyingglass"
      ) {
        store.startScan()
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    } else if let level = store.currentLevel, !level.nodes.isEmpty {
      switch store.viewMode {
      case .bubbleMap:
        SpaceLensBubbleCanvasView(store: store, nodes: level.nodes)
      case .treemap:
        SpaceLensTreemapView(store: store, nodes: level.nodes)
      case .list:
        SpaceLensListView(store: store, nodes: level.nodes)
      }
    } else {
      GlassEmptyStateCard(
        title: L10n.tr("spaceLens.empty.levelTitle"),
        subtitle: L10n.tr("spaceLens.empty.levelSubtitle"),
        systemImage: "folder",
        tint: Theme.detail
      )
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
  }
}
