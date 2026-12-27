// 提供深度清理主工作台页面，整合顶部工具栏、主内容列表、检查器与设置确认弹窗。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 承载深度清理全流程交互的响应式主工作台视图。
public struct DeepCleanupDashboardView: View {
  @Bindable private var store: CleanupStore
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.macLayout) private var layout
  @Environment(\.fullDiskAccessActions) private var fdaActions
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var isShowingSettings = false
  @State private var isShowingConfirmSheet = false
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0

  /// 使用深度清理状态管理器初始化主工作台视图。
  public init(store: CleanupStore) {
    self.store = store
  }

  public var body: some View {
    VStack(spacing: 0) {
      unifiedHeader

      GeometryReader { proxy in
        let availableWidth = proxy.size.width
        let inspectorWidth = layout.inspector
        let dockInspectorSideBySide = !layout.floatingInspector && availableWidth >= 780
        let mainColumnWidth =
          (dockInspectorSideBySide && store.selectedItem != nil)
          ? max(availableWidth - inspectorWidth - 16, 360)
          : max(availableWidth, 360)

        ZStack(alignment: .trailing) {
          HStack(alignment: .top, spacing: 12) {
            mainColumn(columnWidth: mainColumnWidth)
              .frame(maxWidth: .infinity, maxHeight: .infinity)

            if dockInspectorSideBySide, let item = store.selectedItem {
              inspectorCard(for: item, isFloatingOverlay: false)
                .frame(width: inspectorWidth)
                .padding(.top, 2)
                .transition(.move(edge: .trailing).combined(with: .opacity))
            }
          }

          if !dockInspectorSideBySide, let item = store.selectedItem {
            Color.black.opacity(colorScheme == .dark ? 0.34 : 0.16)
              .ignoresSafeArea()
              .onTapGesture {
                withAnimation(.snappy(duration: 0.22)) {
                  store.selectedItemID = nil
                }
              }
              .transition(.opacity)

            inspectorCard(for: item, isFloatingOverlay: true)
              .frame(width: inspectorWidth)
              .padding(.top, 2)
              .transition(.move(edge: .trailing).combined(with: .opacity))
          }
        }
        .animation(.snappy(duration: 0.22), value: store.selectedItemID != nil)
      }
    }
    .sheet(isPresented: $isShowingSettings) {
      CleanupSettingsSheet(
        initialConfig: store.config,
        onSave: { updated in
          store.saveConfig(updated)
          isShowingSettings = false
        },
        onReset: {
          store.resetDefaultConfig()
        },
        onCancel: {
          isShowingSettings = false
        }
      )
      .frame(width: 740, height: 620)
    }
    .sheet(isPresented: $isShowingConfirmSheet) {
      CleanupConfirmSheet(
        store: store,
        onClose: {
          isShowingConfirmSheet = false
        }
      )
      .frame(width: 620, height: 520)
    }
  }

  private var unifiedHeader: some View {
    HStack(spacing: 10) {
      HStack(spacing: 10) {
        Text(L10n.tr("cleanup.title"))
          .font(.system(size: 19, weight: .semibold, design: .rounded))
          .lineLimit(1)
          .fixedSize()

        FixedStatusPill(mode: headerStatusMode)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      HStack(spacing: 8) {
        GlassSearchField(text: $store.searchText, prompt: L10n.tr("cleanup.search.prompt"))
          .frame(minWidth: 140, idealWidth: 195, maxWidth: 215)

        GlassBubbleMenu(
          store.sortOrder.displayName,
          systemImage: "arrow.up.arrow.down",
          tooltip: L10n.tr("software.menu.sortTooltip")
        ) {
          Section(L10n.tr("software.menu.sortTitle")) {
            ForEach(CleanupSortOrder.allCases) { order in
              Button {
                store.sortOrder = order
              } label: {
                if store.sortOrder == order {
                  Label(order.displayName, systemImage: "checkmark")
                } else {
                  Text(order.displayName)
                }
              }
            }
          }
          Divider()
          Toggle(L10n.tr("cleanup.menu.showProtected"), isOn: $store.showProtectedAndAdvisory)
          Button(L10n.tr("common.resetFilters")) {
            store.clearFilters()
          }
          .disabled(
            store.searchText.isEmpty && store.selectedFilter == .all
              && store.showProtectedAndAdvisory)
        }

        GlassBubbleButton(
          systemImage: "slider.horizontal.3",
          tooltip: L10n.tr("cleanup.toolbar.settingsTooltip"),
          fixedWidth: 32
        ) {
          isShowingSettings = true
        }

        GlassBubbleButton(
          store.isScanning ? L10n.tr("cleanup.toolbar.scanning") : L10n.tr("cleanup.toolbar.scan"),
          systemImage: "arrow.clockwise",
          tooltip: store.isScanning
            ? L10n.tr("cleanup.toolbar.scanningTooltip") : L10n.tr("cleanup.toolbar.scanTooltip"),
          tint: OhMyMacTheme.accentBlue,
          isProminent: store.report == nil || store.isScanning,
          isSpinning: store.isScanning,
          isDisabled: store.isScanning || store.isExecutingCleanup,
          fixedWidth: 92
        ) {
          Task { await store.scan() }
        }

        GlassBubbleButton(
          store.selectedCount > 0
            ? L10n.tr("cleanup.toolbar.cleanCount", store.selectedCount)
            : L10n.tr("cleanup.toolbar.clean"),
          systemImage: "trash",
          tooltip: store.selectedCount > 0
            ? L10n.tr(
              "cleanup.toolbar.cleanTooltip", store.selectedCount, formatBytes(store.selectedBytes))
            : L10n.tr("cleanup.toolbar.cleanDisabledTooltip"),
          tint: OhMyMacTheme.dangerCoral,
          isProminent: store.selectedCount > 0,
          isDisabled: store.selectedCount == 0 || store.isScanning || store.isExecutingCleanup,
          fixedWidth: 92
        ) {
          isShowingConfirmSheet = true
        }
      }
    }
    .frame(height: layout.header)
  }

  private var headerStatusMode: FixedStatusPill.Mode {
    if store.isScanning {
      let fraction = store.progress?.fractionCompleted ?? 0.12
      let message = store.progress?.message ?? L10n.tr("cleanup.status.scanning")
      return .busy(message: message, fraction: fraction)
    }
    if store.isExecutingCleanup {
      return .busy(
        message: store.executionStatusText ?? L10n.tr("cleanup.status.executing"), fraction: 0.65)
    }
    if let error = store.lastError {
      return .error(message: error)
    }
    guard let report = store.report else {
      return .idle(
        text: L10n.tr("cleanup.status.ready", CleanupCategory.allCases.count),
        tint: OhMyMacTheme.accentBlue
      )
    }
    if report.items.isEmpty {
      return .idle(text: L10n.tr("cleanup.status.clean"), tint: OhMyMacTheme.safeEmerald)
    }
    return .idle(
      text: L10n.tr(
        "cleanup.status.reclaimable", formatBytes(report.totalReclaimableBytes), report.items.count
      ),
      tint: OhMyMacTheme.safeEmerald
    )
  }

  /// 构建指定条目对应的右侧或悬浮详情检查器卡片。
  private func inspectorCard(for item: CleanupItem, isFloatingOverlay: Bool) -> some View {
    CleanupInspectorCard(
      item: item,
      siblings: store.siblings(for: item),
      selectedIDs: store.selectedIDs,
      isFloatingOverlay: isFloatingOverlay,
      onSelectSibling: { siblingID in
        withAnimation(.snappy(duration: 0.2)) {
          store.selectedItemID = siblingID
        }
      },
      onToggleCheck: {
        store.toggleSelection(for: item)
      },
      onIgnore: {
        withAnimation(.snappy(duration: 0.2)) {
          store.ignoreItem(item)
        }
      },
      onClose: {
        withAnimation(.snappy(duration: 0.22)) {
          store.selectedItemID = nil
        }
      }
    )
  }

  /// 构建主滚动区内容，包含场景指标卡、状态横幅、筛选条与候选列表。
  private func mainColumn(columnWidth: CGFloat) -> some View {
    let cardColumns = columnWidth >= 700 ? 4 : 2
    let useCompactSegments = columnWidth < 640

    return OhMyMacScrollView(trailingInset: 4) {
      VStack(alignment: .leading, spacing: 14) {
        CleanupSceneMetricsView(store: store, columns: cardColumns)

        if let notice = store.selectionGuardNotice {
          inlineBanner(
            text: notice,
            systemImage: "shield.lefthalf.filled",
            tint: OhMyMacTheme.brewAmber
          ) {
            store.dismissGuardNotice()
          }
        }

        if store.hasPendingBackgroundScan {
          pendingBackgroundScanBanner
        }

        if let execSummary = store.lastExecutionSummary {
          executionSummaryBanner(execSummary)
        }

        if !store.visibleWarnings.isEmpty {
          warningsBanner(store.visibleWarnings)
        }

        if store.report != nil {
          filterAndBatchToolbar(compact: useCompactSegments)
          if let aiCoordinator {
            CleanupAIBatchBannerSection(
              store: store,
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              pendingReviewCount: pendingAIReviewCount,
              showUnconfiguredNotice: $showAIUnconfiguredNotice
            )
          }
        }

        cleanupListSection
      }
      .padding(.top, 2)
      .padding(.bottom, 6)
    }
  }

  /// 构建分类分段筛选栏与批量勾选控制条。
  private func filterAndBatchToolbar(compact: Bool) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      ScrollView(.horizontal, showsIndicators: false) {
        GlassSegmentedBar(
          selection: $store.selectedFilter,
          options: CleanupFilter.allCases,
          compact: compact,
          title: { $0.title },
          icon: { $0.systemImage }
        )
      }
      .fixedSize(horizontal: false, vertical: true)

      HStack(spacing: 8) {
        if case .category(let cat) = store.selectedFilter,
          let note = store.summary(for: cat)?.statusNote
        {
          StatusBadge(
            note, systemImage: "info.circle", tint: OhMyMacTheme.accentBlue, maxWidth: 260)
        }

        Text(L10n.tr("cleanup.list.showing", store.filteredItems.count, store.allItems.count))
          .font(.system(size: 11.5, weight: .medium))
          .monospacedDigit()
          .foregroundStyle(.secondary)
          .fixedSize()

        Spacer(minLength: 6)

        if let aiCoordinator {
          let targets = CleanupAIReviewSupport.batchTargets(from: store.filteredItems)
          AIReviewActionButton(
            AIReviewLabels.reviewButton,
            loadingTitle: AIReviewLabels.reviewingButton,
            tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
            isLoading: aiCoordinator.isReviewing(domain: .deepCleanup),
            isCompact: true,
            isDisabled: targets.isEmpty || store.isScanning || store.isExecutingCleanup
          ) {
            triggerBatchAIReview(coordinator: aiCoordinator, targets: targets)
          }
        }

        Button(L10n.tr("cleanup.list.selectSafe")) {
          store.selectAllSafeInCurrentFilter()
        }
        .buttonStyle(.plain)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(OhMyMacTheme.accentBlue)
        .help(L10n.tr("cleanup.list.selectSafeTooltip"))

        Text("·")
          .foregroundStyle(.tertiary)

        Button(L10n.tr("cleanup.list.clearSelection")) {
          store.clearSelectionInCurrentFilter()
        }
        .buttonStyle(.plain)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(.secondary)
      }
    }
  }

  @ViewBuilder
  private var cleanupListSection: some View {
    if store.report == nil && !store.isScanning {
      CleanupPreScanOverviewCard(store: store) {
        isShowingSettings = true
      }
    } else if store.allItems.isEmpty && !store.isScanning {
      GlassEmptyStateCard(
        title: L10n.tr("cleanup.empty.cleanTitle"),
        subtitle: L10n.tr("cleanup.empty.cleanSubtitle"),
        systemImage: "checkmark.seal.fill",
        tint: OhMyMacTheme.safeEmerald,
        actionTitle: L10n.tr("cleanup.empty.adjustSettings"),
        actionIcon: "slider.horizontal.3"
      ) {
        isShowingSettings = true
      }
    } else if store.filteredItems.isEmpty && !store.isScanning {
      GlassEmptyStateCard(
        title: L10n.tr("cleanup.empty.noMatchTitle"),
        subtitle: store.searchText.isEmpty
          ? (categoryEmptyHint ?? L10n.tr("cleanup.empty.noMatchCategory"))
          : L10n.tr("cleanup.empty.noMatchSearch", store.searchText),
        systemImage: "magnifyingglass",
        tint: OhMyMacTheme.storeIndigo,
        actionTitle: L10n.tr("cleanup.empty.viewAll"),
        actionIcon: "line.3.horizontal.decrease.circle"
      ) {
        withAnimation(.snappy(duration: 0.2)) {
          store.clearFilters()
        }
      }
    } else {
      GlassSurfaceCard(padding: 6, cornerRadius: OhMyMacTheme.cardCornerRadius) {
        LazyVStack(spacing: 2) {
          ForEach(store.filteredItems) { item in
            CleanupItemRowView(
              item: item,
              isChecked: store.selectedIDs.contains(item.id),
              canToggleOn: store.canSelect(item),
              isFocused: store.selectedItemID == item.id,
              onToggleCheck: {
                store.toggleSelection(for: item)
              },
              onFocus: {
                withAnimation(.snappy(duration: 0.2)) {
                  store.selectedItemID = (store.selectedItemID == item.id) ? nil : item.id
                }
              },
              onIgnore: {
                withAnimation(.snappy(duration: 0.2)) {
                  store.ignoreItem(item)
                }
              }
            )
          }
        }
      }
    }
  }

  private var categoryEmptyHint: String? {
    guard case .category(let cat) = store.selectedFilter else { return nil }
    return store.summary(for: cat)?.statusNote
  }

  /// 渲染带关闭按钮与可选完全磁盘访问权限引导入口的扫描告警横幅。
  private func warningsBanner(_ warnings: [String]) -> some View {
    let needsFDA = warnings.contains {
      $0.contains("完全磁盘访问") || $0.localizedCaseInsensitiveContains("Full Disk Access")
    }
    return GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: OhMyMacTheme.brewAmber) {
      HStack(alignment: .top, spacing: 8) {
        Image(systemName: needsFDA ? "lock.shield.fill" : "info.circle.fill")
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(OhMyMacTheme.brewAmber)
          .padding(.top, 1)

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("cleanup.banner.warningsTitle", warnings.count))
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(.primary)
          ForEach(Array(warnings.enumerated()), id: \.offset) { _, warning in
            TruncatedTooltipText(
              warning,
              font: .system(size: 11.5),
              color: .secondary
            )
          }
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

        if needsFDA {
          Button(L10n.tr("fda.openPermissionGuide")) {
            if let fdaActions {
              fdaActions.startCoach()
            } else {
              MacOSHostServices.openFullDiskAccessSettings()
            }
          }
          .buttonStyle(.plain)
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(OhMyMacTheme.accentBlue)
          .help(L10n.tr("fda.openPermissionGuideTooltip"))
        }

        Button {
          store.dismissWarnings()
        } label: {
          Image(systemName: "xmark")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
      }
    }
  }

  /// 渲染带关闭按钮的页内状态提示横幅。
  private func inlineBanner(
    text: String,
    systemImage: String,
    tint: Color,
    onDismiss: @escaping () -> Void
  ) -> some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: tint) {
      HStack(spacing: 8) {
        Image(systemName: systemImage)
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(tint)
        Text(text)
          .font(.system(size: 12, weight: .medium))
          .lineLimit(2)
        Spacer()
        Button(action: onDismiss) {
          Image(systemName: "xmark")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
      }
    }
  }

  /// 渲染后台静默扫描完成后的温和刷新提示横幅，避免直接覆写用户当前勾选。
  private var pendingBackgroundScanBanner: some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: OhMyMacTheme.accentBlue) {
      HStack(spacing: 10) {
        Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(OhMyMacTheme.accentBlue)
        Text(L10n.tr("sync.backgroundScanAvailable"))
          .font(.system(size: 12, weight: .medium))
          .lineLimit(2)
        Spacer()
        Button(L10n.tr("common.refresh")) {
          store.applyPendingBackgroundScan()
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.small)
        Button {
          store.dismissPendingBackgroundScan()
        } label: {
          Image(systemName: "xmark")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
      }
    }
  }

  /// 渲染一次批量清理执行完成后的结果横幅，兼容已移除同步态与部分失败态。
  private func executionSummaryBanner(_ execSummary: CleanupExecutionSummary) -> some View {
    let isOnlyAlreadyGone =
      execSummary.succeededCount == 0
      && execSummary.failedCount == 0
      && execSummary.alreadyGoneCount > 0
    let bannerText: String
    if isOnlyAlreadyGone {
      bannerText = L10n.tr("sync.alreadyGone.only", execSummary.alreadyGoneCount)
    } else {
      let base = L10n.tr(
        "cleanup.banner.completed",
        execSummary.succeededCount,
        formatBytes(execSummary.freedBytes)
      )
      let goneSuffix =
        execSummary.alreadyGoneCount > 0
        ? L10n.tr("sync.alreadyGone.suffix", execSummary.alreadyGoneCount)
        : ""
      let failedSuffix =
        execSummary.failedCount > 0
        ? L10n.tr("cleanup.banner.completedFailedSuffix", execSummary.failedCount)
        : ""
      bannerText = base + goneSuffix + failedSuffix
    }
    let systemImage: String
    let tint: Color
    if execSummary.failedCount > 0 {
      systemImage = "exclamationmark.triangle.fill"
      tint = OhMyMacTheme.brewAmber
    } else if isOnlyAlreadyGone {
      systemImage = "info.circle.fill"
      tint = OhMyMacTheme.accentBlue
    } else {
      systemImage = "checkmark.circle.fill"
      tint = OhMyMacTheme.safeEmerald
    }
    return inlineBanner(text: bannerText, systemImage: systemImage, tint: tint) {
      store.dismissExecutionSummary()
    }
  }

  /// 触发当前筛选列表下优先待复核条目的批量 AI 审核并在未配置时引导快捷接入。
  private func triggerBatchAIReview(
    coordinator: AIReviewCoordinator,
    targets: [CleanupItem]
  ) {
    guard !targets.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showAIUnconfiguredNotice = true
      }
      return
    }
    showAIUnconfiguredNotice = false
    pendingAIReviewCount = targets.count
    let inputs = CleanupAIReviewSupport.makeInputs(from: targets)
    Task {
      await coordinator.review(domain: .deepCleanup, items: inputs)
      pendingAIReviewCount = 0
    }
  }
}
