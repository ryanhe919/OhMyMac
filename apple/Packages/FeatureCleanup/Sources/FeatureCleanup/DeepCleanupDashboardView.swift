import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

public struct DeepCleanupDashboardView: View {
  @Bindable private var store: CleanupStore
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.macLayout) private var layout
  @State private var isShowingSettings = false
  @State private var isShowingConfirmSheet = false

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
            mainColumn(
              columnWidth: mainColumnWidth,
              hasDockedInspector: dockInspectorSideBySide && store.selectedItem != nil
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if dockInspectorSideBySide, let item = store.selectedItem {
              CleanupInspectorCard(
                item: item,
                siblings: store.siblings(for: item),
                selectedIDs: store.selectedIDs,
                isFloatingOverlay: false,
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

            CleanupInspectorCard(
              item: item,
              siblings: store.siblings(for: item),
              selectedIDs: store.selectedIDs,
              isFloatingOverlay: true,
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

  // MARK: - Unified Borderless Header (Fixed 56pt Height = Zero Jitter)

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

  // MARK: - Main Scrollable Column

  private func mainColumn(columnWidth: CGFloat, hasDockedInspector: Bool) -> some View {
    let cardColumns = columnWidth >= 700 ? 4 : 2
    let useCompactSegments = columnWidth < 640

    return OhMyMacScrollView(trailingInset: 4) {
      VStack(alignment: .leading, spacing: 14) {
        sceneMetricCards(columns: cardColumns)

        if let notice = store.selectionGuardNotice {
          inlineBanner(
            text: notice,
            systemImage: "shield.lefthalf.filled",
            tint: OhMyMacTheme.brewAmber
          ) {
            store.dismissGuardNotice()
          }
        }

        if let execSummary = store.lastExecutionSummary {
          let bannerText =
            L10n.tr(
              "cleanup.banner.completed", execSummary.succeededCount,
              formatBytes(execSummary.freedBytes))
            + (execSummary.failedCount > 0
              ? L10n.tr("cleanup.banner.completedFailedSuffix", execSummary.failedCount) : "")
          inlineBanner(
            text: bannerText,
            systemImage: execSummary.failedCount == 0
              ? "checkmark.circle.fill" : "exclamationmark.triangle.fill",
            tint: execSummary.failedCount == 0 ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber
          ) {
            store.dismissExecutionSummary()
          }
        }

        if store.report != nil {
          filterAndBatchToolbar(compact: useCompactSegments)
        }

        cleanupListSection
      }
      .padding(.top, 2)
      .padding(.bottom, 6)
    }
  }

  // MARK: - Surge-Style Scene Metric Cards

  private func sceneMetricCards(columns: Int) -> some View {
    let staleSummary = store.summary(for: .staleProjectArtifacts)
    let dupBytes = store.bytes(for: [.duplicateFiles, .oldInstallers])
    let dupCount = store.itemCount(for: [.duplicateFiles])
    let instCount = store.itemCount(for: [.oldInstallers])
    let infraCategories: [CleanupCategory] = [
      .dockerSlimming,
      .devToolCaches,
      .xcodeAppleDev,
      .aiModelsAndCaches,
      .orphanedAppLeftovers,
      .largeOldFiles,
      .systemAndAppCaches,
    ]
    let infraBytes = store.bytes(for: infraCategories)
    let dockerLabel: String = {
      guard let report = store.report else { return L10n.tr("cleanup.card.otherRules") }
      if let rt = report.dockerRuntime, report.dockerAvailable {
        return "Docker: \(rt)"
      }
      return L10n.tr("cleanup.card.cachesFallback")
    }()

    return LazyVGrid(
      columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: columns),
      spacing: 10
    ) {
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

      SceneMetricCard(
        title: L10n.tr("cleanup.card.staleProjects"),
        value: store.report == nil ? "—" : formatBytes(staleSummary?.reclaimableBytes ?? 0),
        subtitle: {
          let count = Int(staleSummary?.itemCount ?? 0)
          let prot = Int(staleSummary?.protectedCount ?? 0)
          if prot > 0 { return L10n.tr("cleanup.card.staleProtected", count, prot) }
          return count == 0
            ? L10n.tr("cleanup.card.staleThreshold", Int(store.config.staleProjectDays))
            : L10n.tr("cleanup.card.staleCount", count)
        }(),
        systemImage: "folder.badge.gearshape",
        tint: OhMyMacTheme.storeIndigo,
        isSelected: store.selectedFilter == .category(.staleProjectArtifacts),
        isDimmed: (staleSummary?.itemCount ?? 0) == 0
      ) {
        withAnimation(.snappy(duration: 0.2)) {
          store.selectedFilter = .category(.staleProjectArtifacts)
        }
      }

      SceneMetricCard(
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

      SceneMetricCard(
        title: L10n.tr("cleanup.card.dockerAndCaches"),
        value: store.report == nil ? "—" : formatBytes(infraBytes),
        subtitle: dockerLabel,
        systemImage: "cube.transparent.fill",
        tint: OhMyMacTheme.caskViolet,
        isSelected: {
          if case .category(let cat) = store.selectedFilter {
            return infraCategories.contains(cat)
          }
          return false
        }(),
        isDimmed: infraBytes == 0
      ) {
        withAnimation(.snappy(duration: 0.2)) {
          store.selectedFilter = .category(.dockerSlimming)
        }
      }
    }
  }

  // MARK: - Category Filter Bar & Batch Selection Strip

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

  // MARK: - List / Empty States

  @ViewBuilder
  private var cleanupListSection: some View {
    if store.report == nil && !store.isScanning {
      preScanOverviewCard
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

  /// Clean landing card before the user runs their first deep cleanup scan.
  private var preScanOverviewCard: some View {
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
            systemImage: "slider.horizontal.3"
          ) {
            isShowingSettings = true
          }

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
}

// MARK: - Cleanup Row View

private struct CleanupItemRowView: View {
  let item: CleanupItem
  let isChecked: Bool
  let canToggleOn: Bool
  let isFocused: Bool
  let onToggleCheck: () -> Void
  let onFocus: () -> Void
  let onIgnore: () -> Void

  @State private var isHovered = false
  @Environment(\.colorScheme) private var colorScheme

  var body: some View {
    HStack(spacing: 10) {
      // Selection / Protection indicator
      Button(action: onToggleCheck) {
        Group {
          if !item.isSelectable {
            Image(
              systemName: item.protectionReason != nil ? "lock.shield.fill" : "info.circle.fill"
            )
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(item.protectionReason != nil ? OhMyMacTheme.accentBlue : .secondary)
          } else if isChecked {
            Image(systemName: "checkmark.circle.fill")
              .font(.system(size: 16, weight: .semibold))
              .foregroundStyle(
                item.action.isIrreversibleCLI ? OhMyMacTheme.dangerCoral : OhMyMacTheme.accentBlue)
          } else {
            Image(systemName: "circle")
              .font(.system(size: 16, weight: .medium))
              .foregroundStyle(canToggleOn ? Color.secondary : Color.secondary.opacity(0.35))
          }
        }
        .frame(width: 22, height: 22)
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)
      .disabled(!item.isSelectable)
      .help(selectionTooltip)

      // Category Icon
      Image(systemName: item.category.systemImage)
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(categoryTint)
        .frame(width: 28, height: 28)
        .background(
          categoryTint.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

      // Title, tags, and path
      VStack(alignment: .leading, spacing: 2.5) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            item.title,
            font: .system(size: 13, weight: .medium),
            color: item.isSelectable ? .primary : .secondary,
            truncationMode: .tail
          )
          .frame(minWidth: 70, alignment: .leading)
          .layoutPriority(0.8)

          if item.isGroupPrimary {
            StatusBadge(
              L10n.tr("cleanup.row.keepPrimary"), systemImage: "pin.fill",
              tint: OhMyMacTheme.safeEmerald, maxWidth: 84)
          } else {
            StatusBadge(
              riskBadgeTitle,
              systemImage: riskBadgeIcon,
              tint: riskBadgeTint,
              maxWidth: 96
            )
          }

          if item.action.isIrreversibleCLI {
            StatusBadge(
              L10n.tr("cleanup.row.cliIrreversible"), tint: OhMyMacTheme.dangerCoral, maxWidth: 94)
          }

          if let days = item.inactiveDays, days > 0 {
            Text(L10n.tr("cleanup.row.inactiveDays", Int(days)))
              .font(.system(size: 10.5, weight: .medium))
              .monospacedDigit()
              .foregroundStyle(.secondary)
              .padding(.horizontal, 6)
              .padding(.vertical, 1.5)
              .background(Color.primary.opacity(0.055), in: Capsule())
              .fixedSize()
          }
        }

        HStack(spacing: 6) {
          Text(item.subcategory)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(categoryTint)
            .lineLimit(1)
            .fixedSize()

          Text("·")
            .foregroundStyle(.tertiary)

          TruncatedTooltipText(
            item.protectionReason ?? item.targetPath,
            font: .system(size: 11),
            color: .secondary,
            truncationMode: .middle
          )
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      // Right size & quick Finder button
      HStack(spacing: 8) {
        if item.sizeBytes > 0 {
          Text(formatBytes(item.sizeBytes))
            .font(.system(size: 12, weight: .semibold))
            .monospacedDigit()
            .foregroundStyle(item.isGroupPrimary || !item.isSelectable ? .secondary : .primary)
            .lineLimit(1)
            .fixedSize()
        } else {
          Text(L10n.tr("cleanup.row.advisory"))
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(.secondary)
            .fixedSize()
        }

        if item.isFilesystemPath {
          Button {
            MacOSHostServices.revealInFinder(path: item.targetPath)
          } label: {
            Image(systemName: "folder")
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(.secondary)
              .frame(width: 24, height: 24)
              .background(
                Color.primary.opacity(isHovered ? 0.08 : 0.001),
                in: Circle()
              )
          }
          .buttonStyle(.plain)
          .help(L10n.tr("common.showInFinder"))
          .opacity(isHovered || isFocused ? 1.0 : 0.48)
        }
      }
      .fixedSize()
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .background {
      let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
      if isFocused {
        shape
          .fill(OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.22 : 0.13))
          .overlay {
            shape.strokeBorder(OhMyMacTheme.accentBlue.opacity(0.40), lineWidth: 0.75)
          }
      } else if isHovered {
        shape.fill(Color.primary.opacity(colorScheme == .dark ? 0.065 : 0.045))
      }
    }
    .contentShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
    .onTapGesture(perform: onFocus)
    .onHover { hovering in
      withAnimation(.easeOut(duration: 0.12)) {
        isHovered = hovering
      }
    }
    .contextMenu {
      if item.isSelectable {
        Button(isChecked ? L10n.tr("cleanup.row.uncheck") : L10n.tr("cleanup.row.check")) {
          onToggleCheck()
        }
      }
      if item.isFilesystemPath {
        Button(L10n.tr("common.showInFinder")) {
          MacOSHostServices.revealInFinder(path: item.targetPath)
        }
      }
      Button(L10n.tr("cleanup.row.copyId")) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(item.targetPath, forType: .string)
      }
      Divider()
      Button(L10n.tr("cleanup.row.ignore")) {
        onIgnore()
      }
    }
  }

  private var selectionTooltip: String {
    if let prot = item.protectionReason {
      return L10n.tr("cleanup.row.tooltipProtected", prot)
    }
    if !item.isSelectable {
      return L10n.tr("cleanup.row.tooltipAdvisory")
    }
    if !canToggleOn && !isChecked {
      return L10n.tr("cleanup.row.tooltipKeepOne")
    }
    return isChecked ? L10n.tr("cleanup.row.uncheck") : L10n.tr("cleanup.row.check")
  }

  private var riskBadgeTitle: String {
    switch item.risk {
    case .safe: L10n.tr("cleanup.badge.safe")
    case .reviewRequired: L10n.tr("cleanup.badge.review")
    case .protected:
      item.protectionReason != nil
        ? L10n.tr("cleanup.badge.activeProtected") : L10n.tr("cleanup.badge.advisory")
    }
  }

  private var riskBadgeIcon: String {
    switch item.risk {
    case .safe: "checkmark.shield"
    case .reviewRequired: "exclamationmark.triangle"
    case .protected: "lock.shield"
    }
  }

  private var riskBadgeTint: Color {
    switch item.risk {
    case .safe: OhMyMacTheme.safeEmerald
    case .reviewRequired: OhMyMacTheme.brewAmber
    case .protected: OhMyMacTheme.accentBlue
    }
  }

  private var categoryTint: Color {
    cleanupCategoryTint(item.category)
  }
}

// MARK: - Responsive Floating Inspector Card

private struct CleanupInspectorCard: View {
  let item: CleanupItem
  let siblings: [CleanupItem]
  let selectedIDs: Set<String>
  let isFloatingOverlay: Bool
  let onSelectSibling: (String) -> Void
  let onToggleCheck: () -> Void
  let onIgnore: () -> Void
  let onClose: () -> Void

  var body: some View {
    GlassSurfaceCard(padding: 16, cornerRadius: 18, elevatedBackdrop: isFloatingOverlay) {
      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 13) {
          HStack(alignment: .top, spacing: 10) {
            Image(systemName: item.category.systemImage)
              .font(.system(size: 18, weight: .semibold))
              .foregroundStyle(cleanupCategoryTint(item.category))
              .frame(width: 40, height: 40)
              .background(
                cleanupCategoryTint(item.category).opacity(0.14),
                in: RoundedRectangle(cornerRadius: 11, style: .continuous)
              )

            VStack(alignment: .leading, spacing: 4) {
              Text(item.title)
                .font(.system(size: 14.5, weight: .semibold))
                .lineLimit(2)
                .truncationMode(.tail)
                .help(item.title)

              StatusBadge(
                item.category.displayName,
                systemImage: item.category.systemImage,
                tint: cleanupCategoryTint(item.category),
                maxWidth: 160
              )
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            GlassBubbleButton(
              systemImage: "xmark",
              tooltip: L10n.tr("inspector.closeTooltip"),
              fixedWidth: 28,
              action: onClose
            )
          }

          if let protection = item.protectionReason {
            VStack(alignment: .leading, spacing: 4) {
              Label(L10n.tr("cleanup.inspector.protectedTitle"), systemImage: "lock.shield.fill")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(OhMyMacTheme.accentBlue)
              Text(protection)
                .font(.system(size: 11.5))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
              OhMyMacTheme.accentBlue.opacity(0.11),
              in: RoundedRectangle(cornerRadius: 11, style: .continuous))
          }

          VStack(spacing: 7) {
            inspectorRow(
              label: L10n.tr("cleanup.inspector.size"),
              value: item.sizeBytes > 0
                ? formatBytes(item.sizeBytes) : L10n.tr("cleanup.badge.advisory")
            )
            inspectorRow(
              label: L10n.tr("cleanup.inspector.risk"),
              value: item.isGroupPrimary
                ? L10n.tr("cleanup.inspector.keepPrimary") : item.risk.displayName
            )
            inspectorRow(label: L10n.tr("cleanup.inspector.action"), value: item.action.displayName)
            if let days = item.inactiveDays {
              inspectorRow(
                label: L10n.tr("cleanup.inspector.inactive"),
                value: L10n.tr("cleanup.inspector.inactiveValue", Int(days))
              )
            }
            inspectorRow(label: L10n.tr("cleanup.inspector.type"), value: item.subcategory)
          }
          .padding(11)
          .background(
            Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

          VStack(alignment: .leading, spacing: 5) {
            Text(L10n.tr("cleanup.inspector.reason"))
              .font(.system(size: 11, weight: .semibold))
              .foregroundStyle(.secondary)
            Text(item.reason)
              .font(.system(size: 12))
              .foregroundStyle(.primary)
              .fixedSize(horizontal: false, vertical: true)
          }

          if let hint = item.rebuildHint {
            VStack(alignment: .leading, spacing: 4) {
              Label(
                item.action.isIrreversibleCLI
                  ? L10n.tr("cleanup.inspector.riskHint")
                  : L10n.tr("cleanup.inspector.rebuildHint"),
                systemImage: item.action.isIrreversibleCLI
                  ? "exclamationmark.triangle.fill" : "arrow.uturn.backward.circle.fill"
              )
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(
                item.action.isIrreversibleCLI ? OhMyMacTheme.brewAmber : OhMyMacTheme.safeEmerald)
              Text(hint)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
              (item.action.isIrreversibleCLI ? OhMyMacTheme.brewAmber : OhMyMacTheme.safeEmerald)
                .opacity(0.09),
              in: RoundedRectangle(cornerRadius: 11, style: .continuous)
            )
          }

          VStack(alignment: .leading, spacing: 5) {
            Text(
              item.isFilesystemPath
                ? L10n.tr("cleanup.inspector.targetPath") : L10n.tr("cleanup.inspector.resourceId")
            )
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            Text(item.targetPath)
              .font(.system(size: 11, design: .monospaced))
              .foregroundStyle(.primary)
              .textSelection(.enabled)
              .lineLimit(4)
              .truncationMode(.middle)
              .help(item.targetPath)
              .padding(9)
              .frame(maxWidth: .infinity, alignment: .leading)
              .background(
                Color.primary.opacity(0.045),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous))
          }

          if !item.metadataNotes.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
              Text(L10n.tr("cleanup.inspector.notes"))
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
              ForEach(item.metadataNotes, id: \.self) { note in
                Text("• \(note)")
                  .font(.system(size: 11.5))
                  .foregroundStyle(.secondary)
                  .fixedSize(horizontal: false, vertical: true)
              }
            }
          }

          if siblings.count > 1 {
            VStack(alignment: .leading, spacing: 6) {
              Text(item.groupTitle ?? L10n.tr("cleanup.inspector.siblings", siblings.count))
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)

              VStack(spacing: 4) {
                ForEach(siblings) { sibling in
                  Button {
                    onSelectSibling(sibling.id)
                  } label: {
                    HStack(spacing: 6) {
                      Image(
                        systemName: sibling.isGroupPrimary
                          ? "pin.fill" : (selectedIDs.contains(sibling.id) ? "trash" : "circle")
                      )
                      .font(.system(size: 10, weight: .semibold))
                      .foregroundStyle(
                        sibling.isGroupPrimary
                          ? OhMyMacTheme.safeEmerald
                          : (selectedIDs.contains(sibling.id)
                            ? OhMyMacTheme.dangerCoral : .secondary)
                      )
                      .frame(width: 14)

                      TruncatedTooltipText(
                        sibling.title,
                        font: .system(
                          size: 11.5, weight: sibling.id == item.id ? .semibold : .regular),
                        color: .primary
                      )
                      Spacer(minLength: 4)
                      Text(
                        sibling.isGroupPrimary
                          ? L10n.tr("cleanup.row.keepPrimary")
                          : (selectedIDs.contains(sibling.id)
                            ? L10n.tr("cleanup.inspector.siblingPending")
                            : L10n.tr("cleanup.inspector.siblingUnselected"))
                      )
                      .font(.system(size: 10, weight: .medium))
                      .foregroundStyle(.secondary)
                      .fixedSize()
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(
                      (sibling.id == item.id
                        ? OhMyMacTheme.accentBlue.opacity(0.14) : Color.primary.opacity(0.035)),
                      in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                  }
                  .buttonStyle(.plain)
                }
              }
            }
          }

          VStack(spacing: 8) {
            HStack(spacing: 8) {
              if item.isFilesystemPath {
                GlassBubbleButton(
                  L10n.tr("cleanup.inspector.finderButton"),
                  systemImage: "folder",
                  tint: OhMyMacTheme.accentBlue,
                  isProminent: true
                ) {
                  MacOSHostServices.revealInFinder(path: item.targetPath)
                }
              }

              GlassBubbleButton(
                L10n.tr("common.copyPath"),
                systemImage: "doc.on.doc"
              ) {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(item.targetPath, forType: .string)
              }
            }

            HStack(spacing: 8) {
              if item.isSelectable {
                GlassBubbleButton(
                  selectedIDs.contains(item.id)
                    ? L10n.tr("cleanup.row.uncheck") : L10n.tr("cleanup.row.check"),
                  systemImage: selectedIDs.contains(item.id) ? "minus.circle" : "checkmark.circle",
                  tint: OhMyMacTheme.accentBlue,
                  action: onToggleCheck
                )
              }

              GlassBubbleButton(
                L10n.tr("cleanup.row.ignore"),
                systemImage: "eye.slash",
                tooltip: L10n.tr("cleanup.inspector.ignoreTooltip"),
                action: onIgnore
              )
            }
          }
        }
      }
    }
  }

  private func inspectorRow(label: String, value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
      Text(label)
        .font(.system(size: 11.5))
        .foregroundStyle(.secondary)
        .fixedSize()
      Spacer(minLength: 8)
      TruncatedTooltipText(
        value,
        font: .system(size: 11.5, weight: .medium),
        color: .primary,
        truncationMode: .middle
      )
      .multilineTextAlignment(.trailing)
    }
  }
}

// MARK: - Shared Formatting Helpers

func formatBytes(_ bytes: UInt64) -> String {
  ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
}

func cleanupCategoryTint(_ category: CleanupCategory) -> Color {
  switch category {
  case .staleProjectArtifacts: OhMyMacTheme.storeIndigo
  case .duplicateFiles: OhMyMacTheme.brewAmber
  case .oldInstallers: OhMyMacTheme.accentBlue
  case .dockerSlimming: OhMyMacTheme.caskViolet
  case .devToolCaches: OhMyMacTheme.safeEmerald
  case .xcodeAppleDev: OhMyMacTheme.accentBlue
  case .aiModelsAndCaches: OhMyMacTheme.caskViolet
  case .orphanedAppLeftovers: OhMyMacTheme.brewAmber
  case .largeOldFiles: OhMyMacTheme.dangerCoral
  case .systemAndAppCaches: OhMyMacTheme.safeEmerald
  }
}
