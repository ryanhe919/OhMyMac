// 软件管理主工作台视图，统筹应用总览、更新中心与空间清理入口。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 软件管理模块主工作台与顶部工具栏视图。
public struct SoftwareDashboardView: View {
  @Bindable private var store: SoftwareStore
  @Environment(\.macLayout) private var layout
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @FocusState private var listFocused: Bool

  /// 创建软件管理主工作台视图实例。
  public init(store: SoftwareStore) {
    self.store = store
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      header

      if let receipt = store.lastTrashReceipt {
        trashReceiptBanner(receipt)
          .padding(.bottom, 10)
      }

      if let error = store.lastError {
        errorNotice(error)
          .padding(.bottom, 10)
      }

      Group {
        switch store.mode {
        case .allApps:
          if let target = store.inspectingFilesItem {
            AssociatedFilesCleanerView(store: store, target: target)
          } else {
            allAppsWorkspace
          }
        case .updates:
          SoftwareUpdaterView(store: store)
        case .spaceCleanup:
          SpaceCleanupView(store: store)
        case .extensions:
          ExtensionsManagerView(store: store)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
    .task {
      store.refreshRunningApplications()
      guard store.autoRefreshOnAppear, store.refreshCount == 0 else { return }
      if store.items.isEmpty && !store.isScanning {
        await store.refresh()
      } else {
        store.startBackgroundSecurityEnrichment()
        Task { await store.loadGlobalSpace() }
        Task { await store.checkUpdates() }
      }
      if !layout.floatingInspector, store.selectedItemID == nil,
        store.searchText.isEmpty, store.selectedFilter == .all
      {
        store.selectedItemID = store.filteredItems.first?.id
      }
    }
    .onChange(of: store.searchText) { store.reconcileSelection() }
    .onChange(of: store.selectedFilter) { store.reconcileSelection() }
    .onChange(of: store.quickInsight) { store.reconcileSelection() }
    .onChange(of: store.unusedDaysThreshold) { store.reconcileSelection() }
    .onChange(of: store.showFormulaDependencies) { store.reconcileSelection() }
    .onChange(of: store.selectedItemID) { old, new in
      if old != nil && new == nil && layout.floatingInspector { listFocused = true }
      if let item = store.selectedItem {
        Task { await store.loadBreakdown(for: item) }
      }
    }
    .onChange(of: store.mode) { _, newMode in
      if newMode != .allApps {
        store.closeDeepFileCleaner()
      }
      if newMode == .spaceCleanup && store.spaceReport == nil {
        Task { await store.loadGlobalSpace() }
      }
      if newMode == .updates && store.lastUpdateCheckDate == nil && !store.items.isEmpty {
        Task { await store.checkUpdates() }
      }
      if newMode == .extensions && store.extensionInventory == nil {
        Task { await store.loadExtensions() }
      }
    }
  }

  private var header: some View {
    MacToolbar(L10n.tr("software.title")) {
      if showsStatusIndicator {
        statusIndicator
      }

      ScrollView(.horizontal, showsIndicators: false) {
        MacFloatingGlassBar(
          selection: $store.mode,
          options: AppManagementMode.allCases,
          title: { $0.displayName },
          badge: { mode in
            if mode == .updates && store.outdatedCount > 0 {
              return "\(store.outdatedCount)"
            }
            return nil
          }
        )
      }
      .fixedSize(horizontal: false, vertical: true)
      .frame(minWidth: 0)

      Spacer(minLength: 4)

      MacControlGroup(spacing: 8) {
        HStack(spacing: 8) {
          if store.mode == .allApps || store.mode == .spaceCleanup || store.mode == .extensions {
            GlassSearchField(
              text: $store.searchText,
              prompt: searchFieldPrompt
            )
            .frame(width: layout.narrow ? 136 : 212)
          }

          if store.mode == .allApps && store.inspectingFilesItem == nil {
            Menu {
              Picker(L10n.tr("software.menu.sortTitle"), selection: $store.sortOrder) {
                ForEach(SoftwareSortOrder.allCases) { order in
                  Text(order.displayName).tag(order)
                }
              }
              .pickerStyle(.inline)
              Divider()
              Toggle(
                L10n.tr("software.menu.showFormulaDeps", store.transitiveDependencyCount),
                isOn: $store.showFormulaDependencies
              )
              Toggle(L10n.tr("software.menu.batchMode"), isOn: $store.isBatchSelectionMode)
              Divider()
              Button(L10n.tr("common.resetFilters")) { store.clearFilters() }
                .disabled(
                  store.selectedFilter == .all && store.searchText.isEmpty
                    && store.quickInsight == .none)
            } label: {
              Image(systemName: "arrow.up.arrow.down")
            }
            .macGlassMenu(iconOnly: true)
            .accessibilityLabel(L10n.tr("software.menu.sortTooltip"))
            .help(L10n.tr("software.menu.sortTooltip"))
          }

          Menu {
            Button(L10n.tr("software.menu.exportManifest"), systemImage: "square.and.arrow.up") {
              store.openManifestSheet(tab: .export)
            }
            Button(L10n.tr("software.menu.importManifest"), systemImage: "square.and.arrow.down") {
              store.openManifestSheet(tab: .restore)
            }
          } label: {
            Image(systemName: "doc.badge.gearshape")
          }
          .macGlassMenu(iconOnly: true)
          .accessibilityLabel(L10n.tr("manifest.title"))
          .help(L10n.tr("software.menu.manifestTooltip"))

          if store.mode == .updates {
            Button {
              Task { await store.checkUpdates() }
            } label: {
              HStack(spacing: 5) {
                Image(systemName: "arrow.clockwise")
                  .symbolEffect(.rotate, isActive: store.isCheckingUpdates && !reduceMotion)
                Text(
                  store.isCheckingUpdates
                    ? L10n.tr("software.toolbar.checkingUpdates")
                    : L10n.tr("software.toolbar.recheckUpdates")
                )
              }
              .font(.system(size: 12.5, weight: .medium))
            }
            .buttonStyle(MacButtonStyle(.secondary))
            .keyboardShortcut("r", modifiers: .command)
            .disabled(store.isCheckingUpdates)
          } else {
            Button {
              if store.mode == .extensions {
                Task { await store.loadExtensions(force: true) }
              } else {
                Task { await store.refresh() }
              }
            } label: {
              Image(systemName: "arrow.clockwise")
                .font(.system(size: 13, weight: .medium))
                .symbolEffect(
                  .rotate,
                  isActive: (store.isScanning || store.isScanningExtensions) && !reduceMotion
                )
                .frame(width: 20, height: 20)
                .contentShape(Circle())
            }
            .buttonStyle(MacButtonStyle(.toolbar))
            .help(L10n.tr("software.toolbar.refreshTooltip"))
            .accessibilityLabel(L10n.tr("common.refresh"))
            .keyboardShortcut("r", modifiers: .command)
            .disabled(store.isScanning || store.isScanningExtensions)
          }
        }
      }
    }
  }

  private var showsStatusIndicator: Bool {
    store.isScanning || store.isScanningExtensions || store.lastError != nil
      || (!store.items.isEmpty && !layout.narrow)
  }

  @ViewBuilder
  private var statusIndicator: some View {
    HStack(spacing: 5) {
      if store.isScanning || store.isScanningExtensions {
        ProgressView().controlSize(.small)
        Text(L10n.tr("software.status.scanning"))
      } else if store.lastError != nil {
        Image(systemName: "exclamationmark.triangle").foregroundStyle(Theme.dangerCoral)
        Text(L10n.tr("software.status.failed"))
      } else if !store.items.isEmpty && !layout.narrow {
        Image(systemName: "checkmark.circle").foregroundStyle(Theme.safeEmerald)
        Text(L10n.tr("software.status.synced", store.visibleUniverse.count))
          .monospacedDigit()
      }
    }
    .font(.system(size: 12))
    .foregroundStyle(Theme.detail)
    .fixedSize()
    .accessibilityElement(children: .combine)
  }

  private var allAppsWorkspace: some View {
    HStack(alignment: .top, spacing: layout.gap) {
      VStack(alignment: .leading, spacing: 0) {
        insightStrip
          .padding(.bottom, layout.short ? 10 : 14)

        sourceFilterRow
          .padding(.bottom, layout.short ? 8 : 10)

        SoftwareQuickFilterBar(store: store)
          .padding(.bottom, layout.short ? 8 : 12)

        if store.isBatchSelectionMode {
          batchSelectionBar
            .padding(.bottom, 10)
        }

        results
          .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)

      if !layout.floatingInspector, let item = store.selectedItem {
        SoftwareInspector(item: item, store: store) {
          store.selectedItemID = nil
          listFocused = true
        }
        .frame(width: layout.inspector)
      }
    }
  }

  private var insightStrip: some View {
    let columns = Array(repeating: GridItem(.flexible(), spacing: 10), count: 4)
    return LazyVGrid(columns: columns, spacing: 10) {
      MacInsightCard(
        title: L10n.tr("software.insight.updatable"),
        value: store.isCheckingUpdates
          ? L10n.tr("software.insight.checking")
          : (store.outdatedCount == 1
            ? L10n.tr("common.appCountSingular")
            : L10n.tr("common.appsCount", store.outdatedCount)),
        symbol: "arrow.down.circle",
        tint: Theme.accentBlue,
        isSelected: store.quickInsight == .updatable
      ) {
        if store.outdatedCount > 0 {
          store.mode = .updates
        } else {
          store.quickInsight = store.quickInsight == .updatable ? .none : .updatable
        }
      }

      MacInsightCard(
        title: L10n.tr("software.insight.cleanableCache"),
        value: store.isScanningSpace && store.spaceReport == nil
          ? L10n.tr("software.insight.calculating")
          : formatBytes(store.totalCleanableCacheBytes),
        symbol: "sparkles",
        tint: Theme.safeEmerald,
        isSelected: false
      ) {
        store.mode = .spaceCleanup
      }

      MacInsightCard(
        title: L10n.tr("software.insight.largeOrUnused"),
        value: store.largeOrUnusedCount == 1
          ? L10n.tr("common.appCountSingular")
          : L10n.tr("common.appsCount", store.largeOrUnusedCount),
        symbol: "clock.arrow.circlepath",
        tint: Theme.brewAmber,
        isSelected: store.quickInsight == .largeOrUnused
      ) {
        withAnimation(.snappy(duration: 0.2)) {
          store.quickInsight = store.quickInsight == .largeOrUnused ? .none : .largeOrUnused
        }
      }

      MacInsightCard(
        title: L10n.tr("software.insight.orphans"),
        value: store.isScanningSpace && store.spaceReport == nil
          ? L10n.tr("software.status.scanning")
          : formatBytes(store.totalOrphanBytes),
        symbol: "trash.slash",
        tint: Theme.caskViolet,
        isSelected: false
      ) {
        store.mode = .spaceCleanup
      }
    }
  }

  private var sourceFilterRow: some View {
    HStack(spacing: 10) {
      ScrollView(.horizontal, showsIndicators: false) {
        MacFloatingGlassBar(
          selection: $store.selectedFilter,
          options: SoftwareFilter.managerFilters,
          title: { $0.displayName },
          badge: { store.count(for: $0).formatted() },
          help: { $0.displayName }
        )
      }
      .fixedSize(horizontal: false, vertical: true)

      if store.selectedFilter == .brewFormula && store.transitiveDependencyCount > 0 {
        Toggle(isOn: $store.showFormulaDependencies) {
          Text(L10n.tr("software.deps.include", store.transitiveDependencyCount))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
        }
        .toggleStyle(.checkbox)
        .fixedSize()
      }
    }
  }

  private var batchSelectionBar: some View {
    HStack(spacing: 10) {
      Image(systemName: "checklist")
        .foregroundStyle(Theme.accentBlue)
      Text(L10n.tr("software.batch.summary", store.batchSelectedAppIDs.count))
        .font(.system(size: 12.5, weight: .medium))
        .monospacedDigit()
      Spacer()
      Button(L10n.tr("software.batch.cancel")) {
        store.isBatchSelectionMode = false
        store.batchSelectedAppIDs.removeAll()
      }
      .buttonStyle(MacButtonStyle(.secondary))

      Button(L10n.tr("software.batch.uninstall", store.batchSelectedAppIDs.count)) {
        Task { await store.requestBatchUninstallSelectedApps() }
      }
      .buttonStyle(MacButtonStyle(.destructive))
      .disabled(store.batchSelectedAppIDs.isEmpty)
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 8)
    .macGlassPanel(cornerRadius: 14)
  }

  @ViewBuilder
  private var results: some View {
    let visible = store.filteredItems
    if visible.isEmpty {
      emptyState
    } else {
      SoftwareList(store: store, items: visible, focused: $listFocused)
    }
  }

  /// 渲染清理或卸载完成后的废纸篓回执横幅。
  private func trashReceiptBanner(_ receipt: TrashExecutionReport) -> some View {
    HStack(spacing: 10) {
      Image(
        systemName: receipt.failures.isEmpty
          ? "checkmark.circle.fill" : "exclamationmark.circle.fill"
      )
      .foregroundStyle(receipt.failures.isEmpty ? Theme.safeEmerald : Theme.brewAmber)
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("software.receipt.moved", receipt.movedCount, formatBytes(receipt.freedBytes)))
          .font(.system(size: 12.5, weight: .semibold))
        if !receipt.failures.isEmpty {
          let previewReasons = receipt.failures.prefix(2).map {
            "\(($0.path as NSString).lastPathComponent): \($0.reason)"
          }.joined(separator: "; ")
          let allReasons = receipt.failures.map { "\($0.path): \($0.reason)" }.joined(
            separator: "\n")
          Text(L10n.tr("software.receipt.failures", receipt.failures.count, previewReasons))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .lineLimit(2)
            .help(allReasons)
        }
      }
      Spacer(minLength: 8)
      Button(L10n.tr("software.receipt.openTrash")) {
        MacOSHostServices.openTrashInFinder()
      }
      .buttonStyle(MacButtonStyle(.link))

      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close) {
        store.dismissTrashReceipt()
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 9)
    .macGlassPanel(cornerRadius: 14)
  }

  /// 渲染可恢复的扫描或操作错误提示条。
  private func errorNotice(_ error: String) -> some View {
    HStack(spacing: 10) {
      Label(L10n.tr("software.error.scanIncomplete"), systemImage: "exclamationmark.triangle")
        .foregroundStyle(Theme.dangerCoral)
        .fixedSize()
      Text(error)
        .lineLimit(2)
        .truncationMode(.middle)
        .help(error)
      Spacer(minLength: 0)
      Button(L10n.tr("common.retry")) {
        if store.mode == .extensions {
          Task { await store.loadExtensions(force: true) }
        } else {
          Task { await store.refresh() }
        }
      }
      .buttonStyle(MacButtonStyle(.link))
      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close) {
        store.dismissError()
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 7)
    .background {
      if reduceTransparency {
        Capsule().fill(Theme.soft)
      } else {
        Capsule().fill(.thinMaterial)
      }
    }
    .overlay(Capsule().strokeBorder(Theme.edge, lineWidth: 0.8))
  }

  private var emptyState: some View {
    let firstRun = store.items.isEmpty
    return VStack(spacing: 10) {
      if store.isScanning {
        ProgressView()
        Text(store.progress?.message ?? L10n.tr("software.progress.scanning"))
      } else {
        EmptySoftwareMark()
          .padding(.bottom, 18)
        Text(
          firstRun
            ? L10n.tr("software.empty.firstRunTitle")
            : L10n.tr("software.empty.noMatchTitle")
        )
        .font(.system(size: 19, weight: .semibold))
        Text(
          firstRun
            ? L10n.tr("software.empty.firstRunSubtitle")
            : store.searchText.isEmpty
              ? L10n.tr("software.empty.noFilterMatch")
              : L10n.tr("software.empty.noSearchMatch", store.searchText)
        )
        .multilineTextAlignment(.center)
        .foregroundStyle(Theme.detail)
        .lineLimit(3).truncationMode(.middle)
        .frame(maxWidth: 420)
        if !firstRun || store.lastError == nil {
          Button(firstRun ? L10n.tr("software.empty.scanNow") : L10n.tr("common.clearFilters")) {
            if firstRun {
              Task { await store.refresh() }
            } else {
              store.clearFilters()
            }
          }
          .buttonStyle(MacButtonStyle(.primary)).padding(.top, 10)
        }
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(24)
  }

  /// 根据当前工作区模式返回搜索框占位提示文案。
  private var searchFieldPrompt: String {
    switch store.mode {
    case .spaceCleanup: L10n.tr("software.search.spacePrompt")
    case .extensions: L10n.tr("software.search.extensionsPrompt")
    default: L10n.tr("software.search.appsPrompt")
    }
  }

  /// 将字节数格式化为可读的文件体积文本。
  private func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }
}

/// 空状态页面使用的应用方格装饰图形视图。
private struct EmptySoftwareMark: View {
  var body: some View {
    Grid(horizontalSpacing: 6, verticalSpacing: 6) {
      GridRow {
        tile(.cyan, .blue)
        tile(.white, .cyan).rotationEffect(.degrees(21)).offset(x: 6, y: -4)
      }
      GridRow {
        tile(.blue, .indigo)
        tile(.cyan, .indigo)
      }
    }
    .rotationEffect(.degrees(-9))
    .shadow(color: Color.blue.opacity(0.15), radius: 11, y: 11)
    .accessibilityHidden(true)
  }

  /// 渲染空状态装饰图形中的单个渐变方块。
  private func tile(_ start: Color, _ end: Color) -> some View {
    let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
    return shape.fill(
      LinearGradient(colors: [start, end], startPoint: .topLeading, endPoint: .bottomTrailing)
    )
    .overlay(shape.strokeBorder(Color.white.opacity(0.5), lineWidth: 1))
    .frame(width: 37, height: 37)
  }
}
