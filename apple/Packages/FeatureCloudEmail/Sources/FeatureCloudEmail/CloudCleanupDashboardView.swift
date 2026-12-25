// 云盘清理工作台主视图，整合四维 KPI 指标卡、零回拉说明横幅、多云盘卡片与双操作确认弹窗。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现 iCloud Drive 安全本地驱逐与 FileProvider 云盘只读占用分析的液态玻璃工作台视图。
public struct CloudCleanupDashboardView: View {
  @Bindable var store: CloudCleanupStore
  @Environment(\.macLayout) private var layout
  @Environment(\.fullDiskAccessActions) private var fdaActions

  /// 初始化云盘清理工作台主视图。
  public init(store: CloudCleanupStore) {
    self.store = store
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      toolbarHeader
      modeStrip
        .padding(.bottom, 10)

      switch store.workspaceMode {
      case .localDrives:
        localDrivesBody
      case .cloudDirect:
        RemoteCloudDirectView(store: store.remoteStore)
      case .emailCleanup:
        MailCleanupView(store: store.mailStore)
      }
    }
    .onAppear {
      store.remoteStore.loadIfNeeded()
      store.mailStore.loadIfNeeded()
      if store.workspaceMode == .localDrives {
        store.loadIfNeeded()
      }
    }
    .onChange(of: store.workspaceMode) { _, mode in
      switch mode {
      case .localDrives: store.loadIfNeeded()
      case .cloudDirect: store.remoteStore.loadIfNeeded()
      case .emailCleanup: store.mailStore.loadIfNeeded()
      }
    }
    .focusable()
    .focusEffectDisabled()
    .onKeyPress(.space) {
      guard store.workspaceMode == .localDrives else { return .ignored }
      return store.quickLookFocusedItem() ? .handled : .ignored
    }
    .sheet(item: $store.pendingEvictConfirmation) { confirmation in
      CloudEvictConfirmSheet(
        confirmation: confirmation,
        isMutating: store.isMutating,
        errorMessage: store.sheetErrorMessage,
        onConfirm: {
          Task { await store.executeConfirmedEviction() }
        },
        onCancel: {
          store.cancelEvictConfirmation()
        }
      )
    }
    .sheet(item: $store.pendingDeleteConfirmation) { confirmation in
      CloudDeleteConfirmSheet(
        confirmation: confirmation,
        isMutating: store.isMutating,
        errorMessage: store.sheetErrorMessage,
        onConfirm: { acknowledged in
          Task { await store.executeConfirmedDelete(acknowledgedCloudLoss: acknowledged) }
        },
        onCancel: {
          store.cancelDeleteConfirmation()
        }
      )
    }
  }

  private var modeStrip: some View {
    let connectedCount = store.remoteStore.connectedAccounts.count
    let mailCount = store.mailStore.accounts.count
    return HStack(spacing: 0) {
      MacFloatingGlassBar(
        selection: $store.workspaceMode,
        options: CloudWorkspaceMode.allCases,
        title: { $0.displayName },
        badge: { mode in
          if mode == .cloudDirect && connectedCount > 0 { return "\(connectedCount)" }
          if mode == .emailCleanup && mailCount > 0 { return "\(mailCount)" }
          return nil
        }
      )
      Spacer(minLength: 0)
    }
  }

  private var localDrivesBody: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        summaryMetricsGrid

        if store.hasThirdPartyProviders || store.report != nil {
          nonHydrationBanner
        }

        if store.restrictedDirCount > 0 {
          restrictedDirsBanner
        }

        if let notice = store.lastNotice {
          noticeBanner(notice)
        }

        if let error = store.lastError {
          errorBanner(error)
        }

        if !store.providers.isEmpty {
          VStack(alignment: .leading, spacing: 8) {
            MacSectionTitle(L10n.tr("cloud.section.providers"))
            CloudProviderCardsView(
              providers: store.providers,
              selectedFilter: store.providerFilter,
              onSelectProvider: { provider in
                let target = CloudProviderFilter.from(provider)
                store.providerFilter = store.providerFilter == target ? .all : target
              },
              onRevealMount: { path in
                store.revealInFinder(path: path)
              }
            )
          }
        }

        controlsBar
        fileContentSection
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
  }

  private var toolbarHeader: some View {
    MacToolbar(L10n.tr("cloud.title")) {
      FixedStatusPill(mode: activeToolbarStatusPillMode)
      Spacer(minLength: 8)
      if store.workspaceMode == .cloudDirect {
        remoteToolbarTrailing
      } else if store.workspaceMode == .emailCleanup {
        MailCleanupToolbarTrailing(store: store.mailStore)
      } else if store.isScanning {
        GlassBubbleButton(
          L10n.tr("common.cancel"),
          systemImage: "xmark.circle",
          tint: Theme.brewAmber
        ) {
          store.cancelScan()
        }
        .fixedSize()
      } else {
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("cloud.action.scan"),
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("cloud.action.scan"),
          tint: Theme.accentBlue,
          isProminent: store.report == nil,
          isSpinning: store.isProbingEviction,
          isDisabled: store.isMutationLocked
        ) {
          store.startScan()
        }
        .fixedSize()
      }
    }
  }

  @ViewBuilder
  private var remoteToolbarTrailing: some View {
    let remote = store.remoteStore
    HStack(spacing: 8) {
      GlassBubbleButton(
        layout.narrow ? nil : L10n.tr("cloud.direct.action.configureBYO"),
        systemImage: "key.horizontal.fill",
        tooltip: L10n.tr("cloud.direct.action.configureBYO"),
        isDisabled: remote.isMutationLocked
      ) {
        remote.openOAuthSetup(for: remote.providerFilter.provider ?? .googleDrive)
      }
      .fixedSize()

      if !remote.connectedAccounts.isEmpty {
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("cloud.direct.action.scanAll"),
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("cloud.direct.action.scanAll"),
          tint: Theme.accentBlue,
          isProminent: !remote.hasAnyReport,
          isSpinning: remote.isScanning,
          isDisabled: remote.isMutationLocked || remote.isScanning
        ) {
          Task { await remote.scanAllConnectedProviders() }
        }
        .fixedSize()
      }
    }
  }

  private var activeToolbarStatusPillMode: FixedStatusPill.Mode {
    switch store.workspaceMode {
    case .localDrives: statusPillMode
    case .cloudDirect: remoteStatusPillMode
    case .emailCleanup: MailCleanupView.statusPillMode(for: store.mailStore)
    }
  }

  private var remoteStatusPillMode: FixedStatusPill.Mode {
    let remote = store.remoteStore
    if let connecting = remote.connectingProvider {
      return .busy(
        message: L10n.tr("cloud.direct.status.connecting", connecting.displayName),
        fraction: 0.45
      )
    }
    if remote.isScanning {
      return .busy(message: L10n.tr("cloud.direct.status.scanning"), fraction: 0.65)
    }
    if remote.isMutating {
      return .busy(message: L10n.tr("cloud.direct.status.mutating"), fraction: 0.85)
    }
    if let err = remote.lastError {
      return .error(message: err)
    }
    if !remote.connectedAccounts.isEmpty {
      return .idle(
        text: L10n.tr(
          "cloud.direct.status.summary",
          Int64(remote.connectedAccounts.count),
          CloudFormatting.formatBytes(remote.totalReclaimableDuplicateBytes)
        ),
        tint: Theme.safeEmerald
      )
    }
    return .idle(text: L10n.tr("cloud.direct.status.idle"), tint: Theme.accentBlue)
  }

  private var statusPillMode: FixedStatusPill.Mode {
    if store.isScanning {
      return .busy(message: L10n.tr("cloud.status.scanning"), fraction: 0.55)
    }
    if store.isProbingEviction {
      return .busy(message: L10n.tr("cloud.status.probing"), fraction: 0.72)
    }
    if store.isMutating {
      return .busy(message: L10n.tr("cloud.status.mutating"), fraction: 0.85)
    }
    if let err = store.lastError {
      return .error(message: err)
    }
    if store.report != nil {
      return .idle(
        text: L10n.tr(
          "cloud.status.summary",
          Int64(store.providers.count),
          CloudFormatting.formatBytes(store.totalLocalPhysicalBytes)
        ),
        tint: Theme.safeEmerald
      )
    }
    return .idle(text: L10n.tr("cloud.status.idle"), tint: Theme.accentBlue)
  }

  private var summaryMetricsGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("cloud.metric.localOccupied"),
        value: CloudFormatting.formatBytes(store.totalLocalPhysicalBytes),
        subtitle: L10n.tr("cloud.metric.localOccupiedSub", Int64(store.totalDownloadedFiles)),
        systemImage: "internaldrive.fill",
        tint: Theme.accentBlue,
        isSelected: store.availabilityFilter == .downloadedOnly
      ) {
        store.availabilityFilter = .downloadedOnly
      }

      SceneMetricCard(
        title: L10n.tr("cloud.metric.cloudOnly"),
        value: CloudFormatting.formatBytes(store.totalCloudOnlyLogicalBytes),
        subtitle: L10n.tr("cloud.metric.cloudOnlySub", Int64(store.totalDatalessFiles)),
        systemImage: "icloud",
        tint: Theme.storeIndigo,
        isSelected: store.availabilityFilter == .allIncludingCloudOnly
      ) {
        store.availabilityFilter = .allIncludingCloudOnly
      }

      SceneMetricCard(
        title: L10n.tr("cloud.metric.evictableICloud"),
        value: CloudFormatting.formatBytes(store.evictableICloudBytes),
        subtitle: L10n.tr(
          "cloud.metric.evictableICloudSub", Int64(store.evictableICloudCount)),
        systemImage: "icloud.and.arrow.up.fill",
        tint: Theme.safeEmerald,
        isSelected: store.providerFilter == .iCloudDrive
      ) {
        store.providerFilter = store.providerFilter == .iCloudDrive ? .all : .iCloudDrive
        store.availabilityFilter = .downloadedOnly
      }

      SceneMetricCard(
        title: L10n.tr("cloud.metric.providers"),
        value: "\(store.providers.count)",
        subtitle: store.providers.isEmpty
          ? L10n.tr("cloud.metric.providersEmptySub")
          : L10n.tr("cloud.metric.providersSub"),
        systemImage: "externaldrive.badge.icloud",
        tint: Theme.caskViolet,
        isDimmed: store.providers.isEmpty
      ) {
        store.providerFilter = .all
      }
    }
  }

  private var nonHydrationBanner: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.accentBlue) {
      HStack(alignment: .center, spacing: 11) {
        Image(systemName: "shield.checkered")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.accentBlue)
          .frame(width: 32, height: 32)
          .background(
            Theme.accentBlue.opacity(0.14),
            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("cloud.nonHydration.title"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("cloud.nonHydration.body"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 4)
      }
    }
  }

  private var restrictedDirsBanner: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.brewAmber) {
      HStack(alignment: .center, spacing: 11) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 32, height: 32)
          .background(
            Theme.brewAmber.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("cloud.fda.bannerTitle"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("cloud.fda.bannerBody", Int64(store.restrictedDirCount)))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 8)

        GlassBubbleButton(
          L10n.tr("protection.action.grantFDA"),
          systemImage: "hand.raised.fill",
          tint: Theme.brewAmber,
          isProminent: true
        ) {
          openFullDiskAccessFlow()
        }
        .fixedSize()
      }
    }
  }

  private var controlsBar: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 8) {
        GlassSegmentedBar(
          selection: $store.availabilityFilter,
          options: CloudAvailabilityFilter.allCases,
          compact: layout.narrow,
          title: { $0.displayName },
          icon: { $0.systemImage }
        )

        GlassBubbleMenu(
          store.providerFilter.displayName,
          systemImage: "icloud",
          tooltip: L10n.tr("cloud.filter.provider.tooltip")
        ) {
          ForEach(CloudProviderFilter.allCases) { option in
            Button(option.displayName) {
              store.providerFilter = option
            }
          }
        }

        GlassBubbleMenu(
          store.sizeThreshold.displayName,
          systemImage: "slider.horizontal.3",
          tooltip: L10n.tr("cloud.filter.size.tooltip")
        ) {
          ForEach(CloudSizeThreshold.allCases) { option in
            Button(option.displayName) {
              store.sizeThreshold = option
            }
          }
        }

        GlassSearchField(
          text: $store.searchText,
          prompt: L10n.tr("cloud.search.placeholder")
        )
        .frame(minWidth: layout.narrow ? 140 : 190, maxWidth: 280)
      }

      HStack(spacing: 8) {
        let allSelected = store.areAllFilteredSelected
        Button(
          allSelected
            ? L10n.tr("cloud.action.clearSelection")
            : L10n.tr("cloud.action.selectAll")
        ) {
          if allSelected {
            store.clearSelection()
          } else {
            store.selectAllFiltered()
          }
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isMutationLocked || store.filteredItems.isEmpty)
        .fixedSize()

        Spacer(minLength: 6)

        GlassBubbleButton(
          L10n.tr("cloud.action.evictLocalCopy", Int64(store.selectedEvictableItems.count)),
          systemImage: "icloud.and.arrow.up",
          tint: Theme.safeEmerald,
          isProminent: true,
          isSpinning: store.isProbingEviction,
          isDisabled: store.isMutationLocked || store.selectedEvictableItems.isEmpty
        ) {
          Task { await store.requestEvictConfirmation() }
        }
        .fixedSize()

        GlassBubbleButton(
          L10n.tr("cloud.action.deleteEverywhere", Int64(store.selectedItems.count)),
          systemImage: "trash",
          tint: Theme.dangerCoral,
          isProminent: !store.selectedItems.isEmpty,
          isDisabled: store.isMutationLocked || store.selectedItems.isEmpty
        ) {
          store.requestDeleteConfirmation()
        }
        .fixedSize()
      }
    }
  }

  @ViewBuilder
  private var fileContentSection: some View {
    if store.isScanning && store.report == nil {
      GlassSurfaceCard(padding: 24, cornerRadius: 16) {
        HStack(spacing: 10) {
          ProgressView().controlSize(.small)
          Text(L10n.tr("cloud.status.scanning"))
            .font(.system(size: 13))
            .foregroundStyle(Theme.detail)
          Spacer()
        }
      }
    } else if store.filteredItems.isEmpty {
      let isFilteredEmpty = store.hasActiveFilter && !(store.report?.items.isEmpty ?? true)
      GlassEmptyStateCard(
        title: isFilteredEmpty
          ? L10n.tr("cloud.empty.filteredTitle")
          : L10n.tr("cloud.empty.title"),
        subtitle: isFilteredEmpty
          ? L10n.tr("cloud.empty.filteredSubtitle")
          : L10n.tr("cloud.empty.subtitle"),
        systemImage: isFilteredEmpty
          ? "line.3.horizontal.decrease.circle"
          : "icloud.slash",
        tint: Theme.accentBlue,
        actionTitle: isFilteredEmpty
          ? L10n.tr("common.resetFilters")
          : L10n.tr("cloud.action.scan"),
        actionIcon: isFilteredEmpty
          ? "xmark.circle"
          : "arrow.clockwise"
      ) {
        if isFilteredEmpty {
          store.resetFilters()
        } else {
          store.startScan()
        }
      }
    } else {
      CloudFileListView(
        items: store.filteredItems,
        selectedIDs: store.selectedItemIDs,
        focusedID: store.focusedItemID,
        safetyChecksByPath: store.safetyChecksByPath,
        isLocked: store.isMutationLocked,
        onToggleSelect: { store.toggleSelection(for: $0) },
        onQuickLook: { store.quickLook(path: $0.path) },
        onReveal: { store.revealInFinder(path: $0.path) },
        onEvictSingle: { item in
          Task { await store.requestEvictConfirmation(for: [item]) }
        },
        onDeleteSingle: { item in
          store.requestDeleteConfirmation(for: [item])
        }
      )
    }
  }

  /// 按通知严重度渲染顶部操作反馈横幅。
  private func noticeBanner(_ message: String) -> some View {
    let style: (tint: Color, icon: String) =
      switch store.noticeSeverity {
      case .info: (Theme.safeEmerald, "checkmark.circle.fill")
      case .warning: (Theme.brewAmber, "exclamationmark.triangle.fill")
      case .error: (Theme.dangerCoral, "xmark.octagon.fill")
      }
    return GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: style.tint) {
      HStack(spacing: 10) {
        Image(systemName: style.icon)
          .foregroundStyle(style.tint)
        Text(message)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissNotice()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 渲染云盘扫描失败时的红色错误提示横幅。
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
          store.dismissError()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 优先拉起外壳托管的完全磁盘访问权限引导面板，不可用时直达系统设置。
  private func openFullDiskAccessFlow() {
    if let fdaActions {
      fdaActions.openGuide()
    } else {
      store.openFullDiskAccessSettings()
    }
  }
}
