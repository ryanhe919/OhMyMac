// 第三方云盘 OAuth 2.0 PKCE 直连清理主工作区视图，整合隐私横幅、三云盘配额卡、四维 KPI 与发现列表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 提供第三方云盘直连模式下的顶部工具栏右侧配置与全部扫描按钮。
struct RemoteCloudToolbarTrailing: View {
  @Bindable var store: RemoteCloudStore
  @Environment(\.macLayout) private var layout

  var body: some View {
    HStack(spacing: 8) {
      GlassBubbleButton(
        layout.narrow ? nil : L10n.tr("cloud.direct.action.configureBYO"),
        systemImage: "key.horizontal.fill",
        tooltip: L10n.tr("cloud.direct.action.configureBYO"),
        isDisabled: store.isMutationLocked
      ) {
        store.openOAuthSetup(for: store.providerFilter.provider ?? .googleDrive)
      }
      .fixedSize()

      if !store.connectedAccounts.isEmpty {
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("cloud.direct.action.scanAll"),
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("cloud.direct.action.scanAll"),
          tint: Theme.accentBlue,
          isProminent: !store.hasAnyReport,
          isSpinning: store.isScanning,
          isDisabled: store.isMutationLocked || store.isScanning
        ) {
          Task { await store.scanAllConnectedProviders() }
        }
        .fixedSize()
      }
    }
  }
}

/// 呈现 Google Drive、OneDrive 与 Dropbox 直连账号配额、四维指标与可逆回收站清理工作区。
public struct RemoteCloudDirectView: View {
  @Bindable var store: RemoteCloudStore
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var hasTriggeredAIReview = false

  /// 初始化第三方云盘 OAuth 2.0 直连清理工作区视图。
  public init(store: RemoteCloudStore) {
    self.store = store
  }

  public var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        zeroRelayPrivacyBanner

        if let notice = store.lastNotice {
          noticeBanner(notice)
        }

        if let error = store.lastError {
          errorBanner(error)
        }

        VStack(alignment: .leading, spacing: 8) {
          MacSectionTitle(L10n.tr("cloud.direct.section.accounts"))
          RemoteCloudAccountCardsView(
            accounts: store.accounts,
            selectedFilter: store.providerFilter,
            scanningProviders: store.scanningProviders,
            connectingProvider: store.connectingProvider,
            isLocked: store.isMutationLocked,
            onSelectProvider: { provider in
              let target = RemoteCloudProviderFilter.from(provider)
              store.providerFilter = store.providerFilter == target ? .all : target
            },
            onConnectDirect: { provider in
              Task { await store.connect(provider: provider) }
            },
            onConnectOrSetup: { provider in
              store.openOAuthSetup(for: provider)
            },
            onScanProvider: { provider in
              store.startScan(for: provider)
            },
            onDisconnectProvider: { provider in
              store.requestDisconnect(provider: provider)
            }
          )
        }

        if store.connectedAccounts.isEmpty {
          onboardingEmptyCard
        } else {
          summaryMetricsGrid
          controlsBar
          if let aiCoordinator, store.selectedTab != .cloudTrash, store.hasAnyReport {
            CloudEmailAIBatchBanner(
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              itemIDs: CloudEmailAIReviewSupport.remoteVisibleItemIDs(
                tab: store.selectedTab,
                largeFiles: store.filteredLargeFiles,
                staleFiles: store.filteredStaleFiles,
                duplicateGroups: store.filteredDuplicateGroups
              ),
              hasTriggeredReview: hasTriggeredAIReview,
              applySafeTitle: AIReviewLabels.selectSafeItemsButton,
              onApplySafe: store.isMutationLocked
                ? nil
                : {
                  CloudEmailAIReviewSupport.applyAISafeRemoteSelection(
                    to: store,
                    coordinator: aiCoordinator
                  )
                }
            )
          }
          findingsSection
        }
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
    .onAppear {
      if store.onAccountWiped == nil, let aiCoordinator {
        store.onAccountWiped = { aiCoordinator.clearVerdicts(in: .cloudAndEmail) }
      }
      store.loadIfNeeded()
    }
    .sheet(item: $store.setupSheetProvider) { provider in
      CloudOAuthSetupSheet(
        initialProvider: provider,
        statusProvider: { store.clientConfigStatus(for: $0) },
        isConnecting: store.connectingProvider != nil,
        errorMessage: store.sheetErrorMessage,
        onSaveBYO: { clientID, target in
          store.saveBYOClientID(clientID, for: target)
        },
        onClearBYO: { target in
          store.clearBYOClientID(for: target)
        },
        onConnect: { target in
          Task { await store.connect(provider: target) }
        },
        onProviderChanged: {
          store.clearSheetError()
        },
        onClose: {
          store.closeOAuthSetup()
        }
      )
    }
    .sheet(item: $store.pendingTrashConfirmation) { confirmation in
      RemoteCloudTrashConfirmSheet(
        confirmation: confirmation,
        isMutating: store.isMutating,
        errorMessage: store.sheetErrorMessage,
        onConfirm: {
          Task { await store.executeConfirmedMoveToCloudTrash() }
        },
        onCancel: {
          store.cancelMoveToCloudTrash()
        }
      )
    }
    .sheet(item: $store.pendingDisconnectProvider) { provider in
      RemoteCloudDisconnectConfirmSheet(
        provider: provider,
        isMutating: store.isMutating,
        onConfirm: {
          Task {
            await store.confirmDisconnectAndRevoke()
            aiCoordinator?.clearVerdicts(in: .cloudAndEmail)
          }
        },
        onCancel: {
          store.cancelDisconnect()
        }
      )
    }
  }

  private var zeroRelayPrivacyBanner: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
      HStack(alignment: .center, spacing: 11) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.safeEmerald)
          .frame(width: 32, height: 32)
          .background(
            Theme.safeEmerald.opacity(0.14),
            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("cloud.direct.privacy.title"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("cloud.direct.privacy.body"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 6)

        if !layout.narrow {
          StatusBadge(
            L10n.tr("cloud.direct.privacy.badge"),
            systemImage: "checkmark.shield.fill",
            tint: Theme.safeEmerald,
            maxWidth: 180
          )
        }
      }
    }
  }

  private var summaryMetricsGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("cloud.direct.metric.cloudUsed"),
        value: CloudFormatting.formatBytes(store.totalCloudUsedBytes),
        subtitle: L10n.tr(
          "cloud.direct.metric.cloudUsedSub",
          Int64(store.scopedConnectedAccounts.count)
        ),
        systemImage: "cloud.fill",
        tint: Theme.accentBlue
      ) {
        store.providerFilter = .all
      }

      SceneMetricCard(
        title: L10n.tr("cloud.direct.metric.largeFiles"),
        value: CloudFormatting.formatBytes(store.totalReclaimableLargeBytes),
        subtitle: L10n.tr("cloud.direct.metric.largeFilesSub", Int64(store.totalLargeCount)),
        systemImage: "doc.fill.badge.plus",
        tint: Theme.storeIndigo,
        isSelected: store.selectedTab == .largeFiles
      ) {
        store.selectedTab = .largeFiles
      }

      SceneMetricCard(
        title: L10n.tr("cloud.direct.metric.staleFiles"),
        value: CloudFormatting.formatBytes(store.totalReclaimableStaleBytes),
        subtitle: L10n.tr("cloud.direct.metric.staleFilesSub", Int64(store.totalStaleCount)),
        systemImage: "clock.arrow.circlepath",
        tint: Theme.brewAmber,
        isSelected: store.selectedTab == .staleFiles
      ) {
        store.selectedTab = .staleFiles
      }

      SceneMetricCard(
        title: L10n.tr("cloud.direct.metric.duplicates"),
        value: CloudFormatting.formatBytes(store.totalReclaimableDuplicateBytes),
        subtitle: L10n.tr(
          "cloud.direct.metric.duplicatesSub",
          Int64(store.totalDuplicateGroupCount)
        ),
        systemImage: "square.on.square",
        tint: Theme.safeEmerald,
        isSelected: store.selectedTab == .duplicates
      ) {
        store.selectedTab = .duplicates
      }
    }
  }

  private var controlsBar: some View {
    VStack(alignment: .leading, spacing: 10) {
      if layout.narrow {
        ScrollView(.horizontal, showsIndicators: false) {
          tabsBar
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

        HStack(spacing: 8) {
          providerFilterMenu
          searchField
            .frame(minWidth: 0, maxWidth: .infinity)
        }

        if store.selectedTab != .cloudTrash {
          actionsRow
        }
      } else {
        HStack(spacing: 8) {
          tabsBar
          Spacer(minLength: 6)
          providerFilterMenu
          searchField
            .frame(minWidth: 180, maxWidth: 260)
        }
        if store.selectedTab != .cloudTrash {
          actionsRow
        }
      }
    }
  }

  private var tabsBar: some View {
    GlassSegmentedBar(
      selection: $store.selectedTab,
      options: RemoteCloudFindingsTab.allCases,
      compact: layout.narrow,
      title: \.displayName,
      icon: \.systemImage
    )
  }

  private var providerFilterMenu: some View {
    GlassBubbleMenu(
      store.providerFilter.displayName,
      systemImage: "cloud",
      tooltip: L10n.tr("cloud.direct.filter.providerTooltip")
    ) {
      ForEach(RemoteCloudProviderFilter.allCases) { option in
        Button(option.displayName) {
          store.providerFilter = option
        }
      }
    }
  }

  private var searchField: some View {
    GlassSearchField(
      text: $store.searchText,
      prompt: L10n.tr("cloud.direct.search.placeholder")
    )
  }

  private var actionsRow: some View {
    HStack(spacing: 8) {
      if store.selectedTab == .duplicates {
        GlassBubbleButton(
          L10n.tr("cloud.direct.action.selectKeepNewest"),
          systemImage: "checkmark.circle.badge.questionmark",
          tint: Theme.safeEmerald,
          isDisabled: store.isMutationLocked || store.filteredDuplicateGroups.isEmpty
        ) {
          store.selectRedundantDuplicatesKeepNewest()
        }
        .fixedSize()
      } else if store.selectedTab != .cloudTrash {
        let allSelected = store.areAllVisibleSelected
        Button(
          allSelected
            ? L10n.tr("cloud.direct.action.clearSelection")
            : L10n.tr("cloud.direct.action.selectAll")
        ) {
          if allSelected {
            store.clearSelection()
          } else {
            store.selectAllVisible()
          }
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isMutationLocked || store.visibleSelectableFiles.isEmpty)
        .fixedSize()
      }

      if !store.selectedFileIDs.isEmpty && store.selectedTab == .duplicates {
        Button(L10n.tr("cloud.direct.action.clearSelection")) {
          store.clearSelection()
        }
        .buttonStyle(MacButtonStyle(.link))
        .disabled(store.isMutationLocked)
        .fixedSize()
      }

      if let aiCoordinator, store.selectedTab != .cloudTrash, !isCurrentTabEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewShort"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: hasTriggeredAIReview && aiCoordinator.isReviewing(domain: .cloudAndEmail),
          isCompact: layout.narrow,
          isDisabled: store.isMutationLocked || aiCoordinator.isReviewing(domain: .cloudAndEmail)
        ) {
          hasTriggeredAIReview = true
          triggerRemoteAIReview(coordinator: aiCoordinator)
        }
      }

      Spacer(minLength: 6)

      GlassBubbleButton(
        L10n.tr("cloud.direct.action.moveToTrash", Int64(store.selectedActiveFiles.count)),
        systemImage: "arrow.uturn.backward.circle",
        tint: Theme.accentBlue,
        isProminent: !store.selectedActiveFiles.isEmpty,
        isDisabled: store.isMutationLocked || store.selectedActiveFiles.isEmpty
      ) {
        store.requestMoveToCloudTrash()
      }
      .fixedSize()
    }
  }

  @ViewBuilder
  private var findingsSection: some View {
    if store.isScanning && !store.hasAnyReport {
      GlassSurfaceCard(padding: 24, cornerRadius: 16) {
        HStack(spacing: 10) {
          ProgressView().controlSize(.small)
          Text(L10n.tr("cloud.direct.status.scanning"))
            .font(.system(size: 13))
            .foregroundStyle(Theme.detail)
          Spacer()
        }
      }
    } else if !store.hasAnyReport {
      GlassEmptyStateCard(
        title: L10n.tr("cloud.direct.empty.noScanTitle"),
        subtitle: L10n.tr("cloud.direct.empty.noScanSubtitle"),
        systemImage: "cloud.fill",
        tint: Theme.accentBlue,
        actionTitle: L10n.tr("cloud.direct.action.scanAll"),
        actionIcon: "arrow.clockwise"
      ) {
        Task { await store.scanAllConnectedProviders() }
      }
    } else if isCurrentTabEmpty {
      GlassEmptyStateCard(
        title: L10n.tr("cloud.direct.empty.tabCleanTitle"),
        subtitle: L10n.tr("cloud.direct.empty.tabCleanSubtitle"),
        systemImage: "checkmark.circle",
        tint: Theme.safeEmerald
      )
    } else {
      RemoteCloudFindingsListView(
        tab: store.selectedTab,
        largeFiles: store.filteredLargeFiles,
        staleFiles: store.filteredStaleFiles,
        duplicateGroups: store.filteredDuplicateGroups,
        trashedFiles: store.filteredTrashedFiles,
        selectedIDs: store.selectedFileIDs,
        isLocked: store.isMutationLocked,
        onToggleSelect: { store.toggleSelection(for: $0) },
        onTrashSingle: { store.requestMoveToCloudTrash(for: [$0]) }
      )
    }
  }

  private var onboardingEmptyCard: some View {
    GlassEmptyStateCard(
      title: L10n.tr("cloud.direct.empty.onboardingTitle"),
      subtitle: L10n.tr("cloud.direct.empty.onboardingSubtitle"),
      systemImage: "key.horizontal.fill",
      tint: Theme.accentBlue,
      actionTitle: L10n.tr("cloud.direct.action.configureBYO"),
      actionIcon: "person.crop.circle.badge.plus"
    ) {
      store.openOAuthSetup(for: .googleDrive)
    }
  }

  private var isCurrentTabEmpty: Bool {
    switch store.selectedTab {
    case .largeFiles: store.filteredLargeFiles.isEmpty
    case .staleFiles: store.filteredStaleFiles.isEmpty
    case .duplicates: store.filteredDuplicateGroups.isEmpty
    case .cloudTrash: store.filteredTrashedFiles.isEmpty
    }
  }

  /// 渲染云端直连顶部操作结果反馈横幅。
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

  /// 渲染脱敏后的云端直连错误提示横幅。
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

  /// 对当前云端直连标签页可见文件或重复分组批量发起纯元数据 AI 审核。
  private func triggerRemoteAIReview(coordinator: AIReviewCoordinator) {
    let inputs = CloudEmailAIReviewSupport.makeRemoteBatchInputs(
      tab: store.selectedTab,
      largeFiles: store.filteredLargeFiles,
      staleFiles: store.filteredStaleFiles,
      duplicateGroups: store.filteredDuplicateGroups
    )
    CloudEmailAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint:
        "Remote cloud triage: never recommend removing primary index-0 copy; flag name_and_size duplicates"
    )
  }
}
