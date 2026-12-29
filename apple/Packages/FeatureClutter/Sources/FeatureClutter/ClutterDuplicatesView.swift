// 展示重复文件分组列表与四种主副本保留策略实时切换器的杂乱整理子视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现可切换四种主副本保留策略且严格锁定每组唯一主副本的重复文件清理视图。
struct ClutterDuplicatesView: View {
  @Bindable var store: ClutterStore
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      policyCard

      let groups = store.filteredDuplicateGroups
      if groups.isEmpty {
        GlassEmptyStateCard(
          title: L10n.tr("clutter.dup.empty.title"),
          subtitle: L10n.tr("clutter.dup.empty.subtitle"),
          systemImage: "doc.on.doc",
          tint: Theme.caskViolet
        )
      } else {
        let allGroupItems = groups.flatMap(\.items)
        HStack(spacing: 8) {
          ClutterSelectionBar(
            countText: L10n.tr("clutter.metric.itemsUnit", store.filteredRedundantDuplicateCount),
            isDisabled: store.isAnyTrashing,
            onSelectSafe: { store.selectSafeInCurrentTab() },
            onClearSelection: { store.clearSelectionInCurrentTab() }
          )
          if let aiCoordinator {
            AIReviewActionButton(
              AIReviewLabels.reviewButton,
              loadingTitle: AIReviewLabels.reviewingButton,
              tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
              isLoading: aiCoordinator.isReviewing(
                domain: .clutterFiles,
                scopeKey: ClutterAIReviewSupport.duplicatesScopeKey
              ),
              isCompact: true,
              isDisabled: allGroupItems.isEmpty || store.isAnyTrashing
            ) {
              triggerAIReview(items: allGroupItems, coordinator: aiCoordinator)
            }
          }
        }

        if let aiCoordinator {
          ClutterAIBatchBannerView(
            domain: .clutterFiles,
            scopeKey: ClutterAIReviewSupport.duplicatesScopeKey,
            itemIDs: allGroupItems.map(\.id),
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            pendingReviewCount: pendingAIReviewCount,
            showUnconfiguredNotice: $showAIUnconfiguredNotice
          ) { safeIDs in
            store.applyAISafeCleanupSelection(items: allGroupItems, safeIDs: safeIDs)
          }
        }

        LazyVStack(spacing: 12) {
          ForEach(groups) { group in
            duplicateGroupCard(group)
          }
        }
      }
    }
  }

  private var policyCard: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 8) {
        HStack(spacing: 8) {
          Text(L10n.tr("clutter.dup.policyLabel"))
            .font(.system(size: 13, weight: .semibold))
          Spacer()
          TruncatedTooltipText(
            L10n.tr("clutter.dup.primaryGuardNote"),
            font: .system(size: 11.5),
            color: Theme.safeEmerald
          )
        }

        ScrollView(.horizontal, showsIndicators: false) {
          HStack(spacing: 6) {
            ForEach(DuplicateRetentionPolicy.allCases) { policy in
              ClutterFilterChip(
                policy.displayName,
                systemImage: policy.systemImage,
                isSelected: store.duplicatePolicy == policy,
                isDisabled: store.isAnyTrashing,
                tint: Theme.caskViolet
              ) {
                store.selectDuplicatePolicy(policy)
              }
            }
          }
        }
      }
    }
  }

  /// 渲染单个重复文件哈希分组的卡片与成员副本行。
  private func duplicateGroupCard(_ group: ClutterDuplicateGroup) -> some View {
    GlassSurfaceCard(padding: 0, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 0) {
        HStack(spacing: 8) {
          Image(systemName: "doc.on.doc.fill")
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.caskViolet)
          TruncatedTooltipText(group.title, font: .system(size: 13, weight: .semibold))
          Spacer()
          StatusBadge(
            ClutterFormatting.formatBytes(group.redundantBytes),
            tint: Theme.caskViolet
          )
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(Theme.soft.opacity(0.6))

        MacRule()

        ForEach(Array(group.items.enumerated()), id: \.element.id) { idx, item in
          duplicateRow(item)
          if idx < group.items.count - 1 {
            MacRule().padding(.horizontal, 14)
          }
        }
      }
    }
  }

  /// 渲染重复文件分组内的单条副本行，主副本强制锁定并带绿色主副本徽章。
  private func duplicateRow(_ item: CleanupItem) -> some View {
    let isSelected = store.selectedIDs.contains(item.id)
    let selectable = store.canSelectCleanupItem(item)
    return HStack(spacing: 11) {
      ClutterSelectionCheckbox(
        isSelected: isSelected,
        isEnabled: selectable,
        lockedTooltip: L10n.tr("clutter.guard.primaryBlocked")
      ) {
        store.toggleCleanupItemSelection(item)
      }
      .disabled(store.isAnyTrashing)

      Image(nsImage: AppIconCache.shared.icon(forPath: item.targetPath))
        .resizable()
        .frame(width: 26, height: 26)

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(item.title, font: .system(size: 13, weight: .semibold))
          if item.isGroupPrimary {
            StatusBadge(
              L10n.tr("clutter.dup.primaryBadge"),
              systemImage: "lock.fill",
              tint: Theme.safeEmerald
            )
          } else {
            StatusBadge(
              L10n.tr("clutter.dup.redundantBadge"),
              tint: Theme.brewAmber
            )
          }
          if let verdict = aiCoordinator?.verdict(
            for: item.id,
            in: .clutterFiles,
            scopeKey: ClutterAIReviewSupport.duplicatesScopeKey
          ) {
            ClutterVerdictPopoverBadgeView(verdict: verdict, compact: true)
          }
        }
        TruncatedTooltipText(
          ClutterFormatting.compactPath(item.targetPath),
          font: .system(size: 11.5),
          color: Theme.detail,
          truncationMode: .middle
        )
      }

      Spacer(minLength: 8)

      ClutterRowTrailingControls(
        sizeBytes: item.sizeBytes,
        showQuickLook: item.targetPath.hasPrefix("/"),
        showRevealFinder: item.targetPath.hasPrefix("/"),
        onQuickLook: { store.quickLookFile(at: item.targetPath) },
        onRevealFinder: { store.revealInFinder(path: item.targetPath) }
      )
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 9)
    .background(
      item.isGroupPrimary
        ? Theme.safeEmerald.opacity(0.06)
        : (isSelected ? Theme.selection.opacity(0.35) : Color.clear)
    )
  }

  /// 对当前筛选的重复文件副本列表发起纯元数据 AI 审核。
  private func triggerAIReview(items: [CleanupItem], coordinator: AIReviewCoordinator) {
    guard !items.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showAIUnconfiguredNotice = true
      }
      return
    }
    showAIUnconfiguredNotice = false
    pendingAIReviewCount = items.count
    let inputs = items.map(ClutterAIReviewSupport.makeCleanupItemInput(from:))
    Task {
      await coordinator.review(
        domain: .clutterFiles,
        items: inputs,
        scopeKey: ClutterAIReviewSupport.duplicatesScopeKey
      )
      pendingAIReviewCount = 0
    }
  }
}
