// 展示本地 AI 模型权重与 AI 编程工具严格可重建缓存及硬隔离护栏说明的子视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现 LM Studio、MLX、ComfyUI 与 AI 编程工具可重建缓存的杂乱整理子视图。
struct ClutterAiView: View {
  @Bindable var store: ClutterStore
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      safetyGuardBanner

      let items = store.filteredAiClutter
      if items.isEmpty {
        GlassEmptyStateCard(
          title: L10n.tr("clutter.ai.empty.title"),
          subtitle: L10n.tr("clutter.ai.empty.subtitle"),
          systemImage: "brain.head.profile",
          tint: Theme.safeEmerald
        )
      } else {
        HStack(spacing: 8) {
          ClutterSelectionBar(
            countText: L10n.tr("clutter.metric.itemsUnit", items.count),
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
                scopeKey: ClutterAIReviewSupport.aiClutterScopeKey
              ),
              isCompact: true,
              isDisabled: items.isEmpty || store.isAnyTrashing
            ) {
              triggerAIReview(items: items, coordinator: aiCoordinator)
            }
          }
        }

        if let aiCoordinator {
          ClutterAIBatchBannerView(
            domain: .clutterFiles,
            scopeKey: ClutterAIReviewSupport.aiClutterScopeKey,
            itemIDs: items.map(\.id),
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            pendingReviewCount: pendingAIReviewCount,
            showUnconfiguredNotice: $showAIUnconfiguredNotice
          ) { safeIDs in
            store.applyAISafeCleanupSelection(items: items, safeIDs: safeIDs)
          }
        }

        GlassSurfaceCard(padding: 0, cornerRadius: 16) {
          LazyVStack(spacing: 0) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
              aiRow(item)
              if index < items.count - 1 {
                MacRule().padding(.horizontal, 14)
              }
            }
          }
        }
      }
    }
  }

  private var safetyGuardBanner: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 15, tint: Theme.safeEmerald) {
      HStack(alignment: .top, spacing: 10) {
        Image(systemName: "shield.lefthalf.filled")
          .font(.system(size: 14, weight: .semibold))
          .foregroundStyle(Theme.safeEmerald)
          .padding(.top, 1)
        Text(L10n.tr("clutter.ai.safetyNotice"))
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)
        Spacer(minLength: 0)
      }
    }
  }

  /// 渲染单条 AI 模型或可重建缓存列表行，对 Ollama CLI 托管项展示专属徽章并隐藏无效访达按钮。
  private func aiRow(_ item: CleanupItem) -> some View {
    let selected = store.selectedIDs.contains(item.id)
    let isCliManaged = item.action == .ollamaModelRemove || !item.targetPath.hasPrefix("/")
    let isSafe = item.risk == .safe && !isCliManaged
    return HStack(spacing: 11) {
      ClutterSelectionCheckbox(
        isSelected: selected,
        isEnabled: store.canSelectCleanupItem(item),
        lockedTooltip: isCliManaged
          ? L10n.tr("clutter.ai.cliManagedTooltip")
          : L10n.tr("clutter.guard.primaryBlocked"),
        lockedTint: isCliManaged ? Theme.detail : Theme.safeEmerald
      ) {
        store.toggleCleanupItemSelection(item)
      }
      .disabled(store.isAnyTrashing)

      Image(systemName: isSafe ? "bolt.shield.fill" : "cpu.fill")
        .font(.system(size: 15, weight: .semibold))
        .foregroundStyle(isSafe ? Theme.safeEmerald : Theme.caskViolet)
        .frame(width: 28, height: 28)
        .background(
          (isSafe ? Theme.safeEmerald : Theme.caskViolet).opacity(0.14),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(item.title, font: .system(size: 13, weight: .semibold))
          StatusBadge(item.subcategory, tint: Theme.caskViolet)
          if isCliManaged {
            StatusBadge(
              L10n.tr("clutter.ai.cliManagedBadge"),
              systemImage: "terminal",
              tint: Theme.detail
            )
          } else {
            StatusBadge(
              isSafe ? L10n.tr("clutter.ai.safeBadge") : L10n.tr("clutter.ai.reviewBadge"),
              tint: isSafe ? Theme.safeEmerald : Theme.brewAmber
            )
          }
          if let verdict = aiCoordinator?.verdict(
            for: item.id,
            in: .clutterFiles,
            scopeKey: ClutterAIReviewSupport.aiClutterScopeKey
          ) {
            ClutterVerdictPopoverBadgeView(verdict: verdict, compact: true)
          }
        }
        TruncatedTooltipText(
          item.rebuildHint ?? ClutterFormatting.compactPath(item.targetPath),
          font: .system(size: 11.5),
          color: Theme.detail
        )
      }

      Spacer(minLength: 8)

      ClutterRowTrailingControls(
        sizeBytes: item.sizeBytes,
        showQuickLook: false,
        showRevealFinder: item.targetPath.hasPrefix("/"),
        onQuickLook: {},
        onRevealFinder: { store.revealInFinder(path: item.targetPath) }
      )
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 10)
    .background(selected ? Theme.selection.opacity(0.35) : Color.clear)
  }

  /// 对当前筛选的本地 AI 模型与工具缓存条目发起 AI 审核。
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
        scopeKey: ClutterAIReviewSupport.aiClutterScopeKey
      )
      pendingAIReviewCount = 0
    }
  }
}
