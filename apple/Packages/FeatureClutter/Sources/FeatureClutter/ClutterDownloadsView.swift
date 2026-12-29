// 展示下载目录来源归类与内容类型多维筛选列表的杂乱整理子视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现按下载来源（Safari/Chrome/Slack/微信/隔空投送等）与文件类型分组筛选的下载目录视图。
struct ClutterDownloadsView: View {
  @Bindable var store: ClutterStore
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      filterCard

      let items = store.filteredDownloads
      if items.isEmpty {
        GlassEmptyStateCard(
          title: L10n.tr("clutter.dl.empty.title"),
          subtitle: L10n.tr("clutter.dl.empty.subtitle"),
          systemImage: "arrow.down.circle",
          tint: Theme.storeIndigo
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
                scopeKey: ClutterAIReviewSupport.downloadsScopeKey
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
            scopeKey: ClutterAIReviewSupport.downloadsScopeKey,
            itemIDs: items.map(\.id),
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            pendingReviewCount: pendingAIReviewCount,
            showUnconfiguredNotice: $showAIUnconfiguredNotice
          ) { safeIDs in
            store.applyAISafeDownloadSelection(safeIDs: safeIDs)
          }
        }

        GlassSurfaceCard(padding: 0, cornerRadius: 16) {
          LazyVStack(spacing: 0) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
              downloadRow(item)
              if index < items.count - 1 {
                MacRule().padding(.horizontal, 14)
              }
            }
          }
        }
      }
    }
  }

  private var filterCard: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 9) {
        HStack(spacing: 8) {
          Text(L10n.tr("clutter.dl.header"))
            .font(.system(size: 13, weight: .semibold))
          Spacer()
        }

        ScrollView(.horizontal, showsIndicators: false) {
          HStack(spacing: 6) {
            Text(L10n.tr("clutter.dl.sourceFilter"))
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(Theme.detail)
              .padding(.trailing, 2)

            ClutterFilterChip(
              L10n.tr("clutter.filter.all"),
              isSelected: store.downloadSourceFilter == nil,
              tint: Theme.storeIndigo
            ) {
              store.downloadSourceFilter = nil
            }

            ForEach(store.availableDownloadSources, id: \.kind) { entry in
              ClutterFilterChip(
                entry.kind.displayName,
                systemImage: entry.kind.systemImage,
                count: entry.count,
                isSelected: store.downloadSourceFilter == entry.kind,
                tint: Theme.storeIndigo
              ) {
                store.downloadSourceFilter =
                  store.downloadSourceFilter == entry.kind ? nil : entry.kind
              }
            }
          }
        }

        ScrollView(.horizontal, showsIndicators: false) {
          HStack(spacing: 6) {
            Text(L10n.tr("clutter.dl.kindFilter"))
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(Theme.detail)
              .padding(.trailing, 2)

            ClutterFilterChip(
              L10n.tr("clutter.filter.all"),
              isSelected: store.downloadKindFilter == nil,
              tint: Theme.accentBlue
            ) {
              store.downloadKindFilter = nil
            }

            ForEach(DownloadItemKind.allCases) { kind in
              ClutterFilterChip(
                kind.displayName,
                systemImage: kind.systemImage,
                isSelected: store.downloadKindFilter == kind,
                tint: Theme.accentBlue
              ) {
                store.downloadKindFilter = store.downloadKindFilter == kind ? nil : kind
              }
            }
          }
        }
      }
    }
  }

  /// 渲染单条下载文件归类列表行，命中重复主副本锁或系统保护时自动锁定复选框。
  private func downloadRow(_ item: DownloadClutterItem) -> some View {
    let selected = store.selectedIDs.contains(item.id)
    let lockedPrimary = store.isLockedByDuplicatePrimary(path: item.path)
    return HStack(spacing: 11) {
      ClutterSelectionCheckbox(
        isSelected: selected,
        isEnabled: store.canSelectDownload(item),
        lockedTooltip: L10n.tr("clutter.guard.primaryBlocked")
      ) {
        store.toggleDownloadSelection(item)
      }
      .disabled(store.isAnyTrashing)

      Image(nsImage: AppIconCache.shared.icon(forPath: item.path))
        .resizable()
        .frame(width: 28, height: 28)

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(item.title, font: .system(size: 13, weight: .semibold))
          StatusBadge(
            item.sourceKind == .directOrUnknown ? item.sourceLabel : item.sourceKind.displayName,
            systemImage: item.sourceKind.systemImage,
            tint: Theme.storeIndigo
          )
          StatusBadge(
            item.itemKind.displayName,
            systemImage: item.itemKind.systemImage,
            tint: Theme.accentBlue
          )
          if item.isProtected || lockedPrimary {
            StatusBadge(
              lockedPrimary
                ? L10n.tr("clutter.dup.primaryBadge")
                : L10n.tr("clutter.dl.protectedBadge"),
              systemImage: "lock.fill",
              tint: Theme.safeEmerald
            )
          }
          if let verdict = aiCoordinator?.verdict(
            for: item.id,
            in: .clutterFiles,
            scopeKey: ClutterAIReviewSupport.downloadsScopeKey
          ) {
            ClutterVerdictPopoverBadgeView(verdict: verdict, compact: true)
          }
        }

        HStack(spacing: 8) {
          TruncatedTooltipText(
            item.whereFromURL ?? ClutterFormatting.compactPath(item.path),
            font: .system(size: 11.5),
            color: Theme.detail,
            truncationMode: .middle
          )
          if let days = item.inactiveDays, days > 0 {
            Text(L10n.tr("clutter.dl.downloadedDays", Int(days)))
              .font(.system(size: 11).monospacedDigit())
              .foregroundStyle(Theme.detail)
              .fixedSize()
          }
        }
      }

      Spacer(minLength: 8)

      ClutterRowTrailingControls(
        sizeBytes: item.sizeBytes,
        showQuickLook: item.path.hasPrefix("/"),
        showRevealFinder: item.path.hasPrefix("/"),
        onQuickLook: { store.quickLookFile(at: item.path) },
        onRevealFinder: { store.revealInFinder(path: item.path) }
      )
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 10)
    .background(selected ? Theme.selection.opacity(0.35) : Color.clear)
  }

  /// 对当前筛选的下载目录文件列表发起纯元数据 AI 审核。
  private func triggerAIReview(items: [DownloadClutterItem], coordinator: AIReviewCoordinator) {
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
    let inputs = items.map(ClutterAIReviewSupport.makeDownloadItemInput(from:))
    Task {
      await coordinator.review(
        domain: .clutterFiles,
        items: inputs,
        scopeKey: ClutterAIReviewSupport.downloadsScopeKey
      )
      pendingAIReviewCount = 0
    }
  }
}
