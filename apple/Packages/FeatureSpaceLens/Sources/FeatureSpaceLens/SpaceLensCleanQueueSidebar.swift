// 渲染空间透镜右侧跨层级待清理清单抽屉，支持预览、定位、移出与可逆废纸篓批量执行。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示跨目录层级暂存的待清理项目清单、累计可释放空间与废纸篓确认按钮。
struct SpaceLensCleanQueueSidebar: View {
  @Bindable var store: SpaceLensStore

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions
  @State private var hasTriggeredQueueReview = false

  var body: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 10) {
        headerBar
        MacRule()
        if store.cleanQueue.isEmpty {
          emptyQueueView
        } else {
          if let aiCoordinator {
            queueAISection(coordinator: aiCoordinator)
          }
          queueList
        }
        MacRule()
        footerControls
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
  }

  private var headerBar: some View {
    HStack(spacing: 6) {
      Image(systemName: "trash.circle.fill")
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(Theme.dangerCoral)
      Text(L10n.tr("spaceLens.queue.title"))
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)
      if !store.cleanQueue.isEmpty {
        StatusBadge("\(store.cleanQueue.count)", tint: Theme.dangerCoral, maxWidth: 48)
      }
      Spacer(minLength: 4)
      if !store.cleanQueue.isEmpty {
        Button {
          store.clearQueue()
        } label: {
          Text(L10n.tr("spaceLens.action.clearQueue"))
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(Theme.detail)
        }
        .buttonStyle(.plain)
        .disabled(store.isMovingToTrash)
      }
    }
  }

  private var emptyQueueView: some View {
    VStack(spacing: 8) {
      Spacer(minLength: 0)
      Image(systemName: "tray")
        .font(.system(size: 24, weight: .medium))
        .foregroundStyle(Theme.detail.opacity(0.65))
      Text(L10n.tr("spaceLens.queue.emptyTitle"))
        .font(.system(size: 12.5, weight: .semibold))
        .foregroundStyle(Theme.ink)
        .multilineTextAlignment(.center)
      Text(L10n.tr("spaceLens.queue.emptySubtitle"))
        .font(.system(size: 11))
        .foregroundStyle(Theme.detail)
        .multilineTextAlignment(.center)
      Spacer(minLength: 0)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(.horizontal, 6)
  }

  private var queueList: some View {
    ScrollView {
      LazyVStack(spacing: 7) {
        ForEach(store.cleanQueue) { item in
          queueItemRow(item)
        }
      }
      .padding(.vertical, 2)
    }
    .ohMyMacSoftScrollEdge()
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  /// 渲染单条待清理队列卡片，展示名称、父级位置、占用大小、AI 结论及预览/定位/移除按钮。
  private func queueItemRow(_ item: SpaceLensQueueItem) -> some View {
    let parentDisplay = SpaceLensFormatting.compactParentDisplay(
      path: item.parentPath ?? URL(fileURLWithPath: item.path).deletingLastPathComponent().path
    )
    let verdict = aiCoordinator?.verdict(
      for: SpaceLensAIReviewSupport.queueItemID(for: item),
      in: .spaceLens,
      scopeKey: SpaceLensAIReviewSupport.queueScopeKey
    )
    let isWarning = verdict.map { SpaceLensAIReviewSupport.isWarningVerdict($0.verdict) } ?? false
    return VStack(alignment: .leading, spacing: 5) {
      HStack(spacing: 6) {
        Image(systemName: item.kind.systemImage)
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(isWarning ? Theme.dangerCoral : Theme.accentBlue)
        TruncatedTooltipText(
          item.name,
          font: .system(size: 12, weight: .semibold),
          color: Theme.ink
        )
        Spacer(minLength: 4)
        Text(SpaceLensFormatting.formatBytes(item.sizeBytes))
          .font(.system(size: 11, weight: .semibold).monospacedDigit())
          .foregroundStyle(Theme.dangerCoral)
          .lineLimit(1)
          .fixedSize()
      }

      if let verdict {
        SpaceLensAIVerdictBadge(
          verdict: verdict,
          compact: true,
          isRefreshing: aiCoordinator?.isReviewing(
            domain: .spaceLens,
            scopeKey: SpaceLensAIReviewSupport.queueScopeKey
          ) ?? false,
          onRefresh: aiCoordinator.map { coordinator in
            {
              hasTriggeredQueueReview = true
              SpaceLensAIReviewSupport.triggerReview(
                coordinator: coordinator,
                configActions: aiConfigActions,
                items: [SpaceLensAIReviewSupport.makeQueueItemInput(item)],
                contextHint: "Pre-trash safety check for single queued Space Lens item",
                scopeKey: SpaceLensAIReviewSupport.queueScopeKey
              )
            }
          }
        )
      }

      HStack(spacing: 4) {
        TruncatedTooltipText(
          parentDisplay,
          font: .system(size: 10.5),
          color: Theme.detail,
          truncationMode: .middle
        )
        Spacer(minLength: 4)
        MacIconButton(
          L10n.tr("spaceLens.action.quickLook"),
          symbol: "eye",
          style: .quiet
        ) {
          store.previewInQuickLook(path: item.path)
        }
        MacIconButton(
          L10n.tr("spaceLens.action.revealFinder"),
          symbol: "folder",
          style: .quiet
        ) {
          store.revealInFinder(path: item.path)
        }
        MacIconButton(
          L10n.tr("spaceLens.action.removeFromQueue"),
          symbol: "xmark",
          style: .quiet
        ) {
          store.removeFromQueue(path: item.path)
        }
        .disabled(store.isMovingToTrash)
      }
    }
    .padding(.horizontal, 9)
    .padding(.vertical, 7)
    .background(
      Theme.soft.opacity(0.85), in: RoundedRectangle(cornerRadius: 10, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 10, style: .continuous)
        .strokeBorder(
          isWarning ? Theme.dangerCoral.opacity(0.65) : Theme.edge,
          lineWidth: isWarning ? 1.0 : 0.6
        )
    }
  }

  private var footerControls: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text(L10n.tr("spaceLens.queue.totalLabel"))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.detail)
        Spacer()
        Text(SpaceLensFormatting.formatBytes(store.queuedTotalBytes))
          .font(.system(size: 14, weight: .bold).monospacedDigit())
          .foregroundStyle(store.cleanQueue.isEmpty ? Theme.detail : Theme.ink)
          .lineLimit(1)
      }

      if let aiCoordinator, !store.cleanQueue.isEmpty {
        let isReviewingQueue = aiCoordinator.isReviewing(
          domain: .spaceLens,
          scopeKey: SpaceLensAIReviewSupport.queueScopeKey
        )
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewQueue"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: hasTriggeredQueueReview && isReviewingQueue,
          isCompact: true,
          isDisabled: store.isMovingToTrash || isReviewingQueue
        ) {
          hasTriggeredQueueReview = true
          triggerQueueReview(coordinator: aiCoordinator)
        }
        .frame(maxWidth: .infinity)
      }

      Button {
        store.requestTrashConfirmation()
      } label: {
        HStack(spacing: 6) {
          if store.isMovingToTrash {
            ProgressView()
              .controlSize(.small)
          } else {
            Image(systemName: "trash.fill")
              .font(.system(size: 12, weight: .semibold))
          }
          Text(L10n.tr("spaceLens.action.moveToTrash"))
            .font(.system(size: 12.5, weight: .semibold))
            .lineLimit(1)
        }
        .foregroundStyle(Color.white)
        .frame(maxWidth: .infinity)
        .frame(height: 32)
        .background(
          store.cleanQueue.isEmpty
            ? Theme.detail.opacity(0.35)
            : Theme.destructiveButton,
          in: Capsule()
        )
      }
      .buttonStyle(.plain)
      .disabled(store.cleanQueue.isEmpty || store.isMovingToTrash)
    }
  }

  /// 在待清理队列顶部展示 AI 批量复核摘要与高风险保留条目提醒横幅。
  @ViewBuilder
  private func queueAISection(coordinator: AIReviewCoordinator) -> some View {
    let queueIDs = store.cleanQueue.map(SpaceLensAIReviewSupport.queueItemID(for:))
    let warningCount = SpaceLensAIReviewSupport.queueWarningCount(
      for: store.cleanQueue,
      coordinator: coordinator,
      scopeKey: SpaceLensAIReviewSupport.queueScopeKey
    )
    SpaceLensAIBatchBanner(
      coordinator: coordinator,
      configActions: aiConfigActions,
      itemIDs: queueIDs,
      scopeKey: SpaceLensAIReviewSupport.queueScopeKey,
      hasTriggeredReview: hasTriggeredQueueReview,
      onClear: { hasTriggeredQueueReview = false }
    )
    if warningCount > 0 {
      HStack(alignment: .top, spacing: 6) {
        Image(systemName: "exclamationmark.triangle.fill")
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.dangerCoral)
        Text(L10n.tr("ai.w2c.notice.queueWarning", Int64(warningCount)))
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(Theme.dangerCoral)
          .fixedSize(horizontal: false, vertical: true)
      }
      .padding(8)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(
        Theme.dangerCoral.opacity(0.11),
        in: RoundedRectangle(cornerRadius: 9, style: .continuous)
      )
    }
  }

  /// 对待清理清单中全部待移入废纸篓项目发起批量纯元数据 AI 复核。
  private func triggerQueueReview(coordinator: AIReviewCoordinator) {
    let inputs = store.cleanQueue
      .prefix(SpaceLensAIReviewSupport.maxBatchItems)
      .map(SpaceLensAIReviewSupport.makeQueueItemInput(_:))
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint: "Pre-trash sanity check on Space Lens clean queue: warn on Keep or Suspicious",
      scopeKey: SpaceLensAIReviewSupport.queueScopeKey
    )
  }
}
