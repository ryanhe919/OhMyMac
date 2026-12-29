// 渲染空间透镜结构化列表视图，提供占比条、类型状态徽章与一键入队/预览/定位操作。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 以紧凑结构化列表展示当前目录 Top-N 子项并支持下钻、Quick Look 与待清理勾选。
struct SpaceLensListView: View {
  @Bindable var store: SpaceLensStore
  let nodes: [SpaceLensNode]
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    GlassSurfaceCard(padding: 0, cornerRadius: 16) {
      VStack(spacing: 0) {
        tableHeader
        MacRule()
        ScrollView {
          LazyVStack(spacing: 0) {
            ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
              nodeRow(node: node, rank: index)
              if index + 1 < nodes.count {
                MacRule().padding(.leading, 44)
              }
            }
          }
          .padding(.vertical, 4)
        }
        .ohMyMacSoftScrollEdge()
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  private var tableHeader: some View {
    HStack(spacing: 10) {
      HStack(spacing: 8) {
        Text(L10n.tr("spaceLens.list.colName"))
        if let aiCoordinator, nodes.contains(where: { $0.kind != .otherAggregated }) {
          AIReviewActionButton(
            L10n.tr("ai.w2c.action.reviewShort"),
            loadingTitle: AIReviewLabels.reviewingButton,
            tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
            isLoading: aiCoordinator.isReviewing(
              domain: .spaceLens,
              scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
            ),
            isCompact: true
          ) {
            triggerLevelReview(coordinator: aiCoordinator)
          }
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      Text(L10n.tr("spaceLens.list.colKind"))
        .frame(width: 78, alignment: .leading)
      Text(L10n.tr("spaceLens.list.colSize"))
        .frame(width: 78, alignment: .trailing)
      Text(L10n.tr("spaceLens.list.colShare"))
        .frame(width: 56, alignment: .trailing)
      Text(L10n.tr("spaceLens.list.colActions"))
        .frame(width: 96, alignment: .trailing)
    }
    .font(.system(size: 11, weight: .semibold))
    .foregroundStyle(Theme.detail)
    .padding(.horizontal, 14)
    .frame(height: 32)
  }

  /// 渲染单条目录或文件节点行及其相对占用条、状态标记与图标操作组。
  private func nodeRow(node: SpaceLensNode, rank: Int) -> some View {
    let isSelected = store.selectedNodeID == node.id
    let isQueued = node.canQueueForTrash && store.isPathQueued(node.path)
    let tint = SpaceLensFormatting.nodeTint(for: node, rank: rank, colorScheme: colorScheme)

    return HStack(spacing: 10) {
      Image(systemName: node.isProtected ? "lock.shield.fill" : node.kind.systemImage)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 24)

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            node.displayTitle,
            font: .system(size: 12.5, weight: .medium),
            color: node.isProtected ? Theme.detail : Theme.ink
          )
          if node.isProtected {
            StatusBadge(L10n.tr("spaceLens.badge.protected"), tint: Theme.detail, maxWidth: 92)
          } else if node.isRestricted {
            StatusBadge(L10n.tr("spaceLens.badge.restricted"), tint: Theme.brewAmber, maxWidth: 84)
          }
          if let aiCoordinator,
            node.kind != .otherAggregated,
            let verdict = aiCoordinator.verdict(
              for: SpaceLensAIReviewSupport.nodeItemID(for: node),
              in: .spaceLens,
              scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
            )
          {
            SpaceLensAIVerdictBadge(
              verdict: verdict,
              compact: true,
              isRefreshing: aiCoordinator.isReviewing(
                domain: .spaceLens,
                scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
              )
            ) {
              SpaceLensAIReviewSupport.triggerReview(
                coordinator: aiCoordinator,
                configActions: aiConfigActions,
                items: [SpaceLensAIReviewSupport.makeNodeInput(node)],
                contextHint: "Identify macOS folder/file in Space Lens list view",
                scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
              )
            }
          }
        }
        shareMiniBar(share: node.shareOfParent, tint: tint)
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      Text(node.kind.displayName)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
        .frame(width: 78, alignment: .leading)

      Text(SpaceLensFormatting.formatBytes(node.sizeBytes))
        .font(.system(size: 12, weight: .semibold).monospacedDigit())
        .foregroundStyle(node.isProtected ? Theme.detail : Theme.ink)
        .lineLimit(1)
        .frame(width: 78, alignment: .trailing)

      Text(SpaceLensFormatting.formatShare(node.shareOfParent))
        .font(.system(size: 11.5).monospacedDigit())
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
        .frame(width: 56, alignment: .trailing)

      rowActions(node: node, isQueued: isQueued)
        .frame(width: 96, alignment: .trailing)
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 8)
    .background(isSelected ? Theme.selection.opacity(0.45) : Color.clear)
    .contentShape(Rectangle())
    .onHover { hovering in
      if hovering {
        store.hoveredNodeID = node.id
      } else if store.hoveredNodeID == node.id {
        store.hoveredNodeID = nil
      }
    }
    .onTapGesture {
      store.handlePrimaryNodeActivation(node)
    }
    .contextMenu {
      SpaceLensNodeContextMenuItems(store: store, node: node)
    }
  }

  /// 渲染单行名称下方的细占比进度指示条。
  private func shareMiniBar(share: Double, tint: Color) -> some View {
    GeometryReader { proxy in
      let ratio = CGFloat(min(max(share, 0), 1))
      ZStack(alignment: .leading) {
        Capsule().fill(Theme.field)
        Capsule()
          .fill(tint.opacity(0.75))
          .frame(width: max(proxy.size.width * ratio, ratio > 0 ? 4 : 0))
      }
    }
    .frame(height: 4)
    .frame(maxWidth: 180)
  }

  /// 渲染单行右侧的 Quick Look、定位与待清理清单操作图标按钮。
  private func rowActions(node: SpaceLensNode, isQueued: Bool) -> some View {
    HStack(spacing: 4) {
      if node.kind != .otherAggregated {
        MacIconButton(
          L10n.tr("spaceLens.action.quickLook"),
          symbol: "eye",
          style: .quiet
        ) {
          store.previewInQuickLook(path: node.path)
        }
        MacIconButton(
          L10n.tr("spaceLens.action.revealFinder"),
          symbol: "folder",
          style: .quiet
        ) {
          store.revealInFinder(path: node.path)
        }
      }
      if node.canQueueForTrash {
        let directlyQueued = store.isDirectlyQueued(node.path)
        let coveredAncestor = store.coveringQueuedAncestor(of: node.path)
        let tooltip =
          directlyQueued
          ? L10n.tr("spaceLens.action.removeFromQueue")
          : (coveredAncestor.map { L10n.tr("spaceLens.queue.coveredByAncestor", $0.name) }
            ?? L10n.tr("spaceLens.action.addToQueue"))
        Button {
          store.toggleQueueItem(for: node)
        } label: {
          Image(systemName: isQueued ? "checkmark.circle.fill" : "plus.circle")
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundStyle(isQueued ? Theme.dangerCoral : Theme.detail)
            .frame(width: 24, height: 24)
            .background(
              isQueued ? Theme.dangerCoral.opacity(0.14) : Color.clear,
              in: Circle()
            )
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(store.isMovingToTrash)
        .help(tooltip)
      } else {
        Image(systemName: "lock.fill")
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail.opacity(0.65))
          .frame(width: 24, height: 24)
          .help(node.protectionReason ?? L10n.tr("spaceLens.badge.protected"))
      }
    }
  }

  /// 对当前目录层级的非聚合真实节点批量发起纯元数据 AI 识别分析。
  private func triggerLevelReview(coordinator: AIReviewCoordinator) {
    let inputs =
      nodes
      .filter { $0.kind != .otherAggregated }
      .prefix(SpaceLensAIReviewSupport.maxBatchItems)
      .map(SpaceLensAIReviewSupport.makeNodeInput(_:))
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      items: inputs,
      contextHint: "Explain large macOS folders/files at current Space Lens level and trash safety",
      scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    )
  }
}
