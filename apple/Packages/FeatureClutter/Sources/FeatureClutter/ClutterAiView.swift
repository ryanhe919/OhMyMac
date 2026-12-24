// 展示本地 AI 模型权重与 AI 编程工具严格可重建缓存及硬隔离护栏说明的子视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现 LM Studio、MLX、ComfyUI 与 AI 编程工具可重建缓存的杂乱整理子视图。
struct ClutterAiView: View {
  @Bindable var store: ClutterStore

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
        ClutterSelectionBar(
          countText: L10n.tr("clutter.metric.itemsUnit", items.count),
          onSelectSafe: { store.selectSafeInCurrentTab() },
          onClearSelection: { store.clearSelection() }
        )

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

  /// 渲染单条 AI 模型或可重建缓存列表行。
  private func aiRow(_ item: CleanupItem) -> some View {
    let selected = store.selectedIDs.contains(item.id)
    let isSafe = item.risk == .safe
    return HStack(spacing: 11) {
      ClutterSelectionCheckbox(
        isSelected: selected,
        isEnabled: store.canSelectCleanupItem(item),
        lockedTooltip: L10n.tr("clutter.guard.primaryBlocked")
      ) {
        store.toggleCleanupItemSelection(item)
      }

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
          StatusBadge(
            isSafe ? L10n.tr("clutter.ai.safeBadge") : L10n.tr("clutter.ai.reviewBadge"),
            tint: isSafe ? Theme.safeEmerald : Theme.brewAmber
          )
        }
        TruncatedTooltipText(
          item.rebuildHint ?? ClutterFormatting.compactPath(item.targetPath),
          font: .system(size: 11.5),
          color: Theme.detail
        )
      }

      Spacer(minLength: 8)

      ClutterRowTrailingControls(
        path: item.targetPath,
        sizeBytes: item.sizeBytes,
        showQuickLook: false,
        onQuickLook: {},
        onRevealFinder: { store.revealInFinder(path: item.targetPath) }
      )
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 10)
    .background(selected ? Theme.selection.opacity(0.35) : Color.clear)
  }
}
