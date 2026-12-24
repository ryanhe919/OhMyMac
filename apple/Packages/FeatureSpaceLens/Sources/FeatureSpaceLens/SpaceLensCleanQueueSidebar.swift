// 渲染空间透镜右侧跨层级待清理清单抽屉，支持预览、定位、移出与可逆废纸篓批量执行。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示跨目录层级暂存的待清理项目清单、累计可释放空间与废纸篓确认按钮。
struct SpaceLensCleanQueueSidebar: View {
  @Bindable var store: SpaceLensStore

  var body: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 10) {
        headerBar
        MacRule()
        if store.cleanQueue.isEmpty {
          emptyQueueView
        } else {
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

  /// 渲染单条待清理队列卡片，展示名称、父级位置、占用大小及预览/定位/移除按钮。
  private func queueItemRow(_ item: SpaceLensQueueItem) -> some View {
    let parentDisplay = SpaceLensFormatting.compactParentDisplay(
      path: item.parentPath ?? URL(fileURLWithPath: item.path).deletingLastPathComponent().path
    )
    return VStack(alignment: .leading, spacing: 5) {
      HStack(spacing: 6) {
        Image(systemName: item.kind.systemImage)
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.accentBlue)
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
        .strokeBorder(Theme.edge, lineWidth: 0.6)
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
}
