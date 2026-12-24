// 展示大旧文件按体积分档、未活跃时长分档与文件类型三维筛选及 Quick Look 预览的子视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现支持体积、未活跃时间与文件类型多维筛选及快速预览的大旧文件视图。
struct ClutterLargeOldView: View {
  @Bindable var store: ClutterStore

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      filterCard

      let items = store.filteredLargeOldFiles
      if items.isEmpty {
        GlassEmptyStateCard(
          title: L10n.tr("clutter.large.empty.title"),
          subtitle: L10n.tr("clutter.large.empty.subtitle"),
          systemImage: "externaldrive.badge.timemachine",
          tint: Theme.brewAmber
        )
      } else {
        ClutterSelectionBar(
          countText: L10n.tr("clutter.metric.itemsUnit", items.count),
          isDisabled: store.isTrashing,
          onSelectSafe: { store.selectSafeInCurrentTab() },
          onClearSelection: { store.clearSelectionInCurrentTab() }
        )

        GlassSurfaceCard(padding: 0, cornerRadius: 16) {
          LazyVStack(spacing: 0) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
              largeOldRow(item)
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
        sizeFilterRow
        ageFilterRow
        kindFilterRow
      }
    }
  }

  private var sizeFilterRow: some View {
    ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 6) {
        Text(L10n.tr("clutter.large.sizeFilter"))
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.detail)
          .frame(width: 36, alignment: .leading)

        ClutterFilterChip(
          L10n.tr("clutter.filter.all"),
          isSelected: store.largeSizeFilter == nil,
          tint: Theme.accentBlue
        ) {
          store.largeSizeFilter = nil
        }

        ForEach(ClutterSizeBucket.allCases) { bucket in
          ClutterFilterChip(
            bucket.displayName,
            isSelected: store.largeSizeFilter == bucket,
            tint: Theme.accentBlue
          ) {
            store.largeSizeFilter = store.largeSizeFilter == bucket ? nil : bucket
          }
        }
      }
    }
  }

  private var ageFilterRow: some View {
    ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 6) {
        Text(L10n.tr("clutter.large.ageFilter"))
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.detail)
          .frame(width: 36, alignment: .leading)

        ClutterFilterChip(
          L10n.tr("clutter.filter.all"),
          isSelected: store.largeAgeFilter == nil,
          tint: Theme.brewAmber
        ) {
          store.largeAgeFilter = nil
        }

        ForEach(ClutterAgeBucket.allCases) { bucket in
          ClutterFilterChip(
            bucket.displayName,
            isSelected: store.largeAgeFilter == bucket,
            tint: Theme.brewAmber
          ) {
            store.largeAgeFilter = store.largeAgeFilter == bucket ? nil : bucket
          }
        }
      }
    }
  }

  private var kindFilterRow: some View {
    ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 6) {
        Text(L10n.tr("clutter.large.kindFilter"))
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.detail)
          .frame(width: 36, alignment: .leading)

        ClutterFilterChip(
          L10n.tr("clutter.filter.all"),
          isSelected: store.largeKindFilter == nil,
          tint: Theme.storeIndigo
        ) {
          store.largeKindFilter = nil
        }

        ForEach(ClutterFileKind.allCases) { kind in
          ClutterFilterChip(
            kind.displayName,
            systemImage: kind.systemImage,
            isSelected: store.largeKindFilter == kind,
            tint: Theme.storeIndigo
          ) {
            store.largeKindFilter = store.largeKindFilter == kind ? nil : kind
          }
        }
      }
    }
  }

  /// 渲染单条大旧文件列表行并集成 Quick Look 预览、访达定位与跨标签主副本锁徽章。
  private func largeOldRow(_ item: CleanupItem) -> some View {
    let selected = store.selectedIDs.contains(item.id)
    let fileKind = ClutterFileKind.classify(item: item)
    let lockedPrimary = store.isLockedByDuplicatePrimary(path: item.targetPath)
    return HStack(spacing: 11) {
      ClutterSelectionCheckbox(
        isSelected: selected,
        isEnabled: store.canSelectCleanupItem(item),
        lockedTooltip: L10n.tr("clutter.guard.primaryBlocked")
      ) {
        store.toggleCleanupItemSelection(item)
      }
      .disabled(store.isTrashing)

      Image(nsImage: AppIconCache.shared.icon(forPath: item.targetPath))
        .resizable()
        .frame(width: 28, height: 28)

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(item.title, font: .system(size: 13, weight: .semibold))
          StatusBadge(
            fileKind.displayName,
            systemImage: fileKind.systemImage,
            tint: Theme.storeIndigo
          )
          if lockedPrimary || item.risk == .protected {
            StatusBadge(
              L10n.tr("clutter.dup.primaryBadge"),
              systemImage: "lock.fill",
              tint: Theme.safeEmerald
            )
          }
          if let days = item.inactiveDays, days > 0 {
            StatusBadge(
              L10n.tr("clutter.large.idleDays", Int(days)),
              systemImage: "clock",
              tint: Theme.brewAmber
            )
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
    .padding(.vertical, 10)
    .background(selected ? Theme.selection.opacity(0.35) : Color.clear)
  }
}
