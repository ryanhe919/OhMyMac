// 渲染云盘文件明细列表，展示真实探测状态徽章、防回拉快速预览与单项驱逐/删除入口。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示按本地物理占用排序的云盘文件清单，支持勾选、防回拉 Quick Look、访达定位与分离动作。
struct CloudFileListView: View {
  let items: [CloudStorageItem]
  let selectedIDs: Set<String>
  let focusedID: String?
  let safetyChecksByPath: [String: CloudEvictionSafetyCheck]
  let isLocked: Bool
  let onToggleSelect: (CloudStorageItem) -> Void
  let onQuickLook: (CloudStorageItem) -> Void
  let onReveal: (CloudStorageItem) -> Void
  let onEvictSingle: (CloudStorageItem) -> Void
  let onDeleteSingle: (CloudStorageItem) -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    MacGroup(cornerRadius: 16, horizontalPadding: 14) {
      ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
        if index > 0 {
          MacRule()
        }
        itemRow(item)
      }
    }
  }

  /// 渲染单条云盘文件行，清晰区分本地物理块、零本地占位态与真实上传安全状态。
  private func itemRow(_ item: CloudStorageItem) -> some View {
    let isSelected = selectedIDs.contains(item.id)
    let isFocused = focusedID == item.id
    let safetyCheck = safetyChecksByPath[item.path]
    let iconTint = item.isDataless ? Theme.detail : item.provider.cloudThemeTint

    return HStack(spacing: 11) {
      Button {
        onToggleSelect(item)
      } label: {
        Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
          .font(.system(size: 16, weight: .medium))
          .foregroundStyle(isSelected ? Theme.accentBlue : Theme.detail.opacity(0.65))
          .frame(width: 20, height: 20)
      }
      .buttonStyle(.plain)
      .disabled(isLocked)
      .accessibilityLabel(item.displayName)

      Image(systemName: item.provider.systemImage)
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(iconTint)
        .frame(width: 28, height: 28)
        .background(
          iconTint.opacity(0.13),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            item.displayName,
            font: .system(size: 13, weight: .semibold),
            color: Theme.ink
          )
          statusBadge(for: item, check: safetyCheck)
          if let aiCoordinator,
            let verdict = aiCoordinator.verdict(
              for: CloudEmailAIReviewSupport.localCloudItemID(for: item),
              in: .cloudAndEmail
            )
          {
            CloudEmailAIVerdictBadge(
              verdict: verdict,
              compact: true,
              isRefreshing: aiCoordinator.isReviewing(domain: .cloudAndEmail)
            ) {
              CloudEmailAIReviewSupport.triggerReview(
                coordinator: aiCoordinator,
                configActions: aiConfigActions,
                items: [
                  CloudEmailAIReviewSupport.makeLocalCloudItemInput(
                    item,
                    safetyCheck: safetyCheck
                  )
                ],
                contextHint: "Single local cloud file Evict vs Delete review"
              )
            }
          }
        }

        HStack(spacing: 6) {
          TruncatedTooltipText(
            "\(item.provider.displayName) · \(item.relativePath)",
            font: .system(size: 11.5),
            color: Theme.detail,
            truncationMode: .middle
          )
          Text("· \(CloudFormatting.formatAgeDays(item.ageDays))")
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail.opacity(0.85))
            .fixedSize()
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      sizeColumn(for: item)
      rowActionButtons(for: item)
    }
    .padding(.vertical, 9)
    .padding(.horizontal, 4)
    .background(
      isFocused ? Theme.selection.opacity(0.35) : Color.clear,
      in: RoundedRectangle(cornerRadius: 10, style: .continuous)
    )
    .contentShape(Rectangle())
    .onTapGesture {
      onToggleSelect(item)
    }
  }

  /// 渲染单行右侧的驱逐、防回拉快速预览、访达定位与废纸篓图标按钮组。
  private func rowActionButtons(for item: CloudStorageItem) -> some View {
    HStack(spacing: 4) {
      if item.supportsSafeEviction && !item.isDataless {
        MacIconButton(
          L10n.tr("cloud.action.evictSingleTooltip"),
          symbol: "icloud.and.arrow.up",
          style: .quiet
        ) {
          onEvictSingle(item)
        }
        .disabled(isLocked)
      }

      MacIconButton(
        item.isDataless
          ? L10n.tr("cloud.action.quickLookDisabledDataless")
          : L10n.tr("cloud.action.quickLook"),
        symbol: item.isDataless ? "eye.slash" : "eye",
        style: .quiet
      ) {
        onQuickLook(item)
      }
      .disabled(item.isDataless)

      MacIconButton(
        L10n.tr("cloud.action.revealInFinder"),
        symbol: "folder",
        style: .quiet
      ) {
        onReveal(item)
      }

      MacIconButton(
        L10n.tr("cloud.action.deleteSingleTooltip"),
        symbol: "trash",
        style: .quiet
      ) {
        onDeleteSingle(item)
      }
      .disabled(isLocked)
    }
  }

  /// 按真实探测状态生成徽章：未经实时核验的 iCloud 文件仅标注本地态，不提前宣称可安全驱逐。
  @ViewBuilder
  private func statusBadge(
    for item: CloudStorageItem,
    check: CloudEvictionSafetyCheck?
  ) -> some View {
    if item.isDataless {
      StatusBadge(
        L10n.tr("cloud.badge.cloudOnlyZeroLocal"),
        systemImage: "icloud",
        tint: Theme.detail,
        maxWidth: 160
      )
    } else if let check, !check.canEvict {
      StatusBadge(
        blockedBadgeLabel(for: check.blockReason),
        systemImage: "exclamationmark.shield.fill",
        tint: Theme.brewAmber,
        maxWidth: 175
      )
    } else if let check, check.canEvict, item.supportsSafeEviction {
      StatusBadge(
        L10n.tr("cloud.badge.safeToEvict"),
        systemImage: "icloud.and.arrow.up",
        tint: Theme.safeEmerald,
        maxWidth: 150
      )
    } else if item.supportsSafeEviction {
      StatusBadge(
        L10n.tr("cloud.badge.iCloudLocal"),
        systemImage: "icloud.fill",
        tint: Theme.accentBlue,
        maxWidth: 150
      )
    } else {
      StatusBadge(
        L10n.tr("cloud.badge.localFileProvider"),
        systemImage: "internaldrive",
        tint: Theme.accentBlue,
        maxWidth: 150
      )
    }
  }

  /// 将具体安全驱逐阻断原因映射为简洁的保护状态徽章文案。
  private func blockedBadgeLabel(for reason: CloudEvictBlockReason?) -> String {
    switch reason {
    case .notUploaded: L10n.tr("cloud.badge.pendingUploadProtected")
    case .currentlyUploading: L10n.tr("cloud.badge.uploadingProtected")
    case .unresolvedConflicts: L10n.tr("cloud.badge.conflictProtected")
    default: L10n.tr("cloud.badge.protected")
    }
  }

  /// 渲染右侧容量信息列，清晰标注本地物理块体积或零本地占用的云端逻辑体积。
  private func sizeColumn(for item: CloudStorageItem) -> some View {
    VStack(alignment: .trailing, spacing: 2) {
      if item.isDataless {
        Text("0 B")
          .font(.system(size: 13, weight: .semibold).monospacedDigit())
          .foregroundStyle(Theme.detail)
        Text(L10n.tr("cloud.row.logicalSize", CloudFormatting.formatBytes(item.logicalBytes)))
          .font(.system(size: 10.5).monospacedDigit())
          .foregroundStyle(Theme.detail.opacity(0.85))
      } else {
        Text(CloudFormatting.formatBytes(item.physicalBytes))
          .font(.system(size: 13, weight: .semibold).monospacedDigit())
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("cloud.row.localDisk"))
          .font(.system(size: 10.5))
          .foregroundStyle(Theme.safeEmerald)
      }
    }
    .frame(minWidth: 88, alignment: .trailing)
  }
}
