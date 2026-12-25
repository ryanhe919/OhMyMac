// 渲染第三方云盘大文件、陈旧文件、保留最新重复分组与只读云端回收站列表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 根据当前发现标签页渲染扁平云端文件清单、重复文件分组卡片或回收站只读明细。
struct RemoteCloudFindingsListView: View {
  let tab: RemoteCloudFindingsTab
  let largeFiles: [RemoteCloudFile]
  let staleFiles: [RemoteCloudFile]
  let duplicateGroups: [RemoteCloudDuplicateGroup]
  let trashedFiles: [RemoteCloudFile]
  let selectedIDs: Set<String>
  let isLocked: Bool
  let onToggleSelect: (RemoteCloudFile) -> Void
  let onTrashSingle: (RemoteCloudFile) -> Void

  var body: some View {
    switch tab {
    case .largeFiles:
      flatFileList(largeFiles, isTrashTab: false)
    case .staleFiles:
      flatFileList(staleFiles, isTrashTab: false)
    case .duplicates:
      duplicateGroupsList
    case .cloudTrash:
      VStack(alignment: .leading, spacing: 10) {
        trashInfoBanner
        flatFileList(trashedFiles, isTrashTab: true)
      }
    }
  }

  private var trashInfoBanner: some View {
    GlassSurfaceCard(padding: 11, cornerRadius: 13, tint: Theme.accentBlue) {
      HStack(spacing: 9) {
        Image(systemName: "info.circle.fill")
          .foregroundStyle(Theme.accentBlue)
        Text(L10n.tr("cloud.direct.trash.infoNote"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var duplicateGroupsList: some View {
    VStack(alignment: .leading, spacing: 10) {
      ForEach(duplicateGroups) { group in
        duplicateGroupCard(group)
      }
    }
  }

  /// 渲染单组云端重复文件卡片，首位锁定标注“保留最新”，其余副本支持勾选移入回收站。
  private func duplicateGroupCard(_ group: RemoteCloudDuplicateGroup) -> some View {
    let tint = group.provider.remoteThemeTint
    return MacGroup(cornerRadius: 15, horizontalPadding: 14) {
      HStack(spacing: 8) {
        Image(systemName: group.provider.systemImage)
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(tint)

        TruncatedTooltipText(
          L10n.tr(
            "cloud.direct.dup.groupHeader",
            group.provider.displayName,
            Int64(group.files.count),
            CloudFormatting.formatBytes(group.reclaimableBytes)
          ),
          font: .system(size: 12.5, weight: .semibold),
          color: Theme.ink
        )
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

        StatusBadge(
          group.matchKind.badgeTitle,
          systemImage: group.matchKind == .contentHash ? "number.circle.fill" : "doc.on.doc",
          tint: group.matchKind == .contentHash ? Theme.safeEmerald : Theme.brewAmber,
          maxWidth: 140
        )
      }
      .padding(.vertical, 9)

      ForEach(Array(group.files.enumerated()), id: \.element.id) { index, file in
        MacRule()
        duplicateMemberRow(file, isPrimaryNewest: index == 0)
      }
    }
  }

  /// 渲染重复分组内的单条成员文件行并清晰区分“保留最新”与可移入回收站的“冗余副本”。
  private func duplicateMemberRow(
    _ file: RemoteCloudFile,
    isPrimaryNewest: Bool
  ) -> some View {
    let isSelected = selectedIDs.contains(file.id)
    return HStack(spacing: 10) {
      Button {
        onToggleSelect(file)
      } label: {
        Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
          .font(.system(size: 15.5, weight: .medium))
          .foregroundStyle(isSelected ? Theme.accentBlue : Theme.detail.opacity(0.6))
          .frame(width: 20, height: 20)
      }
      .buttonStyle(.plain)
      .disabled(isLocked || (isPrimaryNewest && !isSelected))
      .opacity(isPrimaryNewest && !isSelected ? 0.35 : 1)
      .accessibilityLabel(file.name)

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            file.name,
            font: .system(size: 12.5, weight: .semibold),
            color: Theme.ink
          )
          StatusBadge(
            isPrimaryNewest
              ? L10n.tr("cloud.direct.dup.keepNewest")
              : L10n.tr("cloud.direct.dup.redundantCopy"),
            systemImage: isPrimaryNewest ? "checkmark.shield.fill" : "doc.on.doc.fill",
            tint: isPrimaryNewest ? Theme.safeEmerald : Theme.brewAmber,
            maxWidth: 120
          )
        }
        HStack(spacing: 6) {
          TruncatedTooltipText(
            file.pathDisplay,
            font: .system(size: 11),
            color: Theme.detail,
            truncationMode: .middle
          )
          Text("· \(CloudFormatting.formatAgeDays(file.ageDays))")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.detail.opacity(0.85))
            .fixedSize()
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(CloudFormatting.formatBytes(file.sizeBytes))
        .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
        .foregroundStyle(Theme.ink)
        .frame(minWidth: 74, alignment: .trailing)

      if !isPrimaryNewest {
        MacIconButton(
          L10n.tr("cloud.direct.action.moveSingleToTrash"),
          symbol: "trash",
          style: .quiet
        ) {
          onTrashSingle(file)
        }
        .disabled(isLocked)
      }
    }
    .padding(.vertical, 8)
    .contentShape(Rectangle())
    .onTapGesture {
      if !isPrimaryNewest || isSelected {
        onToggleSelect(file)
      }
    }
  }

  /// 渲染扁平排列的大文件、陈旧文件或云端回收站文件清单。
  private func flatFileList(_ files: [RemoteCloudFile], isTrashTab: Bool) -> some View {
    MacGroup(cornerRadius: 16, horizontalPadding: 14) {
      ForEach(Array(files.enumerated()), id: \.element.id) { index, file in
        if index > 0 {
          MacRule()
        }
        flatFileRow(file, isTrashTab: isTrashTab)
      }
    }
  }

  /// 渲染单条云端文件明细行，含提供方色标、逻辑路径、闲置时长、体积与可逆回收站入口。
  private func flatFileRow(_ file: RemoteCloudFile, isTrashTab: Bool) -> some View {
    let isSelected = selectedIDs.contains(file.id)
    let tint = file.provider.remoteThemeTint

    return HStack(spacing: 11) {
      if !isTrashTab {
        Button {
          onToggleSelect(file)
        } label: {
          Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
            .font(.system(size: 16, weight: .medium))
            .foregroundStyle(isSelected ? Theme.accentBlue : Theme.detail.opacity(0.65))
            .frame(width: 20, height: 20)
        }
        .buttonStyle(.plain)
        .disabled(isLocked)
        .accessibilityLabel(file.name)
      }

      Image(systemName: file.provider.systemImage)
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(isTrashTab ? Theme.detail : tint)
        .frame(width: 28, height: 28)
        .background(
          (isTrashTab ? Theme.detail : tint).opacity(0.13),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            file.name,
            font: .system(size: 13, weight: .semibold),
            color: Theme.ink
          )
          if isTrashTab {
            StatusBadge(
              L10n.tr("cloud.direct.trash.badgeInTrash"),
              systemImage: "trash",
              tint: Theme.detail,
              maxWidth: 130
            )
          }
        }
        HStack(spacing: 6) {
          TruncatedTooltipText(
            "\(file.provider.displayName) · \(file.pathDisplay)",
            font: .system(size: 11.5),
            color: Theme.detail,
            truncationMode: .middle
          )
          Text("· \(CloudFormatting.formatAgeDays(file.ageDays))")
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail.opacity(0.85))
            .fixedSize()
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      Text(CloudFormatting.formatBytes(file.sizeBytes))
        .font(.system(size: 13, weight: .semibold).monospacedDigit())
        .foregroundStyle(isTrashTab ? Theme.detail : Theme.ink)
        .frame(minWidth: 78, alignment: .trailing)

      if !isTrashTab {
        MacIconButton(
          L10n.tr("cloud.direct.action.moveSingleToTrash"),
          symbol: "trash",
          style: .quiet
        ) {
          onTrashSingle(file)
        }
        .disabled(isLocked)
      }
    }
    .padding(.vertical, 9)
    .contentShape(Rectangle())
    .onTapGesture {
      if !isTrashTab {
        onToggleSelect(file)
      }
    }
  }
}
