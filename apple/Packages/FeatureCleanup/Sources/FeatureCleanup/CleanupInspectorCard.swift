// 提供深度清理条目的右侧详情检查器卡片视图。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示单个清理条目的元信息、保护原因、重建提示、同组条目及快捷操作。
struct CleanupInspectorCard: View {
  let item: CleanupItem
  let siblings: [CleanupItem]
  let selectedIDs: Set<String>
  let isFloatingOverlay: Bool
  let onSelectSibling: (String) -> Void
  let onToggleCheck: () -> Void
  let onIgnore: () -> Void
  let onClose: () -> Void

  @Environment(\.fullDiskAccessActions) private var fdaActions
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    GlassSurfaceCard(padding: 16, cornerRadius: 18, elevatedBackdrop: isFloatingOverlay) {
      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 13) {
          headerSection
          if let protection = item.protectionReason {
            protectionSection(protection)
          }
          if let aiCoordinator {
            CleanupInspectorAIReviewSection(
              item: item,
              coordinator: aiCoordinator,
              configActions: aiConfigActions
            )
          }
          metadataSection
          reasonSection
          if let hint = item.rebuildHint {
            rebuildHintSection(hint)
          }
          targetPathSection
          if !item.metadataNotes.isEmpty {
            notesSection
          }
          if siblings.count > 1 {
            siblingsSection
          }
          actionButtonsSection
        }
      }
    }
  }

  private var headerSection: some View {
    HStack(alignment: .top, spacing: 10) {
      Image(systemName: item.category.systemImage)
        .font(.system(size: 18, weight: .semibold))
        .foregroundStyle(cleanupCategoryTint(item.category))
        .frame(width: 40, height: 40)
        .background(
          cleanupCategoryTint(item.category).opacity(0.14),
          in: RoundedRectangle(cornerRadius: 11, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 4) {
        Text(item.title)
          .font(.system(size: 14.5, weight: .semibold))
          .lineLimit(2)
          .truncationMode(.tail)
          .help(item.title)

        StatusBadge(
          item.category.displayName,
          systemImage: item.category.systemImage,
          tint: cleanupCategoryTint(item.category),
          maxWidth: 160
        )
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      GlassBubbleButton(
        systemImage: "xmark",
        tooltip: L10n.tr("inspector.closeTooltip"),
        fixedWidth: 28,
        action: onClose
      )
    }
  }

  private var metadataSection: some View {
    VStack(spacing: 7) {
      inspectorRow(
        label: L10n.tr("cleanup.inspector.size"),
        value: formattedItemSize(item, zeroByteFallbackKey: "cleanup.badge.advisory")
      )
      inspectorRow(
        label: L10n.tr("cleanup.inspector.risk"),
        value: item.isGroupPrimary
          ? L10n.tr("cleanup.inspector.keepPrimary") : item.risk.displayName
      )
      inspectorRow(label: L10n.tr("cleanup.inspector.action"), value: item.action.displayName)
      if let days = item.inactiveDays {
        inspectorRow(
          label: L10n.tr("cleanup.inspector.inactive"),
          value: L10n.tr("cleanup.inspector.inactiveValue", Int(days))
        )
      }
      inspectorRow(label: L10n.tr("cleanup.inspector.type"), value: item.subcategory)
    }
    .padding(11)
    .background(
      Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous)
    )
  }

  private var reasonSection: some View {
    VStack(alignment: .leading, spacing: 5) {
      Text(L10n.tr("cleanup.inspector.reason"))
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(.secondary)
      Text(item.reason)
        .font(.system(size: 12))
        .foregroundStyle(.primary)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var targetPathSection: some View {
    VStack(alignment: .leading, spacing: 5) {
      Text(
        item.isFilesystemPath
          ? L10n.tr("cleanup.inspector.targetPath") : L10n.tr("cleanup.inspector.resourceId")
      )
      .font(.system(size: 11, weight: .semibold))
      .foregroundStyle(.secondary)
      Text(item.targetPath)
        .font(.system(size: 11, design: .monospaced))
        .foregroundStyle(.primary)
        .textSelection(.enabled)
        .lineLimit(4)
        .truncationMode(.middle)
        .help(item.targetPath)
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
          Color.primary.opacity(0.045),
          in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
  }

  private var notesSection: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(L10n.tr("cleanup.inspector.notes"))
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(.secondary)
      ForEach(item.metadataNotes, id: \.self) { note in
        Text("• \(note)")
          .font(.system(size: 11.5))
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var siblingsSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(item.groupTitle ?? L10n.tr("cleanup.inspector.siblings", siblings.count))
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(.secondary)

      VStack(spacing: 4) {
        ForEach(siblings) { sibling in
          Button {
            onSelectSibling(sibling.id)
          } label: {
            HStack(spacing: 6) {
              Image(
                systemName: sibling.isGroupPrimary
                  ? "pin.fill" : (selectedIDs.contains(sibling.id) ? "trash" : "circle")
              )
              .font(.system(size: 10, weight: .semibold))
              .foregroundStyle(
                sibling.isGroupPrimary
                  ? OhMyMacTheme.safeEmerald
                  : (selectedIDs.contains(sibling.id) ? OhMyMacTheme.dangerCoral : .secondary)
              )
              .frame(width: 14)

              TruncatedTooltipText(
                sibling.title,
                font: .system(size: 11.5, weight: sibling.id == item.id ? .semibold : .regular),
                color: .primary
              )
              Spacer(minLength: 4)
              Text(
                sibling.isGroupPrimary
                  ? L10n.tr("cleanup.row.keepPrimary")
                  : (selectedIDs.contains(sibling.id)
                    ? L10n.tr("cleanup.inspector.siblingPending")
                    : L10n.tr("cleanup.inspector.siblingUnselected"))
              )
              .font(.system(size: 10, weight: .medium))
              .foregroundStyle(.secondary)
              .fixedSize()
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
              (sibling.id == item.id
                ? OhMyMacTheme.accentBlue.opacity(0.14) : Color.primary.opacity(0.035)),
              in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
          }
          .buttonStyle(.plain)
        }
      }
    }
  }

  private var actionButtonsSection: some View {
    VStack(spacing: 8) {
      HStack(spacing: 8) {
        if item.isFilesystemPath {
          GlassBubbleButton(
            L10n.tr("cleanup.inspector.finderButton"),
            systemImage: "folder",
            tint: OhMyMacTheme.accentBlue,
            isProminent: true
          ) {
            MacOSHostServices.revealInFinder(path: item.targetPath)
          }
        }

        GlassBubbleButton(
          L10n.tr("common.copyPath"),
          systemImage: "doc.on.doc"
        ) {
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(item.targetPath, forType: .string)
        }
      }

      HStack(spacing: 8) {
        if item.isSelectable {
          GlassBubbleButton(
            selectedIDs.contains(item.id)
              ? L10n.tr("cleanup.row.uncheck") : L10n.tr("cleanup.row.check"),
            systemImage: selectedIDs.contains(item.id) ? "minus.circle" : "checkmark.circle",
            tint: OhMyMacTheme.accentBlue,
            action: onToggleCheck
          )
        }

        GlassBubbleButton(
          L10n.tr("cleanup.row.ignore"),
          systemImage: "eye.slash",
          tooltip: L10n.tr("cleanup.inspector.ignoreTooltip"),
          action: onIgnore
        )
      }
    }
  }

  /// 渲染受保护条目的锁定说明提示块。
  private func protectionSection(_ protection: String) -> some View {
    let needsFDA =
      protection.contains("完全磁盘访问")
      || protection.localizedCaseInsensitiveContains("Full Disk Access")
    let titleKey =
      isCodeSignProtectionItem(item)
      ? "cleanup.inspector.codeSignProtectedTitle"
      : "cleanup.inspector.protectedTitle"
    return VStack(alignment: .leading, spacing: 6) {
      Label(L10n.tr(titleKey), systemImage: "lock.shield.fill")
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(OhMyMacTheme.accentBlue)
      Text(protection)
        .font(.system(size: 11.5))
        .foregroundStyle(.primary)
        .fixedSize(horizontal: false, vertical: true)
      if needsFDA {
        Button(L10n.tr("fda.openPermissionGuide")) {
          if let fdaActions {
            fdaActions.startCoach()
          } else {
            MacOSHostServices.openFullDiskAccessSettings()
          }
        }
        .buttonStyle(.plain)
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(OhMyMacTheme.accentBlue)
        .help(L10n.tr("fda.openPermissionGuideTooltip"))
      }
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      OhMyMacTheme.accentBlue.opacity(0.11),
      in: RoundedRectangle(cornerRadius: 11, style: .continuous))
  }

  /// 渲染清理后重建说明或命令行风险提示块。
  private func rebuildHintSection(_ hint: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      Label(
        item.action.isIrreversibleCLI
          ? L10n.tr("cleanup.inspector.riskHint")
          : L10n.tr("cleanup.inspector.rebuildHint"),
        systemImage: item.action.isIrreversibleCLI
          ? "exclamationmark.triangle.fill" : "arrow.uturn.backward.circle.fill"
      )
      .font(.system(size: 11.5, weight: .semibold))
      .foregroundStyle(
        item.action.isIrreversibleCLI ? OhMyMacTheme.brewAmber : OhMyMacTheme.safeEmerald)
      Text(hint)
        .font(.system(size: 11.5))
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      (item.action.isIrreversibleCLI ? OhMyMacTheme.brewAmber : OhMyMacTheme.safeEmerald)
        .opacity(0.09),
      in: RoundedRectangle(cornerRadius: 11, style: .continuous)
    )
  }

  /// 渲染检查器元信息区域内的单行键值对。
  private func inspectorRow(label: String, value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
      Text(label)
        .font(.system(size: 11.5))
        .foregroundStyle(.secondary)
        .fixedSize()
      Spacer(minLength: 8)
      TruncatedTooltipText(
        value,
        font: .system(size: 11.5, weight: .medium),
        color: .primary,
        truncationMode: .middle
      )
      .multilineTextAlignment(.trailing)
    }
  }
}
