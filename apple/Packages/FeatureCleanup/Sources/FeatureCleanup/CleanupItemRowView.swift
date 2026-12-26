// 提供深度清理候选列表中的单行条目展示与快捷右键操作视图。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示单个清理候选项的勾选状态、风险标识、路径摘要、容量与快捷操作。
struct CleanupItemRowView: View {
  let item: CleanupItem
  let isChecked: Bool
  let canToggleOn: Bool
  let isFocused: Bool
  let onToggleCheck: () -> Void
  let onFocus: () -> Void
  let onIgnore: () -> Void

  @State private var isHovered = false
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  var body: some View {
    HStack(spacing: 10) {
      Button(action: onToggleCheck) {
        Group {
          if !item.isSelectable {
            Image(
              systemName: item.protectionReason != nil ? "lock.shield.fill" : "info.circle.fill"
            )
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(item.protectionReason != nil ? OhMyMacTheme.accentBlue : .secondary)
          } else if isChecked {
            Image(systemName: "checkmark.circle.fill")
              .font(.system(size: 16, weight: .semibold))
              .foregroundStyle(
                item.action.isIrreversibleCLI ? OhMyMacTheme.dangerCoral : OhMyMacTheme.accentBlue)
          } else {
            Image(systemName: "circle")
              .font(.system(size: 16, weight: .medium))
              .foregroundStyle(canToggleOn ? Color.secondary : Color.secondary.opacity(0.35))
          }
        }
        .frame(width: 22, height: 22)
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)
      .disabled(!item.isSelectable)
      .help(selectionTooltip)

      Image(systemName: item.category.systemImage)
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(categoryTint)
        .frame(width: 28, height: 28)
        .background(
          categoryTint.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

      VStack(alignment: .leading, spacing: 2.5) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            item.title,
            font: .system(size: 13, weight: .medium),
            color: item.isSelectable ? .primary : .secondary,
            truncationMode: .tail
          )
          .frame(minWidth: 70, alignment: .leading)
          .layoutPriority(0.8)

          if item.isGroupPrimary {
            StatusBadge(
              L10n.tr("cleanup.row.keepPrimary"), systemImage: "pin.fill",
              tint: OhMyMacTheme.safeEmerald, maxWidth: 84)
          } else {
            StatusBadge(
              riskBadgeTitle,
              systemImage: riskBadgeIcon,
              tint: riskBadgeTint,
              maxWidth: 96
            )
          }

          if let verdict = aiCoordinator?.verdict(for: item.id, in: .deepCleanup) {
            CleanupVerdictPopoverBadgeView(verdict: verdict, compact: true)
          }

          if item.action.isIrreversibleCLI {
            StatusBadge(
              L10n.tr("cleanup.row.cliIrreversible"), tint: OhMyMacTheme.dangerCoral, maxWidth: 94)
          }

          if let days = item.inactiveDays, days > 0 {
            Text(L10n.tr("cleanup.row.inactiveDays", Int(days)))
              .font(.system(size: 10.5, weight: .medium))
              .monospacedDigit()
              .foregroundStyle(.secondary)
              .padding(.horizontal, 6)
              .padding(.vertical, 1.5)
              .background(Color.primary.opacity(0.055), in: Capsule())
              .fixedSize()
          }
        }

        HStack(spacing: 6) {
          Text(item.subcategory)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(categoryTint)
            .lineLimit(1)
            .fixedSize()

          Text("·")
            .foregroundStyle(.tertiary)

          TruncatedTooltipText(
            item.protectionReason ?? item.targetPath,
            font: .system(size: 11),
            color: .secondary,
            truncationMode: .middle
          )
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      HStack(spacing: 8) {
        if item.sizeBytes > 0 {
          Text(formattedItemSize(item, zeroByteFallbackKey: "cleanup.row.advisory"))
            .font(.system(size: 12, weight: .semibold))
            .monospacedDigit()
            .foregroundStyle(item.isGroupPrimary || !item.isSelectable ? .secondary : .primary)
            .lineLimit(1)
            .fixedSize()
        } else {
          Text(formattedItemSize(item, zeroByteFallbackKey: "cleanup.row.advisory"))
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(.secondary)
            .fixedSize()
        }

        if item.isFilesystemPath {
          Button {
            MacOSHostServices.revealInFinder(path: item.targetPath)
          } label: {
            Image(systemName: "folder")
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(.secondary)
              .frame(width: 24, height: 24)
              .background(
                Color.primary.opacity(isHovered ? 0.08 : 0.001),
                in: Circle()
              )
          }
          .buttonStyle(.plain)
          .help(L10n.tr("common.showInFinder"))
          .opacity(isHovered || isFocused ? 1.0 : 0.48)
        }
      }
      .fixedSize()
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .background {
      let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
      if isFocused {
        shape
          .fill(OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.22 : 0.13))
          .overlay {
            shape.strokeBorder(OhMyMacTheme.accentBlue.opacity(0.40), lineWidth: 0.75)
          }
      } else if isHovered {
        shape.fill(Color.primary.opacity(colorScheme == .dark ? 0.065 : 0.045))
      }
    }
    .contentShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
    .onTapGesture(perform: onFocus)
    .onHover { hovering in
      withAnimation(.easeOut(duration: 0.12)) {
        isHovered = hovering
      }
    }
    .contextMenu {
      if item.isSelectable {
        Button(isChecked ? L10n.tr("cleanup.row.uncheck") : L10n.tr("cleanup.row.check")) {
          onToggleCheck()
        }
      }
      if item.isFilesystemPath {
        Button(L10n.tr("common.showInFinder")) {
          MacOSHostServices.revealInFinder(path: item.targetPath)
        }
      }
      Button(L10n.tr("cleanup.row.copyId")) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(item.targetPath, forType: .string)
      }
      Divider()
      Button(L10n.tr("cleanup.row.ignore")) {
        onIgnore()
      }
    }
  }

  private var selectionTooltip: String {
    if let prot = item.protectionReason {
      return L10n.tr("cleanup.row.tooltipProtected", prot)
    }
    if !item.isSelectable {
      return L10n.tr("cleanup.row.tooltipAdvisory")
    }
    if !canToggleOn && !isChecked {
      return L10n.tr("cleanup.row.tooltipKeepOne")
    }
    return isChecked ? L10n.tr("cleanup.row.uncheck") : L10n.tr("cleanup.row.check")
  }

  private var riskBadgeTitle: String {
    switch item.risk {
    case .safe: L10n.tr("cleanup.badge.safe")
    case .reviewRequired: L10n.tr("cleanup.badge.review")
    case .protected:
      if isCodeSignProtectionItem(item) {
        L10n.tr("cleanup.badge.signatureProtected")
      } else if item.protectionReason != nil {
        L10n.tr("cleanup.badge.activeProtected")
      } else {
        L10n.tr("cleanup.badge.advisory")
      }
    }
  }

  private var riskBadgeIcon: String {
    switch item.risk {
    case .safe: "checkmark.shield"
    case .reviewRequired: "exclamationmark.triangle"
    case .protected: "lock.shield"
    }
  }

  private var riskBadgeTint: Color {
    switch item.risk {
    case .safe: OhMyMacTheme.safeEmerald
    case .reviewRequired: OhMyMacTheme.brewAmber
    case .protected: OhMyMacTheme.accentBlue
    }
  }

  private var categoryTint: Color {
    cleanupCategoryTint(item.category)
  }
}
