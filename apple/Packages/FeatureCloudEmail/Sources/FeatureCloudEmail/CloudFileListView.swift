// 渲染虚拟化云盘文件明细列表，展示真实探测状态徽章、防回拉快速预览与单项驱逐/删除入口。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 提供测试观测单条云盘列表行首次挂载的环境键。
private struct CloudFileRowAppearObserverKey: EnvironmentKey {
  static let defaultValue: (@MainActor @Sendable (String) -> Void)? = nil  // 默认空行挂载观测回调
}

extension EnvironmentValues {
  var cloudFileRowAppearObserver: (@MainActor @Sendable (String) -> Void)? {
    get { self[CloudFileRowAppearObserverKey.self] }
    set { self[CloudFileRowAppearObserverKey.self] = newValue }
  }
}

/// 展示按本地物理占用排序的虚拟化云盘文件清单，支持勾选、防回拉 Quick Look、访达定位与分离动作。
struct CloudFileListView: View {
  private static let cardCornerRadius: CGFloat = 16  // 列表卡片圆角半径
  private static let cardHorizontalPadding: CGFloat = 14  // 列表卡片水平内边距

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

  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.cloudFileRowAppearObserver) private var rowAppearObserver

  var body: some View {
    let firstItemID = items.first?.id
    LazyVStack(spacing: 0) {
      ForEach(items) { item in
        CloudFileRowView(
          item: item,
          showTopRule: item.id != firstItemID,
          isSelected: selectedIDs.contains(item.id),
          isFocused: focusedID == item.id,
          safetyCheck: safetyChecksByPath[item.path],
          isLocked: isLocked,
          onToggleSelect: onToggleSelect,
          onQuickLook: onQuickLook,
          onReveal: onReveal,
          onEvictSingle: onEvictSingle,
          onDeleteSingle: onDeleteSingle,
          rowAppearObserver: rowAppearObserver
        )
      }
    }
    .frame(maxWidth: .infinity)
    .padding(.horizontal, Self.cardHorizontalPadding)
    .background { cardBackground }
    .overlay { cardBorderOverlay }
  }

  private var cardShape: RoundedRectangle {
    RoundedRectangle(cornerRadius: Self.cardCornerRadius, style: .continuous)
  }

  @ViewBuilder
  private var cardBackground: some View {
    if reduceTransparency {
      cardShape.fill(Theme.paper)
    } else {
      ZStack {
        cardShape.fill(.ultraThinMaterial)
        cardShape.fill(
          colorScheme == .dark
            ? Color.white.opacity(0.035)
            : Color.white.opacity(0.58)
        )
      }
    }
  }

  @ViewBuilder
  private var cardBorderOverlay: some View {
    if reduceTransparency {
      cardShape.strokeBorder(Theme.edge, lineWidth: 0.8)
        .allowsHitTesting(false)
    } else {
      ZStack {
        cardShape.strokeBorder(
          LinearGradient(
            colors: colorScheme == .dark
              ? [Color.white.opacity(0.22), Color.white.opacity(0.07)]
              : [Color.black.opacity(0.06), Color.black.opacity(0.11)],
            startPoint: .top,
            endPoint: .bottom
          ),
          lineWidth: 0.75
        )
        cardShape.inset(by: 0.75).strokeBorder(
          LinearGradient(
            colors: colorScheme == .dark
              ? [Color.white.opacity(0.10), Color.clear]
              : [Color.white.opacity(0.90), Color.white.opacity(0.18)],
            startPoint: .top,
            endPoint: .bottom
          ),
          lineWidth: 0.75
        )
      }
      .allowsHitTesting(false)
    }
  }
}

/// 渲染单条云盘文件行及其顶部细分割线，隔离单行选中、焦点与探测状态变更重绘范围。
private struct CloudFileRowView: View {
  let item: CloudStorageItem
  let showTopRule: Bool
  let isSelected: Bool
  let isFocused: Bool
  let safetyCheck: CloudEvictionSafetyCheck?
  let isLocked: Bool
  let onToggleSelect: (CloudStorageItem) -> Void
  let onQuickLook: (CloudStorageItem) -> Void
  let onReveal: (CloudStorageItem) -> Void
  let onEvictSingle: (CloudStorageItem) -> Void
  let onDeleteSingle: (CloudStorageItem) -> Void
  let rowAppearObserver: (@MainActor @Sendable (String) -> Void)?

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    VStack(spacing: 0) {
      if showTopRule {
        MacRule()
      }
      rowContent
    }
    .onAppear {
      rowAppearObserver?(item.id)
    }
  }

  private var rowContent: some View {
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
          statusBadge
          aiVerdictBadge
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

      sizeColumn
      rowActionButtons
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

  @ViewBuilder
  private var aiVerdictBadge: some View {
    if let aiCoordinator,
      !aiCoordinator.verdictsByKey.isEmpty,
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

  private var rowActionButtons: some View {
    HStack(spacing: 4) {
      if item.canSafelyEvict {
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

  @ViewBuilder
  private var statusBadge: some View {
    if item.isDataless {
      StatusBadge(
        L10n.tr("cloud.badge.cloudOnlyZeroLocal"),
        systemImage: "icloud",
        tint: Theme.detail,
        maxWidth: 160
      )
    } else if let safetyCheck, !safetyCheck.canEvict {
      StatusBadge(
        blockedBadgeLabel(for: safetyCheck.blockReason),
        systemImage: "exclamationmark.shield.fill",
        tint: Theme.brewAmber,
        maxWidth: 175
      )
    } else if let safetyCheck, safetyCheck.canEvict, item.canSafelyEvict {
      StatusBadge(
        L10n.tr("cloud.badge.safeToEvict"),
        systemImage: "icloud.and.arrow.up",
        tint: Theme.safeEmerald,
        maxWidth: 150
      )
    } else if item.canSafelyEvict {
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

  private var sizeColumn: some View {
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
