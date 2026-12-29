// 提供深度清理执行前的二次确认与执行结果展示弹窗。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 封装深度清理确认弹窗完成态的标题副文案、摘要卡片文案与语义视觉样式。
struct CleanupConfirmResultPresentation: Equatable {
  let headerSubtitle: String
  let cardTint: Color
  let cardSymbol: String
  let cardHeadline: String
  let cardDetail: String?
  let isOnlyAlreadyGone: Bool
}

/// 展示待清理清单复核、不可逆风险确认以及执行完成后结果的弹窗视图。
public struct CleanupConfirmSheet: View {
  @Bindable private var store: CleanupStore
  private let onClose: () -> Void

  @State private var confirmedIrreversible = false
  @State private var executionSummary: CleanupExecutionSummary?
  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  /// 使用清理状态管理器与关闭回调初始化确认弹窗。
  public init(store: CleanupStore, onClose: @escaping () -> Void) {
    self.store = store
    self.onClose = onClose
  }

  public var body: some View {
    ZStack {
      UnifiedAppBackdrop()

      VStack(spacing: 0) {
        HStack {
          VStack(alignment: .leading, spacing: 2) {
            Text(
              executionSummary == nil
                ? L10n.tr("cleanup.confirm.title") : L10n.tr("cleanup.confirm.doneTitle")
            )
            .font(.system(size: 17, weight: .semibold, design: .rounded))
            Text(headerSubtitle)
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer()
          GlassBubbleButton(
            systemImage: "xmark",
            tooltip: L10n.tr("common.close"),
            isDisabled: store.isExecutingCleanup,
            fixedWidth: 28,
            action: onClose
          )
        }
        .padding(.horizontal, 20)
        .padding(.top, 18)
        .padding(.bottom, 12)

        if let summary = executionSummary {
          resultContent(summary)
        } else {
          reviewContent
        }

        footerBar
      }
    }
  }

  private var headerSubtitle: String {
    if let summary = executionSummary {
      return Self.resultPresentation(for: summary).headerSubtitle
    }
    return L10n.tr(
      "cleanup.confirm.subtitleReview", store.selectedCount, formatBytes(store.selectedBytes))
  }

  /// 根据清理执行结果生成区分纯已同步、混合已同步与常规终态的弹窗展示模型。
  static func resultPresentation(
    for summary: CleanupExecutionSummary
  ) -> CleanupConfirmResultPresentation {
    let isOnlyAlreadyGone =
      summary.succeededCount == 0
      && summary.failedCount == 0
      && summary.alreadyGoneCount > 0
    if isOnlyAlreadyGone {
      let syncedText = L10n.tr("sync.alreadyGone.only", Int64(summary.alreadyGoneCount))
      return CleanupConfirmResultPresentation(
        headerSubtitle: syncedText,
        cardTint: OhMyMacTheme.accentBlue,
        cardSymbol: "info.circle.fill",
        cardHeadline: syncedText,
        cardDetail: nil,
        isOnlyAlreadyGone: true
      )
    }
    let goneSuffix =
      summary.alreadyGoneCount > 0
      ? L10n.tr("sync.alreadyGone.suffix", Int64(summary.alreadyGoneCount))
      : ""
    let subtitle =
      L10n.tr(
        "cleanup.confirm.subtitleDone",
        summary.succeededCount,
        summary.failedCount,
        formatBytes(summary.freedBytes)
      ) + goneSuffix
    let detail =
      L10n.tr("cleanup.confirm.resultCounts", summary.succeededCount, summary.failedCount)
      + goneSuffix
    let succeededAll = summary.failedCount == 0
    return CleanupConfirmResultPresentation(
      headerSubtitle: subtitle,
      cardTint: succeededAll ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber,
      cardSymbol: succeededAll ? "checkmark.circle.fill" : "exclamationmark.circle.fill",
      cardHeadline: L10n.tr("cleanup.confirm.resultFreed", formatBytes(summary.freedBytes)),
      cardDetail: detail,
      isOnlyAlreadyGone: false
    )
  }

  private var reviewContent: some View {
    let trashItems = store.selectedTrashItems
    let cliItems = store.selectedIrreversibleCLIItems
    let trashBytes = trashItems.reduce(UInt64(0)) { $0 + $1.sizeBytes }
    let cliBytes = cliItems.reduce(UInt64(0)) { $0 + $1.sizeBytes }
    let aiCautionPairs =
      aiCoordinator.map {
        CleanupAIReviewSupport.cautionVerdicts(for: store.selectedItems, in: $0)
      } ?? []

    return OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        if !aiCautionPairs.isEmpty {
          CleanupConfirmAIWarningStrip(cautionPairs: aiCautionPairs)
        }
        if !trashItems.isEmpty {
          GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: OhMyMacTheme.safeEmerald) {
            VStack(alignment: .leading, spacing: 8) {
              HStack {
                Label(L10n.tr("cleanup.confirm.trashHeader"), systemImage: "trash")
                  .font(.system(size: 13.5, weight: .semibold))
                  .foregroundStyle(OhMyMacTheme.safeEmerald)
                Spacer()
                Text(
                  "\(L10n.tr("common.itemsCount", trashItems.count)) · \(formatBytes(trashBytes))"
                )
                .font(.system(size: 12, weight: .semibold))
                .monospacedDigit()
              }

              Text(L10n.tr("cleanup.confirm.trashHint"))
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)

              VStack(spacing: 4) {
                ForEach(trashItems.prefix(4)) { item in
                  compactItemRow(item)
                }
                if trashItems.count > 4 {
                  Text(L10n.tr("cleanup.confirm.trashMore", trashItems.count - 4))
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, 2)
                }
              }
            }
          }
        }

        if !cliItems.isEmpty {
          GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: OhMyMacTheme.dangerCoral) {
            VStack(alignment: .leading, spacing: 8) {
              HStack {
                Label(
                  L10n.tr("cleanup.confirm.cliHeader"), systemImage: "exclamationmark.triangle.fill"
                )
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(OhMyMacTheme.dangerCoral)
                Spacer()
                Text(
                  "\(L10n.tr("common.itemsCount", cliItems.count)) · \(formattedIrreversibleTotal(cliItems, bytes: cliBytes))"
                )
                .font(.system(size: 12, weight: .semibold))
                .monospacedDigit()
              }

              Text(L10n.tr("cleanup.confirm.cliHint"))
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)

              if store.hasSelectedTrashOrSnapshotActions {
                Text(L10n.tr("cleanup.confirm.destructiveDetail"))
                  .font(.system(size: 11.5, weight: .medium))
                  .foregroundStyle(OhMyMacTheme.dangerCoral)
              }

              if store.hasSelectedBinarySlimmingActions {
                Text(L10n.tr("cleanup.confirm.binarySlimmingDetail"))
                  .font(.system(size: 11.5, weight: .medium))
                  .foregroundStyle(OhMyMacTheme.dangerCoral)
              }

              VStack(spacing: 4) {
                ForEach(cliItems) { item in
                  compactItemRow(item)
                }
              }

              Toggle(L10n.tr("cleanup.confirm.cliAck"), isOn: $confirmedIrreversible)
                .toggleStyle(.checkbox)
                .font(.system(size: 12, weight: .medium))
                .padding(.top, 4)
            }
          }
        }

        if store.isExecutingCleanup {
          GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: OhMyMacTheme.accentBlue) {
            HStack(spacing: 10) {
              ProgressView()
                .controlSize(.small)
              Text(store.executionStatusText ?? L10n.tr("cleanup.status.executing"))
                .font(.system(size: 12.5, weight: .medium))
                .lineLimit(1)
              Spacer()
            }
          }
        }
      }
      .padding(.horizontal, 20)
      .padding(.bottom, 14)
    }
  }

  /// 渲染清理执行完成后的总释放空间与逐项结果明细。
  private func resultContent(_ summary: CleanupExecutionSummary) -> some View {
    let presentation = Self.resultPresentation(for: summary)
    return OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 12) {
        GlassSurfaceCard(
          padding: 14,
          cornerRadius: 15,
          tint: presentation.cardTint
        ) {
          HStack(spacing: 12) {
            Image(systemName: presentation.cardSymbol)
              .font(.system(size: 26))
              .foregroundStyle(presentation.cardTint)
            VStack(alignment: .leading, spacing: 3) {
              Text(presentation.cardHeadline)
                .font(.system(size: 16, weight: .semibold, design: .rounded))
              if let detail = presentation.cardDetail {
                Text(detail)
                  .font(.system(size: 12))
                  .foregroundStyle(.secondary)
              }
            }
            Spacer()
          }
        }

        GlassSurfaceCard(padding: 12, cornerRadius: 14) {
          VStack(spacing: 6) {
            ForEach(summary.outcomes) { outcome in
              HStack(spacing: 8) {
                Image(
                  systemName: outcome.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill"
                )
                .font(.system(size: 12.5))
                .foregroundStyle(
                  outcome.succeeded ? OhMyMacTheme.safeEmerald : OhMyMacTheme.dangerCoral)
                TruncatedTooltipText(
                  outcome.message,
                  font: .system(size: 12),
                  color: outcome.succeeded ? .primary : OhMyMacTheme.dangerCoral
                )
                Spacer()
                if outcome.reclaimedBytes > 0 {
                  Text(formatBytes(outcome.reclaimedBytes))
                    .font(.system(size: 11, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                }
              }
              .padding(.vertical, 3)
            }
          }
        }
      }
      .padding(.horizontal, 20)
      .padding(.bottom, 14)
    }
  }

  private var footerBar: some View {
    let canConfirm =
      !store.isExecutingCleanup
      && store.canExecute(items: store.selectedItems, confirmedIrreversible: confirmedIrreversible)

    return HStack(spacing: 10) {
      Spacer()
      if executionSummary != nil {
        GlassBubbleButton(
          L10n.tr("common.done"),
          systemImage: "checkmark",
          tint: OhMyMacTheme.accentBlue,
          isProminent: true,
          action: onClose
        )
      } else {
        GlassBubbleButton(
          L10n.tr("common.cancel"),
          systemImage: "xmark",
          isDisabled: store.isExecutingCleanup,
          action: onClose
        )
        GlassBubbleButton(
          store.isExecutingCleanup
            ? L10n.tr("cleanup.confirm.executing") : L10n.tr("cleanup.confirm.executeNow"),
          systemImage: "trash",
          tint: OhMyMacTheme.dangerCoral,
          isProminent: true,
          isDisabled: !canConfirm
        ) {
          Task {
            let summary = await store.executeSelectedCleanup(
              confirmedIrreversible: confirmedIrreversible
            )
            executionSummary = summary
          }
        }
      }
    }
    .padding(.horizontal, 20)
    .padding(.vertical, 14)
  }

  /// 渲染确认清单中的单条紧凑预览行。
  private func compactItemRow(_ item: CleanupItem) -> some View {
    HStack(spacing: 8) {
      Image(systemName: item.category.systemImage)
        .font(.system(size: 11))
        .foregroundStyle(cleanupCategoryTint(item.category))
        .frame(width: 16)
      TruncatedTooltipText(item.title, font: .system(size: 12, weight: .medium))
      if let verdict = aiCoordinator?.verdict(for: item.id, in: .deepCleanup) {
        CleanupVerdictPopoverBadgeView(verdict: verdict, compact: true)
      }
      Spacer(minLength: 6)
      Text(formattedItemSize(item, zeroByteFallbackText: item.subcategory))
        .font(.system(size: 11.5, weight: .medium))
        .monospacedDigit()
        .foregroundStyle(.secondary)
        .fixedSize()
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 5)
    .background(
      Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
  }

  /// 计算不可逆清理分组标题右侧展示的总容量或可清除空间文案。
  private func formattedIrreversibleTotal(_ items: [CleanupItem], bytes: UInt64) -> String {
    if bytes > 0 {
      return formatBytes(bytes)
    }
    if items.allSatisfy({ $0.action == .timeMachineThinSnapshots }) {
      return L10n.tr("cleanup.row.purgeable")
    }
    return formatBytes(bytes)
  }
}
