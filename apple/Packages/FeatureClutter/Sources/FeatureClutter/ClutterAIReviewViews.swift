// 提供杂乱整理模块共用的 AI 审核结论弹窗徽章、批量结果横幅与相似照片隐私模式说明条。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 封装杂乱整理照片卡片、对比面板与文件列表行共用的紧凑 AI 结论浮层徽章。
struct ClutterVerdictPopoverBadgeView: View {
  let verdict: AIReviewVerdict
  let compact: Bool

  /// 初始化杂乱整理条目的紧凑 AI 审核结论浮层徽章。
  init(verdict: AIReviewVerdict, compact: Bool = true) {
    self.verdict = verdict
    self.compact = compact
  }

  var body: some View {
    AIReviewVerdictPopoverBadge(
      tone: ClutterAIReviewSupport.tone(for: verdict.verdict),
      verdictLabel: verdict.verdict.shortBadgeLabel,
      confidence: verdict.confidence,
      providerCaption: ClutterAIReviewSupport.providerCaption(for: verdict),
      summary: verdict.summary,
      rationale: verdict.rationale,
      suggestedAction: verdict.suggestedAction,
      compact: compact
    )
  }
}

/// 渲染杂乱整理各子标签页的 AI 批量审核进度、计数分布与安全勾选横幅。
struct ClutterAIBatchBannerView: View {
  let domain: AIReviewDomain
  let scopeKey: String?
  let itemIDs: [String]
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let pendingReviewCount: Int
  @Binding var showUnconfiguredNotice: Bool
  let onApplySafe: (Set<String>) -> Void

  var body: some View {
    let isReviewing = coordinator.isReviewing(domain: domain, scopeKey: scopeKey)
    let visibleVerdicts = itemIDs.compactMap {
      coordinator.verdict(for: $0, in: domain, scopeKey: scopeKey)
    }
    let counts = ClutterAIReviewSupport.tally(visibleVerdicts)
    let errorMessage = coordinator.domainError(for: domain, scopeKey: scopeKey)
    let resolvedError =
      errorMessage
      ?? (showUnconfiguredNotice && !coordinator.isActiveProviderConfigured
        ? AIReviewLabels.unconfiguredBannerMessage : nil)

    if isReviewing || counts.total > 0 || resolvedError != nil {
      let safeIDs = coordinator.safeItemIDs(among: itemIDs, in: domain, scopeKey: scopeKey)
      let needsSetup = !coordinator.isActiveProviderConfigured && configActions != nil

      AIReviewBatchBanner(
        safeCount: counts.safe,
        cautionCount: counts.caution,
        keepCount: counts.keep,
        suspiciousCount: counts.suspicious,
        uncertainCount: counts.uncertain,
        safeLabel: AIReviewLabels.verdictShortBadge(.safeToProceed),
        cautionLabel: AIReviewLabels.verdictShortBadge(.reviewCarefully),
        keepLabel: AIReviewLabels.verdictShortBadge(.recommendKeep),
        suspiciousLabel: AIReviewLabels.verdictShortBadge(.suspicious),
        uncertainLabel: AIReviewLabels.verdictShortBadge(.uncertain),
        providerCaption: ClutterAIReviewSupport.activeProviderCaption(for: coordinator),
        batchSummary: coordinator.batchSummary(for: domain, scopeKey: scopeKey),
        errorMessage: resolvedError,
        isReviewing: isReviewing,
        progressText: pendingReviewCount > 0
          ? L10n.tr("ai.w2b.reviewingCount", Int64(pendingReviewCount))
          : AIReviewLabels.reviewingButton,
        applySafeTitle: safeIDs.isEmpty ? nil : AIReviewLabels.selectSafeItemsButton,
        onApplySafe: safeIDs.isEmpty
          ? nil
          : {
            onApplySafe(safeIDs)
          },
        secondaryActionTitle: needsSetup ? AIReviewLabels.quickSetupButton : nil,
        secondaryActionSystemImage: needsSetup ? "sparkles" : nil,
        onSecondaryAction: needsSetup
          ? {
            configActions?.openQuickSetup()
          }
          : nil,
        clearTitle: AIReviewLabels.clearVerdictsButton,
        onClear: {
          showUnconfiguredNotice = false
          coordinator.clearVerdicts(in: domain, scopeKey: scopeKey)
        }
      )
    }
  }
}

/// 在相似图片工作区顶部明示当前 AI 隐私模式（仅元数据或授权缩略图视觉）并提供模型设置快捷入口。
struct ClutterSimilarPrivacyModeStrip: View {
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?

  var body: some View {
    let visionEnabled = coordinator.config.allowSimilarImageThumbnails
    let tint = visionEnabled ? Theme.storeIndigo : Theme.safeEmerald

    HStack(spacing: 8) {
      StatusBadge(
        visionEnabled
          ? L10n.tr("ai.w2b.clutter.modeVisionBadge")
          : L10n.tr("ai.w2b.clutter.modeMetadataBadge"),
        systemImage: visionEnabled ? "eye.fill" : "lock.shield.fill",
        tint: tint,
        maxWidth: 220
      )

      TruncatedTooltipText(
        visionEnabled
          ? AIReviewLabels.privacyThumbnailOptInNotice
          : AIReviewLabels.privacyMetadataOnlyNotice,
        font: .system(size: 11),
        color: Theme.detail
      )
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      if let configActions {
        Button(AIReviewLabels.openModelSettingsButton) {
          configActions.openModelConfig()
        }
        .buttonStyle(MacButtonStyle(.link))
        .font(.system(size: 11.5, weight: .medium))
        .fixedSize()
      }
    }
    .padding(.top, 2)
  }
}
