// 提供空间透镜与文件粉碎机复用的 AI 批量审核横幅及紧凑行级结论弹窗徽章组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示空间透镜待清理队列或文件粉碎机预检清单的隔离作用域 AI 批量审核进度与统计横幅。
struct SpaceLensAIBatchBanner: View {
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let itemIDs: [String]
  let scopeKey: String?
  let hasTriggeredReview: Bool
  let onClear: (() -> Void)?

  /// 初始化空间透镜与粉碎机隔离作用域 AI 批量审核横幅组件。
  init(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    itemIDs: [String],
    scopeKey: String? = nil,
    hasTriggeredReview: Bool = true,
    onClear: (() -> Void)? = nil
  ) {
    self.coordinator = coordinator
    self.configActions = configActions
    self.itemIDs = itemIDs
    self.scopeKey = scopeKey
    self.hasTriggeredReview = hasTriggeredReview
    self.onClear = onClear
  }

  var body: some View {
    let counts = SpaceLensAIReviewSupport.batchCounts(
      for: itemIDs,
      coordinator: coordinator,
      scopeKey: scopeKey
    )
    let isReviewing = coordinator.isReviewing(domain: .spaceLens, scopeKey: scopeKey)
    let errorMessage = coordinator.domainError(for: .spaceLens, scopeKey: scopeKey)
    let hasError = errorMessage != nil && !(errorMessage ?? "").isEmpty
    let summary =
      counts.total > 0 ? coordinator.batchSummary(for: .spaceLens, scopeKey: scopeKey) : nil
    let shouldShow = counts.total > 0 || (hasTriggeredReview && (isReviewing || hasError))

    if shouldShow {
      let showQuickSetup =
        hasError && !coordinator.isActiveProviderConfigured && configActions != nil
      AIReviewBatchBanner(
        safeCount: counts.safe,
        cautionCount: counts.caution,
        keepCount: counts.keep,
        suspiciousCount: counts.suspicious,
        uncertainCount: counts.uncertain,
        safeLabel: AIReviewVerdictKind.safeToProceed.shortBadgeLabel,
        cautionLabel: AIReviewVerdictKind.reviewCarefully.shortBadgeLabel,
        keepLabel: AIReviewVerdictKind.recommendKeep.shortBadgeLabel,
        suspiciousLabel: AIReviewVerdictKind.suspicious.shortBadgeLabel,
        uncertainLabel: AIReviewVerdictKind.uncertain.shortBadgeLabel,
        providerCaption: resolvedProviderCaption(counts: counts),
        batchSummary: summary,
        errorMessage: hasTriggeredReview ? errorMessage : nil,
        isReviewing: hasTriggeredReview && isReviewing,
        progressText: AIReviewLabels.reviewingButton,
        secondaryActionTitle: showQuickSetup ? AIReviewLabels.quickSetupButton : nil,
        secondaryActionSystemImage: showQuickSetup ? "sparkles" : nil,
        onSecondaryAction: showQuickSetup ? { configActions?.openQuickSetup() } : nil,
        clearTooltip: AIReviewLabels.clearVerdictsButton,
        onClear: isReviewing
          ? nil
          : {
            coordinator.clearVerdicts(in: .spaceLens, scopeKey: scopeKey)
            onClear?()
          }
      )
    }
  }

  /// 提取当前展示批次首个已复核条目对应的模型与提供商来源标签。
  private func resolvedProviderCaption(counts: SpaceLensAIReviewCounts) -> String? {
    guard counts.total > 0 else { return nil }
    for itemID in itemIDs {
      if let verdict = coordinator.verdict(for: itemID, in: .spaceLens, scopeKey: scopeKey) {
        return SpaceLensAIReviewSupport.providerCaption(for: verdict)
      }
    }
    return nil
  }
}

/// 封装空间透镜节点检查条、列表、待清理队列与文件粉碎机目标行的 AI 结论弹窗徽章。
struct SpaceLensAIVerdictBadge: View {
  let verdict: AIReviewVerdict
  let compact: Bool
  let isRefreshing: Bool
  let onRefresh: (() -> Void)?

  /// 初始化空间透镜与粉碎机行级 AI 审核结论弹窗徽章。
  init(
    verdict: AIReviewVerdict,
    compact: Bool = true,
    isRefreshing: Bool = false,
    onRefresh: (() -> Void)? = nil
  ) {
    self.verdict = verdict
    self.compact = compact
    self.isRefreshing = isRefreshing
    self.onRefresh = onRefresh
  }

  var body: some View {
    AIReviewVerdictPopoverBadge(
      tone: SpaceLensAIReviewSupport.verdictTone(for: verdict.verdict),
      verdictLabel: compact ? verdict.verdict.shortBadgeLabel : verdict.verdict.displayName,
      confidence: verdict.confidence,
      providerCaption: SpaceLensAIReviewSupport.providerCaption(for: verdict),
      summary: verdict.summary,
      rationale: verdict.rationale,
      suggestedAction: verdict.suggestedAction,
      compact: compact,
      refreshTooltip: AIReviewLabels.reReviewButton,
      isRefreshing: isRefreshing,
      onRefresh: onRefresh
    )
  }
}
