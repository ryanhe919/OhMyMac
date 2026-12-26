// 提供性能治理工作区复用的 AI 批量审核横幅与行级结论弹窗徽章组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示启动项、资源大户进程或系统维护例程的 AI 批量审核进度与统计横幅。
struct PerformanceAIBatchBanner: View {
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let itemIDs: [String]
  let hasTriggeredReview: Bool
  let applySafeTitle: String?
  let onApplySafe: (() -> Void)?

  /// 初始化性能治理模块 AI 批量审核横幅组件。
  init(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    itemIDs: [String],
    hasTriggeredReview: Bool = true,
    applySafeTitle: String? = nil,
    onApplySafe: (() -> Void)? = nil
  ) {
    self.coordinator = coordinator
    self.configActions = configActions
    self.itemIDs = itemIDs
    self.hasTriggeredReview = hasTriggeredReview
    self.applySafeTitle = applySafeTitle
    self.onApplySafe = onApplySafe
  }

  var body: some View {
    let counts = PerformanceAIReviewSupport.batchCounts(
      for: itemIDs,
      coordinator: coordinator
    )
    let isReviewing = coordinator.isReviewing(domain: .performanceStartupAndProcesses)
    let errorMessage = coordinator.domainErrors[.performanceStartupAndProcesses]
    let hasError = errorMessage != nil && !(errorMessage ?? "").isEmpty
    let summary =
      counts.total > 0 ? coordinator.domainBatchSummaries[.performanceStartupAndProcesses] : nil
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
        applySafeTitle: applySafeTitle,
        onApplySafe: onApplySafe,
        secondaryActionTitle: showQuickSetup ? AIReviewLabels.quickSetupButton : nil,
        secondaryActionSystemImage: showQuickSetup ? "sparkles" : nil,
        onSecondaryAction: showQuickSetup ? { configActions?.openQuickSetup() } : nil,
        clearTooltip: AIReviewLabels.clearVerdictsButton,
        onClear: isReviewing
          ? nil
          : { coordinator.clearVerdicts(in: .performanceStartupAndProcesses) }
      )
    }
  }

  /// 提取首个已复核条目对应的模型与提供商展示说明。
  private func resolvedProviderCaption(counts: PerformanceAIReviewCounts) -> String? {
    guard counts.total > 0 else { return nil }
    for itemID in itemIDs {
      if let verdict = coordinator.verdict(for: itemID, in: .performanceStartupAndProcesses) {
        return PerformanceAIReviewSupport.providerCaption(for: verdict)
      }
    }
    return nil
  }
}

/// 封装启动项、进程与维护任务行内紧凑 AI 结论弹窗徽章组件。
struct PerformanceAIVerdictBadge: View {
  let verdict: AIReviewVerdict
  let compact: Bool
  let isRefreshing: Bool
  let onRefresh: (() -> Void)?

  /// 初始化性能治理模块行级 AI 审核结论弹窗徽章。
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
      tone: PerformanceAIReviewSupport.verdictTone(for: verdict.verdict),
      verdictLabel: compact ? verdict.verdict.shortBadgeLabel : verdict.verdict.displayName,
      confidence: verdict.confidence,
      providerCaption: PerformanceAIReviewSupport.providerCaption(for: verdict),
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
