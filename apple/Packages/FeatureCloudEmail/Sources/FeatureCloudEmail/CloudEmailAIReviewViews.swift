// 提供云盘直连、本地云盘与邮箱智能清理复用的 AI 批量审核横幅与行级结论弹窗徽章组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示云盘与邮箱工作区各子页的 AI 批量审核进度、五档统计胶囊及安全勾选操作横幅。
struct CloudEmailAIBatchBanner: View {
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let itemIDs: [String]
  let hasTriggeredReview: Bool
  let applySafeTitle: String?
  let onApplySafe: (() -> Void)?

  /// 初始化云盘与邮箱模块 AI 批量审核横幅组件。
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
    let counts = CloudEmailAIReviewSupport.batchCounts(
      for: itemIDs,
      coordinator: coordinator
    )
    let isReviewing = coordinator.isReviewing(domain: .cloudAndEmail)
    let errorMessage = coordinator.domainErrors[.cloudAndEmail]
    let hasError = errorMessage != nil && !(errorMessage ?? "").isEmpty
    let summary = counts.total > 0 ? coordinator.domainBatchSummaries[.cloudAndEmail] : nil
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
        onClear: isReviewing ? nil : { coordinator.clearVerdicts(in: .cloudAndEmail) }
      )
    }
  }

  /// 提取当前结果批次首个已复核条目的模型提供商来源文案。
  private func resolvedProviderCaption(counts: CloudEmailAIReviewCounts) -> String? {
    guard counts.total > 0 else { return nil }
    for itemID in itemIDs {
      if let verdict = coordinator.verdict(for: itemID, in: .cloudAndEmail) {
        return CloudEmailAIReviewSupport.providerCaption(for: verdict)
      }
    }
    return nil
  }
}

/// 封装云盘文件、云端重复分组与邮箱发件人/邮件行级的紧凑 AI 结论弹窗徽章组件。
struct CloudEmailAIVerdictBadge: View {
  let verdict: AIReviewVerdict
  let compact: Bool
  let isRefreshing: Bool
  let onRefresh: (() -> Void)?

  /// 初始化云盘与邮箱行级 AI 审核结论弹窗徽章。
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
      tone: CloudEmailAIReviewSupport.verdictTone(for: verdict.verdict),
      verdictLabel: compact ? verdict.verdict.shortBadgeLabel : verdict.verdict.displayName,
      confidence: verdict.confidence,
      providerCaption: CloudEmailAIReviewSupport.providerCaption(for: verdict),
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

/// 封装本地云盘工作区专用的 AI 审核触发按钮，保持主仪表盘视图文件精简清晰。
struct LocalCloudAIReviewButton: View {
  @Bindable var store: CloudCleanupStore
  @Binding var hasTriggeredReview: Bool
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    if let aiCoordinator, !store.filteredItems.isEmpty {
      AIReviewActionButton(
        L10n.tr("ai.w2c.action.reviewShort"),
        loadingTitle: AIReviewLabels.reviewingButton,
        tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
        isLoading: hasTriggeredReview && aiCoordinator.isReviewing(domain: .cloudAndEmail),
        isCompact: layout.narrow,
        isDisabled: store.isMutationLocked || aiCoordinator.isReviewing(domain: .cloudAndEmail)
      ) {
        hasTriggeredReview = true
        let inputs = store.filteredItems
          .prefix(CloudEmailAIReviewSupport.maxBatchItems)
          .map { item in
            CloudEmailAIReviewSupport.makeLocalCloudItemInput(
              item,
              safetyCheck: store.safetyChecksByPath[item.path]
            )
          }
        CloudEmailAIReviewSupport.triggerReview(
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          items: inputs,
          contextHint: "Assist local cloud Evict Local Copy vs Delete Everywhere decision"
        )
      }
    }
  }
}

/// 封装本地云盘工作区专用的 AI 批量审核横幅与安全勾选入口。
struct LocalCloudAIBatchBanner: View {
  @Bindable var store: CloudCleanupStore
  let hasTriggeredReview: Bool
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    if let aiCoordinator, !store.filteredItems.isEmpty {
      let itemIDs =
        aiCoordinator.verdictsByKey.isEmpty
        ? []
        : store.filteredItems.map(CloudEmailAIReviewSupport.localCloudItemID(for:))
      CloudEmailAIBatchBanner(
        coordinator: aiCoordinator,
        configActions: aiConfigActions,
        itemIDs: itemIDs,
        hasTriggeredReview: hasTriggeredReview,
        applySafeTitle: AIReviewLabels.selectSafeItemsButton,
        onApplySafe: store.isMutationLocked
          ? nil
          : {
            CloudEmailAIReviewSupport.applyAISafeLocalCloudSelection(
              to: store,
              coordinator: aiCoordinator
            )
          }
      )
    }
  }
}

/// 封装邮箱清理工作区专用的 AI 审核触发按钮，保持主视图文件紧凑在行数上限内。
struct MailCleanupAIReviewButton: View {
  @Bindable var store: MailCleanupStore
  @Binding var hasTriggeredReview: Bool
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    if let aiCoordinator, !store.filteredSenderGroups.isEmpty {
      AIReviewActionButton(
        L10n.tr("ai.w2c.action.reviewShort"),
        loadingTitle: AIReviewLabels.reviewingButton,
        tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
        isLoading: hasTriggeredReview && aiCoordinator.isReviewing(domain: .cloudAndEmail),
        isCompact: layout.narrow,
        isDisabled: store.isMutationLocked || aiCoordinator.isReviewing(domain: .cloudAndEmail)
      ) {
        hasTriggeredReview = true
        let inputs = CloudEmailAIReviewSupport.makeMailBatchInputs(
          rows: store.filteredSenderGroups,
          expandedSenderKeys: store.expandedSenderKeys
        )
        CloudEmailAIReviewSupport.triggerReview(
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          items: inputs,
          contextHint:
            "Metadata-only mail triage: flag invoices, receipts, bills, security or personal mail as Keep"
        )
      }
    }
  }
}

/// 封装邮箱清理工作区专用的 AI 批量审核横幅与严格安全勾选回调。
struct MailCleanupAIBatchBanner: View {
  @Bindable var store: MailCleanupStore
  let hasTriggeredReview: Bool
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    if let aiCoordinator, !store.filteredSenderGroups.isEmpty {
      CloudEmailAIBatchBanner(
        coordinator: aiCoordinator,
        configActions: aiConfigActions,
        itemIDs: CloudEmailAIReviewSupport.mailVisibleItemIDs(
          rows: store.filteredSenderGroups,
          expandedSenderKeys: store.expandedSenderKeys
        ),
        hasTriggeredReview: hasTriggeredReview,
        applySafeTitle: AIReviewLabels.selectSafeItemsButton,
        onApplySafe: store.isMutationLocked
          ? nil
          : {
            CloudEmailAIReviewSupport.applyAISafeMailSelection(
              to: store,
              coordinator: aiCoordinator
            )
          }
      )
    }
  }
}
