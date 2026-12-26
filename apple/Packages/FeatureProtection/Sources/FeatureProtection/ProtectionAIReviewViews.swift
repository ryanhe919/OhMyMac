// 提供安全与隐私工作区复用的 AI 批量审核横幅、行级结论弹窗徽章及实时告警 AI 详情卡片组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示恶意软件、TCC 权限或隐私痕迹页面的 AI 批量审核进度、计数分布与可选安全勾选横幅。
struct ProtectionAIBatchBanner: View {
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let domain: AIReviewDomain
  let itemIDs: [String]
  let applySafeTitle: String?
  let onApplySafe: (() -> Void)?

  /// 初始化安全与隐私模块的 AI 批量审核横幅组件。
  init(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    domain: AIReviewDomain,
    itemIDs: [String],
    applySafeTitle: String? = nil,
    onApplySafe: (() -> Void)? = nil
  ) {
    self.coordinator = coordinator
    self.configActions = configActions
    self.domain = domain
    self.itemIDs = itemIDs
    self.applySafeTitle = applySafeTitle
    self.onApplySafe = onApplySafe
  }

  var body: some View {
    let counts = ProtectionAIReviewSupport.batchCounts(
      for: itemIDs,
      in: domain,
      coordinator: coordinator
    )
    let isReviewing = coordinator.isReviewing(domain: domain)
    let errorMessage = coordinator.domainErrors[domain]
    let summary = counts.total > 0 ? coordinator.domainBatchSummaries[domain] : nil
    let shouldShow =
      isReviewing || counts.total > 0 || (errorMessage != nil && !(errorMessage ?? "").isEmpty)

    if shouldShow {
      let showQuickSetup =
        errorMessage != nil && !coordinator.isActiveProviderConfigured && configActions != nil
      let caption = resolvedProviderCaption(counts: counts)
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
        providerCaption: caption,
        batchSummary: summary,
        errorMessage: errorMessage,
        isReviewing: isReviewing,
        progressText: AIReviewLabels.reviewingButton,
        applySafeTitle: applySafeTitle,
        onApplySafe: onApplySafe,
        secondaryActionTitle: showQuickSetup ? AIReviewLabels.quickSetupButton : nil,
        secondaryActionSystemImage: showQuickSetup ? "sparkles" : nil,
        onSecondaryAction: showQuickSetup ? { configActions?.openQuickSetup() } : nil,
        clearTooltip: AIReviewLabels.clearVerdictsButton,
        onClear: isReviewing ? nil : { coordinator.clearVerdicts(in: domain) }
      )
    }
  }

  /// 提取当前结果中首个条目结论对应的模型提供商标识文本。
  private func resolvedProviderCaption(counts: ProtectionAIReviewCounts) -> String? {
    guard counts.total > 0 else { return nil }
    for itemID in itemIDs {
      if let verdict = coordinator.verdict(for: itemID, in: domain) {
        return ProtectionAIReviewSupport.providerCaption(for: verdict)
      }
    }
    return nil
  }
}

/// 封装行级或卡片级 AI 审核结论弹窗徽章，点击展开摘要、理由与建议操作并支持单条复核刷新。
struct ProtectionAIVerdictBadge: View {
  let verdict: AIReviewVerdict
  let compact: Bool
  let isRefreshing: Bool
  let onRefresh: (() -> Void)?

  /// 初始化安全与隐私行级 AI 审核结论弹窗徽章。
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
      tone: ProtectionAIReviewSupport.verdictTone(for: verdict.verdict),
      verdictLabel: compact ? verdict.verdict.shortBadgeLabel : verdict.verdict.displayName,
      confidence: verdict.confidence,
      providerCaption: ProtectionAIReviewSupport.providerCaption(for: verdict),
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

/// 在实时恶意软件告警详情弹窗中提供按需 AI 研判触发按钮与结构化详情卡片区域。
struct ProtectionRealtimeAIReviewSection: View {
  let alert: RealtimeMalwareAlert
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let isDisabled: Bool

  var body: some View {
    let itemID = ProtectionAIReviewSupport.realtimeAlertItemID(for: alert)
    let verdict = coordinator.verdict(for: itemID, in: .protectionMalware)
    let isReviewing = coordinator.isReviewing(domain: .protectionMalware)
    let errorMessage = coordinator.domainErrors[.protectionMalware]

    VStack(alignment: .leading, spacing: 8) {
      if let verdict {
        AIReviewDetailCard(
          tone: ProtectionAIReviewSupport.verdictTone(for: verdict.verdict),
          verdictLabel: verdict.verdict.displayName,
          confidence: verdict.confidence,
          providerCaption: ProtectionAIReviewSupport.providerCaption(for: verdict),
          summary: verdict.summary,
          rationale: verdict.rationale,
          suggestedAction: verdict.suggestedAction,
          refreshTooltip: AIReviewLabels.reReviewButton,
          isRefreshing: isReviewing,
          onRefresh: isDisabled ? nil : { runReview() }
        )
      } else {
        HStack(spacing: 10) {
          AIReviewActionButton(
            L10n.tr("ai.w2c.action.reviewShort"),
            loadingTitle: AIReviewLabels.reviewingButton,
            tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
            isLoading: isReviewing,
            isCompact: true,
            isDisabled: isDisabled
          ) {
            runReview()
          }

          Text(AIReviewLabels.safetyAdvisoryNotice)
            .font(.system(size: 11))
            .foregroundStyle(OhMyMacTheme.detail)
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      if let errorMessage, !errorMessage.isEmpty {
        HStack(spacing: 8) {
          Text(errorMessage)
            .font(.system(size: 11.5))
            .foregroundStyle(OhMyMacTheme.dangerCoral)
            .fixedSize(horizontal: false, vertical: true)
          if !coordinator.isActiveProviderConfigured, let configActions {
            Button(AIReviewLabels.quickSetupButton) {
              configActions.openQuickSetup()
            }
            .buttonStyle(MacButtonStyle(.link))
            .fixedSize()
          }
        }
      }
    }
  }

  /// 对当前实时告警元数据发起单条 AI 复核。
  private func runReview() {
    let input = ProtectionAIReviewSupport.makeRealtimeAlertInput(alert)
    ProtectionAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: configActions,
      domain: .protectionMalware,
      items: [input],
      contextHint: "Realtime malware alert triage: assess false positive vs real threat"
    )
  }
}
