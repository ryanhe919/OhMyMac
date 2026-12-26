// 提供软件管理模块共用的 AI 审核徽章、批量结果横幅、安全详情卡片与废纸篓告警视图组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 封装软件管理各列表行及弹窗共用的紧凑 AI 审核结论弹窗徽章。
struct SoftwareVerdictPopoverBadgeView: View {
  let verdict: AIReviewVerdict
  let compact: Bool

  /// 初始化软件管理模块条目的 AI 结论弹窗徽章。
  init(verdict: AIReviewVerdict, compact: Bool = true) {
    self.verdict = verdict
    self.compact = compact
  }

  var body: some View {
    AIReviewVerdictPopoverBadge(
      tone: SoftwareAIReviewSupport.tone(for: verdict.verdict),
      verdictLabel: verdict.verdict.shortBadgeLabel,
      confidence: verdict.confidence,
      providerCaption: SoftwareAIReviewSupport.providerCaption(for: verdict),
      summary: verdict.summary,
      rationale: verdict.rationale,
      suggestedAction: verdict.suggestedAction,
      compact: compact
    )
  }
}

/// 渲染软件残留、孤立目录或扩展管理区域的 AI 批量审核进度、计数分布与快捷操作横幅。
struct SoftwareAIBatchBannerView: View {
  let domain: AIReviewDomain
  let itemIDs: [String]
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let pendingReviewCount: Int
  @Binding var showUnconfiguredNotice: Bool
  let onApplySafe: ((Set<String>) -> Void)?

  var body: some View {
    let isReviewing = coordinator.isReviewing(domain: domain)
    let visibleVerdicts = itemIDs.compactMap { coordinator.verdict(for: $0, in: domain) }
    let counts = SoftwareAIReviewSupport.tally(visibleVerdicts)
    let errorMessage = coordinator.domainErrors[domain]
    let resolvedError =
      errorMessage
      ?? (showUnconfiguredNotice && !coordinator.isActiveProviderConfigured
        ? AIReviewLabels.unconfiguredBannerMessage : nil)

    if isReviewing || counts.total > 0 || resolvedError != nil {
      let safeIDs = coordinator.safeItemIDs(among: itemIDs, in: domain)
      let canApply = onApplySafe != nil && !safeIDs.isEmpty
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
        providerCaption: SoftwareAIReviewSupport.activeProviderCaption(for: coordinator),
        batchSummary: coordinator.domainBatchSummaries[domain],
        errorMessage: resolvedError,
        isReviewing: isReviewing,
        progressText: pendingReviewCount > 0
          ? L10n.tr("ai.w2b.reviewingCount", Int64(pendingReviewCount))
          : AIReviewLabels.reviewingButton,
        applySafeTitle: canApply ? AIReviewLabels.selectSafeItemsButton : nil,
        onApplySafe: canApply
          ? {
            onApplySafe?(safeIDs)
          }
          : nil,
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
          coordinator.clearVerdicts(in: domain)
        }
      )
    }
  }
}

/// 在废纸篓确认弹窗中提醒用户当前待移除清单包含 AI 建议保留或可疑文件。
struct SoftwareTrashAIWarningStrip: View {
  let cautionCount: Int
  let hasSuspicious: Bool

  var body: some View {
    let tint = hasSuspicious ? OhMyMacTheme.dangerCoral : OhMyMacTheme.brewAmber
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: hasSuspicious ? "xmark.shield.fill" : "exclamationmark.triangle.fill")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(tint)
        .padding(.top, 1)
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("ai.w2b.cleanup.confirmWarningTitle", Int64(cautionCount)))
          .font(.system(size: 12, weight: .semibold))
          .foregroundStyle(tint)
        Text(L10n.tr("ai.w2b.cleanup.confirmWarningHint"))
          .font(.system(size: 11.5))
          .foregroundStyle(OhMyMacTheme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      tint.opacity(0.10),
      in: RoundedRectangle(cornerRadius: 11, style: .continuous)
    )
    .overlay(
      RoundedRectangle(cornerRadius: 11, style: .continuous)
        .strokeBorder(tint.opacity(0.28), lineWidth: 0.75)
    )
  }
}
