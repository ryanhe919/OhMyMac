// 提供智能养护模块跳过待复核项与高优先级建议的 AI 审核输入提取、结论统计及抽屉展示组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 封装单条参与智能养护统一 AI 复核的待复核条目、来源模块路由与提交输入。
public struct SmartCareAIReviewTarget: Identifiable, Hashable, Sendable {
  public let id: String
  public let title: String
  public let subtitle: String
  public let targetSection: String
  public let input: AIReviewItemInput

  /// 初始化智能养护统一 AI 复核目标条目。
  public init(
    id: String,
    title: String,
    subtitle: String,
    targetSection: String,
    input: AIReviewItemInput
  ) {
    self.id = id
    self.title = title
    self.subtitle = subtitle
    self.targetSection = targetSection
    self.input = input
  }
}

/// 汇总智能养护统一 AI 审核批次中五档结论等级的数量分布。
public struct SmartCareAIVerdictCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }

  /// 初始化智能养护 AI 审核结论计数快照。
  public init(
    safe: Int = 0,
    caution: Int = 0,
    keep: Int = 0,
    suspicious: Int = 0,
    uncertain: Int = 0
  ) {
    self.safe = safe
    self.caution = caution
    self.keep = keep
    self.suspicious = suspicious
    self.uncertain = uncertain
  }
}

/// 负责从智能养护报告中抽取未纳入一键安全清理的待复核项及高优先级建议并映射为 AI 输入。
public enum SmartCareAIReviewSupport {
  /// 将核心层 AI 结论枚举映射为纯展示层语义色调。
  public static func tone(for kind: AIReviewVerdictKind) -> AIVerdictTone {
    switch kind {
    case .safeToProceed:
      return .safe
    case .reviewCarefully:
      return .caution
    case .recommendKeep:
      return .keep
    case .suspicious:
      return .suspicious
    case .uncertain:
      return .uncertain
    }
  }

  /// 生成单条 AI 结论对应的模型提供商与模型标识来源文案。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 生成当前激活 AI 提供商与生效模型的来源说明文案。
  @MainActor
  public static func activeProviderCaption(for coordinator: AIReviewCoordinator) -> String {
    "\(coordinator.config.activeProvider.displayName) · \(coordinator.activeModelID())"
  }

  /// 从智能养护扫描报告中提取全部被一键安全清理跳过的非安全、待复核及不可逆条目。
  @MainActor
  public static func skippedReviewItems(from report: SmartCareReport?) -> [CleanupItem] {
    guard let report, let cleanup = report.cleanupReport else { return [] }
    let safeAllowed = Set(report.safeActionableItemIDs)
    return cleanup.items.filter { item in
      guard !item.isGroupPrimary else { return false }
      if item.risk == .reviewRequired || item.action.isIrreversibleCLI
        || item.action.isDestructiveSystemAction
      {
        return true
      }
      return item.isSelectable
        && (!safeAllowed.contains(item.id) || !SmartCareStore.isSafeForOneClickExecution(item))
    }
  }

  /// 从智能养护报告中筛选高优先级养护建议条目。
  public static func highPriorityRecommendations(
    from report: SmartCareReport?
  ) -> [SmartCareRecommendation] {
    report?.recommendations.filter { $0.priority == .high } ?? []
  }

  /// 将跳过的待复核清理条目与高优先级建议统一构建为带模块路由信息的 AI 审核目标列表。
  @MainActor
  public static func reviewTargets(from report: SmartCareReport?) -> [SmartCareAIReviewTarget] {
    var targets: [SmartCareAIReviewTarget] = []
    for item in skippedReviewItems(from: report) {
      let section = item.category.isDeclutterCategory ? "clutter" : "deep_cleanup"
      let input = makeSkippedItemInput(from: item, targetSection: section)
      targets.append(
        SmartCareAIReviewTarget(
          id: item.id,
          title: item.title,
          subtitle: item.subcategory,
          targetSection: section,
          input: input
        )
      )
    }
    for rec in highPriorityRecommendations(from: report) {
      let recID = "rec::\(rec.id)"
      let input = makeRecommendationInput(from: rec, id: recID)
      targets.append(
        SmartCareAIReviewTarget(
          id: recID,
          title: rec.title,
          subtitle: rec.priority.displayName,
          targetSection: rec.targetSection,
          input: input
        )
      )
    }
    return targets
  }

  /// 直接提取当前智能养护报告需要提交给 AI 复核的全部纯元数据输入数组。
  @MainActor
  public static func makeInputs(from report: SmartCareReport?) -> [AIReviewItemInput] {
    reviewTargets(from: report).map(\.input)
  }

  /// 统计一组 AI 审核结论在五个语义等级上的分布数量。
  public static func tally(_ verdicts: [AIReviewVerdict]) -> SmartCareAIVerdictCounts {
    var safe = 0
    var caution = 0
    var keep = 0
    var suspicious = 0
    var uncertain = 0
    for verdict in verdicts {
      switch verdict.verdict {
      case .safeToProceed:
        safe += 1
      case .reviewCarefully:
        caution += 1
      case .recommendKeep:
        keep += 1
      case .suspicious:
        suspicious += 1
      case .uncertain:
        uncertain += 1
      }
    }
    return SmartCareAIVerdictCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }

  /// 将单条被跳过的深度清理条目转换为智能养护综合审核域的纯元数据输入。
  private static func makeSkippedItemInput(
    from item: CleanupItem,
    targetSection: String
  ) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "source_kind": "skipped_cleanup_item",
      "category_id": item.category.rawValue,
      "risk_level": item.risk.rawValue,
      "action_kind": item.action.rawValue,
      "is_irreversible_cli": item.action.isIrreversibleCLI ? "true" : "false",
      "target_section": targetSection,
      "reason": item.reason,
    ]
    if let days = item.inactiveDays {
      metadata["inactive_days"] = "\(days)"
    }
    if let hint = item.rebuildHint, !hint.isEmpty {
      metadata["rebuild_hint"] = hint
    }
    if let protection = item.protectionReason, !protection.isEmpty {
      metadata["protection_reason"] = protection
    }
    return AIReviewItemInput(
      id: item.id,
      title: item.title,
      subtitle: item.subcategory,
      path: item.isFilesystemPath ? item.targetPath : nil,
      sizeBytes: item.sizeBytes,
      categoryLabel: "\(item.category.displayName) / \(item.subcategory)",
      riskOrConfidenceLabel: item.risk.displayName,
      actionSummary: item.action.displayName,
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 将单条高优先级智能养护建议转换为综合审核域的纯元数据输入。
  private static func makeRecommendationInput(
    from rec: SmartCareRecommendation,
    id: String
  ) -> AIReviewItemInput {
    AIReviewItemInput(
      id: id,
      title: rec.title,
      subtitle: rec.detail,
      path: nil,
      sizeBytes: nil,
      categoryLabel: L10n.tr("assistant.title"),
      riskOrConfidenceLabel: rec.priority.displayName,
      actionSummary: rec.targetSection,
      metadata: [
        "source_kind": "high_priority_recommendation",
        "priority": rec.priority.rawValue,
        "target_section": rec.targetSection,
        "detail": rec.detail,
      ],
      thumbnailJPEGData: nil
    )
  }
}

/// 渲染智能养护主页与助手抽屉共用的 AI 批量审核进度、计数分布与快捷跳转横幅。
struct SmartCareAIBatchBannerView: View {
  let targets: [SmartCareAIReviewTarget]
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let pendingReviewCount: Int
  @Binding var showUnconfiguredNotice: Bool
  let secondaryButtonTitle: String?
  let onSecondaryButton: (() -> Void)?

  var body: some View {
    let isReviewing = coordinator.isReviewing(domain: .smartCareSummary)
    let visibleVerdicts = targets.compactMap {
      coordinator.verdict(for: $0.id, in: .smartCareSummary)
    }
    let counts = SmartCareAIReviewSupport.tally(visibleVerdicts)
    let errorMessage = coordinator.domainErrors[.smartCareSummary]
    let resolvedError =
      errorMessage
      ?? (showUnconfiguredNotice && !coordinator.isActiveProviderConfigured
        ? AIReviewLabels.unconfiguredBannerMessage : nil)

    if isReviewing || counts.total > 0 || resolvedError != nil {
      let needsSetup = !coordinator.isActiveProviderConfigured && configActions != nil
      let resolvedSecondaryTitle =
        needsSetup ? AIReviewLabels.quickSetupButton : secondaryButtonTitle
      let resolvedSecondaryIcon = needsSetup ? "sparkles" : "arrow.right"
      let resolvedSecondaryAction: (() -> Void)? =
        needsSetup
        ? { configActions?.openQuickSetup() }
        : onSecondaryButton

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
        providerCaption: SmartCareAIReviewSupport.activeProviderCaption(for: coordinator),
        batchSummary: coordinator.domainBatchSummaries[.smartCareSummary],
        errorMessage: resolvedError,
        isReviewing: isReviewing,
        progressText: pendingReviewCount > 0
          ? L10n.tr("ai.w2b.reviewingCount", Int64(pendingReviewCount))
          : AIReviewLabels.reviewingButton,
        secondaryActionTitle: resolvedSecondaryTitle,
        secondaryActionSystemImage: resolvedSecondaryTitle == nil ? nil : resolvedSecondaryIcon,
        onSecondaryAction: resolvedSecondaryAction,
        clearTitle: AIReviewLabels.clearVerdictsButton,
        onClear: {
          showUnconfiguredNotice = false
          coordinator.clearVerdicts(in: .smartCareSummary)
        }
      )
    }
  }
}

/// 在智能助手抽屉中展示跳过待复核项的 AI 审核入口、批次横幅及带模块跳转链接的结论卡片组。
struct AssistantAIReviewSection: View {
  let report: SmartCareReport?
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let onNavigateSection: (String) -> Void
  let onClose: () -> Void
  @State private var showUnconfiguredNotice = false
  @State private var pendingReviewCount = 0

  var body: some View {
    let targets = SmartCareAIReviewSupport.reviewTargets(from: report)
    let reviewedPairs: [(target: SmartCareAIReviewTarget, verdict: AIReviewVerdict)] =
      targets.compactMap { target in
        guard let verdict = coordinator.verdict(for: target.id, in: .smartCareSummary) else {
          return nil
        }
        return (target, verdict)
      }

    if !targets.isEmpty || !reviewedPairs.isEmpty
      || coordinator.isReviewing(domain: .smartCareSummary)
    {
      VStack(alignment: .leading, spacing: 10) {
        if !targets.isEmpty {
          AIReviewActionButton(
            L10n.tr("ai.w2b.smartCare.reviewSkippedButton"),
            loadingTitle: AIReviewLabels.reviewingButton,
            tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
            isLoading: coordinator.isReviewing(domain: .smartCareSummary),
            isCompact: false,
            isProminent: reviewedPairs.isEmpty
          ) {
            triggerReview(targets: targets)
          }
        }

        SmartCareAIBatchBannerView(
          targets: targets,
          coordinator: coordinator,
          configActions: configActions,
          pendingReviewCount: pendingReviewCount,
          showUnconfiguredNotice: $showUnconfiguredNotice,
          secondaryButtonTitle: nil,
          onSecondaryButton: nil
        )

        if !reviewedPairs.isEmpty {
          Text(L10n.tr("ai.w2b.smartCare.verdictsSectionTitle", Int64(reviewedPairs.count)))
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(OhMyMacTheme.detail)

          ForEach(reviewedPairs, id: \.target.id) { pair in
            AIReviewDetailCard(
              tone: SmartCareAIReviewSupport.tone(for: pair.verdict.verdict),
              verdictLabel: pair.verdict.verdict.shortBadgeLabel,
              confidence: pair.verdict.confidence,
              providerCaption: SmartCareAIReviewSupport.providerCaption(for: pair.verdict),
              summary: "\(pair.target.title) — \(pair.verdict.summary)",
              rationale: pair.verdict.rationale,
              suggestedAction: pair.verdict.suggestedAction,
              actionTitle: L10n.tr("assistant.action.go"),
              actionSystemImage: "arrow.right",
              onAction: {
                onNavigateSection(pair.target.targetSection)
                onClose()
              }
            )
          }
        }
      }
    }
  }

  /// 触发智能养护跳过待复核项与高优先级建议的批量 AI 审核。
  private func triggerReview(targets: [SmartCareAIReviewTarget]) {
    guard !targets.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let configActions {
        configActions.openQuickSetup()
      } else {
        showUnconfiguredNotice = true
      }
      return
    }
    showUnconfiguredNotice = false
    pendingReviewCount = targets.count
    let inputs = targets.map(\.input)
    Task {
      await coordinator.review(domain: .smartCareSummary, items: inputs)
      pendingReviewCount = 0
    }
  }
}
