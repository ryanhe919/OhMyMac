// 提供深度清理模块的 AI 审核输入映射、结论统计、视图辅助组件与安全勾选衔接。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 汇总深度清理批次中各类 AI 审核结论的数量分布。
public struct CleanupAIVerdictCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }

  /// 初始化深度清理 AI 审核结论计数快照。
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

/// 封装深度清理候选条目与统一 AI 复核引擎之间的元数据转换和目标筛选逻辑。
public enum CleanupAIReviewSupport {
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

  /// 生成展示模型提供商与模型标识的紧凑来源文案。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 生成当前激活 AI 提供商与生效模型的来源说明文案。
  @MainActor
  public static func activeProviderCaption(for coordinator: AIReviewCoordinator) -> String {
    "\(coordinator.config.activeProvider.displayName) · \(coordinator.activeModelID())"
  }

  /// 将单个深度清理条目转换为仅含元数据的 AI 审核输入对象。
  public static func makeItemInput(from item: CleanupItem) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "category_id": item.category.rawValue,
      "risk_level": item.risk.rawValue,
      "action_kind": item.action.rawValue,
      "is_group_primary": item.isGroupPrimary ? "true" : "false",
      "reason": item.reason,
    ]
    if let days = item.inactiveDays {
      metadata["inactive_days"] = "\(days)"
    }
    if let rebuildHint = item.rebuildHint, !rebuildHint.isEmpty {
      metadata["rebuild_hint"] = rebuildHint
    }
    if let projectRoot = item.projectRoot, !projectRoot.isEmpty {
      metadata["project_root"] = projectRoot
    }
    if let protectionReason = item.protectionReason, !protectionReason.isEmpty {
      metadata["protection_reason"] = protectionReason
    }
    if !item.isFilesystemPath {
      metadata["resource_id"] = item.resourceID
    }
    if !item.metadataNotes.isEmpty {
      metadata["metadata_notes"] = item.metadataNotes.joined(separator: "; ")
    }
    let riskLabel =
      item.isGroupPrimary
      ? "\(item.risk.displayName) (primary)"
      : item.risk.displayName
    return AIReviewItemInput(
      id: item.id,
      title: item.title,
      subtitle: item.subcategory,
      path: item.isFilesystemPath ? item.targetPath : nil,
      sizeBytes: item.sizeBytes,
      categoryLabel: "\(item.category.displayName) / \(item.subcategory)",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: item.action.displayName,
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 批量将深度清理条目数组映射为 AI 审核输入数组。
  public static func makeInputs(from items: [CleanupItem]) -> [AIReviewItemInput] {
    items.map(makeItemInput(from:))
  }

  /// 筛选当前可见条目中优先需要 AI 审核的待复核或不可逆命令行条目，若无则回退全部可勾选项。
  public static func batchTargets(from visibleItems: [CleanupItem]) -> [CleanupItem] {
    let selectable = visibleItems.filter(\.isSelectable)
    let priority = selectable.filter {
      $0.risk == .reviewRequired || $0.action.isIrreversibleCLI
    }
    return priority.isEmpty ? selectable : priority
  }

  /// 统计一组 AI 审核结论在五个语义等级上的分布数量。
  public static func tally(_ verdicts: [AIReviewVerdict]) -> CleanupAIVerdictCounts {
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
    return CleanupAIVerdictCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }

  /// 从已勾选清理条目中提取被 AI 标记为建议保留或可疑的告警条目列表。
  @MainActor
  public static func cautionVerdicts(
    for items: [CleanupItem],
    in coordinator: AIReviewCoordinator
  ) -> [(item: CleanupItem, verdict: AIReviewVerdict)] {
    items.compactMap { item in
      guard let verdict = coordinator.verdict(for: item.id, in: .deepCleanup) else {
        return nil
      }
      guard verdict.verdict == .recommendKeep || verdict.verdict == .suspicious else {
        return nil
      }
      return (item, verdict)
    }
  }
}

/// 封装行级与确认弹窗共用的紧凑型 AI 审核结论浮层徽章。
struct CleanupVerdictPopoverBadgeView: View {
  let verdict: AIReviewVerdict
  let compact: Bool

  /// 初始化深度清理条目的紧凑 AI 审核结论浮层徽章。
  init(verdict: AIReviewVerdict, compact: Bool = true) {
    self.verdict = verdict
    self.compact = compact
  }

  var body: some View {
    AIReviewVerdictPopoverBadge(
      tone: CleanupAIReviewSupport.tone(for: verdict.verdict),
      verdictLabel: verdict.verdict.shortBadgeLabel,
      confidence: verdict.confidence,
      providerCaption: CleanupAIReviewSupport.providerCaption(for: verdict),
      summary: verdict.summary,
      rationale: verdict.rationale,
      suggestedAction: verdict.suggestedAction,
      compact: compact
    )
  }
}

/// 展示深度清理工具栏下方的 AI 批量审核进度、结论分布与一键按建议勾选安全项横幅。
struct CleanupAIBatchBannerSection: View {
  let store: CleanupStore
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let pendingReviewCount: Int
  @Binding var showUnconfiguredNotice: Bool

  var body: some View {
    let isReviewing = coordinator.isReviewing(domain: .deepCleanup)
    let visibleVerdicts = store.filteredItems.compactMap {
      coordinator.verdict(for: $0.id, in: .deepCleanup)
    }
    let counts = CleanupAIReviewSupport.tally(visibleVerdicts)
    let errorMessage = coordinator.domainErrors[.deepCleanup]
    let resolvedError =
      errorMessage
      ?? (showUnconfiguredNotice && !coordinator.isActiveProviderConfigured
        ? AIReviewLabels.unconfiguredBannerMessage : nil)
    let shouldShow =
      isReviewing || counts.total > 0 || resolvedError != nil

    if shouldShow {
      let safeIDs = coordinator.safeItemIDs(
        among: store.filteredItems.map(\.id),
        in: .deepCleanup
      )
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
        providerCaption: CleanupAIReviewSupport.activeProviderCaption(for: coordinator),
        batchSummary: coordinator.domainBatchSummaries[.deepCleanup],
        errorMessage: resolvedError,
        isReviewing: isReviewing,
        progressText: pendingReviewCount > 0
          ? L10n.tr("ai.w2b.reviewingCount", Int64(pendingReviewCount))
          : AIReviewLabels.reviewingButton,
        applySafeTitle: safeIDs.isEmpty ? nil : AIReviewLabels.selectSafeItemsButton,
        onApplySafe: safeIDs.isEmpty
          ? nil
          : {
            store.applyAISafeSelection(safeIDs: safeIDs)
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
          coordinator.clearVerdicts(in: .deepCleanup)
        }
      )
    }
  }
}

/// 展示深度清理右侧检查器中的单条 AI 审核触发按钮与完整结论详情卡片。
struct CleanupInspectorAIReviewSection: View {
  let item: CleanupItem
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  @State private var showUnconfiguredNotice = false

  var body: some View {
    let verdict = coordinator.verdict(for: item.id, in: .deepCleanup)
    let isReviewing = coordinator.isReviewing(domain: .deepCleanup)

    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        Text(AIReviewLabels.verdictDetailTitle)
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(.secondary)
        Spacer(minLength: 4)
        AIReviewActionButton(
          verdict == nil ? AIReviewLabels.reviewButton : AIReviewLabels.reReviewButton,
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: L10n.tr("ai.w2b.reviewSingleTooltip"),
          isLoading: isReviewing,
          isCompact: true,
          action: triggerSingleReview
        )
      }

      if showUnconfiguredNotice && !coordinator.isActiveProviderConfigured {
        Text(AIReviewLabels.unconfiguredBannerMessage)
          .font(.system(size: 11.5))
          .foregroundStyle(OhMyMacTheme.brewAmber)
          .fixedSize(horizontal: false, vertical: true)
      }

      if let verdict {
        AIReviewDetailCard(
          tone: CleanupAIReviewSupport.tone(for: verdict.verdict),
          verdictLabel: verdict.verdict.displayName,
          confidence: verdict.confidence,
          providerCaption: CleanupAIReviewSupport.providerCaption(for: verdict),
          summary: verdict.summary,
          rationale: verdict.rationale,
          suggestedAction: verdict.suggestedAction,
          refreshTooltip: AIReviewLabels.reReviewButton,
          isRefreshing: isReviewing,
          onRefresh: triggerSingleReview
        )
      }
    }
  }

  /// 校验 AI 提供商配置状态并对当前检查的单个清理条目发起复核。
  private func triggerSingleReview() {
    guard coordinator.isActiveProviderConfigured else {
      if let configActions {
        configActions.openQuickSetup()
      } else {
        showUnconfiguredNotice = true
      }
      return
    }
    showUnconfiguredNotice = false
    let input = CleanupAIReviewSupport.makeItemInput(from: item)
    Task {
      await coordinator.review(domain: .deepCleanup, items: [input])
    }
  }
}

/// 在清理确认弹窗内高亮提示已勾选项中存在被 AI 建议保留或标记可疑的条目。
struct CleanupConfirmAIWarningStrip: View {
  let cautionPairs: [(item: CleanupItem, verdict: AIReviewVerdict)]

  var body: some View {
    let hasSuspicious = cautionPairs.contains { $0.verdict.verdict == .suspicious }
    let tint = hasSuspicious ? OhMyMacTheme.dangerCoral : OhMyMacTheme.brewAmber

    GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: tint, isHighlighted: true) {
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 7) {
          Image(systemName: hasSuspicious ? "xmark.shield.fill" : "exclamationmark.triangle.fill")
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(tint)
          Text(L10n.tr("ai.w2b.cleanup.confirmWarningTitle", Int64(cautionPairs.count)))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(tint)
        }

        Text(L10n.tr("ai.w2b.cleanup.confirmWarningHint"))
          .font(.system(size: 11.5))
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)

        ForEach(cautionPairs.prefix(3), id: \.item.id) { pair in
          HStack(spacing: 6) {
            TruncatedTooltipText(pair.item.title, font: .system(size: 11.5, weight: .medium))
            Spacer(minLength: 4)
            CleanupVerdictPopoverBadgeView(verdict: pair.verdict, compact: true)
          }
        }
      }
    }
  }
}
