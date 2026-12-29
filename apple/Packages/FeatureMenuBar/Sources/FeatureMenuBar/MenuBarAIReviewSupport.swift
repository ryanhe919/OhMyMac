// 提供菜单栏废纸篓应用卸载残留弹窗的 AI 审核输入转换、结论统计、安全勾选护栏与辅助视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 汇总菜单栏废纸篓残留 AI 审核批次中五档结论等级的数量分布。
public struct MenuBarAIVerdictCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }

  /// 初始化菜单栏 AI 审核结论计数快照。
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

/// 封装废纸篓应用残留提议到软件残留域 AI 审核输入的转换与安全勾选护栏。
public enum MenuBarAIReviewSupport {
  public static let leftoversScopeKey = "menuBar.leftovers"  // 菜单栏废纸篓残留弹窗专属 AI 复核子作用域键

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

  /// 将废纸篓残留提议中的单条关联文件转换为带母应用上下文的纯元数据 AI 输入。
  public static func makeInput(
    from artifact: AssociatedArtifact,
    offer: TrashAppLeftoverOffer
  ) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "parent_app_name": offer.appName,
      "trashed_app_path": offer.trashedAppPath,
      "confidence": artifact.confidence.rawValue,
      "category": artifact.category.rawValue,
      "reason": artifact.reason,
      "is_protected": artifact.isProtected ? "true" : "false",
      "requires_admin": artifact.requiresAdmin ? "true" : "false",
      "safe_to_clean": artifact.safeToClean ? "true" : "false",
    ]
    if let bundleID = offer.bundleID, !bundleID.isEmpty {
      metadata["parent_bundle_id"] = bundleID
    }
    return AIReviewItemInput(
      id: artifact.id,
      title: artifact.displayName,
      subtitle: offer.bundleID.map { "\(offer.appName) (\($0))" } ?? offer.appName,
      path: artifact.path,
      sizeBytes: artifact.sizeBytes,
      categoryLabel: artifact.category.displayName,
      riskOrConfidenceLabel: artifact.confidence.displayName,
      actionSummary: L10n.tr("menubar.daemon.trashSheet.confirm"),
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 将废纸篓残留提议的全部或仅可勾选残留路径批量转换为 AI 审核输入数组。
  public static func makeInputs(
    from offer: TrashAppLeftoverOffer,
    selectableOnly: Bool = false
  ) -> [AIReviewItemInput] {
    let source =
      selectableOnly
      ? offer.leftoverPaths.filter(\.isSelectableForLeftoverRemoval)
      : offer.leftoverPaths
    return source.map { makeInput(from: $0, offer: offer) }
  }

  /// 仅提取 AI 判定安全且符合残留安全移除条件（非受保护、非提权、非应用本体）的条目 ID 集合。
  public static func safeSelectableArtifactIDs(
    from offer: TrashAppLeftoverOffer,
    aiSafeIDs: Set<String>
  ) -> Set<String> {
    Set(
      offer.leftoverPaths
        .filter { artifact in
          artifact.isSelectableForLeftoverRemoval && aiSafeIDs.contains(artifact.id)
        }
        .map(\.id)
    )
  }

  /// 将通过安全护栏校验的 AI 安全残留 ID 集合合并至当前已选集合而不触发任何删除。
  public static func mergeAISafeSelection(
    current: Set<String>,
    offer: TrashAppLeftoverOffer,
    aiSafeIDs: Set<String>
  ) -> Set<String> {
    current.union(safeSelectableArtifactIDs(from: offer, aiSafeIDs: aiSafeIDs))
  }

  /// 统计一组 AI 审核结论在五个语义等级上的分布数量。
  public static func tally(_ verdicts: [AIReviewVerdict]) -> MenuBarAIVerdictCounts {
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
    return MenuBarAIVerdictCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }
}

/// 封装废纸篓残留弹窗单行使用的紧凑 AI 审核结论浮层徽章。
struct MenuBarVerdictPopoverBadgeView: View {
  let verdict: AIReviewVerdict

  var body: some View {
    AIReviewVerdictPopoverBadge(
      tone: MenuBarAIReviewSupport.tone(for: verdict.verdict),
      verdictLabel: verdict.verdict.shortBadgeLabel,
      confidence: verdict.confidence,
      providerCaption: MenuBarAIReviewSupport.providerCaption(for: verdict),
      summary: verdict.summary,
      rationale: verdict.rationale,
      suggestedAction: verdict.suggestedAction,
      compact: true
    )
  }
}

/// 渲染废纸篓残留弹窗内紧随全选栏下方的 AI 审核状态与安全勾选横幅。
struct MenuBarLeftoversAIBannerView: View {
  let offer: TrashAppLeftoverOffer
  let selectableArtifacts: [AssociatedArtifact]
  let coordinator: AIReviewCoordinator
  let configActions: AIConfigActions?
  let pendingReviewCount: Int
  @Binding var showUnconfiguredNotice: Bool
  let onApplySafeSelection: (Set<String>) -> Void

  var body: some View {
    let scopeKey = MenuBarAIReviewSupport.leftoversScopeKey
    let itemIDs = selectableArtifacts.map(\.id)
    let isReviewing = coordinator.isReviewing(domain: .softwareLeftovers, scopeKey: scopeKey)
    let visibleVerdicts = itemIDs.compactMap {
      coordinator.verdict(for: $0, in: .softwareLeftovers, scopeKey: scopeKey)
    }
    let counts = MenuBarAIReviewSupport.tally(visibleVerdicts)
    let errorMessage = coordinator.domainError(for: .softwareLeftovers, scopeKey: scopeKey)
    let resolvedError =
      errorMessage
      ?? (showUnconfiguredNotice && !coordinator.isActiveProviderConfigured
        ? AIReviewLabels.unconfiguredBannerMessage : nil)

    if isReviewing || counts.total > 0 || resolvedError != nil {
      let aiSafeIDs = coordinator.safeItemIDs(
        among: itemIDs,
        in: .softwareLeftovers,
        scopeKey: scopeKey
      )
      let safeSelectable = MenuBarAIReviewSupport.safeSelectableArtifactIDs(
        from: offer,
        aiSafeIDs: aiSafeIDs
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
        providerCaption: MenuBarAIReviewSupport.activeProviderCaption(for: coordinator),
        batchSummary: coordinator.batchSummary(for: .softwareLeftovers, scopeKey: scopeKey),
        errorMessage: resolvedError,
        isReviewing: isReviewing,
        progressText: pendingReviewCount > 0
          ? L10n.tr("ai.w2b.reviewingCount", Int64(pendingReviewCount))
          : AIReviewLabels.reviewingButton,
        applySafeTitle: safeSelectable.isEmpty ? nil : AIReviewLabels.selectSafeItemsButton,
        onApplySafe: safeSelectable.isEmpty
          ? nil
          : {
            onApplySafeSelection(aiSafeIDs)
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
          coordinator.clearVerdicts(in: .softwareLeftovers, scopeKey: scopeKey)
        }
      )
    }
  }
}
