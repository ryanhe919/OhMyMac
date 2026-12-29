// 提供软件管理模块针对关联残留、孤立目录、应用安全与扩展插件的 AI 审核输入构建及安全勾选逻辑。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 汇总软件管理单个 AI 审核批次中五档结论等级的数量分布。
public struct SoftwareAIVerdictCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }

  /// 初始化软件管理 AI 审核结论计数快照。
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

/// 封装软件管理模块各子域模型到 AI 审核元数据输入的映射与安全勾选护栏。
public enum SoftwareAIReviewSupport {
  private static let maxOrphanSummaryPaths = 5  // 孤立残留分组提交给 AI 的摘要路径上限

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

  /// 将单条应用关联文件元数据转换为软件残留域 AI 审核输入对象。
  public static func makeArtifactInput(
    from artifact: AssociatedArtifact,
    relatedApp: SoftwareItem? = nil
  ) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "confidence": artifact.confidence.rawValue,
      "category": artifact.category.rawValue,
      "reason": artifact.reason,
      "is_protected": artifact.isProtected ? "true" : "false",
      "requires_admin": artifact.requiresAdmin ? "true" : "false",
      "safe_to_clean": artifact.safeToClean ? "true" : "false",
    ]
    if let relatedApp {
      metadata["related_app_name"] = relatedApp.name
      if let bundleID = relatedApp.bundleID, !bundleID.isEmpty {
        metadata["related_bundle_id"] = bundleID
      }
    }
    let actionSummary =
      artifact.isSelectableForRemoval
      ? L10n.tr("trash.confirm.move")
      : L10n.tr("cleaner.group.protectedBadge")
    return AIReviewItemInput(
      id: artifact.id,
      title: artifact.displayName,
      subtitle: relatedApp?.name ?? artifact.category.displayName,
      path: artifact.path,
      sizeBytes: artifact.sizeBytes,
      categoryLabel: artifact.category.displayName,
      riskOrConfidenceLabel: artifact.confidence.displayName,
      actionSummary: actionSummary,
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 将已卸载应用的孤立残留分组转换为软件残留域 AI 审核输入对象。
  public static func makeOrphanGroupInput(from group: OrphanLeftoverGroup) -> AIReviewItemInput {
    let pathsSummary = group.artifacts
      .prefix(maxOrphanSummaryPaths)
      .map(\.shortDisplayPath)
      .joined(separator: "; ")
    var metadata: [String: String] = [
      "confidence": group.confidence.rawValue,
      "artifact_count": "\(group.artifacts.count)",
      "paths_summary": pathsSummary,
      "has_protected": group.artifacts.contains(where: \.isProtected) ? "true" : "false",
      "requires_admin": group.artifacts.contains(where: \.requiresAdmin) ? "true" : "false",
    ]
    if let bundleID = group.bundleID, !bundleID.isEmpty {
      metadata["bundle_id"] = bundleID
    }
    return AIReviewItemInput(
      id: group.id,
      title: group.inferredName,
      subtitle: group.bundleID ?? group.confidence.displayName,
      path: group.artifacts.first?.path,
      sizeBytes: group.totalBytes,
      categoryLabel: L10n.tr("space.orphan.title"),
      riskOrConfidenceLabel: group.confidence.displayName,
      actionSummary: L10n.tr("trash.confirm.move"),
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 将已安装软件包的签名、公证、架构与来源信息转换为应用安全域 AI 审核输入对象。
  public static func makeSoftwareSecurityInput(from item: SoftwareItem) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "source": item.source.rawValue,
      "architecture": item.architecture.rawValue,
      "code_sign_status": item.codeSignStatus.rawValue,
      "notarization_status": item.notarizationStatus.rawValue,
      "is_legacy_32bit": item.isLegacy32Bit ? "true" : "false",
      "is_protected": item.isProtected ? "true" : "false",
    ]
    if let bundleID = item.bundleID, !bundleID.isEmpty {
      metadata["bundle_id"] = bundleID
    }
    if let version = item.version, !version.isEmpty {
      metadata["version"] = version
    }
    if let teamID = item.signingTeamID, !teamID.isEmpty {
      metadata["signing_team_id"] = teamID
    }
    return AIReviewItemInput(
      id: item.id,
      title: item.name,
      subtitle: item.bundleID ?? item.source.displayName,
      path: item.installPath,
      sizeBytes: item.diskBytes,
      categoryLabel: item.source.displayName,
      riskOrConfidenceLabel:
        "\(item.codeSignStatus.displayName) · \(item.notarizationStatus.displayName)",
      actionSummary: L10n.tr("inspector.security.section"),
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 将单个系统扩展、传统插件或浏览器扩展元数据转换为扩展审核域 AI 输入对象。
  public static func makeExtensionInput(from item: ExtensionItem) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "category": item.category.rawValue,
      "scope": item.scope.rawValue,
      "is_enabled": item.isEnabled ? "true" : "false",
      "can_toggle": item.canToggle ? "true" : "false",
      "can_remove": item.canRemove ? "true" : "false",
      "is_protected": item.isProtected ? "true" : "false",
    ]
    if let identifier = item.identifier, !identifier.isEmpty {
      metadata["identifier"] = identifier
    }
    if let hostAppName = item.hostAppName, !hostAppName.isEmpty {
      metadata["host_app_name"] = hostAppName
    }
    if let hostBundleID = item.hostBundleID, !hostBundleID.isEmpty {
      metadata["host_bundle_id"] = hostBundleID
    }
    if let browserName = item.browserName, !browserName.isEmpty {
      metadata["browser_name"] = browserName
    }
    if let extensionPoint = item.extensionPoint, !extensionPoint.isEmpty {
      metadata["extension_point"] = extensionPoint
    }
    if let version = item.version, !version.isEmpty {
      metadata["version"] = version
    }
    if let protectionReason = item.protectionReason, !protectionReason.isEmpty {
      metadata["protection_reason"] = protectionReason
    }
    let actionSummary =
      item.canRemove && !item.isProtected
      ? L10n.tr("ext.action.remove")
      : L10n.tr("ext.badge.readOnly")
    return AIReviewItemInput(
      id: item.id,
      title: item.name,
      subtitle: item.browserName ?? item.hostAppName ?? item.scope.displayName,
      path: item.path,
      sizeBytes: item.sizeBytes,
      categoryLabel: item.category.displayName,
      riskOrConfidenceLabel: item.scope.displayName,
      actionSummary: actionSummary,
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 按产物自身标识优先、孤立分组标识回退的顺序查询软件残留域 AI 审核结论。
  @MainActor
  public static func resolveTrashVerdict(
    for artifactID: String,
    request: TrashConfirmationRequest,
    coordinator: AIReviewCoordinator?
  ) -> AIReviewVerdict? {
    guard let coordinator else { return nil }
    if let direct = coordinator.verdict(for: artifactID, in: .softwareLeftovers) {
      return direct
    }
    let fallbackKey = request.aiLookupKey(for: artifactID)
    guard fallbackKey != artifactID else { return nil }
    return coordinator.verdict(for: fallbackKey, in: .softwareLeftovers)
  }

  /// 仅筛选 AI 判定安全且可安全移除的启发式关联文件标识集合。
  public static func safeSelectableHeuristicArtifactIDs(
    from artifacts: [AssociatedArtifact],
    aiSafeIDs: Set<String>
  ) -> Set<String> {
    Set(
      artifacts
        .filter { artifact in
          artifact.confidence == .heuristic
            && artifact.isSelectableForRemoval
            && aiSafeIDs.contains(artifact.id)
        }
        .map(\.id)
    )
  }

  /// 仅从 AI 判定安全的孤立残留分组中提取可安全移除的子文件路径标识集合。
  public static func safeSelectableOrphanArtifactIDs(
    from groups: [OrphanLeftoverGroup],
    aiSafeGroupIDs: Set<String>
  ) -> Set<String> {
    var selected: Set<String> = []
    for group in groups where aiSafeGroupIDs.contains(group.id) {
      for artifact in group.artifacts where artifact.isSelectableForRemoval {
        selected.insert(artifact.id)
      }
    }
    return selected
  }

  /// 统计一组 AI 审核结论在五个语义等级上的分布数量。
  public static func tally(_ verdicts: [AIReviewVerdict]) -> SoftwareAIVerdictCounts {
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
    return SoftwareAIVerdictCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }
}

extension SoftwareStore {
  /// 按 AI 判定安全的孤立残留分组集合补充勾选可安全移入废纸篓的子文件条目。
  @discardableResult
  public func applyAISafeOrphanSelection(
    groups: [OrphanLeftoverGroup],
    safeGroupIDs: Set<String>
  ) -> Int {
    let eligible = SoftwareAIReviewSupport.safeSelectableOrphanArtifactIDs(
      from: groups,
      aiSafeGroupIDs: safeGroupIDs
    )
    let before = selectedSpaceArtifactIDs.count
    selectedSpaceArtifactIDs.formUnion(eligible)
    return selectedSpaceArtifactIDs.count - before
  }
}
