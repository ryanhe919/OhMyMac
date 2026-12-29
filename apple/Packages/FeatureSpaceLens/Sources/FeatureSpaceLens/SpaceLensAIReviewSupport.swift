// 提供空间透镜节点、待清理清单与文件粉碎机目标的纯元数据 AI 复核构造器与风险提醒逻辑。

import CryptoKit
import Foundation
import OhMyMacCore
import OhMyMacUI

/// 汇总空间透镜或文件粉碎机目标集合在各档 AI 审核结论下的分布统计。
public struct SpaceLensAIReviewCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  /// 初始化空间透镜与粉碎机各档 AI 审核结论计数。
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

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }
}

/// 封装空间透镜节点、跨层级待清理队列与文件粉碎机目标的纯元数据 AI 复核辅助工具。
public enum SpaceLensAIReviewSupport {
  public static let maxBatchItems = 35  // 单次批量提交 AI 审核的最大目录或文件条目上限
  public static let explorerScopeKey = "spaceLens.explorer"  // 空间透镜目录浏览器节点识别独立 AI 审核作用域键
  public static let queueScopeKey = "spaceLens.queue"  // 空间透镜待清理队列复核独立 AI 审核作用域键
  public static let shredderScopeKey = "spaceLens.shredder"  // 文件粉碎机销毁预核验独立 AI 审核作用域键

  /// 将核心审阅结论等级映射为界面语义配色档位。
  public static func verdictTone(for kind: AIReviewVerdictKind) -> AIVerdictTone {
    switch kind {
    case .safeToProceed: .safe
    case .reviewCarefully: .caution
    case .recommendKeep: .keep
    case .suspicious: .suspicious
    case .uncertain: .uncertain
    }
  }

  /// 生成模型提供商与模型名称合并展示说明。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 按规范路径哈希生成空间透镜节点与待清理队列共享的脱敏 AI 缓存标识。
  public static func nodeItemID(forPath path: String) -> String {
    "node:\(stablePathDigest(path))"
  }

  /// 为单条空间透镜目录树节点生成稳定 AI 缓存标识。
  public static func nodeItemID(for node: SpaceLensNode) -> String {
    nodeItemID(forPath: node.path)
  }

  /// 为单条待清理队列条目生成与节点共享的稳定 AI 缓存标识。
  public static func queueItemID(for item: SpaceLensQueueItem) -> String {
    nodeItemID(forPath: item.path)
  }

  /// 为文件粉碎机目标生成独立前缀且不含明文用户名的脱敏 AI 缓存标识。
  public static func shredTargetItemID(for target: ShredTargetInspection) -> String {
    "shred:\(stablePathDigest(target.path))"
  }

  /// 从空间透镜节点构造纯元数据 AI 识别输入（绝不读取磁盘文件正文内容）。
  public static func makeNodeInput(_ node: SpaceLensNode) -> AIReviewItemInput {
    let sharePct = String(format: "%.1f%%", min(max(node.shareOfParent * 100.0, 0), 100))
    let riskLabel = nodeRiskLabel(for: node)
    var metadata: [String: String] = [
      "kind": node.kind.rawValue,
      "itemCount": "\(node.itemCount)",
      "shareOfParent": sharePct,
      "isProtected": node.isProtected ? "true" : "false",
      "isRestricted": node.isRestricted ? "true" : "false",
    ]
    if let reason = node.protectionReason, !reason.isEmpty {
      metadata["protectionReason"] = reason
    }
    return AIReviewItemInput(
      id: nodeItemID(for: node),
      title: node.name,
      subtitle: "\(node.kind.rawValue) · \(sharePct) of parent",
      path: node.path,
      sizeBytes: node.sizeBytes,
      categoryLabel: node.kind.rawValue,
      riskOrConfidenceLabel: riskLabel,
      actionSummary:
        "Identify what this macOS folder or file is and whether moving to Trash is safe",
      metadata: metadata
    )
  }

  /// 从待清理队列条目构造移入废纸篓前纯元数据 AI 审核输入。
  public static func makeQueueItemInput(_ item: SpaceLensQueueItem) -> AIReviewItemInput {
    let riskLabel = pathHeuristicRiskLabel(path: item.path, name: item.name)
    var metadata: [String: String] = [
      "kind": item.kind.rawValue,
      "itemCount": "\(item.itemCount)",
      "queuedForTrash": "true",
    ]
    if let parentPath = item.parentPath, !parentPath.isEmpty {
      metadata["parentPath"] = parentPath
    }
    return AIReviewItemInput(
      id: queueItemID(for: item),
      title: item.name,
      subtitle: "\(item.kind.rawValue) · queued for Trash",
      path: item.path,
      sizeBytes: item.sizeBytes,
      categoryLabel: item.kind.rawValue,
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Pre-trash sanity check: flag user data or critical app/system items as keep",
      metadata: metadata
    )
  }

  /// 从文件粉碎机预检条目构造不可逆粉碎前纯元数据 AI 复核输入。
  public static func makeShredTargetInput(_ target: ShredTargetInspection) -> AIReviewItemInput {
    let riskLabel = shredRiskLabel(for: target)
    var metadata: [String: String] = [
      "kind": target.kind.rawValue,
      "itemCount": "\(target.itemCount)",
      "safety": target.isAllowed ? "allowed" : "blocked",
      "isUserImmutable": target.isUserImmutable ? "true" : "false",
      "isSystemImmutable": target.isSystemImmutable ? "true" : "false",
      "irreversibleAction": "shred",
    ]
    if let blockReason = target.blockReason, !blockReason.isEmpty {
      metadata["blockReason"] = blockReason
    }
    if !target.occupyingProcesses.isEmpty {
      metadata["occupyingProcesses"] = target.occupyingProcesses.prefix(6).joined(separator: ", ")
    }
    return AIReviewItemInput(
      id: shredTargetItemID(for: target),
      title: target.name,
      subtitle: "\(target.kind.rawValue) · permanent shred candidate",
      path: target.path,
      sizeBytes: target.sizeBytes,
      categoryLabel: "shred_target_\(target.kind.rawValue)",
      riskOrConfidenceLabel: riskLabel,
      actionSummary:
        "IRREVERSIBLE SHRED pre-check: warn if item looks like important user or system data",
      metadata: metadata
    )
  }

  /// 统计指定条目 ID 列表在空间透镜域及可选子作用域下的五档 AI 审核结论计数。
  @MainActor
  public static func batchCounts(
    for itemIDs: [String],
    coordinator: AIReviewCoordinator,
    scopeKey: String? = nil
  ) -> SpaceLensAIReviewCounts {
    var safe = 0
    var caution = 0
    var keep = 0
    var suspicious = 0
    var uncertain = 0
    for itemID in itemIDs {
      guard let verdict = coordinator.verdict(for: itemID, in: .spaceLens, scopeKey: scopeKey)
      else {
        continue
      }
      switch verdict.verdict {
      case .safeToProceed: safe += 1
      case .reviewCarefully: caution += 1
      case .recommendKeep: keep += 1
      case .suspicious: suspicious += 1
      case .uncertain: uncertain += 1
      }
    }
    return SpaceLensAIReviewCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }

  /// 统计待清理队列中被 AI 标记为建议保留或可疑的高警示条目数量。
  @MainActor
  public static func queueWarningCount(
    for items: [SpaceLensQueueItem],
    coordinator: AIReviewCoordinator,
    scopeKey: String? = nil
  ) -> Int {
    items.reduce(0) { count, item in
      guard
        let verdict = coordinator.verdict(
          for: queueItemID(for: item),
          in: .spaceLens,
          scopeKey: scopeKey
        )
      else {
        return count
      }
      return isWarningVerdict(verdict.verdict) ? count + 1 : count
    }
  }

  /// 判断单条结论是否属于需要高亮警示用户的保留或可疑级别。
  public static func isWarningVerdict(_ kind: AIReviewVerdictKind) -> Bool {
    kind == .recommendKeep || kind == .suspicious
  }

  /// 触发空间透镜业务域指定作用域的 AI 复核；若当前提供商未配置则拉起快捷接入引导。
  @MainActor
  public static func triggerReview(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    items: [AIReviewItemInput],
    contextHint: String? = nil,
    scopeKey: String? = nil
  ) {
    guard !items.isEmpty else { return }
    if !coordinator.isActiveProviderConfigured {
      if let configActions {
        configActions.openQuickSetup()
      } else {
        Task {
          _ = await coordinator.review(
            domain: .spaceLens,
            items: items,
            contextHint: contextHint,
            scopeKey: scopeKey
          )
        }
      }
      return
    }
    Task {
      _ = await coordinator.review(
        domain: .spaceLens,
        items: items,
        contextHint: contextHint,
        scopeKey: scopeKey
      )
    }
  }

  /// 对规范化路径计算固定长度 SHA-256 摘要，避免原始用户名路径渗入 AI 载荷的 itemID。
  private static func stablePathDigest(_ raw: String) -> String {
    let normalized = WorkspacePathMatcher.normalize(raw)
    let effective =
      normalized.isEmpty ? raw.trimmingCharacters(in: .whitespacesAndNewlines) : normalized
    let digest = SHA256.hash(data: Data(effective.utf8))
    return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
  }

  /// 依据节点的系统保护态、受限态与路径特征生成保守风险标签。
  private static func nodeRiskLabel(for node: SpaceLensNode) -> String {
    if node.isProtected {
      return "protected system keep"
    }
    if node.isRestricted {
      return "caution restricted review"
    }
    return pathHeuristicRiskLabel(path: node.path, name: node.name)
  }

  /// 依据文件粉碎机预检安全状态、锁定标志与进程占用情况构造保守风险标签。
  private static func shredRiskLabel(for target: ShredTargetInspection) -> String {
    if !target.isAllowed || target.isSystemImmutable {
      return "protected system keep"
    }
    if target.isUserImmutable || target.hasOccupyingProcesses {
      return "caution locked in-use review"
    }
    return "caution review"
  }

  /// 基于脱敏路径与名称中的典型缓存或文档线索生成初始保守风险描述。
  private static func pathHeuristicRiskLabel(path: String, name: String) -> String {
    let lower = "\(path) \(name)".lowercased()
    if lower.contains("/caches/") || lower.contains("/logs/") || lower.contains("deriveddata")
      || lower.contains("/tmp/")
    {
      return "safe cache"
    }
    return "caution review"
  }
}
