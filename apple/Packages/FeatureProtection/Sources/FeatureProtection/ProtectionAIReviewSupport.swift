// 提供安全与隐私工作区的纯元数据 AI 复核输入构造器、结论映射、统计计数与安全勾选逻辑。

import CryptoKit
import Foundation
import OhMyMacCore
import OhMyMacUI

/// 汇总指定条目集合在当前业务域下各档 AI 审核结论的统计数量。
public struct ProtectionAIReviewCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  /// 初始化各档 AI 审核结论统计计数。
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

/// 封装恶意软件查杀、实时告警、隔离区、TCC 权限与隐私痕迹的纯元数据 AI 复核辅助工具。
public enum ProtectionAIReviewSupport {
  public static let maxBatchItems = 35  // 单次批量提交 AI 复核的最大条目数量上限

  /// 将核心审阅结论等级映射为界面层统一语义配色档位。
  public static func verdictTone(for kind: AIReviewVerdictKind) -> AIVerdictTone {
    switch kind {
    case .safeToProceed: .safe
    case .reviewCarefully: .caution
    case .recommendKeep: .keep
    case .suspicious: .suspicious
    case .uncertain: .uncertain
    }
  }

  /// 生成用于徽章详情卡片与横幅的模型提供商来源说明文案。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 生成恶意软件扫描检出威胁条目的稳定 AI 缓存标识。
  public static func threatItemID(for threat: MalwareThreat) -> String {
    "threat:\(threat.id)"
  }

  /// 生成实时威胁告警条目的稳定 AI 缓存标识。
  public static func realtimeAlertItemID(for alert: RealtimeMalwareAlert) -> String {
    "realtime:\(alert.id)"
  }

  /// 生成安全隔离区条目的稳定 AI 缓存标识。
  public static func quarantineItemID(for entry: QuarantineEntry) -> String {
    "quarantine:\(entry.id)"
  }

  /// 生成 TCC 应用权限汇总条目的稳定脱敏 AI 缓存标识（可执行路径自动摘要防止用户名泄漏）。
  public static func permissionAppItemID(for app: TccAppPermissionSummary) -> String {
    permissionAppItemID(forClientBundleID: app.clientBundleID)
  }

  /// 按客户端包标识或可执行路径生成一致的脱敏 TCC 权限 AI 缓存标识。
  public static func permissionAppItemID(forClientBundleID rawID: String) -> String {
    let lowered = rawID.lowercased()
    if lowered.contains("/") {
      let digest = SHA256.hash(data: Data(lowered.utf8))
      let token = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
      return "tcc-path:\(token)"
    }
    return lowered
  }

  /// 生成隐私痕迹发现条目的稳定 AI 缓存标识。
  public static func privacyFindingItemID(for finding: PrivacyFinding) -> String {
    finding.id
  }

  /// 从恶意软件扫描威胁构造纯元数据 AI 复核输入（绝不读取目标文件正文内容）。
  public static func makeThreatInput(_ threat: MalwareThreat) -> AIReviewItemInput {
    makeThreatMetadataInput(
      itemID: threatItemID(for: threat),
      threat: threat,
      extraMetadata: [:]
    )
  }

  /// 从实时恶意软件告警构造纯元数据 AI 复核输入（绝不读取目标文件正文内容）。
  public static func makeRealtimeAlertInput(_ alert: RealtimeMalwareAlert) -> AIReviewItemInput {
    makeThreatMetadataInput(
      itemID: realtimeAlertItemID(for: alert),
      threat: alert.threat,
      extraMetadata: [
        "alertSource": alert.source.rawValue,
        "detectedAtEpochSecs": "\(alert.detectedAtEpochSecs)",
      ]
    )
  }

  /// 从 0700 安全隔离区条目构造纯元数据 AI 复核输入以辅助还原、加白或销毁决策。
  public static func makeQuarantineInput(_ entry: QuarantineEntry) -> AIReviewItemInput {
    let riskLabel =
      entry.severity == .critical || entry.severity == .high
      ? "\(entry.severity.rawValue) high risk quarantine"
      : "\(entry.severity.rawValue) caution review"
    let metadata: [String: String] = [
      "ruleID": entry.ruleID,
      "ruleName": entry.ruleName,
      "family": entry.family,
      "severity": entry.severity.rawValue,
      "sha256Hex": entry.sha256Hex,
      "reason": entry.reason,
      "originalMode": String(entry.originalMode, radix: 8),
      "quarantinedAtEpochSecs": "\(entry.quarantinedAtEpochSecs)",
    ]
    return AIReviewItemInput(
      id: quarantineItemID(for: entry),
      title: entry.fileName,
      subtitle: "\(entry.ruleName) · \(entry.family)",
      path: entry.originalPath,
      sizeBytes: entry.fileSizeBytes,
      categoryLabel: "quarantine_entry",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Decide Restore vs Restore and Whitelist vs Permanent Destroy",
      metadata: metadata
    )
  }

  /// 从按应用聚合的 TCC 权限汇总构造纯元数据 AI 复核输入。
  public static func makePermissionAppInput(_ app: TccAppPermissionSummary) -> AIReviewItemInput {
    let allowedServices = app.entries.filter(\.allowed).map(\.service)
    let riskLabel = permissionRiskLabel(for: app)
    var metadata: [String: String] = [
      "clientBundleID": app.clientBundleID,
      "clientType": app.clientType.rawValue,
      "allowedServices": allowedServices.prefix(12).joined(separator: ", "),
      "allowedCount": "\(app.allowedCount)",
      "criticalCount": "\(app.criticalCount)",
      "hasHighRiskCombo": app.hasHighRiskCombo ? "true" : "false",
      "codeSignStatus": app.codeSignStatus.rawValue,
      "isUnsignedOrBrokenSignature": app.isUnsignedOrBrokenSignature ? "true" : "false",
      "isLeftoverOrphan": app.isLeftoverOrphan ? "true" : "false",
      "isInstalled": app.isInstalled ? "true" : "false",
      "isAppleSystemApp": app.isAppleSystemApp ? "true" : "false",
    ]
    if !app.highRiskComboReasons.isEmpty {
      metadata["highRiskComboReasons"] = app.highRiskComboReasons.prefix(4).joined(separator: "; ")
    }
    return AIReviewItemInput(
      id: permissionAppItemID(for: app),
      title: app.displayName,
      subtitle: app.clientBundleID,
      path: app.installPath,
      sizeBytes: nil,
      categoryLabel: "tcc_permissions",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Assess least-privilege necessity before revoking TCC permissions",
      metadata: metadata
    )
  }

  /// 按高危组合、签名异常与卸载残留优先排序并截取待批量 AI 审核的应用权限列表。
  public static func prioritizedPermissionApps(
    from apps: [TccAppPermissionSummary]
  ) -> [TccAppPermissionSummary] {
    let flagged = apps.filter {
      $0.hasHighRiskCombo || $0.isUnsignedOrBrokenSignature || $0.isLeftoverOrphan
    }
    let source = flagged.isEmpty ? apps : flagged
    return Array(source.prefix(maxBatchItems))
  }

  /// 从单条隐私痕迹发现构造纯元数据 AI 复核输入（绝不读取 Cookie 值、浏览记录内容或凭据）。
  public static func makePrivacyFindingInput(_ finding: PrivacyFinding) -> AIReviewItemInput {
    let isLocked = finding.browserRunning || !finding.isSelectable
    let riskLabel = privacyRiskLabel(for: finding, isLocked: isLocked)
    var metadata: [String: String] = [
      "category": finding.category.rawValue,
      "browser": finding.browser?.rawValue ?? "system",
      "itemCount": "\(finding.itemCount)",
      "whitelistedCookieCount": "\(finding.whitelistedCookieCount)",
      "runningLocked": isLocked ? "true" : "false",
      "requiresFda": finding.requiresFda ? "true" : "false",
    ]
    if let profileName = finding.profileName, !profileName.isEmpty {
      metadata["profileName"] = profileName
    }
    let sanitizedTitle: String =
      if finding.category == .wifiHistory {
        "Wi-Fi Network (\(finding.wifiInterface ?? "en0"))"
      } else {
        finding.title
      }
    return AIReviewItemInput(
      id: privacyFindingItemID(for: finding),
      title: sanitizedTitle,
      subtitle: finding.browser?.displayName ?? finding.category.displayName,
      path: finding.targetPath,
      sizeBytes: finding.sizeBytes,
      categoryLabel: finding.category.rawValue,
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Assess session and sign-in impact before clearing privacy trace",
      metadata: metadata
    )
  }

  /// 统计指定条目 ID 集合在给定业务域下的五档 AI 审核结论计数。
  @MainActor
  public static func batchCounts(
    for itemIDs: [String],
    in domain: AIReviewDomain,
    coordinator: AIReviewCoordinator
  ) -> ProtectionAIReviewCounts {
    var safe = 0
    var caution = 0
    var keep = 0
    var suspicious = 0
    var uncertain = 0
    for itemID in itemIDs {
      guard let verdict = coordinator.verdict(for: itemID, in: domain) else { continue }
      switch verdict.verdict {
      case .safeToProceed: safe += 1
      case .reviewCarefully: caution += 1
      case .recommendKeep: keep += 1
      case .suspicious: suspicious += 1
      case .uncertain: uncertain += 1
      }
    }
    return ProtectionAIReviewCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }

  /// 严格筛选经 AI 判定为可安全处理且通过运行态及可选守卫的隐私条目 ID 集合。
  @MainActor
  public static func safeSelectablePrivacyIDs(
    from findings: [PrivacyFinding],
    coordinator: AIReviewCoordinator
  ) -> Set<String> {
    let eligibleIDs =
      findings
      .filter { $0.isSelectable && !$0.browserRunning }
      .map(privacyFindingItemID(for:))
    return coordinator.safeItemIDs(among: eligibleIDs, in: .protectionPrivacy)
  }

  /// 按 AI 安全建议更新隐私清理勾选状态，绝不勾选运行中或锁定项且绝不自动执行清理。
  @MainActor
  public static func applyAISafePrivacySelection(
    to store: PrivacyStore,
    coordinator: AIReviewCoordinator
  ) {
    guard !store.isMutationLocked else { return }
    let safeIDs = safeSelectablePrivacyIDs(from: store.filteredFindings, coordinator: coordinator)
    store.deselectAll()
    for finding in store.filteredCleanableFindings where safeIDs.contains(finding.id) {
      store.toggleSelection(for: finding)
    }
  }

  /// 从一组隐私发现中挑选风险优先级最高的一条已缓存 AI 复核结论用于分组头展示。
  @MainActor
  public static func groupHighlightVerdict(
    for findings: [PrivacyFinding],
    coordinator: AIReviewCoordinator
  ) -> AIReviewVerdict? {
    let verdicts = findings.compactMap { finding in
      coordinator.verdict(for: privacyFindingItemID(for: finding), in: .protectionPrivacy)
    }
    return verdicts.min { verdictPriority($0.verdict) < verdictPriority($1.verdict) }
  }

  /// 为分组头聚合提供由高风险到安全的结论排序权重。
  private static func verdictPriority(_ kind: AIReviewVerdictKind) -> Int {
    switch kind {
    case .suspicious: 0
    case .recommendKeep: 1
    case .reviewCarefully: 2
    case .uncertain: 3
    case .safeToProceed: 4
    }
  }

  /// 触发指定业务域的 AI 复核；若当前提供商尚未配置则优先拉起快捷接入弹窗。
  @MainActor
  public static func triggerReview(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    contextHint: String? = nil
  ) {
    guard !items.isEmpty else { return }
    if !coordinator.isActiveProviderConfigured {
      if let configActions {
        configActions.openQuickSetup()
      } else {
        Task {
          _ = await coordinator.review(domain: domain, items: items, contextHint: contextHint)
        }
      }
      return
    }
    Task {
      _ = await coordinator.review(domain: domain, items: items, contextHint: contextHint)
    }
  }

  /// 组装恶意软件扫描威胁与实时告警共用的纯元数据输入载荷。
  private static func makeThreatMetadataInput(
    itemID: String,
    threat: MalwareThreat,
    extraMetadata: [String: String]
  ) -> AIReviewItemInput {
    let riskLabel = threatRiskLabel(
      severity: threat.severity,
      layer: threat.layer,
      canQuarantine: threat.canQuarantine
    )
    var metadata: [String: String] = [
      "ruleID": threat.ruleID,
      "ruleName": threat.ruleName,
      "family": threat.family,
      "severity": threat.severity.rawValue,
      "detectionLayer": threat.layer.rawValue,
      "sha256Hex": threat.sha256Hex,
      "description": threat.description,
      "canQuarantine": threat.canQuarantine ? "true" : "false",
    ]
    if let archiveMember = threat.archiveMember, !archiveMember.isEmpty {
      metadata["archiveMember"] = archiveMember
    }
    if !threat.matchedIndicators.isEmpty {
      metadata["matchedIndicators"] = threat.matchedIndicators.prefix(6).joined(separator: "; ")
    }
    if let protectionReason = threat.protectionReason, !protectionReason.isEmpty {
      metadata["protectionReason"] = protectionReason
    }
    for (key, value) in extraMetadata {
      metadata[key] = value
    }
    return AIReviewItemInput(
      id: itemID,
      title: threat.fileName,
      subtitle: "\(threat.ruleName) · \(threat.family)",
      path: threat.filePath,
      sizeBytes: threat.fileSizeBytes,
      categoryLabel: threat.layer.rawValue,
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Distinguish developer false positive from genuine threat before quarantine",
      metadata: metadata
    )
  }

  /// 根据威胁严重度、检测层与保护态构造语义清晰的风险描述标签。
  private static func threatRiskLabel(
    severity: MalwareSeverity,
    layer: MalwareDetectionLayer,
    canQuarantine: Bool
  ) -> String {
    if !canQuarantine {
      return "\(severity.rawValue) protected system review"
    }
    if severity == .critical || severity == .high || layer == .sha256Hash {
      return "\(severity.rawValue) high risk \(layer.rawValue)"
    }
    return "\(severity.rawValue) caution \(layer.rawValue) review"
  }

  /// 根据应用权限风险组合、签名与残留状态生成语义风险标签。
  private static func permissionRiskLabel(for app: TccAppPermissionSummary) -> String {
    if app.isAppleSystemApp {
      return "apple system protected"
    }
    if app.isUnsignedOrBrokenSignature || app.hasHighRiskCombo {
      return "high risk suspicious permission"
    }
    if app.isLeftoverOrphan {
      return "leftover orphan permission"
    }
    if app.criticalCount > 0 {
      return "caution permission review"
    }
    return "standard permission review"
  }

  /// 根据隐私痕迹分类与浏览器运行锁定态生成保守的风险描述标签。
  private static func privacyRiskLabel(for finding: PrivacyFinding, isLocked: Bool) -> String {
    if isLocked {
      return "active locked protected"
    }
    switch finding.category {
    case .browserCookies, .browserSession, .browserAutofill:
      return "caution cookie review"
    case .browserCache, .browserHistory, .browserDownloads, .browserSearchHistory,
      .systemRecentItems, .wifiHistory:
      return "safe cache trace"
    }
  }
}
