// 提供全机 TCC 审计记录的双向分组聚合、高危权限组合判定、代码签名叠加与确定性排序规则。

import Foundation

extension TccPermissionInspector {
  /// 按全机审计条目集合先去重再构造双向分组视图、高危组合判定与汇总统计指标（供外部直接调用）。
  public static func buildReport(
    entries: [TccAuditEntry],
    userDBRestricted: Bool = false,
    systemDBRestricted: Bool = false,
    scannedAtEpochSecs: Int64 = 0
  ) -> TccGlobalAuditReport {
    buildReportFromDeduplicatedEntries(
      entries: deduplicateAuditEntries(entries),
      userDBRestricted: userDBRestricted,
      systemDBRestricted: systemDBRestricted,
      scannedAtEpochSecs: scannedAtEpochSecs
    )
  }

  /// 基于已完成主键去重的审计条目构造排序报告、双向分组视图与汇总统计，避免内部链路重复去重。
  static func buildReportFromDeduplicatedEntries(
    entries: [TccAuditEntry],
    userDBRestricted: Bool = false,
    systemDBRestricted: Bool = false,
    scannedAtEpochSecs: Int64 = 0
  ) -> TccGlobalAuditReport {
    let sorted = entries.sorted(by: compareEntries)
    let byApplication = buildApplicationSummaries(from: sorted)
    let byService = buildServiceGroups(from: sorted)
    let totalAllowed = sorted.filter(\.allowed).count
    let highRiskApps = byApplication.filter(\.isHighRiskApp).count
    let orphanGrants = sorted.filter { $0.allowed && $0.isLeftoverOrphan }.count
    let unsignedApps = byApplication.filter(\.isUnsignedOrBrokenSignature).count

    return TccGlobalAuditReport(
      entries: sorted,
      byService: byService,
      byApplication: byApplication,
      userDBRestricted: userDBRestricted,
      systemDBRestricted: systemDBRestricted,
      totalAllowedCount: totalAllowed,
      highRiskAppCount: highRiskApps,
      orphanGrantCount: orphanGrants,
      unsignedAppCount: unsignedApps,
      scannedAtEpochSecs: scannedAtEpochSecs
    )
  }

  /// 将异步采集完成的静态代码签名结果叠加至既有全局审计报告并重算风险统计。
  public static func applyingSoftwareSecurityMetadata(
    _ software: [SoftwareItem],
    to report: TccGlobalAuditReport
  ) -> TccGlobalAuditReport {
    let byBundle = buildSoftwareByBundleMap(software)
    let updatedEntries = report.entries.map { entry -> TccAuditEntry in
      guard entry.codeSignStatus == .unknown,
        let matched = byBundle[entry.clientBundleID.lowercased()],
        matched.codeSignStatus != .unknown
      else {
        return entry
      }
      return TccAuditEntry(
        id: entry.id,
        clientBundleID: entry.clientBundleID,
        clientDisplayName: entry.clientDisplayName,
        clientType: entry.clientType,
        service: entry.service,
        tccutilServiceName: entry.tccutilServiceName,
        serviceDisplayName: entry.serviceDisplayName,
        symbolName: entry.symbolName,
        allowed: entry.allowed,
        scope: entry.scope,
        riskLevel: entry.riskLevel,
        settingsURL: entry.settingsURL,
        lastModifiedEpochSecs: entry.lastModifiedEpochSecs,
        isInstalled: entry.isInstalled,
        installPath: entry.installPath,
        codeSignStatus: matched.codeSignStatus,
        isAppleSystemApp: entry.isAppleSystemApp,
        canRevokeViaTccutil: entry.canRevokeViaTccutil
      )
    }
    return buildReportFromDeduplicatedEntries(
      entries: updatedEntries,
      userDBRestricted: report.userDBRestricted,
      systemDBRestricted: report.systemDBRestricted,
      scannedAtEpochSecs: report.scannedAtEpochSecs
    )
  }

  /// 按条目唯一键去重审计记录并优先保留生效授权状态。
  private static func deduplicateAuditEntries(_ entries: [TccAuditEntry]) -> [TccAuditEntry] {
    var byKey: [String: TccAuditEntry] = [:]
    for entry in entries {
      let key = "\(entry.scope.rawValue):\(entry.service):\(entry.clientBundleID.lowercased())"
      if let existing = byKey[key] {
        if !existing.allowed && entry.allowed {
          byKey[key] = entry
        }
      } else {
        byKey[key] = entry
      }
    }
    return Array(byKey.values)
  }

  /// 按应用程序标识聚合权限条目并检测高危权限组合与风险排序。
  private static func buildApplicationSummaries(
    from entries: [TccAuditEntry]
  ) -> [TccAppPermissionSummary] {
    let grouped = Dictionary(grouping: entries) { $0.clientBundleID.lowercased() }
    return grouped.values.compactMap { groupEntries -> TccAppPermissionSummary? in
      let sortedEntries = groupEntries.sorted(by: compareEntries)
      guard let first = sortedEntries.first else { return nil }
      let allowedEntries = sortedEntries.filter(\.allowed)
      let criticalCount = allowedEntries.filter { $0.riskLevel == .critical }.count
      let comboReasons = detectHighRiskCombos(allowedServices: Set(allowedEntries.map(\.service)))
      let isInstalled = sortedEntries.contains(where: \.isInstalled)
      let isApple = sortedEntries.contains(where: \.isAppleSystemApp)
      let installPath = sortedEntries.compactMap(\.installPath).first
      let codeSign = resolvedCodeSignStatus(across: sortedEntries)
      let isUnsigned = codeSign == .unsigned || codeSign == .brokenSignature
      return TccAppPermissionSummary(
        clientBundleID: first.clientBundleID,
        displayName: first.clientDisplayName,
        clientType: first.clientType,
        entries: sortedEntries,
        allowedCount: allowedEntries.count,
        criticalCount: criticalCount,
        isInstalled: isInstalled,
        installPath: installPath,
        codeSignStatus: codeSign,
        isAppleSystemApp: isApple,
        isLeftoverOrphan: !isInstalled && !isApple,
        isUnsignedOrBrokenSignature: isUnsigned,
        hasHighRiskCombo: !comboReasons.isEmpty,
        highRiskComboReasons: comboReasons
      )
    }
    .sorted(by: compareAppSummaries)
  }

  /// 按风险最严原则在应用多条记录间汇总确定性的静态代码签名状态。
  private static func resolvedCodeSignStatus(across entries: [TccAuditEntry]) -> CodeSignStatus {
    let priorities: [CodeSignStatus] = [
      .brokenSignature, .unsigned, .adHoc, .signedValid, .unknown,
    ]
    for status in priorities where entries.contains(where: { $0.codeSignStatus == status }) {
      return status
    }
    return .unknown
  }

  /// 按系统隐私服务类型聚合全机授权记录并按风险级别确定性排序。
  private static func buildServiceGroups(
    from entries: [TccAuditEntry]
  ) -> [TccServicePermissionGroup] {
    let grouped = Dictionary(grouping: entries, by: \.service)
    return grouped.values.compactMap { groupEntries -> TccServicePermissionGroup? in
      let sortedEntries = groupEntries.sorted(by: compareEntries)
      guard let first = sortedEntries.first else { return nil }
      let allowedCount = sortedEntries.filter(\.allowed).count
      let orphanCount = sortedEntries.filter { $0.allowed && $0.isLeftoverOrphan }.count
      return TccServicePermissionGroup(
        service: first.service,
        tccutilServiceName: first.tccutilServiceName,
        displayName: first.serviceDisplayName,
        symbolName: first.symbolName,
        riskLevel: first.riskLevel,
        settingsURL: first.settingsURL,
        entries: sortedEntries,
        allowedCount: allowedCount,
        orphanCount: orphanCount
      )
    }
    .sorted { lhs, rhs in
      if lhs.riskLevel.sortPriority != rhs.riskLevel.sortPriority {
        return lhs.riskLevel.sortPriority < rhs.riskLevel.sortPriority
      }
      if lhs.allowedCount != rhs.allowedCount {
        return lhs.allowedCount > rhs.allowedCount
      }
      let nameCmp = lhs.displayName.localizedStandardCompare(rhs.displayName)
      if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
      return lhs.service < rhs.service
    }
  }

  /// 检测单个应用已获授权的服务集合是否构成敏感高危权限组合。
  private static func detectHighRiskCombos(allowedServices: Set<String>) -> [String] {
    var reasons: [String] = []
    let hasScreen = allowedServices.contains("kTCCServiceScreenCapture")
    let hasAccess = allowedServices.contains("kTCCServiceAccessibility")
    let hasListen = allowedServices.contains("kTCCServiceListenEvent")
    let hasPost = allowedServices.contains("kTCCServicePostEvent")
    let hasFDA = allowedServices.contains("kTCCServiceSystemPolicyAllFiles")
    let hasAutomation = allowedServices.contains("kTCCServiceAppleEvents")

    if hasScreen && hasAccess {
      reasons.append(L10n.tr("tcc.combo.screenAndAccessibility"))
    }
    if hasListen && (hasAccess || hasPost) {
      reasons.append(L10n.tr("tcc.combo.inputAndControl"))
    }
    if hasFDA && (hasAutomation || hasListen || hasAccess) {
      reasons.append(L10n.tr("tcc.combo.fdaAndAutomation"))
    }
    if hasScreen && hasListen && !hasAccess {
      reasons.append(L10n.tr("tcc.combo.screenAndInput"))
    }
    return reasons
  }

  /// 定义单条审计记录在分组内的稳定展示排序与确定性唯一决胜规则。
  private static func compareEntries(_ lhs: TccAuditEntry, _ rhs: TccAuditEntry) -> Bool {
    if lhs.allowed != rhs.allowed { return lhs.allowed }
    if lhs.riskLevel.sortPriority != rhs.riskLevel.sortPriority {
      return lhs.riskLevel.sortPriority < rhs.riskLevel.sortPriority
    }
    if lhs.isLeftoverOrphan != rhs.isLeftoverOrphan { return lhs.isLeftoverOrphan }
    if lhs.isUnsignedOrBrokenSignature != rhs.isUnsignedOrBrokenSignature {
      return lhs.isUnsignedOrBrokenSignature
    }
    let nameCmp = lhs.clientDisplayName.localizedStandardCompare(rhs.clientDisplayName)
    if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
    let svcNameCmp = lhs.serviceDisplayName.localizedStandardCompare(rhs.serviceDisplayName)
    if svcNameCmp != .orderedSame { return svcNameCmp == .orderedAscending }
    let bundleCmp = lhs.clientBundleID.localizedStandardCompare(rhs.clientBundleID)
    if bundleCmp != .orderedSame { return bundleCmp == .orderedAscending }
    if lhs.service != rhs.service { return lhs.service < rhs.service }
    return lhs.scope.rawValue < rhs.scope.rawValue
  }

  /// 定义按应用分组卡片在高危与风险特征优先下的确定性排序规则。
  private static func compareAppSummaries(
    _ lhs: TccAppPermissionSummary,
    _ rhs: TccAppPermissionSummary
  ) -> Bool {
    if lhs.hasHighRiskCombo != rhs.hasHighRiskCombo { return lhs.hasHighRiskCombo }
    if lhs.isUnsignedOrBrokenSignature != rhs.isUnsignedOrBrokenSignature {
      return lhs.isUnsignedOrBrokenSignature
    }
    if lhs.isLeftoverOrphan != rhs.isLeftoverOrphan { return lhs.isLeftoverOrphan }
    if lhs.criticalCount != rhs.criticalCount { return lhs.criticalCount > rhs.criticalCount }
    if lhs.allowedCount != rhs.allowedCount { return lhs.allowedCount > rhs.allowedCount }
    let nameCmp = lhs.displayName.localizedStandardCompare(rhs.displayName)
    if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
    return lhs.clientBundleID.localizedStandardCompare(rhs.clientBundleID) == .orderedAscending
  }
}
