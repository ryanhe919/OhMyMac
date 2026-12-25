// 提供全机 TCC 数据库只读审计、双向分组聚合、高危组合判定与撤销安全参数校验。

import AppKit
import Foundation
import SQLite3

extension TccPermissionInspector {
  /// 供单元测试注入的应用包安装路径解析闭包类型。
  public typealias BundleInstallResolver = @Sendable (String) -> URL?

  private static let systemExecutablePrefixes = [  // 视为系统内置二进制的绝对路径前缀集合
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/Library/Apple/",
  ]

  /// 从单个 TCC 数据库行提取的原始授权记录载体。
  private struct RawTccRow: Sendable {
    let service: String
    let client: String
    let clientType: TccClientType
    let allowed: Bool
    let scope: TccPermissionScope
    let lastModifiedEpochSecs: Int64?
  }

  /// 记录应用关联解析后的安装状态、展示名称与静态签名元数据。
  private struct ResolvedClientMetadata: Sendable {
    let displayName: String
    let isInstalled: Bool
    let installPath: String?
    let codeSignStatus: CodeSignStatus
    let isAppleSystemApp: Bool
  }

  /// 异步只读审计用户级与系统级 TCC 数据库并生成双向聚合报告。
  public static func auditGlobal(
    installedSoftware: [SoftwareItem] = [],
    userDBPath: String? = nil,
    systemDBPath: String? = nil,
    bundleInstallResolver: BundleInstallResolver? = nil,
    nowEpochSecs: Int64? = nil
  ) async -> TccGlobalAuditReport {
    await Task.detached(priority: .utility) {
      let home = FileManager.default.homeDirectoryForCurrentUser.path
      let userPath = userDBPath ?? "\(home)/Library/Application Support/com.apple.TCC/TCC.db"
      let sysPath = systemDBPath ?? "/Library/Application Support/com.apple.TCC/TCC.db"

      let userResult = queryAllRowsReadOnly(path: userPath, scope: .user)
      let sysResult = queryAllRowsReadOnly(path: sysPath, scope: .system)
      let deduplicated = deduplicateRows(userResult.rows + sysResult.rows)

      let byBundle = buildSoftwareByBundleMap(installedSoftware)
      let byPath = buildSoftwareByPathMap(installedSoftware)
      let resolver: BundleInstallResolver =
        bundleInstallResolver ?? { bundleID in
          NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID)
        }

      var resolvedCache: [String: ResolvedClientMetadata] = [:]
      let entries = deduplicated.map { row -> TccAuditEntry in
        let cacheKey = "\(row.clientType.rawValue):\(row.client.lowercased())"
        let metadata: ResolvedClientMetadata
        if let cached = resolvedCache[cacheKey] {
          metadata = cached
        } else {
          metadata = resolveClientMetadata(
            row: row,
            softwareByBundle: byBundle,
            softwareByPath: byPath,
            bundleInstallResolver: resolver
          )
          resolvedCache[cacheKey] = metadata
        }
        return makeAuditEntry(from: row, metadata: metadata)
      }

      return buildReport(
        entries: entries,
        userDBRestricted: userResult.restricted,
        systemDBRestricted: sysResult.restricted,
        scannedAtEpochSecs: nowEpochSecs ?? Int64(Date().timeIntervalSince1970)
      )
    }.value
  }

  /// 按全机审计条目集合构造双向分组视图、高危组合判定与汇总统计指标。
  public static func buildReport(
    entries: [TccAuditEntry],
    userDBRestricted: Bool = false,
    systemDBRestricted: Bool = false,
    scannedAtEpochSecs: Int64 = 0
  ) -> TccGlobalAuditReport {
    let deduplicated = deduplicateAuditEntries(entries)
    let byApplication = buildApplicationSummaries(from: deduplicated)
    let byService = buildServiceGroups(from: deduplicated)
    let totalAllowed = deduplicated.filter(\.allowed).count
    let highRiskApps = byApplication.filter(\.isHighRiskApp).count
    let orphanGrants = deduplicated.filter { $0.allowed && $0.isLeftoverOrphan }.count
    let unsignedApps = byApplication.filter(\.isUnsignedOrBrokenSignature).count

    return TccGlobalAuditReport(
      entries: deduplicated,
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

  /// 以只读不可变 URI 模式打开单个 TCC SQLite 数据库并读取全部授权记录。
  private static func queryAllRowsReadOnly(
    path: String,
    scope: TccPermissionScope
  ) -> (rows: [RawTccRow], restricted: Bool) {
    guard FileManager.default.fileExists(atPath: path) else {
      return ([], false)
    }
    let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
    let encoded =
      standardized.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? standardized
    let uri = "file://\(encoded)?mode=ro&immutable=1"
    var db: OpaquePointer?
    let rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil)
    guard rc == SQLITE_OK, let db else {
      if let db { sqlite3_close(db) }
      return ([], true)
    }
    defer { sqlite3_close(db) }

    let columns = inspectAccessTableColumns(db: db)
    guard columns.contains("service"),
      columns.contains("client"),
      columns.contains("auth_value")
    else {
      return ([], true)
    }
    let clientTypeExpr = columns.contains("client_type") ? "client_type" : "0"
    let lastModifiedExpr = columns.contains("last_modified") ? "last_modified" : "NULL"
    let sql =
      "SELECT service, client, auth_value, \(clientTypeExpr), \(lastModifiedExpr) FROM access;"
    return executeReadOnlyAccessQuery(db: db, sql: sql, scope: scope)
  }

  /// 探测只读 TCC 数据库中 access 表的可用列名集合以兼容不同 macOS 版本模式。
  private static func inspectAccessTableColumns(db: OpaquePointer) -> Set<String> {
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, "PRAGMA table_info(access);", -1, &stmt, nil) == SQLITE_OK,
      let stmt
    else {
      return []
    }
    defer { sqlite3_finalize(stmt) }
    var columns = Set<String>()
    while sqlite3_step(stmt) == SQLITE_ROW {
      if let nameCStr = sqlite3_column_text(stmt, 1) {
        columns.insert(String(cString: nameCStr).lowercased())
      }
    }
    return columns
  }

  /// 执行只读 SQL 查询并将结果集解码为原始 TCC 授权行数组。
  private static func executeReadOnlyAccessQuery(
    db: OpaquePointer,
    sql: String,
    scope: TccPermissionScope
  ) -> (rows: [RawTccRow], restricted: Bool) {
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
      return ([], true)
    }
    defer { sqlite3_finalize(stmt) }

    var rows: [RawTccRow] = []
    while sqlite3_step(stmt) == SQLITE_ROW {
      guard let serviceCStr = sqlite3_column_text(stmt, 0),
        let clientCStr = sqlite3_column_text(stmt, 1)
      else {
        continue
      }
      let service = String(cString: serviceCStr).trimmingCharacters(in: .whitespacesAndNewlines)
      let client = String(cString: clientCStr).trimmingCharacters(in: .whitespacesAndNewlines)
      guard !service.isEmpty, !client.isEmpty else { continue }
      let authValue = sqlite3_column_int(stmt, 2)
      let rawClientType = sqlite3_column_int(stmt, 3)
      let lastModified: Int64? =
        sqlite3_column_type(stmt, 4) == SQLITE_NULL ? nil : sqlite3_column_int64(stmt, 4)
      let clientType: TccClientType =
        (rawClientType == 1 || client.hasPrefix("/")) ? .executablePath : .bundleID
      rows.append(
        RawTccRow(
          service: service,
          client: client,
          clientType: clientType,
          allowed: authValue == 2 || authValue == 3,
          scope: scope,
          lastModifiedEpochSecs: lastModified
        )
      )
    }
    return (rows, false)
  }

  /// 按主体、服务与作用域去重原始行并优先保留生效授权与最新修改时间戳。
  private static func deduplicateRows(_ rows: [RawTccRow]) -> [RawTccRow] {
    var byKey: [String: RawTccRow] = [:]
    for row in rows {
      let key = "\(row.scope.rawValue):\(row.service):\(row.client.lowercased())"
      if let existing = byKey[key] {
        let mergedAllowed = existing.allowed || row.allowed
        let mergedModified = maxTimestamp(
          existing.lastModifiedEpochSecs, row.lastModifiedEpochSecs)
        byKey[key] = RawTccRow(
          service: existing.service,
          client: existing.client,
          clientType: existing.clientType,
          allowed: mergedAllowed,
          scope: existing.scope,
          lastModifiedEpochSecs: mergedModified
        )
      } else {
        byKey[key] = row
      }
    }
    return Array(byKey.values)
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
    return Array(byKey.values).sorted(by: compareEntries)
  }

  /// 构造按小写 Bundle ID 索引的已安装软件快速查询字典。
  private static func buildSoftwareByBundleMap(_ software: [SoftwareItem]) -> [String: SoftwareItem]
  {
    var map: [String: SoftwareItem] = [:]
    for item in software {
      guard let bid = item.bundleID?.trimmingCharacters(in: .whitespacesAndNewlines),
        !bid.isEmpty
      else {
        continue
      }
      let key = bid.lowercased()
      if let existing = map[key], existing.isAppBundleCandidate && !item.isAppBundleCandidate {
        continue
      }
      map[key] = item
    }
    return map
  }

  /// 构造按规范安装路径索引的已安装软件快速查询字典。
  private static func buildSoftwareByPathMap(_ software: [SoftwareItem]) -> [String: SoftwareItem] {
    var map: [String: SoftwareItem] = [:]
    for item in software {
      let normalized = URL(fileURLWithPath: item.installPath).standardizedFileURL.path
      map[normalized] = item
    }
    return map
  }

  /// 结合软件资产清单与宿主包解析器推导单个 TCC 主体的安装与签名元数据。
  private static func resolveClientMetadata(
    row: RawTccRow,
    softwareByBundle: [String: SoftwareItem],
    softwareByPath: [String: SoftwareItem],
    bundleInstallResolver: BundleInstallResolver
  ) -> ResolvedClientMetadata {
    if row.clientType == .executablePath {
      return resolveExecutableMetadata(path: row.client, softwareByPath: softwareByPath)
    }
    let lower = row.client.lowercased()
    let isApple = isAppleSystemBundleID(row.client)
    if let item = softwareByBundle[lower] {
      return ResolvedClientMetadata(
        displayName: item.name,
        isInstalled: true,
        installPath: item.installPath,
        codeSignStatus: item.codeSignStatus,
        isAppleSystemApp: isApple || item.source == .system
      )
    }
    if let appURL = bundleInstallResolver(row.client) {
      let appName = appURL.deletingPathExtension().lastPathComponent
      return ResolvedClientMetadata(
        displayName: appName.isEmpty ? inferredDisplayName(from: row.client) : appName,
        isInstalled: true,
        installPath: appURL.path,
        codeSignStatus: isApple ? .signedValid : .unknown,
        isAppleSystemApp: isApple
      )
    }
    return ResolvedClientMetadata(
      displayName: inferredDisplayName(from: row.client),
      isInstalled: false,
      installPath: nil,
      codeSignStatus: isApple ? .signedValid : .unknown,
      isAppleSystemApp: isApple
    )
  }

  /// 解析以绝对可执行路径登记的 TCC 主体安装归属与系统二进制属性。
  private static func resolveExecutableMetadata(
    path: String,
    softwareByPath: [String: SoftwareItem]
  ) -> ResolvedClientMetadata {
    let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
    let isSystemBinary = systemExecutablePrefixes.contains { standardized.hasPrefix($0) }
    if let owningApp = softwareByPath.values.first(where: {
      standardized.hasPrefix($0.installPath + "/") || standardized == $0.installPath
    }) {
      return ResolvedClientMetadata(
        displayName: owningApp.name,
        isInstalled: true,
        installPath: owningApp.installPath,
        codeSignStatus: owningApp.codeSignStatus,
        isAppleSystemApp: isSystemBinary || owningApp.source == .system
      )
    }
    let exists = FileManager.default.fileExists(atPath: standardized)
    let leaf = URL(fileURLWithPath: standardized).lastPathComponent
    return ResolvedClientMetadata(
      displayName: leaf.isEmpty ? standardized : leaf,
      isInstalled: exists,
      installPath: exists ? standardized : nil,
      codeSignStatus: isSystemBinary ? .signedValid : .unknown,
      isAppleSystemApp: isSystemBinary
    )
  }

  /// 将原始数据库行与主体元数据组装为对外发布的审计条目模型。
  private static func makeAuditEntry(
    from row: RawTccRow,
    metadata: ResolvedClientMetadata
  ) -> TccAuditEntry {
    let info = serviceDisplayInfo(for: row.service)
    let settingsOnly =
      systemSettingsOnlyServices.contains(row.service)
      || metadata.isAppleSystemApp
      || row.clientType == .executablePath
    let canRevoke =
      !settingsOnly
      && info.tccutilName.map { allowedTccutilServices.contains($0) } == true
      && isValidBundleIdentifier(row.client)

    return TccAuditEntry(
      clientBundleID: row.client,
      clientDisplayName: metadata.displayName,
      clientType: row.clientType,
      service: row.service,
      tccutilServiceName: info.tccutilName,
      serviceDisplayName: info.displayName,
      symbolName: info.symbolName,
      allowed: row.allowed,
      scope: row.scope,
      riskLevel: info.riskLevel,
      settingsURL: info.settingsURL,
      lastModifiedEpochSecs: row.lastModifiedEpochSecs,
      isInstalled: metadata.isInstalled,
      installPath: metadata.installPath,
      codeSignStatus: metadata.codeSignStatus,
      isAppleSystemApp: metadata.isAppleSystemApp,
      canRevokeViaTccutil: canRevoke
    )
  }

  /// 按应用程序标识聚合权限条目并检测高危权限组合与风险排序。
  private static func buildApplicationSummaries(
    from entries: [TccAuditEntry]
  ) -> [TccAppPermissionSummary] {
    let grouped = Dictionary(grouping: entries) { $0.clientBundleID.lowercased() }
    return grouped.values.compactMap { groupEntries -> TccAppPermissionSummary? in
      guard let first = groupEntries.first else { return nil }
      let sortedEntries = groupEntries.sorted(by: compareEntries)
      let allowedEntries = sortedEntries.filter(\.allowed)
      let criticalCount = allowedEntries.filter { $0.riskLevel == .critical }.count
      let comboReasons = detectHighRiskCombos(allowedServices: Set(allowedEntries.map(\.service)))
      let isInstalled = sortedEntries.contains(where: \.isInstalled)
      let isApple = sortedEntries.contains(where: \.isAppleSystemApp)
      let installPath = sortedEntries.compactMap(\.installPath).first
      let codeSign = first.codeSignStatus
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

  /// 按系统隐私服务类型聚合全机授权记录并按风险级别排序。
  private static func buildServiceGroups(
    from entries: [TccAuditEntry]
  ) -> [TccServicePermissionGroup] {
    let grouped = Dictionary(grouping: entries, by: \.service)
    return grouped.values.compactMap { groupEntries -> TccServicePermissionGroup? in
      guard let first = groupEntries.first else { return nil }
      let sortedEntries = groupEntries.sorted(by: compareEntries)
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
      return lhs.displayName.localizedStandardCompare(rhs.displayName) == .orderedAscending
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

  /// 定义单条审计记录在分组内的稳定展示排序规则。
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
    return lhs.serviceDisplayName.localizedStandardCompare(rhs.serviceDisplayName)
      == .orderedAscending
  }

  /// 定义按应用分组卡片在高危与风险特征优先下的稳定排序规则。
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
    return lhs.displayName.localizedStandardCompare(rhs.displayName) == .orderedAscending
  }

  /// 从未知已卸载应用的反向域名标识符推导可读展示名称。
  private static func inferredDisplayName(from bundleID: String) -> String {
    let parts = bundleID.split(separator: ".").map(String.init)
    guard let last = parts.last, !last.isEmpty else { return bundleID }
    let cleaned = last.replacingOccurrences(of: "-", with: " ")
      .replacingOccurrences(of: "_", with: " ")
    return cleaned.prefix(1).uppercased() + cleaned.dropFirst()
  }

  /// 返回两个可选时间戳中的较大值。
  private static func maxTimestamp(_ lhs: Int64?, _ rhs: Int64?) -> Int64? {
    switch (lhs, rhs) {
    case (let a?, let b?): return max(a, b)
    case (let a?, nil): return a
    case (nil, let b?): return b
    case (nil, nil): return nil
    }
  }
}
