// 提供全机 TCC 数据库只读 SQLite 读取、行去重与已安装应用元数据关联解析。

import AppKit
import Foundation
import SQLite3

extension TccPermissionInspector {
  /// 供单元测试注入的应用包安装路径解析闭包类型。
  public typealias BundleInstallResolver = @Sendable (String) -> URL?

  private static let systemExecutablePrefixes = [  // 严格限定为 SIP 受保护系统内置二进制路径前缀集合
    "/System/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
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

      return buildReportFromDeduplicatedEntries(
        entries: entries,
        userDBRestricted: userResult.restricted,
        systemDBRestricted: sysResult.restricted,
        scannedAtEpochSecs: nowEpochSecs ?? Int64(Date().timeIntervalSince1970)
      )
    }.value
  }

  /// 构造按小写 Bundle ID 索引的已安装软件快速查询字典。
  static func buildSoftwareByBundleMap(_ software: [SoftwareItem]) -> [String: SoftwareItem] {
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

  /// 以只读不可变 URI 模式打开单个 TCC SQLite 数据库并读取全部授权记录。
  private static func queryAllRowsReadOnly(
    path: String,
    scope: TccPermissionScope
  ) -> (rows: [RawTccRow], restricted: Bool) {
    let opened = openReadOnlyDatabase(path: path)
    guard let db = opened.db else {
      return ([], opened.restricted)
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

  /// 探测只读 TCC 数据库中 access 表的可用列名集合并校验查询正常终结。
  private static func inspectAccessTableColumns(db: OpaquePointer) -> Set<String> {
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, "PRAGMA table_info(access);", -1, &stmt, nil) == SQLITE_OK,
      let stmt
    else {
      return []
    }
    defer { sqlite3_finalize(stmt) }
    var columns = Set<String>()
    var stepCode = sqlite3_step(stmt)
    while stepCode == SQLITE_ROW {
      if let nameCStr = sqlite3_column_text(stmt, 1) {
        columns.insert(String(cString: nameCStr).lowercased())
      }
      stepCode = sqlite3_step(stmt)
    }
    return stepCode == SQLITE_DONE ? columns : []
  }

  /// 执行只读 SQL 查询并将结果集解码为原始 TCC 授权行数组，异常终止时失败关闭。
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
    var stepCode = sqlite3_step(stmt)
    while stepCode == SQLITE_ROW {
      if let row = decodeRawRow(stmt: stmt, scope: scope) {
        rows.append(row)
      }
      stepCode = sqlite3_step(stmt)
    }
    guard stepCode == SQLITE_DONE else {
      return ([], true)
    }
    return (rows, false)
  }

  /// 将单条 SQLite 查询结果行解码为结构化原始 TCC 授权记录。
  private static func decodeRawRow(
    stmt: OpaquePointer,
    scope: TccPermissionScope
  ) -> RawTccRow? {
    guard let serviceCStr = sqlite3_column_text(stmt, 0),
      let clientCStr = sqlite3_column_text(stmt, 1)
    else {
      return nil
    }
    let service = String(cString: serviceCStr).trimmingCharacters(in: .whitespacesAndNewlines)
    let client = String(cString: clientCStr).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !service.isEmpty, !client.isEmpty else { return nil }
    let authValue = sqlite3_column_int(stmt, 2)
    let rawClientType = sqlite3_column_int(stmt, 3)
    let lastModified: Int64? =
      sqlite3_column_type(stmt, 4) == SQLITE_NULL ? nil : sqlite3_column_int64(stmt, 4)
    let clientType: TccClientType =
      (rawClientType == 1 || client.hasPrefix("/")) ? .executablePath : .bundleID
    return RawTccRow(
      service: service,
      client: client,
      clientType: clientType,
      allowed: authValue == 2 || authValue == 3,
      scope: scope,
      lastModifiedEpochSecs: lastModified
    )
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
      let normalizedPath = URL(fileURLWithPath: item.installPath).standardizedFileURL.path
      let isSystemPath =
        normalizedPath.hasPrefix("/System/") || normalizedPath.hasPrefix("/Library/Apple/")
      return ResolvedClientMetadata(
        displayName: item.name,
        isInstalled: true,
        installPath: item.installPath,
        codeSignStatus: item.codeSignStatus,
        isAppleSystemApp: isApple || item.source == .system || isSystemPath
      )
    }
    if let appURL = bundleInstallResolver(row.client) {
      let resolvedPath = appURL.standardizedFileURL.path
      let isSystemPath =
        resolvedPath.hasPrefix("/System/") || resolvedPath.hasPrefix("/Library/Apple/")
      let isAppleApp = isApple || isSystemPath
      let appName = appURL.deletingPathExtension().lastPathComponent
      return ResolvedClientMetadata(
        displayName: appName.isEmpty ? inferredDisplayName(from: row.client) : appName,
        isInstalled: true,
        installPath: resolvedPath,
        codeSignStatus: isAppleApp ? .signedValid : .unknown,
        isAppleSystemApp: isAppleApp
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

  /// 解析以绝对可执行路径登记的 TCC 主体安装归属与 SIP 系统二进制属性。
  private static func resolveExecutableMetadata(
    path: String,
    softwareByPath: [String: SoftwareItem]
  ) -> ResolvedClientMetadata {
    let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
    let isSystemBinary = systemExecutablePrefixes.contains { standardized.hasPrefix($0) }
    if let match = softwareByPath.first(where: { normalizedAppPath, _ in
      standardized == normalizedAppPath || standardized.hasPrefix(normalizedAppPath + "/")
    }) {
      let owningApp = match.value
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
