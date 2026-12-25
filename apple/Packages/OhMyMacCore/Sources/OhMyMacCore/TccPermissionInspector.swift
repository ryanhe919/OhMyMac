// 以只读方式查询应用程序在 macOS TCC 隐私数据库中的授权记录并提供撤销参数安全校验。

import Darwin
import Foundation
import SQLite3

/// 只读式 macOS 隐私权限授权检查器
public enum TccPermissionInspector {
  /// 单个隐私权限服务的展示、风险分级与系统设置定位元数据
  struct ServiceDescriptor: Sendable {
    let tccKey: String
    let tccutilName: String?
    let nameKey: String
    let symbol: String
    let paneAnchor: String
    let riskLevel: TccPermissionRiskLevel
  }

  private static let fallbackPrivacySettingsURL = URL(  // 未知隐私服务跳转至系统隐私根面板的兜底深链
    string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension"
  )

  public static let systemSettingsOnlyServices: Set<String> = [  // 仅支持在系统设置界面手动调整的受保护隐私服务集合
    "kTCCServiceSystemPolicyAllFiles"
  ]

  public static let allowedTccutilServices: Set<String> = [  // 允许经由 tccutil 命令执行单项重置的服务名白名单
    "Accessibility",
    "AddressBook",
    "AppleEvents",
    "Calendar",
    "Camera",
    "ListenEvent",
    "Location",
    "MediaLibrary",
    "Microphone",
    "Photos",
    "PostEvent",
    "Reminders",
    "ScreenCapture",
    "SystemPolicyDesktopFolder",
    "SystemPolicyDocumentsFolder",
    "SystemPolicyDownloadsFolder",
    "SystemPolicyNetworkVolumes",
    "SystemPolicyRemovableVolumes",
  ]

  static let descriptors: [String: ServiceDescriptor] = {  // 已知隐私服务键与展示及风险分级信息映射
    let list: [ServiceDescriptor] = [
      .init(
        tccKey: "kTCCServiceSystemPolicyAllFiles", tccutilName: nil,
        nameKey: "tcc.service.allFiles", symbol: "externaldrive.badge.checkmark",
        paneAnchor: "Privacy_AllFiles", riskLevel: .critical),
      .init(
        tccKey: "kTCCServiceScreenCapture", tccutilName: "ScreenCapture",
        nameKey: "tcc.service.screenCapture",
        symbol: "rectangle.dashed.badge.record", paneAnchor: "Privacy_ScreenCapture",
        riskLevel: .critical),
      .init(
        tccKey: "kTCCServiceAccessibility", tccutilName: "Accessibility",
        nameKey: "tcc.service.accessibility",
        symbol: "accessibility", paneAnchor: "Privacy_Accessibility", riskLevel: .critical),
      .init(
        tccKey: "kTCCServiceListenEvent", tccutilName: "ListenEvent",
        nameKey: "tcc.service.listenEvent",
        symbol: "keyboard", paneAnchor: "Privacy_ListenEvent", riskLevel: .critical),
      .init(
        tccKey: "kTCCServicePostEvent", tccutilName: "PostEvent",
        nameKey: "tcc.service.postEvent",
        symbol: "cursorarrow.click.2", paneAnchor: "Privacy_Accessibility", riskLevel: .critical),
      .init(
        tccKey: "kTCCServiceMicrophone", tccutilName: "Microphone",
        nameKey: "tcc.service.microphone",
        symbol: "mic.fill", paneAnchor: "Privacy_Microphone", riskLevel: .high),
      .init(
        tccKey: "kTCCServiceCamera", tccutilName: "Camera", nameKey: "tcc.service.camera",
        symbol: "camera.fill", paneAnchor: "Privacy_Camera", riskLevel: .high),
      .init(
        tccKey: "kTCCServiceAppleEvents", tccutilName: "AppleEvents",
        nameKey: "tcc.service.appleEvents",
        symbol: "gearshape.2", paneAnchor: "Privacy_Automation", riskLevel: .high),
      .init(
        tccKey: "kTCCServiceSystemPolicyDesktopFolder", tccutilName: "SystemPolicyDesktopFolder",
        nameKey: "tcc.service.desktop", symbol: "menubar.dock.rectangle",
        paneAnchor: "Privacy_FilesAndFolders", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceSystemPolicyDocumentsFolder",
        tccutilName: "SystemPolicyDocumentsFolder", nameKey: "tcc.service.documents",
        symbol: "doc.text",
        paneAnchor: "Privacy_FilesAndFolders", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceSystemPolicyDownloadsFolder",
        tccutilName: "SystemPolicyDownloadsFolder", nameKey: "tcc.service.downloads",
        symbol: "arrow.down.circle", paneAnchor: "Privacy_FilesAndFolders", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceSystemPolicyRemovableVolumes",
        tccutilName: "SystemPolicyRemovableVolumes", nameKey: "tcc.service.removableVolumes",
        symbol: "externaldrive",
        paneAnchor: "Privacy_FilesAndFolders", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceSystemPolicyNetworkVolumes", tccutilName: "SystemPolicyNetworkVolumes",
        nameKey: "tcc.service.networkVolumes", symbol: "network",
        paneAnchor: "Privacy_FilesAndFolders", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceAddressBook", tccutilName: "AddressBook",
        nameKey: "tcc.service.contacts",
        symbol: "person.crop.rectangle", paneAnchor: "Privacy_Contacts", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceCalendar", tccutilName: "Calendar", nameKey: "tcc.service.calendar",
        symbol: "calendar", paneAnchor: "Privacy_Calendars", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceReminders", tccutilName: "Reminders",
        nameKey: "tcc.service.reminders",
        symbol: "checklist", paneAnchor: "Privacy_Reminders", riskLevel: .standard),
      .init(
        tccKey: "kTCCServicePhotos", tccutilName: "Photos", nameKey: "tcc.service.photos",
        symbol: "photo",
        paneAnchor: "Privacy_Photos", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceLocation", tccutilName: "Location", nameKey: "tcc.service.location",
        symbol: "location.fill", paneAnchor: "Privacy_LocationServices", riskLevel: .standard),
      .init(
        tccKey: "kTCCServiceMediaLibrary", tccutilName: "MediaLibrary",
        nameKey: "tcc.service.mediaLibrary",
        symbol: "music.note.list", paneAnchor: "Privacy_Media", riskLevel: .standard),
    ]
    return Dictionary(uniqueKeysWithValues: list.map { ($0.tccKey, $0) })
  }()

  /// 异步检查指定应用在用户级与系统级隐私数据库中的授权状态
  public static func inspect(
    bundleID: String,
    userDBPath: String? = nil,
    systemDBPath: String? = nil
  ) async -> TccInspectionResult {
    await Task.detached(priority: .utility) {
      let trimmed = bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !trimmed.isEmpty else {
        return TccInspectionResult(
          permissions: [], systemDBRestricted: false, userDBRestricted: false)
      }
      let home = FileManager.default.homeDirectoryForCurrentUser.path
      let userPath = userDBPath ?? "\(home)/Library/Application Support/com.apple.TCC/TCC.db"
      let sysPath = systemDBPath ?? "/Library/Application Support/com.apple.TCC/TCC.db"

      let userQuery = queryDatabase(path: userPath, bundleID: trimmed, scope: .user)
      let sysQuery = queryDatabase(path: sysPath, bundleID: trimmed, scope: .system)

      var merged: [String: TccPermissionRecord] = [:]
      for rec in userQuery.records + sysQuery.records {
        let shouldReplace = merged[rec.service].map { !$0.allowed && rec.allowed } ?? true
        if shouldReplace {
          merged[rec.service] = rec
        }
      }

      let sorted = merged.values.sorted {
        if $0.allowed != $1.allowed { return $0.allowed }
        return $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending
      }
      return TccInspectionResult(
        permissions: sorted,
        systemDBRestricted: sysQuery.restricted,
        userDBRestricted: userQuery.restricted
      )
    }.value
  }

  /// 以只读不可变模式安全打开单个 TCC SQLite 数据库，严格区分文件缺失与权限受限。
  static func openReadOnlyDatabase(path: String) -> (db: OpaquePointer?, restricted: Bool) {
    let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
    if Darwin.access(standardized, R_OK) != 0 {
      let err = errno
      if err == ENOENT || err == ENOTDIR {
        return (nil, false)
      }
      return (nil, true)
    }
    guard let encoded = standardized.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed)
    else {
      return (nil, true)
    }
    let uri = "file://\(encoded)?mode=ro&immutable=1"
    var db: OpaquePointer?
    let rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil)
    guard rc == SQLITE_OK, let db else {
      if let db { sqlite3_close(db) }
      return (nil, true)
    }
    return (db, false)
  }

  /// 从单个隐私数据库文件只读查询目标应用的授权记录
  private static func queryDatabase(
    path: String,
    bundleID: String,
    scope: TccPermissionScope
  ) -> (records: [TccPermissionRecord], restricted: Bool) {
    let opened = openReadOnlyDatabase(path: path)
    guard let db = opened.db else {
      return ([], opened.restricted)
    }
    defer { sqlite3_close(db) }

    let sql = "SELECT service, auth_value FROM access WHERE lower(client) = lower(?1);"
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
      return ([], true)
    }
    defer { sqlite3_finalize(stmt) }

    let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    sqlite3_bind_text(stmt, 1, bundleID, -1, transient)

    var records: [TccPermissionRecord] = []
    var seen = Set<String>()
    var stepCode = sqlite3_step(stmt)
    while stepCode == SQLITE_ROW {
      if let serviceCStr = sqlite3_column_text(stmt, 0) {
        let service = String(cString: serviceCStr)
        let authValue = sqlite3_column_int(stmt, 1)
        let allowed = authValue == 2 || authValue == 3
        if seen.insert("\(scope.rawValue):\(service)").inserted {
          let info = serviceDisplayInfo(for: service)
          records.append(
            TccPermissionRecord(
              service: service,
              tccutilServiceName: info.tccutilName,
              displayName: info.displayName,
              symbolName: info.symbolName,
              allowed: allowed,
              scope: scope,
              settingsURL: info.settingsURL
            )
          )
        }
      }
      stepCode = sqlite3_step(stmt)
    }
    guard stepCode == SQLITE_DONE else {
      return ([], true)
    }
    return (records, false)
  }

  /// 校验指定服务名称与包标识符是否合法且未被系统设置独占或 Apple 系统保护规则拦截。
  public static func validateRevocation(service: String, bundleID: String) throws {
    let trimmedService = service.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmedService == "SystemPolicyAllFiles"
      || systemSettingsOnlyServices.contains(trimmedService)
    {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("tcc.error.systemSettingsOnly"))
    }
    guard trimmedService == service, allowedTccutilServices.contains(trimmedService) else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("tcc.error.invalidService", service))
    }
    guard isValidBundleIdentifier(bundleID) else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("tcc.error.invalidBundleID", bundleID))
    }
    if isAppleSystemBundleID(bundleID) {
      throw OhMyMacEngineError.protectedPath(L10n.tr("tcc.error.appleSystemBlocked", bundleID))
    }
  }

  /// 判断传入字符串是否满足严格的反向域名 Bundle ID 安全字符约束。
  public static func isValidBundleIdentifier(_ bundleID: String) -> Bool {
    guard !bundleID.isEmpty,
      bundleID.count <= 255,
      !bundleID.hasPrefix("."),
      !bundleID.hasPrefix("-"),
      !bundleID.hasSuffix("."),
      !bundleID.contains(".."),
      bundleID.contains(".")
    else {
      return false
    }
    let segments = bundleID.split(separator: ".", omittingEmptySubsequences: false)
    guard segments.count >= 2 else { return false }
    for segment in segments {
      guard let first = segment.unicodeScalars.first, isASCIIAlnum(first) else {
        return false
      }
      for scalar in segment.unicodeScalars {
        let valid = isASCIIAlnum(scalar) || scalar == "-" || scalar == "_"
        if !valid {
          return false
        }
      }
    }
    return true
  }

  /// 判断给定包标识是否属于受系统保护的 Apple 内置进程或应用。
  public static func isAppleSystemBundleID(_ bundleID: String) -> Bool {
    bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("com.apple.")
  }

  /// 根据已知服务键返回本地化名称、图标、风险分级与系统设置深链元数据（未知服务兜底至隐私根面板）。
  public static func serviceDisplayInfo(
    for service: String
  ) -> (
    displayName: String,
    symbolName: String,
    tccutilName: String?,
    riskLevel: TccPermissionRiskLevel,
    settingsURL: URL?
  ) {
    let desc = descriptors[service]
    let displayName =
      desc.map { L10n.tr($0.nameKey) }
      ?? service.replacingOccurrences(of: "kTCCService", with: "")
    let symbol = desc?.symbol ?? "hand.raised.fill"
    let riskLevel = desc?.riskLevel ?? .standard
    let settingsURL: URL? =
      desc.flatMap {
        URL(
          string:
            "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?\($0.paneAnchor)"
        )
      } ?? fallbackPrivacySettingsURL
    return (displayName, symbol, desc?.tccutilName, riskLevel, settingsURL)
  }

  /// 判断单个 Unicode 标量是否为 ASCII 字母或数字字符。
  private static func isASCIIAlnum(_ scalar: UnicodeScalar) -> Bool {
    (scalar.value >= 48 && scalar.value <= 57)
      || (scalar.value >= 65 && scalar.value <= 90)
      || (scalar.value >= 97 && scalar.value <= 122)
  }
}
