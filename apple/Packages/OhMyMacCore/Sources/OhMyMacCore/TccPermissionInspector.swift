// 以只读方式查询应用程序在 macOS TCC 隐私数据库中的授权记录
import Foundation
import SQLite3

/// 只读式 macOS 隐私权限授权检查器
public enum TccPermissionInspector {
  /// 单个隐私权限服务的展示与系统设置定位元数据
  private struct ServiceDescriptor {
    let tccKey: String
    let tccutilName: String?
    let nameKey: String
    let symbol: String
    let paneAnchor: String
  }

  private static let descriptors: [String: ServiceDescriptor] = {  // 已知隐私服务键与展示信息映射
    let list: [ServiceDescriptor] = [
      .init(
        tccKey: "kTCCServiceSystemPolicyAllFiles", tccutilName: "SystemPolicyAllFiles",
        nameKey: "tcc.service.allFiles", symbol: "externaldrive.badge.checkmark",
        paneAnchor: "Privacy_AllFiles"),
      .init(
        tccKey: "kTCCServiceScreenCapture", tccutilName: "ScreenCapture",
        nameKey: "tcc.service.screenCapture",
        symbol: "rectangle.dashed.badge.record", paneAnchor: "Privacy_ScreenCapture"),
      .init(
        tccKey: "kTCCServiceAccessibility", tccutilName: "Accessibility",
        nameKey: "tcc.service.accessibility",
        symbol: "accessibility", paneAnchor: "Privacy_Accessibility"),
      .init(
        tccKey: "kTCCServiceListenEvent", tccutilName: "ListenEvent",
        nameKey: "tcc.service.listenEvent",
        symbol: "keyboard", paneAnchor: "Privacy_ListenEvent"),
      .init(
        tccKey: "kTCCServicePostEvent", tccutilName: "PostEvent",
        nameKey: "tcc.service.postEvent",
        symbol: "cursorarrow.click.2", paneAnchor: "Privacy_Accessibility"),
      .init(
        tccKey: "kTCCServiceMicrophone", tccutilName: "Microphone",
        nameKey: "tcc.service.microphone",
        symbol: "mic.fill", paneAnchor: "Privacy_Microphone"),
      .init(
        tccKey: "kTCCServiceCamera", tccutilName: "Camera", nameKey: "tcc.service.camera",
        symbol: "camera.fill", paneAnchor: "Privacy_Camera"),
      .init(
        tccKey: "kTCCServiceAppleEvents", tccutilName: "AppleEvents",
        nameKey: "tcc.service.appleEvents",
        symbol: "gearshape.2", paneAnchor: "Privacy_Automation"),
      .init(
        tccKey: "kTCCServiceSystemPolicyDesktopFolder", tccutilName: "SystemPolicyDesktopFolder",
        nameKey: "tcc.service.desktop", symbol: "menubar.dock.rectangle",
        paneAnchor: "Privacy_FilesAndFolders"),
      .init(
        tccKey: "kTCCServiceSystemPolicyDocumentsFolder",
        tccutilName: "SystemPolicyDocumentsFolder", nameKey: "tcc.service.documents",
        symbol: "doc.text",
        paneAnchor: "Privacy_FilesAndFolders"),
      .init(
        tccKey: "kTCCServiceSystemPolicyDownloadsFolder",
        tccutilName: "SystemPolicyDownloadsFolder", nameKey: "tcc.service.downloads",
        symbol: "arrow.down.circle", paneAnchor: "Privacy_FilesAndFolders"),
      .init(
        tccKey: "kTCCServiceSystemPolicyRemovableVolumes",
        tccutilName: "SystemPolicyRemovableVolumes", nameKey: "tcc.service.removableVolumes",
        symbol: "externaldrive",
        paneAnchor: "Privacy_FilesAndFolders"),
      .init(
        tccKey: "kTCCServiceSystemPolicyNetworkVolumes", tccutilName: "SystemPolicyNetworkVolumes",
        nameKey: "tcc.service.networkVolumes", symbol: "network",
        paneAnchor: "Privacy_FilesAndFolders"),
      .init(
        tccKey: "kTCCServiceAddressBook", tccutilName: "AddressBook",
        nameKey: "tcc.service.contacts",
        symbol: "person.crop.rectangle", paneAnchor: "Privacy_Contacts"),
      .init(
        tccKey: "kTCCServiceCalendar", tccutilName: "Calendar", nameKey: "tcc.service.calendar",
        symbol: "calendar", paneAnchor: "Privacy_Calendars"),
      .init(
        tccKey: "kTCCServiceReminders", tccutilName: "Reminders",
        nameKey: "tcc.service.reminders",
        symbol: "checklist", paneAnchor: "Privacy_Reminders"),
      .init(
        tccKey: "kTCCServicePhotos", tccutilName: "Photos", nameKey: "tcc.service.photos",
        symbol: "photo",
        paneAnchor: "Privacy_Photos"),
      .init(
        tccKey: "kTCCServiceLocation", tccutilName: "Location", nameKey: "tcc.service.location",
        symbol: "location.fill", paneAnchor: "Privacy_LocationServices"),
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

  /// 从单个隐私数据库文件只读查询目标应用的授权记录
  private static func queryDatabase(
    path: String,
    bundleID: String,
    scope: TccPermissionScope
  ) -> (records: [TccPermissionRecord], restricted: Bool) {
    guard FileManager.default.fileExists(atPath: path) else {
      return ([], false)
    }

    let encoded = path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? path
    let uri = "file://\(encoded)?mode=ro&immutable=1"
    var db: OpaquePointer?
    let rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil)
    guard rc == SQLITE_OK, let db else {
      if let db { sqlite3_close(db) }
      return ([], true)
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
    while sqlite3_step(stmt) == SQLITE_ROW {
      guard let serviceCStr = sqlite3_column_text(stmt, 0) else { continue }
      let service = String(cString: serviceCStr)
      let authValue = sqlite3_column_int(stmt, 1)
      let allowed = authValue == 2 || authValue == 3
      guard seen.insert("\(scope.rawValue):\(service)").inserted else { continue }

      let desc = descriptors[service]
      let displayName =
        desc.map { L10n.tr($0.nameKey) }
        ?? service.replacingOccurrences(of: "kTCCService", with: "")
      let symbol = desc?.symbol ?? "hand.raised.fill"
      let settingsURL: URL? = desc.flatMap {
        URL(
          string:
            "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?\($0.paneAnchor)"
        )
      }

      records.append(
        TccPermissionRecord(
          service: service,
          tccutilServiceName: desc?.tccutilName,
          displayName: displayName,
          symbolName: symbol,
          allowed: allowed,
          scope: scope,
          settingsURL: settingsURL
        )
      )
    }

    return (records, false)
  }
}
