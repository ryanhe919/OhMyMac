// 定义浏览器隐私痕迹、Cookie 站点白名单、系统最近记录与 Wi-Fi 历史清理的核心 Swift 数据模型。

import Foundation

/// 标识可扫描与可清理的隐私痕迹类别。
public enum PrivacyCategory: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case browserHistory = "browser_history"
  case browserDownloads = "browser_downloads"
  case browserSearchHistory = "browser_search_history"
  case browserCookies = "browser_cookies"
  case browserAutofill = "browser_autofill"
  case browserCache = "browser_cache"
  case browserSession = "browser_session"
  case systemRecentItems = "system_recent_items"
  case wifiHistory = "wifi_history"

  public var id: String { rawValue }

  /// 判断当前类别是否归属于浏览器隐私数据分组。
  public var isBrowserCategory: Bool {
    self != .systemRecentItems && self != .wifiHistory
  }

  /// 返回隐私类别面向界面的本地化展示名称。
  public var displayName: String {
    switch self {
    case .browserHistory: return L10n.tr("privacy.category.browserHistory")
    case .browserDownloads: return L10n.tr("privacy.category.browserDownloads")
    case .browserSearchHistory: return L10n.tr("privacy.category.browserSearchHistory")
    case .browserCookies: return L10n.tr("privacy.category.browserCookies")
    case .browserAutofill: return L10n.tr("privacy.category.browserAutofill")
    case .browserCache: return L10n.tr("privacy.category.browserCache")
    case .browserSession: return L10n.tr("privacy.category.browserSession")
    case .systemRecentItems: return L10n.tr("privacy.category.systemRecentItems")
    case .wifiHistory: return L10n.tr("privacy.category.wifiHistory")
    }
  }

  /// 返回隐私类别对应的系统符号图标名称。
  public var systemImage: String {
    switch self {
    case .browserHistory: return "clock.arrow.circlepath"
    case .browserDownloads: return "arrow.down.circle"
    case .browserSearchHistory: return "magnifyingglass"
    case .browserCookies: return "person.badge.key"
    case .browserAutofill: return "text.cursor"
    case .browserCache: return "internaldrive"
    case .browserSession: return "macwindow.on.rectangle"
    case .systemRecentItems: return "doc.text.magnifyingglass"
    case .wifiHistory: return "wifi"
    }
  }
}

/// 标识受隐私清理引擎支持的主流 macOS 浏览器类型。
public enum BrowserKind: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case safari = "safari"
  case chrome = "chrome"
  case arc = "arc"
  case edge = "edge"
  case firefox = "firefox"
  case brave = "brave"

  public var id: String { rawValue }

  /// 返回浏览器的标准展示名称。
  public var displayName: String {
    switch self {
    case .safari: return "Safari"
    case .chrome: return "Google Chrome"
    case .arc: return "Arc"
    case .edge: return "Microsoft Edge"
    case .firefox: return "Firefox"
    case .brave: return "Brave"
    }
  }

  /// 返回浏览器在界面中的语义符号图标名称。
  public var systemImage: String {
    switch self {
    case .safari: return "safari"
    case .chrome, .arc, .edge, .firefox, .brave: return "globe"
    }
  }
}

/// 描述单条可审计与可选择清理的隐私痕迹发现记录。
public struct PrivacyFinding: Identifiable, Equatable, Hashable, Sendable, Codable {
  public let id: String
  public let category: PrivacyCategory
  public let browser: BrowserKind?
  public let profileName: String?
  public let title: String
  public let subtitle: String
  public let targetPath: String?
  public let ssid: String?
  public let wifiInterface: String?
  public let sizeBytes: UInt64
  public let itemCount: UInt64
  public let browserRunning: Bool
  public let requiresFda: Bool
  public let whitelistedCookieCount: UInt64
  public let isSelectable: Bool

  /// 初始化单条隐私痕迹发现记录模型。
  public init(
    id: String,
    category: PrivacyCategory,
    browser: BrowserKind? = nil,
    profileName: String? = nil,
    title: String,
    subtitle: String,
    targetPath: String? = nil,
    ssid: String? = nil,
    wifiInterface: String? = nil,
    sizeBytes: UInt64 = 0,
    itemCount: UInt64 = 0,
    browserRunning: Bool = false,
    requiresFda: Bool = false,
    whitelistedCookieCount: UInt64 = 0,
    isSelectable: Bool = true
  ) {
    self.id = id
    self.category = category
    self.browser = browser
    self.profileName = profileName
    self.title = title
    self.subtitle = subtitle
    self.targetPath = targetPath
    self.ssid = ssid
    self.wifiInterface = wifiInterface
    self.sizeBytes = sizeBytes
    self.itemCount = itemCount
    self.browserRunning = browserRunning
    self.requiresFda = requiresFda
    self.whitelistedCookieCount = whitelistedCookieCount
    self.isSelectable = isSelectable
  }
}

/// 描述一次全量隐私痕迹只读扫描的汇总结果报告。
public struct PrivacyScanReport: Equatable, Sendable, Codable {
  public let findings: [PrivacyFinding]
  public let cookieWhitelist: [String]
  public let runningBrowsers: [BrowserKind]
  public let safariFdaRestricted: Bool
  public let totalSizeBytes: UInt64
  public let totalItemCount: UInt64
  public let warnings: [String]
  public let durationMs: UInt64
  public let scannedAtEpochSecs: Int64

  /// 初始化隐私痕迹全量扫描结果报告模型。
  public init(
    findings: [PrivacyFinding] = [],
    cookieWhitelist: [String] = [],
    runningBrowsers: [BrowserKind] = [],
    safariFdaRestricted: Bool = false,
    totalSizeBytes: UInt64 = 0,
    totalItemCount: UInt64 = 0,
    warnings: [String] = [],
    durationMs: UInt64 = 0,
    scannedAtEpochSecs: Int64 = 0
  ) {
    self.findings = findings
    self.cookieWhitelist = cookieWhitelist
    self.runningBrowsers = runningBrowsers
    self.safariFdaRestricted = safariFdaRestricted
    self.totalSizeBytes = totalSizeBytes
    self.totalItemCount = totalItemCount
    self.warnings = warnings
    self.durationMs = durationMs
    self.scannedAtEpochSecs = scannedAtEpochSecs
  }
}

/// 描述单条隐私痕迹清理请求的执行回执明细。
public struct PrivacyCleanOutcome: Identifiable, Equatable, Sendable, Codable {
  public var id: String { findingID }
  public let findingID: String
  public let succeeded: Bool
  public let itemsRemoved: UInt64
  public let bytesReclaimed: UInt64
  public let preservedWhitelistedCookies: UInt64
  public let skippedReason: String?
  public let error: String?

  /// 初始化单条隐私痕迹清理执行回执模型。
  public init(
    findingID: String,
    succeeded: Bool,
    itemsRemoved: UInt64 = 0,
    bytesReclaimed: UInt64 = 0,
    preservedWhitelistedCookies: UInt64 = 0,
    skippedReason: String? = nil,
    error: String? = nil
  ) {
    self.findingID = findingID
    self.succeeded = succeeded
    self.itemsRemoved = itemsRemoved
    self.bytesReclaimed = bytesReclaimed
    self.preservedWhitelistedCookies = preservedWhitelistedCookies
    self.skippedReason = skippedReason
    self.error = error
  }
}

/// 描述一次隐私痕迹批量清理或预演执行的汇总结果报告。
public struct PrivacyCleanReport: Equatable, Sendable, Codable {
  public let dryRun: Bool
  public let outcomes: [PrivacyCleanOutcome]
  public let cleanedCount: UInt32
  public let skippedCount: UInt32
  public let failedCount: UInt32
  public let totalReclaimedBytes: UInt64
  public let warnings: [String]
  public let durationMs: UInt64

  /// 初始化隐私痕迹批量清理汇总报告模型。
  public init(
    dryRun: Bool = false,
    outcomes: [PrivacyCleanOutcome] = [],
    cleanedCount: UInt32 = 0,
    skippedCount: UInt32 = 0,
    failedCount: UInt32 = 0,
    totalReclaimedBytes: UInt64 = 0,
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.dryRun = dryRun
    self.outcomes = outcomes
    self.cleanedCount = cleanedCount
    self.skippedCount = skippedCount
    self.failedCount = failedCount
    self.totalReclaimedBytes = totalReclaimedBytes
    self.warnings = warnings
    self.durationMs = durationMs
  }

  /// 计算本次清理中累计受白名单保护保留的 Cookie 记录总数。
  public var totalPreservedWhitelistedCookies: UInt64 {
    outcomes.reduce(UInt64(0)) { $0 &+ $1.preservedWhitelistedCookies }
  }
}
