// 定义浏览器管家（Browser Care）跨浏览器标签遥测快照、清理请求、宿主清单与验证工具领域模型。

import Foundation

/// 标识浏览器管家支持的四款 Chromium 内核浏览器类型。
public enum ChromiumBrowserKind: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable,
  Codable
{
  case chrome
  case arc
  case edge
  case brave

  public var id: String { rawValue }

  /// 返回面向用户展示的浏览器标准名称。
  public var displayName: String {
    switch self {
    case .chrome: return "Google Chrome"
    case .arc: return "Arc"
    case .edge: return "Microsoft Edge"
    case .brave: return "Brave"
    }
  }

  /// 返回用于紧凑筛选胶囊展示的简短浏览器名称。
  public var shortName: String {
    switch self {
    case .chrome: return "Chrome"
    case .arc: return "Arc"
    case .edge: return "Edge"
    case .brave: return "Brave"
    }
  }

  /// 返回代表该浏览器的 SF Symbols 图标名称。
  public var systemImage: String {
    switch self {
    case .chrome: return "globe"
    case .arc: return "safari"
    case .edge: return "network"
    case .brave: return "shield.lefthalf.filled"
    }
  }
}

/// 标识桌面端可向 Chromium 扩展下发的标签页治理动作类型。
public enum BrowserCareActionKind: String, CaseIterable, Identifiable, Sendable, Equatable,
  Hashable, Codable
{
  case closeDuplicates = "close_duplicates"
  case discardInactive = "discard_inactive"
  case closeDomainTabs = "close_domain_tabs"

  public var id: String { rawValue }
}

/// 表示单个 Chromium 浏览器中按脱敏域名聚合的标签统计条目。
public struct BrowserCareDomainSummary: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: String { domain }
  public let domain: String
  public let tabCount: UInt32
  public let duplicateCount: UInt32
  public let inactiveCount: UInt32
  public let closableCount: UInt32

  /// 初始化单域名标签聚合统计模型。
  public init(
    domain: String,
    tabCount: UInt32,
    duplicateCount: UInt32 = 0,
    inactiveCount: UInt32 = 0,
    closableCount: UInt32 = 0
  ) {
    self.domain = domain
    self.tabCount = tabCount
    self.duplicateCount = duplicateCount
    self.inactiveCount = inactiveCount
    self.closableCount = closableCount
  }
}

/// 表示单个 Chromium 浏览器的实时标签页状态与 Native Messaging 连接快照。
public struct BrowserCareBrowserSnapshot: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: String { browser.rawValue }
  public let browser: ChromiumBrowserKind
  public let displayName: String
  public let connected: Bool
  public let updatedEpochSecs: Int64
  public let totalTabs: UInt32
  public let duplicateTabs: UInt32
  public let inactiveTabs: UInt32
  public let discardedTabs: UInt32
  public let pinnedTabs: UInt32
  public let audibleTabs: UInt32
  public let domains: [BrowserCareDomainSummary]

  /// 初始化单浏览器实时标签页状态快照模型。
  public init(
    browser: ChromiumBrowserKind,
    displayName: String? = nil,
    connected: Bool,
    updatedEpochSecs: Int64 = 0,
    totalTabs: UInt32 = 0,
    duplicateTabs: UInt32 = 0,
    inactiveTabs: UInt32 = 0,
    discardedTabs: UInt32 = 0,
    pinnedTabs: UInt32 = 0,
    audibleTabs: UInt32 = 0,
    domains: [BrowserCareDomainSummary] = []
  ) {
    self.browser = browser
    self.displayName = displayName ?? browser.displayName
    self.connected = connected
    self.updatedEpochSecs = updatedEpochSecs
    self.totalTabs = totalTabs
    self.duplicateTabs = duplicateTabs
    self.inactiveTabs = inactiveTabs
    self.discardedTabs = discardedTabs
    self.pinnedTabs = pinnedTabs
    self.audibleTabs = audibleTabs
    self.domains = domains
  }
}

/// 表示单个 Chromium 浏览器的 Native Messaging Host 清单注册状态条目。
public struct BrowserCareHostInstallEntry: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: String { browser.rawValue }
  public let browser: ChromiumBrowserKind
  public let displayName: String
  public let manifestPath: String
  public let installed: Bool
  public let executablePath: String?
  public let allowedExtensionIDs: [String]

  /// 初始化单浏览器 Native Messaging Host 注册状态模型。
  public init(
    browser: ChromiumBrowserKind,
    displayName: String? = nil,
    manifestPath: String,
    installed: Bool,
    executablePath: String? = nil,
    allowedExtensionIDs: [String] = []
  ) {
    self.browser = browser
    self.displayName = displayName ?? browser.displayName
    self.manifestPath = manifestPath
    self.installed = installed
    self.executablePath = executablePath
    self.allowedExtensionIDs = allowedExtensionIDs
  }
}

/// 汇总全机 Chromium 浏览器实时标签负载与 Native Messaging 宿主注册状态的总览模型。
public struct BrowserCareOverview: Sendable, Equatable, Hashable, Codable {
  public static let defaultStaleThresholdSecs: UInt64 = 180  // 默认判定浏览器快照离线的超时秒数
  public static let defaultIdleMinutes: UInt32 = 30  // 默认休眠不活跃标签页的闲置分钟阈值

  public let browsers: [BrowserCareBrowserSnapshot]
  public let hostInstallations: [BrowserCareHostInstallEntry]
  public let totalTabs: UInt32
  public let totalDuplicateTabs: UInt32
  public let totalInactiveTabs: UInt32
  public let totalDiscardedTabs: UInt32
  public let connectedBrowserCount: UInt32
  public let staleThresholdSecs: UInt64
  public let warnings: [String]

  /// 初始化浏览器管家全机实时总览模型。
  public init(
    browsers: [BrowserCareBrowserSnapshot] = [],
    hostInstallations: [BrowserCareHostInstallEntry] = [],
    totalTabs: UInt32 = 0,
    totalDuplicateTabs: UInt32 = 0,
    totalInactiveTabs: UInt32 = 0,
    totalDiscardedTabs: UInt32 = 0,
    connectedBrowserCount: UInt32 = 0,
    staleThresholdSecs: UInt64 = BrowserCareOverview.defaultStaleThresholdSecs,
    warnings: [String] = []
  ) {
    self.browsers = browsers
    self.hostInstallations = hostInstallations
    self.totalTabs = totalTabs
    self.totalDuplicateTabs = totalDuplicateTabs
    self.totalInactiveTabs = totalInactiveTabs
    self.totalDiscardedTabs = totalDiscardedTabs
    self.connectedBrowserCount = connectedBrowserCount
    self.staleThresholdSecs = staleThresholdSecs
    self.warnings = warnings
  }

  /// 返回仅替换 Native Messaging 宿主清单列表而保留其余实时遥测字段的新总览副本。
  public func replacingHostInstallations(
    _ entries: [BrowserCareHostInstallEntry]
  ) -> BrowserCareOverview {
    BrowserCareOverview(
      browsers: browsers,
      hostInstallations: entries,
      totalTabs: totalTabs,
      totalDuplicateTabs: totalDuplicateTabs,
      totalInactiveTabs: totalInactiveTabs,
      totalDiscardedTabs: totalDiscardedTabs,
      connectedBrowserCount: connectedBrowserCount,
      staleThresholdSecs: staleThresholdSecs,
      warnings: warnings
    )
  }
}

/// 描述向在线 Chromium 扩展宿主派发单次标签治理动作的请求模型。
public struct BrowserCareActionRequest: Sendable, Equatable, Hashable, Codable {
  public let action: BrowserCareActionKind
  public let browser: ChromiumBrowserKind?
  public let minIdleMinutes: UInt32
  public let domain: String?

  /// 初始化单次浏览器标签治理动作请求。
  public init(
    action: BrowserCareActionKind,
    browser: ChromiumBrowserKind? = nil,
    minIdleMinutes: UInt32 = BrowserCareOverview.defaultIdleMinutes,
    domain: String? = nil
  ) {
    self.action = action
    self.browser = browser
    self.minIdleMinutes = minIdleMinutes
    self.domain = domain
  }
}

/// 描述单次浏览器标签治理动作的执行汇总与受保护跳过统计结果。
public struct BrowserCareActionResult: Sendable, Equatable, Hashable, Codable {
  public let succeeded: Bool
  public let action: BrowserCareActionKind
  public let affectedTabs: UInt32
  public let skippedProtectedTabs: UInt32
  public let summary: String
  public let error: String?

  /// 初始化浏览器标签治理动作执行回执模型。
  public init(
    succeeded: Bool,
    action: BrowserCareActionKind,
    affectedTabs: UInt32 = 0,
    skippedProtectedTabs: UInt32 = 0,
    summary: String = "",
    error: String? = nil
  ) {
    self.succeeded = succeeded
    self.action = action
    self.affectedTabs = affectedTabs
    self.skippedProtectedTabs = skippedProtectedTabs
    self.summary = summary
    self.error = error
  }
}

/// 描述注册 Chromium Native Messaging Host 清单所需的扩展白名单与目标浏览器请求参数。
public struct BrowserCareRegisterRequest: Sendable, Equatable, Hashable, Codable {
  public let extensionID: String
  public let browsers: [ChromiumBrowserKind]
  public let hostExecutablePath: String?

  /// 初始化 Native Messaging Host 清单注册请求。
  public init(
    extensionID: String,
    browsers: [ChromiumBrowserKind] = ChromiumBrowserKind.allCases,
    hostExecutablePath: String? = nil
  ) {
    self.extensionID = extensionID
    self.browsers = browsers
    self.hostExecutablePath = hostExecutablePath
  }

  /// 校验输入字符串是否严格匹配 32 位小写 a..=p 的 Chromium 扩展 ID 规范。
  public static func isValidChromiumExtensionID(_ candidate: String) -> Bool {
    guard candidate.utf8.count == 32 else { return false }
    return candidate.utf8.allSatisfy { byte in
      byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "p")
    }
  }
}
