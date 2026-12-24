// 定义 macOS 系统扩展、传统插件、音频插件与浏览器扩展的 Swift 原生领域模型。

import Foundation

/// 标识 macOS 系统扩展与插件的八大业务分类。
public enum ExtensionCategory: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case appExtensionAndWidget = "app_extension_and_widget"
  case spotlightImporter = "spotlight_importer"
  case quickLookPlugin = "quick_look_plugin"
  case preferencePane = "preference_pane"
  case inputMethod = "input_method"
  case screenSaver = "screen_saver"
  case audioPlugin = "audio_plugin"
  case browserExtension = "browser_extension"

  public var id: String { rawValue }

  /// 返回扩展分类面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .appExtensionAndWidget: return L10n.tr("ext.category.appExtension")
    case .spotlightImporter: return L10n.tr("ext.category.spotlight")
    case .quickLookPlugin: return L10n.tr("ext.category.quickLook")
    case .preferencePane: return L10n.tr("ext.category.preferencePane")
    case .inputMethod: return L10n.tr("ext.category.inputMethod")
    case .screenSaver: return L10n.tr("ext.category.screenSaver")
    case .audioPlugin: return L10n.tr("ext.category.audioPlugin")
    case .browserExtension: return L10n.tr("ext.category.browserExtension")
    }
  }

  /// 返回扩展分类对应的 SF Symbols 系统图标名。
  public var systemImage: String {
    switch self {
    case .appExtensionAndWidget: return "puzzlepiece.extension"
    case .spotlightImporter: return "magnifyingglass"
    case .quickLookPlugin: return "eye"
    case .preferencePane: return "slider.horizontal.3"
    case .inputMethod: return "keyboard"
    case .screenSaver: return "sparkles.tv"
    case .audioPlugin: return "waveform"
    case .browserExtension: return "safari"
    }
  }
}

/// 标识扩展或插件的安装归属与只读保护作用域。
public enum ExtensionScope: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case user = "user"
  case system = "system"
  case appleBuiltIn = "apple_built_in"

  public var id: String { rawValue }

  /// 返回扩展作用域面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .user: return L10n.tr("ext.scope.user")
    case .system: return L10n.tr("ext.scope.system")
    case .appleBuiltIn: return L10n.tr("ext.scope.appleBuiltIn")
    }
  }

  /// 返回扩展作用域对应的系统图标名。
  public var systemImage: String {
    switch self {
    case .user: return "person"
    case .system: return "desktopcomputer"
    case .appleBuiltIn: return "lock.fill"
    }
  }
}

/// 描述单条已发现的 macOS 系统扩展、插件或浏览器扩展元数据。
public struct ExtensionItem: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let name: String
  public let identifier: String?
  public let category: ExtensionCategory
  public let scope: ExtensionScope
  public let path: String
  public let hostAppName: String?
  public let hostBundleID: String?
  public let browserName: String?
  public let version: String?
  public let sizeBytes: UInt64
  public let isEnabled: Bool
  public let canToggle: Bool
  public let canRemove: Bool
  public let isProtected: Bool
  public let protectionReason: String?
  public let extensionPoint: String?

  /// 初始化单条扩展或插件的领域模型实例。
  public init(
    id: String,
    name: String,
    identifier: String? = nil,
    category: ExtensionCategory,
    scope: ExtensionScope,
    path: String,
    hostAppName: String? = nil,
    hostBundleID: String? = nil,
    browserName: String? = nil,
    version: String? = nil,
    sizeBytes: UInt64 = 0,
    isEnabled: Bool = true,
    canToggle: Bool = false,
    canRemove: Bool = false,
    isProtected: Bool = false,
    protectionReason: String? = nil,
    extensionPoint: String? = nil
  ) {
    self.id = id
    self.name = name
    self.identifier = identifier
    self.category = category
    self.scope = scope
    self.path = path
    self.hostAppName = hostAppName
    self.hostBundleID = hostBundleID
    self.browserName = browserName
    self.version = version
    self.sizeBytes = sizeBytes
    self.isEnabled = isEnabled
    self.canToggle = canToggle
    self.canRemove = canRemove
    self.isProtected = isProtected
    self.protectionReason = protectionReason
    self.extensionPoint = extensionPoint
  }

  /// 返回更新启用状态后的扩展条目副本。
  public func withEnabled(_ enabled: Bool) -> ExtensionItem {
    ExtensionItem(
      id: id,
      name: name,
      identifier: identifier,
      category: category,
      scope: scope,
      path: path,
      hostAppName: hostAppName,
      hostBundleID: hostBundleID,
      browserName: browserName,
      version: version,
      sizeBytes: sizeBytes,
      isEnabled: enabled,
      canToggle: canToggle,
      canRemove: canRemove,
      isProtected: isProtected,
      protectionReason: protectionReason,
      extensionPoint: extensionPoint
    )
  }
}

/// 描述全机扩展与插件盘点扫描产出的汇总清单。
public struct ExtensionInventory: Sendable, Equatable, Hashable, Codable {
  public let items: [ExtensionItem]
  public let totalSizeBytes: UInt64
  public let enabledCount: UInt32
  public let removableCount: UInt32
  public let warnings: [String]
  public let scannedAtEpochSecs: Int64

  /// 初始化全机扩展与插件汇总清单实例。
  public init(
    items: [ExtensionItem] = [],
    totalSizeBytes: UInt64 = 0,
    enabledCount: UInt32 = 0,
    removableCount: UInt32 = 0,
    warnings: [String] = [],
    scannedAtEpochSecs: Int64 = 0
  ) {
    self.items = items
    self.totalSizeBytes = totalSizeBytes
    self.enabledCount = enabledCount
    self.removableCount = removableCount
    self.warnings = warnings
    self.scannedAtEpochSecs = scannedAtEpochSecs
  }

  /// 基于指定条目列表与告警重新计算汇总统计字段并构造新清单。
  public static func rebuilt(
    items: [ExtensionItem],
    warnings: [String] = [],
    scannedAtEpochSecs: Int64 = Int64(Date().timeIntervalSince1970)
  ) -> ExtensionInventory {
    let totalBytes = items.reduce(0 as UInt64) { $0 &+ $1.sizeBytes }
    let enabled = UInt32(items.filter(\.isEnabled).count)
    let removable = UInt32(items.filter { $0.canRemove && !$0.isProtected }.count)
    return ExtensionInventory(
      items: items,
      totalSizeBytes: totalBytes,
      enabledCount: enabled,
      removableCount: removable,
      warnings: warnings,
      scannedAtEpochSecs: scannedAtEpochSecs
    )
  }
}

/// 描述通过 PlugInKit 切换扩展启用状态后的执行结果回执。
public struct ExtensionToggleResult: Sendable, Equatable, Hashable, Codable {
  public let extensionID: String
  public let identifier: String
  public let enabled: Bool
  public let succeeded: Bool
  public let message: String

  /// 初始化扩展启停状态切换结果模型。
  public init(
    extensionID: String,
    identifier: String,
    enabled: Bool,
    succeeded: Bool,
    message: String
  ) {
    self.extensionID = extensionID
    self.identifier = identifier
    self.enabled = enabled
    self.succeeded = succeeded
    self.message = message
  }
}
