// 软件管理模块状态模型、筛选枚举与交互确认请求类型定义。

import Foundation
import OhMyMacCore

/// 软件管理工作区的顶层功能视图模式。
public enum AppManagementMode: String, CaseIterable, Identifiable, Sendable {
  case allApps
  case updates
  case spaceCleanup
  case extensions

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .allApps: L10n.tr("software.mode.allApps")
    case .updates: L10n.tr("software.mode.updates")
    case .spaceCleanup: L10n.tr("software.mode.spaceCleanup")
    case .extensions: L10n.tr("software.mode.extensions")
    }
  }
}

/// 扩展与插件工作台顶部按用途分组的筛选分类。
public enum ExtensionFilterGroup: String, CaseIterable, Identifiable, Sendable {
  case all
  case appExtensions
  case browserExtensions
  case audioPlugins
  case spotlightAndQuickLook
  case systemCustomization

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .all: L10n.tr("ext.filter.all")
    case .appExtensions: L10n.tr("ext.filter.appExtensions")
    case .browserExtensions: L10n.tr("ext.filter.browserExtensions")
    case .audioPlugins: L10n.tr("ext.filter.audioPlugins")
    case .spotlightAndQuickLook: L10n.tr("ext.filter.spotlightQuickLook")
    case .systemCustomization: L10n.tr("ext.filter.systemCustomization")
    }
  }

  /// 判断指定底层扩展分类是否归属于当前筛选分组。
  public func matches(_ category: ExtensionCategory) -> Bool {
    switch self {
    case .all: return true
    case .appExtensions: return category == .appExtensionAndWidget
    case .browserExtensions: return category == .browserExtension
    case .audioPlugins: return category == .audioPlugin
    case .spotlightAndQuickLook:
      return category == .spotlightImporter || category == .quickLookPlugin
    case .systemCustomization:
      return category == .preferencePane || category == .inputMethod || category == .screenSaver
    }
  }
}

/// 封装移入废纸篓前待用户确认的单个用户级插件上下文。
public struct ExtensionRemovalRequest: Identifiable, Sendable {
  public let id = UUID()
  public let item: ExtensionItem

  /// 创建待移除插件的二次确认请求上下文。
  public init(item: ExtensionItem) {
    self.item = item
  }
}

/// 全部应用视图顶部快捷洞察卡片与风险筛选芯片对应的筛选维度。
public enum QuickInsightFilter: Equatable, Sendable {
  case none
  case updatable
  case largeOrUnused
  case unused
  case legacy
  case signatureRisk
}

/// 长期未用快捷筛选支持的可自定义闲置天数阈值。
public enum UnusedDaysThreshold: Int, CaseIterable, Identifiable, Sendable {
  case days30 = 30
  case days90 = 90
  case days180 = 180

  public var id: Int { rawValue }

  public var displayName: String {
    L10n.tr("software.filter.unusedDays", rawValue)
  }
}

/// 进入单应用深层关联文件清理页时的默认勾选预设。
public enum CleanerInitialPreset: String, Sendable {
  case cachesOnly
  case resetApp
  case fullUninstall
}

/// 按安装来源划分的应用清单筛选选项。
public enum SoftwareFilter: String, CaseIterable, Identifiable, Sendable {
  case all
  case appStore
  case independent
  case brewCask
  case brewFormula
  case system

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .all: L10n.tr("software.filter.all")
    case .appStore: L10n.tr("software.filter.appStore")
    case .independent: L10n.tr("software.filter.independent")
    case .brewCask: L10n.tr("software.filter.brewCask")
    case .brewFormula: L10n.tr("software.filter.brewFormula")
    case .system: L10n.tr("software.filter.system")
    }
  }

  public static let managerFilters: [SoftwareFilter] = [  // 工具栏展示的主来源筛选胶囊顺序
    .all, .appStore, .independent, .brewCask, .brewFormula, .system,
  ]

  public var systemImage: String {
    switch self {
    case .all: "square.grid.2x2"
    case .appStore: "bag"
    case .independent: "arrow.down.app"
    case .brewCask: "shippingbox"
    case .brewFormula: "terminal"
    case .system: "apple.logo"
    }
  }
}

/// 软件更新中心支持的渠道与状态筛选分类。
public enum UpdateChannelFilter: String, CaseIterable, Identifiable, Sendable {
  case allOutdated
  case brewCask
  case brewFormula
  case appStore
  case independent
  case upToDate
  case pinnedOrIgnored
  case unsupported

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .allOutdated: L10n.tr("software.channelFilter.allOutdated")
    case .brewCask: L10n.tr("software.filter.brewCask")
    case .brewFormula: L10n.tr("software.filter.brewFormula")
    case .appStore: L10n.tr("software.filter.appStore")
    case .independent: L10n.tr("software.filter.independent")
    case .upToDate: L10n.tr("software.channelFilter.upToDate")
    case .pinnedOrIgnored: L10n.tr("software.channelFilter.pinnedOrIgnored")
    case .unsupported: L10n.tr("software.channelFilter.unsupported")
    }
  }
}

/// 软件清单列表支持的排序方式。
public enum SoftwareSortOrder: String, CaseIterable, Identifiable, Sendable {
  case nameAscending
  case sourceThenName
  case sizeDescending
  case updateFirst

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .nameAscending: L10n.tr("software.sort.name")
    case .sourceThenName: L10n.tr("software.sort.source")
    case .sizeDescending: L10n.tr("software.sort.size")
    case .updateFirst: L10n.tr("software.sort.update")
    }
  }
}

/// 单个软件在升级队列中的执行状态与阶段进度。
public enum BrewUpgradeItemState: Equatable, Sendable {
  case queued(position: Int, total: Int)
  case running(stage: String, progress: Double)
  case succeeded
  case failed(message: String)
  case cancelled
}

/// 需要管理员提权时弹出的密码授权请求上下文。
public struct PendingSudoPrompt: Identifiable, Sendable {
  public let id = UUID()
  public let operationID: String
  public let item: SoftwareItem
  public let prompt: String
  public let attempt: UInt32
  public let isRetry: Bool
  public let commandPreview: String?
  public let allowsTerminalFallback: Bool
  public let allowsSessionRemember: Bool

  /// 创建管理员密码授权提示上下文实例。
  public init(
    operationID: String,
    item: SoftwareItem,
    prompt: String,
    attempt: UInt32,
    isRetry: Bool = false,
    commandPreview: String? = nil,
    allowsTerminalFallback: Bool = true,
    allowsSessionRemember: Bool = true
  ) {
    self.operationID = operationID
    self.item = item
    self.prompt = prompt
    self.attempt = attempt
    self.isRetry = isRetry
    self.commandPreview = commandPreview
    self.allowsTerminalFallback = allowsTerminalFallback
    self.allowsSessionRemember = allowsSessionRemember
  }
}

/// 标识废纸篓移入确认弹窗对应的业务动作语义。
public enum TrashActionKind: String, Sendable {
  case spaceCleanup
  case appReset
  case appUninstall
}

/// 为软件领域模型提供应用数据重置资格单一真源判定扩展。
extension SoftwareItem {
  /// 指示该应用是否支持保留本体的一键数据重置（排除受保护项、系统应用及 CLI Formula）。
  public var canResetAppData: Bool {
    !isProtected && source != .system && source != .homebrewFormula
  }
}

/// 移入废纸篓前用于安全确认的文件清单与风险上下文。
public struct TrashConfirmationRequest: Identifiable, Sendable {
  public let id = UUID()
  public let title: String
  public let subtitle: String
  public let actionKind: TrashActionKind
  public let isDestructiveUninstall: Bool
  public let isDestructiveReset: Bool
  public let artifacts: [AssociatedArtifact]
  public let relatedApps: [SoftwareItem]
  public let runningApps: [SoftwareItem]
  public let aiLookupKeyByArtifactID: [String: String]

  /// 创建废纸篓移入确认请求实例。
  public init(
    title: String,
    subtitle: String,
    isDestructiveUninstall: Bool,
    isDestructiveReset: Bool = false,
    actionKind: TrashActionKind? = nil,
    artifacts: [AssociatedArtifact],
    relatedApps: [SoftwareItem],
    runningApps: [SoftwareItem],
    aiLookupKeyByArtifactID: [String: String] = [:]
  ) {
    self.title = title
    self.subtitle = subtitle
    self.actionKind =
      actionKind
      ?? (isDestructiveUninstall
        ? .appUninstall
        : (isDestructiveReset ? .appReset : .spaceCleanup))
    self.isDestructiveUninstall = isDestructiveUninstall
    self.isDestructiveReset = isDestructiveReset
    self.artifacts = artifacts
    self.relatedApps = relatedApps
    self.runningApps = runningApps
    self.aiLookupKeyByArtifactID = aiLookupKeyByArtifactID
  }

  /// 返回指定关联产物对应的 AI 结论备用查询键（用于孤立残留分组归属查询）。
  public func aiLookupKey(for artifactID: String) -> String {
    aiLookupKeyByArtifactID[artifactID] ?? artifactID
  }

  public var isAppReset: Bool {
    actionKind == .appReset
  }

  public var isDestructiveAction: Bool {
    isDestructiveUninstall || isDestructiveReset
  }
}
