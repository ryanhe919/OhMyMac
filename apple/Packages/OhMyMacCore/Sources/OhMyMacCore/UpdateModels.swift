// 定义软件更新通道、过期包信息、用户忽略规则、更新执行方案与更新状态模型
import Foundation

/// Homebrew 过期软件条目模型
public struct BrewOutdatedEntry: Identifiable, Hashable, Sendable {
  public var id: String { "\(isCask ? "cask" : "formula"):\(token)" }
  public let token: String
  public let isCask: Bool
  public let installedVersions: [String]
  public let currentVersion: String
  public let pinned: Bool
  public let installedOnRequest: Bool

  /// 创建 Homebrew 过期软件条目实例
  public init(
    token: String,
    isCask: Bool,
    installedVersions: [String],
    currentVersion: String,
    pinned: Bool = false,
    installedOnRequest: Bool = true
  ) {
    self.token = token
    self.isCask = isCask
    self.installedVersions = installedVersions
    self.currentVersion = currentVersion
    self.pinned = pinned
    self.installedOnRequest = installedOnRequest
  }
}

/// Mac App Store 过期应用条目模型
public struct MasOutdatedEntry: Identifiable, Hashable, Sendable {
  public var id: UInt64 { appID }
  public let appID: UInt64
  public let name: String
  public let installedVersion: String
  public let latestVersion: String

  /// 创建 Mac App Store 过期应用条目实例
  public init(appID: UInt64, name: String, installedVersion: String, latestVersion: String) {
    self.appID = appID
    self.name = name
    self.installedVersion = installedVersion
    self.latestVersion = latestVersion
  }
}

/// 用于确定应用最新版本的更新检查来源通道
public enum UpdateCheckChannel: String, Sendable, Hashable, CaseIterable {
  case homebrewCask
  case homebrewFormula
  case appStore
  case sparkle
  case caskCatalog
  case system
  case unsupported

  public var displayName: String {
    switch self {
    case .homebrewCask: L10n.tr("channel.homebrewCask")
    case .homebrewFormula: L10n.tr("channel.homebrewFormula")
    case .appStore: L10n.tr("channel.appStore")
    case .sparkle: L10n.tr("channel.sparkle")
    case .caskCatalog: L10n.tr("channel.caskCatalog")
    case .system: L10n.tr("channel.system")
    case .unsupported: L10n.tr("channel.unsupported")
    }
  }

  public var supportsSilentBrewUpgrade: Bool {
    self == .homebrewCask || self == .homebrewFormula
  }
}

/// 用户针对单个软件配置的更新忽略规则模型
public struct UserUpdateRule: Identifiable, Codable, Equatable, Hashable, Sendable {
  /// 忽略规则的生效范围类型
  public enum Kind: Codable, Equatable, Hashable, Sendable {
    case ignoreVersion(String)
    case ignoreAll
  }

  public var id: String { targetKey }
  public let targetKey: String
  public let appName: String
  public let kind: Kind
  public let createdAt: Date

  /// 创建用户更新忽略规则实例
  public init(targetKey: String, appName: String, kind: Kind, createdAt: Date = Date()) {
    self.targetKey = targetKey
    self.appName = appName
    self.kind = kind
    self.createdAt = createdAt
  }

  public var displaySummary: String {
    switch kind {
    case .ignoreVersion(let ver): L10n.tr("rule.ignoreVersion", ver)
    case .ignoreAll: L10n.tr("rule.ignoreAll")
    }
  }
}

/// 针对单个软件可采用的更新执行策略方案
public enum UpdateExecutionPlan: Equatable, Hashable, Sendable {
  case brewUpgrade(token: String, isCask: Bool)
  case brewCaskAdopt(token: String, requiresAdmin: Bool, forceOverwrite: Bool = true)
  case masUpgrade(appID: UInt64)
  case sparkleDirect(
    downloadURL: URL,
    edSignature: String?,
    expectedLength: UInt64?,
    minimumSystemVersion: String?,
    releaseNotesURL: URL?
  )
  case openExternal

  public var supportsInAppUpgrade: Bool {
    switch self {
    case .brewUpgrade, .brewCaskAdopt, .masUpgrade, .sparkleDirect: true
    case .openExternal: false
    }
  }

  public var isRouteABrewAdopt: Bool {
    if case .brewCaskAdopt = self { return true }
    return false
  }

  public var isRouteBSparkleDirect: Bool {
    if case .sparkleDirect = self { return true }
    return false
  }

  public var isMasUpgrade: Bool {
    if case .masUpgrade = self { return true }
    return false
  }
}

/// 单个软件的版本检测与可更新状态模型
public enum SoftwareUpdateStatus: Equatable, Hashable, Sendable {
  case unchecked
  case checking
  case upToDate(
    latestVersion: String?,
    channel: UpdateCheckChannel,
    note: String? = nil,
    adoptableCaskToken: String? = nil
  )
  case updateAvailable(
    latestVersion: String,
    channel: UpdateCheckChannel,
    releaseNotes: String? = nil,
    releaseDate: String? = nil,
    actionURL: URL? = nil,
    execution: UpdateExecutionPlan = .openExternal
  )
  case pinned(
    latestVersion: String?,
    channel: UpdateCheckChannel,
    token: String,
    isCask: Bool
  )
  case ignored(
    latestVersion: String?,
    channel: UpdateCheckChannel,
    rule: UserUpdateRule
  )
  case systemManaged
  case unsupported(reason: String)

  public var isUpdateAvailable: Bool {
    if case .updateAvailable = self { return true }
    return false
  }

  public var isMutedOrPinned: Bool {
    switch self {
    case .pinned, .ignored: true
    default: false
    }
  }

  public var latestVersion: String? {
    switch self {
    case .updateAvailable(let v, _, _, _, _, _): return v
    case .upToDate(let v, _, _, _): return v
    case .pinned(let v, _, _, _): return v
    case .ignored(let v, _, _): return v
    default: return nil
    }
  }

  public var channel: UpdateCheckChannel {
    switch self {
    case .updateAvailable(_, let ch, _, _, _, _),
      .upToDate(_, let ch, _, _),
      .pinned(_, let ch, _, _),
      .ignored(_, let ch, _):
      return ch
    case .systemManaged:
      return .system
    case .unsupported, .unchecked, .checking:
      return .unsupported
    }
  }

  public var adoptableCaskToken: String? {
    if case .upToDate(_, _, _, let token) = self {
      return token
    }
    return nil
  }

  public var executionPlan: UpdateExecutionPlan {
    if case .updateAvailable(_, _, _, _, _, let plan) = self {
      return plan
    }
    return .openExternal
  }

  public var supportsInAppUpgrade: Bool {
    executionPlan.supportsInAppUpgrade
  }

  public var matchedBrewCaskToken: String? {
    switch executionPlan {
    case .brewUpgrade(let token, let isCask) where isCask:
      return token
    case .brewCaskAdopt(let token, _, _):
      return token
    default:
      return adoptableCaskToken
    }
  }

  public var requiresAdminExecution: Bool {
    if case .brewCaskAdopt(_, let requiresAdmin, _) = executionPlan {
      return requiresAdmin
    }
    return false
  }
}
