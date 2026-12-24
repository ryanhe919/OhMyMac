// 定义环境快照清单及差异恢复计划相关的数据模型
import Foundation

/// 可迁移且带版本号的本机软件环境快照清单模型
public struct OhMyMacManifest: Codable, Equatable, Sendable {
  /// 导出快照时的宿主机环境信息
  public struct HostInfo: Codable, Equatable, Sendable {
    public let macOSVersion: String
    public let arch: String
    public let exportedAt: Date

    /// 创建宿主机环境信息记录
    public init(macOSVersion: String, arch: String, exportedAt: Date = Date()) {
      self.macOSVersion = macOSVersion
      self.arch = arch
      self.exportedAt = exportedAt
    }
  }

  /// 清单中的 Homebrew Formula 软件条目
  public struct BrewFormulaEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { "formula:\(token.lowercased())" }
    public let token: String
    public let tap: String?
    public let version: String?
    public let isPinned: Bool

    /// 创建 Homebrew Formula 快照条目
    public init(token: String, tap: String? = nil, version: String? = nil, isPinned: Bool = false) {
      self.token = token
      self.tap = tap
      self.version = version
      self.isPinned = isPinned
    }
  }

  /// 清单中的 Homebrew Cask 应用条目
  public struct BrewCaskEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { "cask:\(token.lowercased())" }
    public let token: String
    public let name: String
    public let bundleID: String?
    public let version: String?
    public let appdir: String?
    public let isPinned: Bool

    /// 创建 Homebrew Cask 快照条目
    public init(
      token: String,
      name: String,
      bundleID: String? = nil,
      version: String? = nil,
      appdir: String? = nil,
      isPinned: Bool = false
    ) {
      self.token = token
      self.name = name
      self.bundleID = bundleID
      self.version = version
      self.appdir = appdir
      self.isPinned = isPinned
    }
  }

  /// 清单中的 Mac App Store 应用条目
  public struct MasAppEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { "mas:\(appID.map(String.init) ?? bundleID ?? name)" }
    public let appID: UInt64?
    public let name: String
    public let bundleID: String?
    public let version: String?

    /// 创建 Mac App Store 快照条目
    public init(appID: UInt64?, name: String, bundleID: String? = nil, version: String? = nil) {
      self.appID = appID
      self.name = name
      self.bundleID = bundleID
      self.version = version
    }
  }

  /// 清单中的独立分发应用条目
  public struct IndependentAppEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { "indep:\(bundleID?.lowercased() ?? name.lowercased())" }
    public let name: String
    public let bundleID: String?
    public let version: String?
    public let sparkleFeedURL: String?
    public let suggestedBrewCask: String?
    public let homepageURL: String?

    /// 创建独立分发应用快照条目
    public init(
      name: String,
      bundleID: String? = nil,
      version: String? = nil,
      sparkleFeedURL: String? = nil,
      suggestedBrewCask: String? = nil,
      homepageURL: String? = nil
    ) {
      self.name = name
      self.bundleID = bundleID
      self.version = version
      self.sparkleFeedURL = sparkleFeedURL
      self.suggestedBrewCask = suggestedBrewCask
      self.homepageURL = homepageURL
    }
  }

  public let schemaVersion: Int
  public let host: HostInfo
  public let taps: [String]
  public let formulae: [BrewFormulaEntry]
  public let casks: [BrewCaskEntry]
  public let masApps: [MasAppEntry]
  public let independentApps: [IndependentAppEntry]
  public let updateRules: [UserUpdateRule]

  /// 创建完整的本机软件环境快照清单
  public init(
    schemaVersion: Int = 1,
    host: HostInfo,
    taps: [String],
    formulae: [BrewFormulaEntry],
    casks: [BrewCaskEntry],
    masApps: [MasAppEntry],
    independentApps: [IndependentAppEntry],
    updateRules: [UserUpdateRule] = []
  ) {
    self.schemaVersion = schemaVersion
    self.host = host
    self.taps = taps
    self.formulae = formulae
    self.casks = casks
    self.masApps = masApps
    self.independentApps = independentApps
    self.updateRules = updateRules
  }
}

/// 清单差异比对生成的单个可恢复条目
public struct ManifestRestoreItem: Identifiable, Hashable, Sendable {
  /// 恢复该条目时对应的执行动作类型
  public enum Action: Hashable, Sendable {
    case installFormula(token: String)
    case installCask(token: String, appdir: String?)
    case installMas(appID: UInt64)
    case manualLink(url: URL?)
  }

  /// 恢复条目的匹配与安装状态
  public enum Status: Hashable, Sendable {
    case missingInstallable
    case alreadyInstalled
    case manualDownloadOnly
  }

  public let id: String
  public let name: String
  public let detail: String
  public let action: Action
  public let status: Status

  /// 创建单个恢复条目实例
  public init(id: String, name: String, detail: String, action: Action, status: Status) {
    self.id = id
    self.name = name
    self.detail = detail
    self.action = action
    self.status = status
  }
}

/// 导入快照清单与当前本机软件状态比对后的声明式恢复计划
public struct ManifestRestorePlan: Equatable, Sendable {
  public let manifest: OhMyMacManifest
  public let installableMissing: [ManifestRestoreItem]
  public let alreadyInstalled: [ManifestRestoreItem]
  public let manualOnly: [ManifestRestoreItem]

  /// 创建清单差异恢复计划实例
  public init(
    manifest: OhMyMacManifest,
    installableMissing: [ManifestRestoreItem],
    alreadyInstalled: [ManifestRestoreItem],
    manualOnly: [ManifestRestoreItem]
  ) {
    self.manifest = manifest
    self.installableMissing = installableMissing
    self.alreadyInstalled = alreadyInstalled
    self.manualOnly = manualOnly
  }
}
