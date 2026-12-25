// 定义全机 TCC 隐私权限审计的风险分级、授权条目、双向分组聚合与总览报告模型。

import Foundation

/// 标识 macOS TCC 隐私权限项的敏感风险等级。
public enum TccPermissionRiskLevel: String, CaseIterable, Identifiable, Sendable, Hashable, Codable
{
  case critical = "critical"
  case high = "high"
  case standard = "standard"

  public var id: String { rawValue }

  /// 返回按高危优先排序的整型权重值。
  public var sortPriority: Int {
    switch self {
    case .critical: return 0
    case .high: return 1
    case .standard: return 2
    }
  }

  /// 返回风险等级面向界面的本地化短标签。
  public var displayName: String {
    switch self {
    case .critical: return L10n.tr("tcc.risk.critical")
    case .high: return L10n.tr("tcc.risk.high")
    case .standard: return L10n.tr("tcc.risk.standard")
    }
  }

  /// 返回风险等级对应的系统符号图标名。
  public var systemImage: String {
    switch self {
    case .critical: return "exclamationmark.shield.fill"
    case .high: return "shield.lefthalf.filled"
    case .standard: return "checkmark.shield"
    }
  }
}

/// 标识 TCC 数据库中授权主体是应用包标识还是二进制可执行路径。
public enum TccClientType: String, CaseIterable, Sendable, Hashable, Codable {
  case bundleID = "bundle_id"
  case executablePath = "executable_path"

  /// 返回授权主体类型面向界面的本地化描述。
  public var displayName: String {
    switch self {
    case .bundleID: return L10n.tr("tcc.clientType.bundleID")
    case .executablePath: return L10n.tr("tcc.clientType.executable")
    }
  }
}

/// 描述全机 TCC 数据库中单条经过去重与已安装应用关联的隐私授权记录。
public struct TccAuditEntry: Identifiable, Hashable, Sendable {
  public let id: String
  public let clientBundleID: String
  public let clientDisplayName: String
  public let clientType: TccClientType
  public let service: String
  public let tccutilServiceName: String?
  public let serviceDisplayName: String
  public let symbolName: String
  public let allowed: Bool
  public let scope: TccPermissionScope
  public let riskLevel: TccPermissionRiskLevel
  public let settingsURL: URL?
  public let lastModifiedEpochSecs: Int64?
  public let isInstalled: Bool
  public let installPath: String?
  public let codeSignStatus: CodeSignStatus
  public let isAppleSystemApp: Bool
  public let canRevokeViaTccutil: Bool

  /// 初始化单条全机 TCC 隐私权限审计条目模型。
  public init(
    id: String? = nil,
    clientBundleID: String,
    clientDisplayName: String,
    clientType: TccClientType = .bundleID,
    service: String,
    tccutilServiceName: String?,
    serviceDisplayName: String,
    symbolName: String,
    allowed: Bool,
    scope: TccPermissionScope,
    riskLevel: TccPermissionRiskLevel,
    settingsURL: URL?,
    lastModifiedEpochSecs: Int64? = nil,
    isInstalled: Bool = true,
    installPath: String? = nil,
    codeSignStatus: CodeSignStatus = .unknown,
    isAppleSystemApp: Bool = false,
    canRevokeViaTccutil: Bool = false
  ) {
    self.id = id ?? "\(scope.rawValue):\(service):\(clientBundleID.lowercased())"
    self.clientBundleID = clientBundleID
    self.clientDisplayName = clientDisplayName
    self.clientType = clientType
    self.service = service
    self.tccutilServiceName = tccutilServiceName
    self.serviceDisplayName = serviceDisplayName
    self.symbolName = symbolName
    self.allowed = allowed
    self.scope = scope
    self.riskLevel = riskLevel
    self.settingsURL = settingsURL
    self.lastModifiedEpochSecs = lastModifiedEpochSecs
    self.isInstalled = isInstalled
    self.installPath = installPath
    self.codeSignStatus = codeSignStatus
    self.isAppleSystemApp = isAppleSystemApp
    self.canRevokeViaTccutil = canRevokeViaTccutil
  }

  /// 判断当前条目是否属于已卸载第三方应用的遗留授权。
  public var isLeftoverOrphan: Bool {
    !isInstalled && !isAppleSystemApp
  }

  /// 判断当前条目关联应用的静态代码签名是否存在未签名或损坏风险。
  public var isUnsignedOrBrokenSignature: Bool {
    codeSignStatus == .unsigned || codeSignStatus == .brokenSignature
  }
}

/// 描述按应用程序聚合后的隐私权限审查摘要及高危组合标注。
public struct TccAppPermissionSummary: Identifiable, Hashable, Sendable {
  public var id: String { clientBundleID.lowercased() }
  public let clientBundleID: String
  public let displayName: String
  public let clientType: TccClientType
  public let entries: [TccAuditEntry]
  public let allowedCount: Int
  public let criticalCount: Int
  public let isInstalled: Bool
  public let installPath: String?
  public let codeSignStatus: CodeSignStatus
  public let isAppleSystemApp: Bool
  public let isLeftoverOrphan: Bool
  public let isUnsignedOrBrokenSignature: Bool
  public let hasHighRiskCombo: Bool
  public let highRiskComboReasons: [String]

  /// 初始化按应用程序分组的 TCC 权限审查汇总模型。
  public init(
    clientBundleID: String,
    displayName: String,
    clientType: TccClientType = .bundleID,
    entries: [TccAuditEntry],
    allowedCount: Int,
    criticalCount: Int,
    isInstalled: Bool,
    installPath: String? = nil,
    codeSignStatus: CodeSignStatus = .unknown,
    isAppleSystemApp: Bool = false,
    isLeftoverOrphan: Bool = false,
    isUnsignedOrBrokenSignature: Bool = false,
    hasHighRiskCombo: Bool = false,
    highRiskComboReasons: [String] = []
  ) {
    self.clientBundleID = clientBundleID
    self.displayName = displayName
    self.clientType = clientType
    self.entries = entries
    self.allowedCount = allowedCount
    self.criticalCount = criticalCount
    self.isInstalled = isInstalled
    self.installPath = installPath
    self.codeSignStatus = codeSignStatus
    self.isAppleSystemApp = isAppleSystemApp
    self.isLeftoverOrphan = isLeftoverOrphan
    self.isUnsignedOrBrokenSignature = isUnsignedOrBrokenSignature
    self.hasHighRiskCombo = hasHighRiskCombo
    self.highRiskComboReasons = highRiskComboReasons
  }

  /// 返回当前应用下所有允许通过 tccutil 批量撤销的生效授权条目。
  public var revokableEntries: [TccAuditEntry] {
    entries.filter { $0.allowed && $0.canRevokeViaTccutil }
  }

  /// 返回当前应用下需在系统设置中手动管理的生效授权条目。
  public var systemSettingsOnlyEntries: [TccAuditEntry] {
    entries.filter { $0.allowed && !$0.canRevokeViaTccutil }
  }

  /// 判断当前非系统应用是否持有高危权限、敏感权限组合或存在签名异常风险。
  public var isHighRiskApp: Bool {
    !isAppleSystemApp && (hasHighRiskCombo || criticalCount > 0 || isUnsignedOrBrokenSignature)
  }
}

/// 描述按系统隐私权限类型聚合后的全机授权分组摘要。
public struct TccServicePermissionGroup: Identifiable, Hashable, Sendable {
  public var id: String { service }
  public let service: String
  public let tccutilServiceName: String?
  public let displayName: String
  public let symbolName: String
  public let riskLevel: TccPermissionRiskLevel
  public let settingsURL: URL?
  public let entries: [TccAuditEntry]
  public let allowedCount: Int
  public let orphanCount: Int

  /// 初始化按权限服务类型分组的 TCC 权限汇总模型。
  public init(
    service: String,
    tccutilServiceName: String? = nil,
    displayName: String,
    symbolName: String,
    riskLevel: TccPermissionRiskLevel,
    settingsURL: URL?,
    entries: [TccAuditEntry],
    allowedCount: Int,
    orphanCount: Int = 0
  ) {
    self.service = service
    self.tccutilServiceName = tccutilServiceName
    self.displayName = displayName
    self.symbolName = symbolName
    self.riskLevel = riskLevel
    self.settingsURL = settingsURL
    self.entries = entries
    self.allowedCount = allowedCount
    self.orphanCount = orphanCount
  }
}

/// 描述全机 TCC 隐私数据库双向审计的完整报告结果。
public struct TccGlobalAuditReport: Equatable, Sendable {
  public let entries: [TccAuditEntry]
  public let byService: [TccServicePermissionGroup]
  public let byApplication: [TccAppPermissionSummary]
  public let userDBRestricted: Bool
  public let systemDBRestricted: Bool
  public let totalAllowedCount: Int
  public let highRiskAppCount: Int
  public let orphanGrantCount: Int
  public let unsignedAppCount: Int
  public let scannedAtEpochSecs: Int64

  /// 初始化全机 TCC 权限双向审计报告模型。
  public init(
    entries: [TccAuditEntry] = [],
    byService: [TccServicePermissionGroup] = [],
    byApplication: [TccAppPermissionSummary] = [],
    userDBRestricted: Bool = false,
    systemDBRestricted: Bool = false,
    totalAllowedCount: Int = 0,
    highRiskAppCount: Int = 0,
    orphanGrantCount: Int = 0,
    unsignedAppCount: Int = 0,
    scannedAtEpochSecs: Int64 = 0
  ) {
    self.entries = entries
    self.byService = byService
    self.byApplication = byApplication
    self.userDBRestricted = userDBRestricted
    self.systemDBRestricted = systemDBRestricted
    self.totalAllowedCount = totalAllowedCount
    self.highRiskAppCount = highRiskAppCount
    self.orphanGrantCount = orphanGrantCount
    self.unsignedAppCount = unsignedAppCount
    self.scannedAtEpochSecs = scannedAtEpochSecs
  }

  /// 判断当前审计是否因缺少完全磁盘访问权限而部分受限。
  public var isPartiallyRestricted: Bool {
    userDBRestricted || systemDBRestricted
  }

  /// 判断用户级与系统级 TCC 数据库是否全部无法访问。
  public var isFullyRestricted: Bool {
    userDBRestricted && systemDBRestricted
  }
}
