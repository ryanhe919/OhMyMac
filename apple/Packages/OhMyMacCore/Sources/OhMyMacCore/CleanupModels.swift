// 定义深度清理模块的分类、风险级别、配置项、扫描报告与执行结果模型
import Foundation

/// 深度清理策略分类枚举
public enum CleanupCategory: String, Sendable, CaseIterable, Identifiable, Hashable {
  case staleProjectArtifacts = "stale_project_artifacts"
  case duplicateFiles = "duplicate_files"
  case oldInstallers = "old_installers"
  case dockerSlimming = "docker_slimming"
  case devToolCaches = "dev_tool_caches"
  case xcodeAppleDev = "xcode_apple_dev"
  case aiModelsAndCaches = "ai_models_and_caches"
  case orphanedAppLeftovers = "orphaned_app_leftovers"
  case largeOldFiles = "large_old_files"
  case systemAndAppCaches = "system_and_app_caches"

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .staleProjectArtifacts: L10n.tr("cleanup.category.staleProjects")
    case .duplicateFiles: L10n.tr("cleanup.category.duplicates")
    case .oldInstallers: L10n.tr("cleanup.category.installers")
    case .dockerSlimming: L10n.tr("cleanup.category.docker")
    case .devToolCaches: L10n.tr("cleanup.category.devCaches")
    case .xcodeAppleDev: L10n.tr("cleanup.category.xcode")
    case .aiModelsAndCaches: L10n.tr("cleanup.category.aiModels")
    case .orphanedAppLeftovers: L10n.tr("cleanup.category.leftovers")
    case .largeOldFiles: L10n.tr("cleanup.category.largeFiles")
    case .systemAndAppCaches: L10n.tr("cleanup.category.appCaches")
    }
  }

  public var fullTitle: String {
    switch self {
    case .staleProjectArtifacts: L10n.tr("cleanup.categoryFull.staleProjects")
    case .duplicateFiles: L10n.tr("cleanup.categoryFull.duplicates")
    case .oldInstallers: L10n.tr("cleanup.categoryFull.installers")
    case .dockerSlimming: L10n.tr("cleanup.categoryFull.docker")
    case .devToolCaches: L10n.tr("cleanup.categoryFull.devCaches")
    case .xcodeAppleDev: L10n.tr("cleanup.categoryFull.xcode")
    case .aiModelsAndCaches: L10n.tr("cleanup.categoryFull.aiModels")
    case .orphanedAppLeftovers: L10n.tr("cleanup.categoryFull.leftovers")
    case .largeOldFiles: L10n.tr("cleanup.categoryFull.largeFiles")
    case .systemAndAppCaches: L10n.tr("cleanup.categoryFull.appCaches")
    }
  }

  public var systemImage: String {
    switch self {
    case .staleProjectArtifacts: "folder.badge.gearshape"
    case .duplicateFiles: "doc.on.doc.fill"
    case .oldInstallers: "shippingbox.fill"
    case .dockerSlimming: "cube.transparent.fill"
    case .devToolCaches: "wrench.and.screwdriver.fill"
    case .xcodeAppleDev: "hammer.fill"
    case .aiModelsAndCaches: "brain.head.profile"
    case .orphanedAppLeftovers: "tray.full.fill"
    case .largeOldFiles: "externaldrive.badge.timemachine"
    case .systemAndAppCaches: "sparkles.rectangle.stack"
    }
  }

  public var isDeclutterCategory: Bool {
    self == .duplicateFiles
      || self == .largeOldFiles
      || self == .oldInstallers
      || self == .staleProjectArtifacts
  }
}

/// 清理候选项对应的执行方式分类
public enum CleanupActionKind: String, Sendable, Hashable {
  case moveToTrash = "move_to_trash"
  case dockerImageRemove = "docker_image_remove"
  case dockerVolumeRemove = "docker_volume_remove"
  case dockerContainerRemove = "docker_container_remove"
  case dockerBuildCachePrune = "docker_build_cache_prune"
  case ollamaModelRemove = "ollama_model_remove"
  case xcodeUnavailableSimulatorsPrune = "xcode_unavailable_simulators_prune"
  case emptyTrashVolume = "empty_trash_volume"
  case timeMachineThinSnapshots = "time_machine_thin_snapshots"
  case removeAppLanguages = "remove_app_languages"
  case thinUniversalBinary = "thin_universal_binary"
  case advisoryOnly = "advisory_only"

  public var isExecutable: Bool {
    self != .advisoryOnly
  }

  public var isIrreversibleCLI: Bool {
    switch self {
    case .dockerImageRemove,
      .dockerVolumeRemove,
      .dockerContainerRemove,
      .dockerBuildCachePrune,
      .ollamaModelRemove,
      .xcodeUnavailableSimulatorsPrune,
      .emptyTrashVolume,
      .timeMachineThinSnapshots,
      .removeAppLanguages,
      .thinUniversalBinary:
      return true
    case .moveToTrash, .advisoryOnly:
      return false
    }
  }

  public var requiresIrreversibleConfirmation: Bool {
    isIrreversibleCLI
  }

  public var isDestructiveSystemAction: Bool {
    switch self {
    case .emptyTrashVolume,
      .timeMachineThinSnapshots,
      .removeAppLanguages,
      .thinUniversalBinary:
      return true
    case .moveToTrash,
      .dockerImageRemove,
      .dockerVolumeRemove,
      .dockerContainerRemove,
      .dockerBuildCachePrune,
      .ollamaModelRemove,
      .xcodeUnavailableSimulatorsPrune,
      .advisoryOnly:
      return false
    }
  }

  public var isBinarySlimmingAction: Bool {
    self == .removeAppLanguages || self == .thinUniversalBinary
  }

  public var displayName: String {
    switch self {
    case .moveToTrash: L10n.tr("cleanup.action.trash")
    case .dockerImageRemove: L10n.tr("cleanup.action.dockerImage")
    case .dockerVolumeRemove: L10n.tr("cleanup.action.dockerVolume")
    case .dockerContainerRemove: L10n.tr("cleanup.action.dockerContainer")
    case .dockerBuildCachePrune: L10n.tr("cleanup.action.dockerBuildCache")
    case .ollamaModelRemove: L10n.tr("cleanup.action.ollamaModel")
    case .xcodeUnavailableSimulatorsPrune: L10n.tr("cleanup.action.xcodeUnavailableSimulators")
    case .emptyTrashVolume: L10n.tr("cleanup.action.emptyTrash")
    case .timeMachineThinSnapshots: L10n.tr("cleanup.action.timemachineThin")
    case .removeAppLanguages: L10n.tr("cleanup.action.removeAppLanguages")
    case .thinUniversalBinary: L10n.tr("cleanup.action.thinUniversalBinary")
    case .advisoryOnly: L10n.tr("cleanup.action.advisory")
    }
  }
}

/// 清理候选项的安全风险等级
public enum CleanupRiskLevel: String, Sendable, Hashable {
  case safe
  case reviewRequired = "review_required"
  case protected

  public var displayName: String {
    switch self {
    case .safe: L10n.tr("cleanup.risk.safe")
    case .reviewRequired: L10n.tr("cleanup.risk.review")
    case .protected: L10n.tr("cleanup.risk.protected")
    }
  }
}

/// 单个深度清理候选项或受保护提示条目模型
public struct CleanupItem: Identifiable, Hashable, Sendable {
  public let id: String
  public let category: CleanupCategory
  public let subcategory: String
  public let title: String
  public let targetPath: String
  public let resourceID: String
  public let sizeBytes: UInt64
  public let lastModifiedEpochSecs: Int64?
  public let inactiveDays: UInt32?
  public let risk: CleanupRiskLevel
  public let action: CleanupActionKind
  public let recommendedSelected: Bool
  public let reason: String
  public let rebuildHint: String?
  public let groupID: String?
  public let groupTitle: String?
  public let isGroupPrimary: Bool
  public let projectRoot: String?
  public let protectionReason: String?
  public let metadataNotes: [String]

  /// 创建深度清理候选项实例
  public init(
    id: String,
    category: CleanupCategory,
    subcategory: String,
    title: String,
    targetPath: String,
    resourceID: String,
    sizeBytes: UInt64,
    lastModifiedEpochSecs: Int64? = nil,
    inactiveDays: UInt32? = nil,
    risk: CleanupRiskLevel,
    action: CleanupActionKind,
    recommendedSelected: Bool,
    reason: String,
    rebuildHint: String? = nil,
    groupID: String? = nil,
    groupTitle: String? = nil,
    isGroupPrimary: Bool = false,
    projectRoot: String? = nil,
    protectionReason: String? = nil,
    metadataNotes: [String] = []
  ) {
    self.id = id
    self.category = category
    self.subcategory = subcategory
    self.title = title
    self.targetPath = targetPath
    self.resourceID = resourceID
    self.sizeBytes = sizeBytes
    self.lastModifiedEpochSecs = lastModifiedEpochSecs
    self.inactiveDays = inactiveDays
    self.risk = risk
    self.action = action
    self.recommendedSelected = recommendedSelected
    self.reason = reason
    self.rebuildHint = rebuildHint
    self.groupID = groupID
    self.groupTitle = groupTitle
    self.isGroupPrimary = isGroupPrimary
    self.projectRoot = projectRoot
    self.protectionReason = protectionReason
    self.metadataNotes = metadataNotes
  }

  public var isSelectable: Bool {
    risk != .protected && action != .advisoryOnly
  }

  public var isFilesystemPath: Bool {
    targetPath.hasPrefix("/")
  }
}

/// 可自定义与持久化的深度清理扫描配置模型
public struct CleanupConfig: Equatable, Hashable, Sendable {
  public var staleProjectDays: UInt32
  public var projectRoots: [String]
  public var autoDetectProjectRoots: Bool
  public var scanDirectories: [String]
  public var duplicateMinBytes: UInt64
  public var largeFileMinBytes: UInt64
  public var largeFileInactiveDays: UInt32
  public var dockerUnusedDays: UInt32
  public var xcodeDerivedDataDays: UInt32
  public var enabledCategories: [CleanupCategory]
  public var ignoredPaths: [String]
  public var enableBinarySlimming: Bool
  public var preservedLanguages: [String]

  /// 创建深度清理扫描配置实例
  public init(
    staleProjectDays: UInt32 = 30,
    projectRoots: [String] = [],
    autoDetectProjectRoots: Bool = true,
    scanDirectories: [String] = CleanupConfig.defaultScanDirectories,
    duplicateMinBytes: UInt64 = 1_048_576,
    largeFileMinBytes: UInt64 = 524_288_000,
    largeFileInactiveDays: UInt32 = 90,
    dockerUnusedDays: UInt32 = 30,
    xcodeDerivedDataDays: UInt32 = 14,
    enabledCategories: [CleanupCategory] = CleanupCategory.allCases,
    ignoredPaths: [String] = [],
    enableBinarySlimming: Bool = false,
    preservedLanguages: [String] = []
  ) {
    self.staleProjectDays = staleProjectDays
    self.projectRoots = projectRoots
    self.autoDetectProjectRoots = autoDetectProjectRoots
    self.scanDirectories = scanDirectories
    self.duplicateMinBytes = duplicateMinBytes
    self.largeFileMinBytes = largeFileMinBytes
    self.largeFileInactiveDays = largeFileInactiveDays
    self.dockerUnusedDays = dockerUnusedDays
    self.xcodeDerivedDataDays = xcodeDerivedDataDays
    self.enabledCategories = enabledCategories
    self.ignoredPaths = ignoredPaths
    self.enableBinarySlimming = enableBinarySlimming
    self.preservedLanguages = preservedLanguages
  }

  public static var defaultScanDirectories: [String] {
    let home = FileManager.default.homeDirectoryForCurrentUser
    return [
      home.appendingPathComponent("Documents").path,
      home.appendingPathComponent("Downloads").path,
    ]
  }
}

/// 深度清理报告中按分类汇总的统计信息
public struct CategorySummary: Identifiable, Hashable, Sendable {
  public var id: CleanupCategory { category }
  public let category: CleanupCategory
  public let itemCount: UInt32
  public let reclaimableBytes: UInt64
  public let protectedCount: UInt32
  public let statusNote: String?

  /// 创建单个清理分类的汇总统计实例
  public init(
    category: CleanupCategory,
    itemCount: UInt32,
    reclaimableBytes: UInt64,
    protectedCount: UInt32,
    statusNote: String? = nil
  ) {
    self.category = category
    self.itemCount = itemCount
    self.reclaimableBytes = reclaimableBytes
    self.protectedCount = protectedCount
    self.statusNote = statusNote
  }
}

/// 完整的深度清理扫描结果报告模型
public struct CleanupScanReport: Equatable, Sendable {
  public let items: [CleanupItem]
  public let categorySummaries: [CategorySummary]
  public let totalReclaimableBytes: UInt64
  public let safeReclaimableBytes: UInt64
  public let scannedProjectRoots: [String]
  public let scannedDirectories: [String]
  public let dockerRuntime: String?
  public let dockerAvailable: Bool
  public let warnings: [String]
  public let durationMs: UInt64

  /// 创建完整的深度清理扫描报告实例
  public init(
    items: [CleanupItem],
    categorySummaries: [CategorySummary],
    totalReclaimableBytes: UInt64,
    safeReclaimableBytes: UInt64,
    scannedProjectRoots: [String] = [],
    scannedDirectories: [String] = [],
    dockerRuntime: String? = nil,
    dockerAvailable: Bool = false,
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.items = items
    self.categorySummaries = categorySummaries
    self.totalReclaimableBytes = totalReclaimableBytes
    self.safeReclaimableBytes = safeReclaimableBytes
    self.scannedProjectRoots = scannedProjectRoots
    self.scannedDirectories = scannedDirectories
    self.dockerRuntime = dockerRuntime
    self.dockerAvailable = dockerAvailable
    self.warnings = warnings
    self.durationMs = durationMs
  }
}

/// 命令行清理动作的执行请求模型
public struct CleanupActionRequest: Equatable, Sendable {
  public let itemID: String
  public let action: CleanupActionKind
  public let resourceID: String
  public let targetPath: String

  /// 创建单项清理执行请求实例
  public init(
    itemID: String,
    action: CleanupActionKind,
    resourceID: String,
    targetPath: String
  ) {
    self.itemID = itemID
    self.action = action
    self.resourceID = resourceID
    self.targetPath = targetPath
  }
}

/// 单项清理动作的执行结果模型
public struct CleanupActionOutcome: Identifiable, Equatable, Sendable {
  public var id: String { itemID }
  public let itemID: String
  public let succeeded: Bool
  public let reclaimedBytes: UInt64
  public let message: String

  /// 创建单项清理执行结果实例
  public init(
    itemID: String,
    succeeded: Bool,
    reclaimedBytes: UInt64,
    message: String
  ) {
    self.itemID = itemID
    self.succeeded = succeeded
    self.reclaimedBytes = reclaimedBytes
    self.message = message
  }
}
