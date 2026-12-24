import Foundation

/// Deep Cleanup strategy category exposed to SwiftUI feature modules.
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
        case .staleProjectArtifacts: "休眠项目依赖"
        case .duplicateFiles: "重复文件"
        case .oldInstallers: "旧安装包"
        case .dockerSlimming: "Docker 瘦身"
        case .devToolCaches: "工具链缓存"
        case .xcodeAppleDev: "Xcode 开发"
        case .aiModelsAndCaches: "AI 模型缓存"
        case .orphanedAppLeftovers: "应用残留"
        case .largeOldFiles: "陈旧大文件"
        case .systemAndAppCaches: "应用缓存与提示"
        }
    }

    public var fullTitle: String {
        switch self {
        case .staleProjectArtifacts: "休眠项目依赖与构建产物"
        case .duplicateFiles: "完全一致重复文件"
        case .oldInstallers: "多版本与旧安装包"
        case .dockerSlimming: "Docker 镜像、卷与构建缓存瘦身"
        case .devToolCaches: "全局包管理器与语言缓存"
        case .xcodeAppleDev: "Xcode 与 Apple 开发冗余"
        case .aiModelsAndCaches: "本地 AI 模型与推理缓存"
        case .orphanedAppLeftovers: "已卸载应用孤立残留"
        case .largeOldFiles: "大文件与长期未动文件雷达"
        case .systemAndAppCaches: "通用应用缓存、日志与空间提示"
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
}

/// Execution mechanism for an approved cleanup candidate.
public enum CleanupActionKind: String, Sendable, Hashable {
    case moveToTrash = "move_to_trash"
    case dockerImageRemove = "docker_image_remove"
    case dockerVolumeRemove = "docker_volume_remove"
    case dockerContainerRemove = "docker_container_remove"
    case dockerBuildCachePrune = "docker_build_cache_prune"
    case ollamaModelRemove = "ollama_model_remove"
    case advisoryOnly = "advisory_only"

    public var isIrreversibleCLI: Bool {
        switch self {
        case .dockerImageRemove,
             .dockerVolumeRemove,
             .dockerContainerRemove,
             .dockerBuildCachePrune,
             .ollamaModelRemove:
            return true
        case .moveToTrash, .advisoryOnly:
            return false
        }
    }

    public var displayName: String {
        switch self {
        case .moveToTrash: "移入废纸篓（可撤销）"
        case .dockerImageRemove: "Docker 移除镜像（不可撤销）"
        case .dockerVolumeRemove: "Docker 移除数据卷（不可撤销）"
        case .dockerContainerRemove: "Docker 移除容器（不可撤销）"
        case .dockerBuildCachePrune: "Docker 清理构建缓存（不可撤销）"
        case .ollamaModelRemove: "Ollama 移除模型（不可撤销）"
        case .advisoryOnly: "受保护 / 仅提示"
        }
    }
}

/// Risk / confidence classification for a discovered cleanup item.
public enum CleanupRiskLevel: String, Sendable, Hashable {
    case safe
    case reviewRequired = "review_required"
    case protected

    public var displayName: String {
        switch self {
        case .safe: "安全推荐"
        case .reviewRequired: "需人工复核"
        case .protected: "已保护"
        }
    }
}

/// One discovered deep cleanup candidate or protected/advisory entry.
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

/// Customizable and persisted Deep Cleanup configuration.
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
        ignoredPaths: [String] = []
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
    }

    public static var defaultScanDirectories: [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return [
            home.appendingPathComponent("Documents").path,
            home.appendingPathComponent("Downloads").path,
        ]
    }
}

/// Per-category rollup inside `CleanupScanReport`.
public struct CategorySummary: Identifiable, Hashable, Sendable {
    public var id: CleanupCategory { category }
    public let category: CleanupCategory
    public let itemCount: UInt32
    public let reclaimableBytes: UInt64
    public let protectedCount: UInt32
    public let statusNote: String?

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

/// Complete Deep Cleanup scan report returned by the Rust core.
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

/// CLI cleanup execution request (Docker / Ollama).
public struct CleanupActionRequest: Equatable, Sendable {
    public let itemID: String
    public let action: CleanupActionKind
    public let resourceID: String
    public let targetPath: String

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

/// Execution outcome for one cleanup item.
public struct CleanupActionOutcome: Identifiable, Equatable, Sendable {
    public var id: String { itemID }
    public let itemID: String
    public let succeeded: Bool
    public let reclaimedBytes: UInt64
    public let message: String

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
