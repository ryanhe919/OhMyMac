import Foundation

/// Source from which a software item was installed or discovered.
public enum InstallSource: String, Sendable, CaseIterable, Identifiable {
    case appBundle = "app_bundle"
    case appStore = "app_store"
    case homebrewCask = "homebrew_cask"
    case homebrewFormula = "homebrew_formula"
    case system = "system"
    case unknown = "unknown"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .appBundle: "独立安装"
        case .appStore: "App Store"
        case .homebrewCask: "Brew Cask"
        case .homebrewFormula: "Formula"
        case .system: "系统自带"
        case .unknown: "未知"
        }
    }

    public var systemImage: String {
        switch self {
        case .appBundle: "app.dashed"
        case .appStore: "bag.fill"
        case .homebrewCask: "shippingbox.fill"
        case .homebrewFormula: "terminal.fill"
        case .system: "apple.logo"
        case .unknown: "questionmark.app"
        }
    }
}

/// CPU / binary architecture reported by the Rust core.
public enum BinaryArchitecture: String, Sendable, CaseIterable {
    case appleSilicon
    case intel
    case universal
    case archIndependent
    case unknown

    public var displayName: String {
        switch self {
        case .appleSilicon: "Apple Silicon"
        case .intel: "Intel"
        case .universal: "Universal"
        case .archIndependent: "Script / Any"
        case .unknown: "未知"
        }
    }
}

/// Confidence tier for associated files and orphan leftovers.
public enum ConfidenceLevel: String, Sendable, Hashable, CaseIterable {
    case exact
    case heuristic

    public var displayName: String {
        switch self {
        case .exact: "精确匹配"
        case .heuristic: "启发式"
        }
    }
}

/// Functional category for associated files, caches, containers, and system helpers.
public enum ArtifactCategory: String, Sendable, Hashable, CaseIterable {
    case appBinary
    case cache
    case logs
    case userData
    case preferences
    case container
    case groupContainer
    case launchAgent
    case privilegedHelper
    case shipItUpdater
    case homebrewCache

    public var isSafeCache: Bool {
        switch self {
        case .cache, .logs, .shipItUpdater, .homebrewCache: true
        default: false
        }
    }

    public var groupTitle: String {
        switch self {
        case .cache, .logs, .shipItUpdater, .homebrewCache: "缓存与日志"
        case .userData, .preferences, .container, .groupContainer: "用户数据与容器"
        case .launchAgent, .privilegedHelper: "后台服务与辅助项"
        case .appBinary: "应用程序本体"
        }
    }

    public var displayName: String {
        switch self {
        case .appBinary: "应用本体"
        case .cache: "应用缓存"
        case .logs: "运行日志"
        case .userData: "用户数据"
        case .preferences: "偏好设置"
        case .container: "沙盒容器"
        case .groupContainer: "共享容器"
        case .launchAgent: "后台启动项"
        case .privilegedHelper: "特权辅助工具"
        case .shipItUpdater: "ShipIt 更新包"
        case .homebrewCache: "Homebrew 缓存"
        }
    }

    public var systemImage: String {
        switch self {
        case .appBinary: "app.badge"
        case .cache, .shipItUpdater, .homebrewCache: "folder.badge.minus"
        case .logs: "doc.text"
        case .userData, .container, .groupContainer: "folder"
        case .preferences: "slider.horizontal.3"
        case .launchAgent: "bolt.circle"
        case .privilegedHelper: "lock.shield"
        }
    }
}

/// Canonical Swift domain model exposed to all SwiftUI Feature packages.
public struct SoftwareItem: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let bundleID: String?
    public let version: String?
    public let bundleVersion: String?
    public let source: InstallSource
    public let installPath: String
    public let resolvedPath: String?
    public let architecture: BinaryArchitecture
    public let diskBytes: UInt64?
    public let isProtected: Bool
    public let brewToken: String?
    public let brewTap: String?
    public let installedOnRequest: Bool?
    public let isPinned: Bool
    public let masAppID: UInt64?
    public let sparkleFeedURL: String?
    public let sparklePublicEDKey: String?
    public let caskZapPaths: [String]
    public let lastUsedEpoch: UInt64?
    public let appGroupIDs: [String]
    public let requiresAdminUpgrade: Bool

    public init(
        id: String,
        name: String,
        bundleID: String? = nil,
        version: String? = nil,
        bundleVersion: String? = nil,
        source: InstallSource,
        installPath: String,
        resolvedPath: String? = nil,
        architecture: BinaryArchitecture = .unknown,
        diskBytes: UInt64? = nil,
        isProtected: Bool = false,
        brewToken: String? = nil,
        brewTap: String? = nil,
        installedOnRequest: Bool? = nil,
        isPinned: Bool = false,
        masAppID: UInt64? = nil,
        sparkleFeedURL: String? = nil,
        sparklePublicEDKey: String? = nil,
        caskZapPaths: [String] = [],
        lastUsedEpoch: UInt64? = nil,
        appGroupIDs: [String] = [],
        requiresAdminUpgrade: Bool = false
    ) {
        self.id = id
        self.name = name
        self.bundleID = bundleID
        self.version = version
        self.bundleVersion = bundleVersion
        self.source = source
        self.installPath = installPath
        self.resolvedPath = resolvedPath
        self.architecture = architecture
        self.diskBytes = diskBytes
        self.isProtected = isProtected
        self.brewToken = brewToken
        self.brewTap = brewTap
        self.installedOnRequest = installedOnRequest
        self.isPinned = isPinned
        self.masAppID = masAppID
        self.sparkleFeedURL = sparkleFeedURL
        self.sparklePublicEDKey = sparklePublicEDKey
        self.caskZapPaths = caskZapPaths
        self.lastUsedEpoch = lastUsedEpoch
        self.appGroupIDs = appGroupIDs
        self.requiresAdminUpgrade = requiresAdminUpgrade
    }

    /// Canonical stable key for persisting Pin / Ignore update rules across scans.
    public var stableRuleKey: String {
        if let token = brewToken, !token.isEmpty {
            return source == .homebrewFormula ? "brew:formula:\(token.lowercased())" : "brew:cask:\(token.lowercased())"
        }
        if let bid = bundleID, !bid.isEmpty {
            return "bundle:\(bid.lowercased())"
        }
        return "path:\(installPath.lowercased())"
    }

    public var isTransitiveFormulaDependency: Bool {
        source == .homebrewFormula && installedOnRequest == false
    }

    public var lastUsedDate: Date? {
        lastUsedEpoch.map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    /// True if app exceeds 1 GB or has not been used for 90+ days (CleanMyMac Large & Unused).
    public var isLargeOrUnused: Bool {
        if source == .system || source == .homebrewFormula { return false }
        if let bytes = diskBytes, bytes >= 1_000_000_000 { return true }
        if let used = lastUsedDate {
            return Date().timeIntervalSince(used) >= 90 * 24 * 3600
        }
        return false
    }
}

/// Associated file or directory discovered for an application or global cache sweep.
public struct AssociatedArtifact: Identifiable, Hashable, Sendable {
    public let id: String
    public let path: String
    public let displayName: String
    public let sizeBytes: UInt64?
    public let confidence: ConfidenceLevel
    public let category: ArtifactCategory
    public let reason: String
    public let isProtected: Bool
    public let requiresAdmin: Bool
    public let safeToClean: Bool

    public init(
        id: String,
        path: String,
        displayName: String,
        sizeBytes: UInt64?,
        confidence: ConfidenceLevel,
        category: ArtifactCategory,
        reason: String,
        isProtected: Bool = false,
        requiresAdmin: Bool = false,
        safeToClean: Bool = false
    ) {
        self.id = id
        self.path = path
        self.displayName = displayName
        self.sizeBytes = sizeBytes
        self.confidence = confidence
        self.category = category
        self.reason = reason
        self.isProtected = isProtected
        self.requiresAdmin = requiresAdmin
        self.safeToClean = safeToClean
    }

    public var isSelectableForRemoval: Bool {
        !isProtected && !requiresAdmin
    }

    public var shortDisplayPath: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if path.hasPrefix(home) {
            return "~" + path.dropFirst(home.count)
        }
        return path
    }
}

/// Categorized storage breakdown for a single application.
public struct AppStorageBreakdown: Equatable, Sendable {
    public let appID: String
    public let binaryBytes: UInt64
    public let cacheBytes: UInt64
    public let userDataBytes: UInt64
    public let otherBytes: UInt64
    public let artifacts: [AssociatedArtifact]
    public let restrictedDirCount: UInt32

    public init(
        appID: String,
        binaryBytes: UInt64,
        cacheBytes: UInt64,
        userDataBytes: UInt64,
        otherBytes: UInt64,
        artifacts: [AssociatedArtifact],
        restrictedDirCount: UInt32 = 0
    ) {
        self.appID = appID
        self.binaryBytes = binaryBytes
        self.cacheBytes = cacheBytes
        self.userDataBytes = userDataBytes
        self.otherBytes = otherBytes
        self.artifacts = artifacts
        self.restrictedDirCount = restrictedDirCount
    }

    public var totalBytes: UInt64 {
        binaryBytes &+ cacheBytes &+ userDataBytes &+ otherBytes
    }
}

/// Per-application summary of safely cleanable caches.
public struct AppCacheSummary: Identifiable, Hashable, Sendable {
    public var id: String { appID }
    public let appID: String
    public let appName: String
    public let source: InstallSource
    public let installPath: String
    public let isProtected: Bool
    public let cacheBytes: UInt64
    public let artifactCount: UInt32
    public let categoriesSummary: String
    public let artifacts: [AssociatedArtifact]

    public init(
        appID: String,
        appName: String,
        source: InstallSource,
        installPath: String,
        isProtected: Bool,
        cacheBytes: UInt64,
        artifactCount: UInt32,
        categoriesSummary: String,
        artifacts: [AssociatedArtifact]
    ) {
        self.appID = appID
        self.appName = appName
        self.source = source
        self.installPath = installPath
        self.isProtected = isProtected
        self.cacheBytes = cacheBytes
        self.artifactCount = artifactCount
        self.categoriesSummary = categoriesSummary
        self.artifacts = artifacts
    }
}

/// Grouped orphan files left behind by a deleted application.
public struct OrphanLeftoverGroup: Identifiable, Hashable, Sendable {
    public let id: String
    public let inferredName: String
    public let bundleID: String?
    public let confidence: ConfidenceLevel
    public let totalBytes: UInt64
    public let artifacts: [AssociatedArtifact]

    public init(
        id: String,
        inferredName: String,
        bundleID: String?,
        confidence: ConfidenceLevel,
        totalBytes: UInt64,
        artifacts: [AssociatedArtifact]
    ) {
        self.id = id
        self.inferredName = inferredName
        self.bundleID = bundleID
        self.confidence = confidence
        self.totalBytes = totalBytes
        self.artifacts = artifacts
    }
}

/// Global space-reclaim report returned by Rust `scan_global_space`.
public struct GlobalSpaceReport: Equatable, Sendable {
    public let totalCacheBytes: UInt64
    public let totalOrphanBytes: UInt64
    public let totalQuickCleanBytes: UInt64
    public let appCacheSummaries: [AppCacheSummary]
    public let orphanGroups: [OrphanLeftoverGroup]
    public let quickCleanItems: [AssociatedArtifact]
    public let restrictedDirCount: UInt32

    public init(
        totalCacheBytes: UInt64,
        totalOrphanBytes: UInt64,
        totalQuickCleanBytes: UInt64,
        appCacheSummaries: [AppCacheSummary],
        orphanGroups: [OrphanLeftoverGroup],
        quickCleanItems: [AssociatedArtifact],
        restrictedDirCount: UInt32 = 0
    ) {
        self.totalCacheBytes = totalCacheBytes
        self.totalOrphanBytes = totalOrphanBytes
        self.totalQuickCleanBytes = totalQuickCleanBytes
        self.appCacheSummaries = appCacheSummaries
        self.orphanGroups = orphanGroups
        self.quickCleanItems = quickCleanItems
        self.restrictedDirCount = restrictedDirCount
    }

    public var totalReclaimableBytes: UInt64 {
        totalCacheBytes &+ totalQuickCleanBytes &+ totalOrphanBytes
    }
}

/// Outdated Homebrew package reported by `brew outdated --json=v2`.
public struct BrewOutdatedEntry: Identifiable, Hashable, Sendable {
    public var id: String { "\(isCask ? "cask" : "formula"):\(token)" }
    public let token: String
    public let isCask: Bool
    public let installedVersions: [String]
    public let currentVersion: String
    public let pinned: Bool
    public let installedOnRequest: Bool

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

/// Streaming log event emitted during Homebrew upgrade operations.
public struct OperationLogEvent: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let operationID: String
    public let stream: String
    public let line: String
    public let progress: Double?
    public let isFinished: Bool
    public let succeeded: Bool?

    public init(
        id: UUID = UUID(),
        operationID: String,
        stream: String,
        line: String,
        progress: Double? = nil,
        isFinished: Bool = false,
        succeeded: Bool? = nil
    ) {
        self.id = id
        self.operationID = operationID
        self.stream = stream
        self.line = line
        self.progress = progress
        self.isFinished = isFinished
        self.succeeded = succeeded
    }
}

/// Request dispatched from the Rust `SUDO_ASKPASS` bridge when `brew` needs administrator privileges.
public struct SudoPromptRequest: Equatable, Sendable {
    public let operationID: String
    public let prompt: String
    public let attempt: UInt32

    public init(operationID: String, prompt: String, attempt: UInt32) {
        self.operationID = operationID
        self.prompt = prompt
        self.attempt = attempt
    }
}

/// Channel through which an application's latest version was determined.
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
        case .homebrewCask: "Brew Cask"
        case .homebrewFormula: "Formula"
        case .appStore: "App Store"
        case .sparkle: "Sparkle"
        case .caskCatalog: "官网镜像源"
        case .system: "随系统更新"
        case .unsupported: "暂无法检测"
        }
    }

    public var supportsSilentBrewUpgrade: Bool {
        self == .homebrewCask || self == .homebrewFormula
    }
}

/// Outdated Mac App Store entry reported by `mas outdated`.
public struct MasOutdatedEntry: Identifiable, Hashable, Sendable {
    public var id: UInt64 { appID }
    public let appID: UInt64
    public let name: String
    public let installedVersion: String
    public let latestVersion: String

    public init(appID: UInt64, name: String, installedVersion: String, latestVersion: String) {
        self.appID = appID
        self.name = name
        self.installedVersion = installedVersion
        self.latestVersion = latestVersion
    }
}

/// Scope of a macOS background LaunchAgent / LaunchDaemon / LoginItem.
public enum LaunchItemScope: String, Sendable, Hashable, CaseIterable {
    case userAgent
    case globalAgent
    case globalDaemon
    case loginItem

    public var displayName: String {
        switch self {
        case .userAgent: "用户后台代理"
        case .globalAgent: "全局后台代理"
        case .globalDaemon: "系统守护进程"
        case .loginItem: "应用内嵌登录项"
        }
    }

    public var requiresAdmin: Bool {
        self == .globalAgent || self == .globalDaemon
    }
}

/// Discovered macOS background launch item associated with an application.
public struct LaunchItemRecord: Identifiable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let plistPath: String
    public let scope: LaunchItemScope
    public let program: String?
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let isDisabled: Bool
    public let isLoaded: Bool
    public let requiresAdmin: Bool

    public init(
        id: String,
        label: String,
        plistPath: String,
        scope: LaunchItemScope,
        program: String? = nil,
        runAtLoad: Bool = false,
        keepAlive: Bool = false,
        isDisabled: Bool = false,
        isLoaded: Bool = false,
        requiresAdmin: Bool = false
    ) {
        self.id = id
        self.label = label
        self.plistPath = plistPath
        self.scope = scope
        self.program = program
        self.runAtLoad = runAtLoad
        self.keepAlive = keepAlive
        self.isDisabled = isDisabled
        self.isLoaded = isLoaded
        self.requiresAdmin = requiresAdmin
    }

    public var shortPlistPath: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if plistPath.hasPrefix(home) {
            return "~" + plistPath.dropFirst(home.count)
        }
        return plistPath
    }
}

/// Scope of a read-only macOS TCC privacy database entry.
public enum TccPermissionScope: String, Sendable, Hashable, CaseIterable {
    case user
    case system

    public var displayName: String {
        self == .user ? "用户级" : "系统级"
    }
}

/// Read-only macOS TCC privacy permission record discovered for an application.
public struct TccPermissionRecord: Identifiable, Hashable, Sendable {
    public var id: String { "\(scope.rawValue):\(service)" }
    public let service: String
    public let tccutilServiceName: String?
    public let displayName: String
    public let symbolName: String
    public let allowed: Bool
    public let scope: TccPermissionScope
    public let settingsURL: URL?

    public init(
        service: String,
        tccutilServiceName: String?,
        displayName: String,
        symbolName: String,
        allowed: Bool,
        scope: TccPermissionScope,
        settingsURL: URL?
    ) {
        self.service = service
        self.tccutilServiceName = tccutilServiceName
        self.displayName = displayName
        self.symbolName = symbolName
        self.allowed = allowed
        self.scope = scope
        self.settingsURL = settingsURL
    }
}

/// Aggregate result of inspecting TCC privacy grants for one application.
public struct TccInspectionResult: Equatable, Sendable {
    public let permissions: [TccPermissionRecord]
    public let systemDBRestricted: Bool
    public let userDBRestricted: Bool

    public init(
        permissions: [TccPermissionRecord],
        systemDBRestricted: Bool,
        userDBRestricted: Bool
    ) {
        self.permissions = permissions
        self.systemDBRestricted = systemDBRestricted
        self.userDBRestricted = userDBRestricted
    }

    public var isPartiallyRestricted: Bool {
        systemDBRestricted || userDBRestricted
    }
}

/// Persisted user rule to ignore a specific version or permanently mute update alerts for an app.
public struct UserUpdateRule: Identifiable, Codable, Equatable, Hashable, Sendable {
    public enum Kind: Codable, Equatable, Hashable, Sendable {
        case ignoreVersion(String)
        case ignoreAll
    }

    public var id: String { targetKey }
    public let targetKey: String
    public let appName: String
    public let kind: Kind
    public let createdAt: Date

    public init(targetKey: String, appName: String, kind: Kind, createdAt: Date = Date()) {
        self.targetKey = targetKey
        self.appName = appName
        self.kind = kind
        self.createdAt = createdAt
    }

    public var displaySummary: String {
        switch kind {
        case .ignoreVersion(let ver): "已忽略版本 \(ver)"
        case .ignoreAll: "已永久忽略更新"
        }
    }
}

/// Execution plan describing how OhMyMac performs an update for an application.
public enum UpdateExecutionPlan: Equatable, Hashable, Sendable {
    /// Already managed by Homebrew Formula or Cask (`brew upgrade [--cask] <token>`).
    case brewUpgrade(token: String, isCask: Bool)
    /// Route A: Independent app matched in Homebrew Cask catalog -> install/adopt via Homebrew Cask.
    case brewCaskAdopt(token: String, requiresAdmin: Bool, forceOverwrite: Bool = true)
    /// Mac App Store update executed via `mas upgrade <appID>`.
    case masUpgrade(appID: UInt64)
    /// Route B: Direct Sparkle Appcast download, signature & codesign verification, and atomic replacement.
    case sparkleDirect(
        downloadURL: URL,
        edSignature: String?,
        expectedLength: UInt64?,
        minimumSystemVersion: String?,
        releaseNotesURL: URL?
    )
    /// External fallback (App Store or browser download/homepage URL).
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

/// Version freshness state for an application.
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

/// Result of moving one or more validated paths to macOS Trash.
public struct TrashFailure: Identifiable, Equatable, Sendable {
    public let id = UUID()
    public let path: String
    public let reason: String

    public init(path: String, reason: String) {
        self.path = path
        self.reason = reason
    }
}

public struct TrashExecutionReport: Equatable, Sendable {
    public let movedCount: Int
    public let freedBytes: UInt64
    public let movedPaths: [String]
    public let failures: [TrashFailure]

    public init(movedCount: Int, freedBytes: UInt64, movedPaths: [String], failures: [TrashFailure]) {
        self.movedCount = movedCount
        self.freedBytes = freedBytes
        self.movedPaths = movedPaths
        self.failures = failures
    }
}

/// Health snapshot reported by the Rust core engine.
public struct CoreHealthInfo: Equatable, Sendable {
    public let engineVersion: String
    public let rustTarget: String
    public let hostArch: String
    public let registeredProviders: [String]
    public let uptimeMs: UInt64

    public init(
        engineVersion: String,
        rustTarget: String,
        hostArch: String,
        registeredProviders: [String],
        uptimeMs: UInt64
    ) {
        self.engineVersion = engineVersion
        self.rustTarget = rustTarget
        self.hostArch = hostArch
        self.registeredProviders = registeredProviders
        self.uptimeMs = uptimeMs
    }
}

/// Real-time progress update pushed from Rust while scanning or executing tasks.
public struct ScanProgressEvent: Equatable, Sendable {
    public let stage: String
    public let message: String
    public let completedSteps: UInt32
    public let totalSteps: UInt32
    public let discoveredCount: UInt32

    public init(
        stage: String,
        message: String,
        completedSteps: UInt32,
        totalSteps: UInt32,
        discoveredCount: UInt32
    ) {
        self.stage = stage
        self.message = message
        self.completedSteps = completedSteps
        self.totalSteps = totalSteps
        self.discoveredCount = discoveredCount
    }

    public var fractionCompleted: Double {
        guard totalSteps > 0 else { return 0 }
        return min(max(Double(completedSteps) / Double(totalSteps), 0), 1)
    }
}

/// Errors surfaced to Feature layers without leaking UniFFI internals.
public enum OhMyMacEngineError: LocalizedError, Sendable {
    case protectedPath(String)
    case invalidArgument(String)
    case operationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .protectedPath(let message),
             .invalidArgument(let message),
             .operationFailed(let message):
            return message
        }
    }
}

/// Natural / semantic version comparator matching Rust `omm_domain::compare_versions`.
public enum VersionComparator {
    private enum Token: Equatable {
        case num(UInt64)
        case text(String)
    }

    public static func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let a = splitStructured(lhs)
        let b = splitStructured(rhs)

        let mainOrd = compareSegment(a.main, b.main)
        if mainOrd != .orderedSame { return mainOrd }

        let revOrd: ComparisonResult = switch (a.rev, b.rev) {
        case let (x?, y?): compareSegment(x, y)
        case (_?, nil): .orderedDescending
        case (nil, _?): .orderedAscending
        case (nil, nil): .orderedSame
        }
        if revOrd != .orderedSame { return revOrd }

        if let x = a.build, let y = b.build {
            return compareSegment(x, y)
        }
        return .orderedSame
    }

    public static func isNewer(_ candidate: String, than installed: String) -> Bool {
        compare(candidate, installed) == .orderedDescending
    }

    private static func splitStructured(_ raw: String) -> (main: String, rev: String?, build: String?) {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
            trimmed = String(trimmed.dropFirst())
        }
        let beforeComma: String
        let build: String?
        if let idx = trimmed.firstIndex(of: ",") {
            beforeComma = String(trimmed[..<idx])
            build = String(trimmed[trimmed.index(after: idx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            beforeComma = trimmed
            build = nil
        }
        let main: String
        let rev: String?
        if let idx = beforeComma.firstIndex(of: "_") {
            main = String(beforeComma[..<idx])
            rev = String(beforeComma[beforeComma.index(after: idx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            main = beforeComma
            rev = nil
        }
        return (main, rev, build)
    }

    private static func prereleaseRank(_ label: String) -> Int? {
        switch label {
        case "dev", "snapshot", "nightly", "canary": return 1
        case "alpha": return 2
        case "beta": return 3
        case "pre", "preview", "eap": return 4
        case "rc": return 5
        default: return nil
        }
    }

    private static func compareSegment(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let a = tokenize(lhs)
        let b = tokenize(rhs)
        let maxLen = max(a.count, b.count)
        for idx in 0..<maxLen {
            let ta = idx < a.count ? a[idx] : nil
            let tb = idx < b.count ? b[idx] : nil
            let ord: ComparisonResult = switch (ta, tb) {
            case let (.num(x)?, .num(y)?):
                x == y ? .orderedSame : (x < y ? .orderedAscending : .orderedDescending)
            case let (.num(x)?, nil):
                x == 0 ? .orderedSame : .orderedDescending
            case let (nil, .num(y)?):
                y == 0 ? .orderedSame : .orderedAscending
            case let (.text(x)?, .text(y)?):
                switch (prereleaseRank(x), prereleaseRank(y)) {
                case let (rx?, ry?):
                    rx == ry ? .orderedSame : (rx < ry ? .orderedAscending : .orderedDescending)
                case (_?, nil): .orderedAscending
                case (nil, _?): .orderedDescending
                case (nil, nil):
                    x == y ? .orderedSame : (x < y ? .orderedAscending : .orderedDescending)
                }
            case let (.num?, .text(y)?):
                prereleaseRank(y) != nil ? .orderedDescending : .orderedAscending
            case let (.text(x)?, .num?):
                prereleaseRank(x) != nil ? .orderedAscending : .orderedDescending
            case let (.text(x)?, nil):
                prereleaseRank(x) != nil ? .orderedAscending : .orderedDescending
            case let (nil, .text(y)?):
                prereleaseRank(y) != nil ? .orderedDescending : .orderedAscending
            case (nil, nil):
                .orderedSame
            }
            if ord != .orderedSame { return ord }
        }
        return .orderedSame
    }

    private static func tokenize(_ raw: String) -> [Token] {
        var tokens: [Token] = []
        var buffer = ""
        var isNum: Bool?

        func flush() {
            guard !buffer.isEmpty else { return }
            if isNum == true, let n = UInt64(buffer) {
                tokens.append(.num(n))
            } else {
                tokens.append(.text(buffer.lowercased()))
            }
            buffer.removeAll(keepingCapacity: true)
        }

        for scalar in raw.unicodeScalars {
            let isAlnum = CharacterSet.alphanumerics.contains(scalar)
            if isAlnum {
                let digit = CharacterSet.decimalDigits.contains(scalar)
                if isNum != nil && isNum != digit {
                    flush()
                }
                isNum = digit
                buffer.unicodeScalars.append(scalar)
            } else {
                flush()
                isNum = nil
            }
        }
        flush()
        return tokens
    }
}

/// Abstraction decoupling SwiftUI features from the UniFFI Rust backend.
/// Enables instant Xcode Previews and deterministic UI tests via `MockOhMyMacEngine`.
public protocol OhMyMacEngineProtocol: Sendable {
    func health() -> CoreHealthInfo
    func isHomebrewInstalled() -> Bool
    func isMasInstalled() -> Bool
    func cachedSoftware() -> [SoftwareItem]
    func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem]
    func validateRemovablePath(_ path: String) throws -> Bool
    func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown
    func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord]
    func setLaunchItemEnabled(
        operationID: String,
        label: String,
        plistPath: String,
        scope: LaunchItemScope,
        enabled: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool
    func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool
    func clearAppDefaultsCache(bundleID: String) async throws -> Bool
    func scanGlobalSpace() async throws -> GlobalSpaceReport
    func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry]
    func checkMasOutdated() async throws -> [MasOutdatedEntry]
    func runBrewUpgrade(
        operationID: String,
        tokens: [String],
        isCask: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool
    func runBrewAdoptCask(
        operationID: String,
        token: String,
        appdir: String?,
        forceOverwrite: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool
    func runBrewInstall(
        operationID: String,
        token: String,
        isCask: Bool,
        appdir: String?,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool
    func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool
    func runBrewCleanupTokens(
        operationID: String,
        tokens: [String],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool
    func runMasUpgrade(
        operationID: String,
        appIDs: [UInt64],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool
    func runMasInstall(
        operationID: String,
        appID: UInt64,
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool
    func runPkgInstaller(
        operationID: String,
        pkgPath: String,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool
    func cancelOperation(operationID: String) -> Bool

    // Deep Cleanup
    func cleanupConfig() -> CleanupConfig
    func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig
    func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig
    func cachedCleanupReport() -> CleanupScanReport?
    func scanDeepCleanup(
        config: CleanupConfig?,
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> CleanupScanReport
    func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome
}

public extension OhMyMacEngineProtocol {
    func cleanupConfig() -> CleanupConfig { CleanupConfig() }
    func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig { config }
    func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
        var cfg = cleanupConfig()
        if !cfg.ignoredPaths.contains(pathOrID) {
            cfg.ignoredPaths.append(pathOrID)
        }
        return cfg
    }
    func cachedCleanupReport() -> CleanupScanReport? { nil }
    func scanDeepCleanup(
        config: CleanupConfig?,
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> CleanupScanReport {
        CleanupScanReport(
            items: [],
            categorySummaries: [],
            totalReclaimableBytes: 0,
            safeReclaimableBytes: 0
        )
    }
    func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
        CleanupActionOutcome(
            itemID: request.itemID,
            succeeded: false,
            reclaimedBytes: 0,
            message: "当前引擎未实现深度清理动作执行器"
        )
    }

    func isHomebrewInstalled() -> Bool { true }
    func isMasInstalled() -> Bool { false }
    func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] { [] }
    func setLaunchItemEnabled(
        operationID: String,
        label: String,
        plistPath: String,
        scope: LaunchItemScope,
        enabled: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool { true }
    func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool { true }
    func clearAppDefaultsCache(bundleID: String) async throws -> Bool { true }
    func checkMasOutdated() async throws -> [MasOutdatedEntry] { [] }

    func runBrewUpgrade(
        operationID: String,
        tokens: [String],
        isCask: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool {
        try await runBrewUpgrade(
            operationID: operationID,
            tokens: tokens,
            isCask: isCask,
            onLog: onLog,
            onSudoPrompt: nil
        )
    }

    func runBrewAdoptCask(
        operationID: String,
        token: String,
        appdir: String?,
        forceOverwrite: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        try await runBrewUpgrade(
            operationID: operationID,
            tokens: [token],
            isCask: true,
            onLog: onLog,
            onSudoPrompt: onSudoPrompt
        )
    }

    func runBrewInstall(
        operationID: String,
        token: String,
        isCask: Bool,
        appdir: String?,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        try await runBrewUpgrade(
            operationID: operationID,
            tokens: [token],
            isCask: isCask,
            onLog: onLog,
            onSudoPrompt: onSudoPrompt
        )
    }

    func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool { true }
    func runBrewCleanupTokens(
        operationID: String,
        tokens: [String],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool { true }
    func runMasUpgrade(
        operationID: String,
        appIDs: [UInt64],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool { true }
    func runMasInstall(
        operationID: String,
        appID: UInt64,
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool { true }

    func runPkgInstaller(
        operationID: String,
        pkgPath: String,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        throw OhMyMacEngineError.operationFailed("当前引擎未实现系统安装包执行器")
    }
}
