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
        case .appBundle: "App Bundle"
        case .appStore: "App Store"
        case .homebrewCask: "Homebrew Cask"
        case .homebrewFormula: "Homebrew Formula"
        case .system: "System"
        case .unknown: "Unknown"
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
        case .unknown: "Pending (M1)"
        }
    }
}

/// Canonical Swift domain model exposed to all SwiftUI Feature packages.
public struct SoftwareItem: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let bundleID: String?
    public let version: String?
    public let source: InstallSource
    public let installPath: String
    public let architecture: BinaryArchitecture
    public let diskBytes: UInt64?
    public let isProtected: Bool

    public init(
        id: String,
        name: String,
        bundleID: String? = nil,
        version: String? = nil,
        source: InstallSource,
        installPath: String,
        architecture: BinaryArchitecture = .unknown,
        diskBytes: UInt64? = nil,
        isProtected: Bool = false
    ) {
        self.id = id
        self.name = name
        self.bundleID = bundleID
        self.version = version
        self.source = source
        self.installPath = installPath
        self.architecture = architecture
        self.diskBytes = diskBytes
        self.isProtected = isProtected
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

/// Abstraction decoupling SwiftUI features from the UniFFI Rust backend.
/// Enables instant Xcode Previews and deterministic UI tests via `MockOhMyMacEngine`.
public protocol OhMyMacEngineProtocol: Sendable {
    func health() -> CoreHealthInfo
    func cachedSoftware() -> [SoftwareItem]
    func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem]
    func validateRemovablePath(_ path: String) throws -> Bool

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
