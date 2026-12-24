import Foundation
internal import OhMyMacCoreBindings

/// Production implementation of `OhMyMacEngineProtocol` backed by the Rust core via UniFFI.
public final class RustOhMyMacEngine: OhMyMacEngineProtocol, Sendable {
    private let handle: OhMyMacCoreHandle

    public init() {
        self.handle = OhMyMacCoreHandle()
    }

    public func health() -> CoreHealthInfo {
        let raw = handle.health()
        return CoreHealthInfo(
            engineVersion: raw.engineVersion,
            rustTarget: raw.rustTarget,
            hostArch: raw.hostArch,
            registeredProviders: raw.registeredProviders,
            uptimeMs: raw.uptimeMs
        )
    }

    public func cachedSoftware() -> [SoftwareItem] {
        handle.cachedSoftware().map(Self.mapItem)
    }

    public func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem] {
        let listener: ScanProgressListener? = onProgress.map { CallbackBridge(handler: $0) }
        do {
            let rawItems = try await handle.scanSoftware(listener: listener)
            return rawItems.map(Self.mapItem)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func validateRemovablePath(_ path: String) throws -> Bool {
        do {
            return try handle.validateRemovablePath(path: path)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    // MARK: - Deep Cleanup

    public func cleanupConfig() -> CleanupConfig {
        Self.mapCleanupConfig(handle.cleanupConfig())
    }

    public func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
        do {
            let saved = try handle.saveCleanupConfig(config: Self.toFfiCleanupConfig(config))
            return Self.mapCleanupConfig(saved)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
        do {
            let saved = try handle.addCleanupIgnoredPath(pathOrId: pathOrID)
            return Self.mapCleanupConfig(saved)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func cachedCleanupReport() -> CleanupScanReport? {
        handle.cachedCleanupReport().map(Self.mapCleanupReport)
    }

    public func scanDeepCleanup(
        config: CleanupConfig?,
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> CleanupScanReport {
        let listener: ScanProgressListener? = onProgress.map { CallbackBridge(handler: $0) }
        do {
            let raw = try await handle.scanDeepCleanup(
                config: config.map(Self.toFfiCleanupConfig),
                listener: listener
            )
            return Self.mapCleanupReport(raw)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
        let raw = await handle.executeCleanupAction(request: Self.toFfiActionRequest(request))
        return CleanupActionOutcome(
            itemID: raw.itemId,
            succeeded: raw.succeeded,
            reclaimedBytes: raw.reclaimedBytes,
            message: raw.message
        )
    }

    // MARK: - Software Mappers

    private static func mapItem(_ raw: FfiSoftwareItem) -> SoftwareItem {
        SoftwareItem(
            id: raw.id,
            name: raw.name,
            bundleID: raw.bundleId,
            version: raw.version,
            source: mapSource(raw.source),
            installPath: raw.installPath,
            architecture: mapArchitecture(raw.architecture),
            diskBytes: raw.diskBytes,
            isProtected: raw.isProtected
        )
    }

    private static func mapSource(_ raw: FfiInstallSource) -> InstallSource {
        switch raw {
        case .appBundle: .appBundle
        case .appStore: .appStore
        case .homebrewCask: .homebrewCask
        case .homebrewFormula: .homebrewFormula
        case .system: .system
        case .unknown: .unknown
        }
    }

    private static func mapArchitecture(_ raw: FfiBinaryArchitecture) -> BinaryArchitecture {
        switch raw {
        case .appleSilicon: .appleSilicon
        case .intel: .intel
        case .universal: .universal
        case .archIndependent: .archIndependent
        case .unknown: .unknown
        }
    }

    // MARK: - Deep Cleanup Mappers

    private static func mapCleanupCategory(_ raw: FfiCleanupCategory) -> CleanupCategory {
        switch raw {
        case .staleProjectArtifacts: .staleProjectArtifacts
        case .duplicateFiles: .duplicateFiles
        case .oldInstallers: .oldInstallers
        case .dockerSlimming: .dockerSlimming
        case .devToolCaches: .devToolCaches
        case .xcodeAppleDev: .xcodeAppleDev
        case .aiModelsAndCaches: .aiModelsAndCaches
        case .orphanedAppLeftovers: .orphanedAppLeftovers
        case .largeOldFiles: .largeOldFiles
        case .systemAndAppCaches: .systemAndAppCaches
        }
    }

    private static func toFfiCleanupCategory(_ value: CleanupCategory) -> FfiCleanupCategory {
        switch value {
        case .staleProjectArtifacts: .staleProjectArtifacts
        case .duplicateFiles: .duplicateFiles
        case .oldInstallers: .oldInstallers
        case .dockerSlimming: .dockerSlimming
        case .devToolCaches: .devToolCaches
        case .xcodeAppleDev: .xcodeAppleDev
        case .aiModelsAndCaches: .aiModelsAndCaches
        case .orphanedAppLeftovers: .orphanedAppLeftovers
        case .largeOldFiles: .largeOldFiles
        case .systemAndAppCaches: .systemAndAppCaches
        }
    }

    private static func mapActionKind(_ raw: FfiCleanupActionKind) -> CleanupActionKind {
        switch raw {
        case .moveToTrash: .moveToTrash
        case .dockerImageRemove: .dockerImageRemove
        case .dockerVolumeRemove: .dockerVolumeRemove
        case .dockerContainerRemove: .dockerContainerRemove
        case .dockerBuildCachePrune: .dockerBuildCachePrune
        case .ollamaModelRemove: .ollamaModelRemove
        case .advisoryOnly: .advisoryOnly
        }
    }

    private static func toFfiActionKind(_ value: CleanupActionKind) -> FfiCleanupActionKind {
        switch value {
        case .moveToTrash: .moveToTrash
        case .dockerImageRemove: .dockerImageRemove
        case .dockerVolumeRemove: .dockerVolumeRemove
        case .dockerContainerRemove: .dockerContainerRemove
        case .dockerBuildCachePrune: .dockerBuildCachePrune
        case .ollamaModelRemove: .ollamaModelRemove
        case .advisoryOnly: .advisoryOnly
        }
    }

    private static func mapRiskLevel(_ raw: FfiCleanupRiskLevel) -> CleanupRiskLevel {
        switch raw {
        case .safe: .safe
        case .reviewRequired: .reviewRequired
        case .protected: .protected
        }
    }

    private static func mapCleanupConfig(_ raw: FfiCleanupConfig) -> CleanupConfig {
        CleanupConfig(
            staleProjectDays: raw.staleProjectDays,
            projectRoots: raw.projectRoots,
            autoDetectProjectRoots: raw.autoDetectProjectRoots,
            scanDirectories: raw.scanDirectories,
            duplicateMinBytes: raw.duplicateMinBytes,
            largeFileMinBytes: raw.largeFileMinBytes,
            largeFileInactiveDays: raw.largeFileInactiveDays,
            dockerUnusedDays: raw.dockerUnusedDays,
            xcodeDerivedDataDays: raw.xcodeDerivedDataDays,
            enabledCategories: raw.enabledCategories.map(mapCleanupCategory),
            ignoredPaths: raw.ignoredPaths
        )
    }

    private static func toFfiCleanupConfig(_ value: CleanupConfig) -> FfiCleanupConfig {
        FfiCleanupConfig(
            staleProjectDays: value.staleProjectDays,
            projectRoots: value.projectRoots,
            autoDetectProjectRoots: value.autoDetectProjectRoots,
            scanDirectories: value.scanDirectories,
            duplicateMinBytes: value.duplicateMinBytes,
            largeFileMinBytes: value.largeFileMinBytes,
            largeFileInactiveDays: value.largeFileInactiveDays,
            dockerUnusedDays: value.dockerUnusedDays,
            xcodeDerivedDataDays: value.xcodeDerivedDataDays,
            enabledCategories: value.enabledCategories.map(toFfiCleanupCategory),
            ignoredPaths: value.ignoredPaths
        )
    }

    private static func mapCleanupItem(_ raw: FfiCleanupItem) -> CleanupItem {
        CleanupItem(
            id: raw.id,
            category: mapCleanupCategory(raw.category),
            subcategory: raw.subcategory,
            title: raw.title,
            targetPath: raw.targetPath,
            resourceID: raw.resourceId,
            sizeBytes: raw.sizeBytes,
            lastModifiedEpochSecs: raw.lastModifiedEpochSecs,
            inactiveDays: raw.inactiveDays,
            risk: mapRiskLevel(raw.risk),
            action: mapActionKind(raw.action),
            recommendedSelected: raw.recommendedSelected,
            reason: raw.reason,
            rebuildHint: raw.rebuildHint,
            groupID: raw.groupId,
            groupTitle: raw.groupTitle,
            isGroupPrimary: raw.isGroupPrimary,
            projectRoot: raw.projectRoot,
            protectionReason: raw.protectionReason,
            metadataNotes: raw.metadataNotes
        )
    }

    private static func mapCleanupReport(_ raw: FfiCleanupScanReport) -> CleanupScanReport {
        CleanupScanReport(
            items: raw.items.map(mapCleanupItem),
            categorySummaries: raw.categorySummaries.map {
                CategorySummary(
                    category: mapCleanupCategory($0.category),
                    itemCount: $0.itemCount,
                    reclaimableBytes: $0.reclaimableBytes,
                    protectedCount: $0.protectedCount,
                    statusNote: $0.statusNote
                )
            },
            totalReclaimableBytes: raw.totalReclaimableBytes,
            safeReclaimableBytes: raw.safeReclaimableBytes,
            scannedProjectRoots: raw.scannedProjectRoots,
            scannedDirectories: raw.scannedDirectories,
            dockerRuntime: raw.dockerRuntime,
            dockerAvailable: raw.dockerAvailable,
            warnings: raw.warnings,
            durationMs: raw.durationMs
        )
    }

    private static func toFfiActionRequest(_ value: CleanupActionRequest) -> FfiCleanupActionRequest {
        FfiCleanupActionRequest(
            itemId: value.itemID,
            action: toFfiActionKind(value.action),
            resourceId: value.resourceID,
            targetPath: value.targetPath
        )
    }

    private static func mapError(_ raw: FfiError) -> OhMyMacEngineError {
        switch raw {
        case .ProtectedPath(let message):
            return .protectedPath(message)
        case .InvalidArgument(let message):
            return .invalidArgument(message)
        case .OperationFailed(let message):
            return .operationFailed(message)
        }
    }
}

private final class CallbackBridge: ScanProgressListener, Sendable {
    private let handler: @Sendable (ScanProgressEvent) -> Void

    init(handler: @escaping @Sendable (ScanProgressEvent) -> Void) {
        self.handler = handler
    }

    func onProgress(event: FfiScanProgressEvent) {
        handler(
            ScanProgressEvent(
                stage: event.stage,
                message: event.message,
                completedSteps: event.completedSteps,
                totalSteps: event.totalSteps,
                discoveredCount: event.discoveredCount
            )
        )
    }
}
