import Foundation
import Synchronization
internal import OhMyMacCoreBindings

/// Production implementation of `OhMyMacEngineProtocol` backed by the Rust core via UniFFI.
public final class RustOhMyMacEngine: OhMyMacEngineProtocol, Sendable {
    private let handle: OhMyMacCoreHandle
    private let displaySnapshot = Mutex<[SoftwareItem]?>(nil)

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

    public func isHomebrewInstalled() -> Bool {
        handle.isHomebrewInstalled()
    }

    public func isMasInstalled() -> Bool {
        handle.isMasInstalled()
    }

    public func cachedSoftware() -> [SoftwareItem] {
        displaySnapshot.withLock { $0 } ?? handle.cachedSoftware().map(Self.mapItem)
    }

    public func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem] {
        let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
        do {
            let rawItems = try await handle.scanSoftware(listener: listener)
            // Enrich missing fields and Spotlight `kMDItemLastUsedDate` off the main actor.
            let items = rawItems.map { Self.mapItem($0).withIndexedApplicationInfo() }
            displaySnapshot.withLock { $0 = items }
            return items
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
        let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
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

    public func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
        do {
            let raw = try await handle.inspectAppStorage(appId: appID)
            return Self.mapBreakdown(raw)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
        do {
            let raw = try await handle.inspectAppLaunchItems(appId: appID)
            return raw.map(Self.mapLaunchItem)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func setLaunchItemEnabled(
        operationID: String,
        label: String,
        plistPath: String,
        scope: LaunchItemScope,
        enabled: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
        do {
            return try await handle.setLaunchItemEnabled(
                operationId: operationID,
                label: label,
                plistPath: plistPath,
                scope: Self.toFfiLaunchScope(scope),
                enabled: enabled,
                listener: listener,
                askpass: askpass
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
        do {
            return try await handle.resetAppTccPermission(service: service, bundleId: bundleID)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func clearAppDefaultsCache(bundleID: String) async throws -> Bool {
        do {
            return try await handle.clearAppDefaultsCache(bundleId: bundleID)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func scanGlobalSpace() async throws -> GlobalSpaceReport {
        do {
            let raw = try await handle.scanGlobalSpace()
            return Self.mapGlobalSpace(raw)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
        do {
            let raw = try await handle.checkBrewOutdated(greedy: greedy)
            return raw.map(Self.mapBrewOutdated)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func checkMasOutdated() async throws -> [MasOutdatedEntry] {
        do {
            let raw = try await handle.checkMasOutdated()
            return raw.map {
                MasOutdatedEntry(
                    appID: $0.appId,
                    name: $0.name,
                    installedVersion: $0.installedVersion,
                    latestVersion: $0.latestVersion
                )
            }
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runBrewUpgrade(
        operationID: String,
        tokens: [String],
        isCask: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
        do {
            return try await handle.runBrewUpgrade(
                operationId: operationID,
                tokens: tokens,
                isCask: isCask,
                listener: listener,
                askpass: askpass
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runBrewAdoptCask(
        operationID: String,
        token: String,
        appdir: String?,
        forceOverwrite: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
        do {
            return try await handle.runBrewAdoptCask(
                operationId: operationID,
                token: token,
                appdir: appdir,
                forceOverwrite: forceOverwrite,
                listener: listener,
                askpass: askpass
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runBrewInstall(
        operationID: String,
        token: String,
        isCask: Bool,
        appdir: String?,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
        do {
            return try await handle.runBrewInstall(
                operationId: operationID,
                token: token,
                isCask: isCask,
                appdir: appdir,
                listener: listener,
                askpass: askpass
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
        do {
            return try await handle.runBrewPin(token: token, isCask: isCask, pin: pin)
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runBrewCleanupTokens(
        operationID: String,
        tokens: [String],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        do {
            return try await handle.runBrewCleanupTokens(
                operationId: operationID,
                tokens: tokens,
                listener: listener
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runMasUpgrade(
        operationID: String,
        appIDs: [UInt64],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        do {
            return try await handle.runMasUpgrade(
                operationId: operationID,
                appIds: appIDs,
                listener: listener
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runMasInstall(
        operationID: String,
        appID: UInt64,
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        do {
            return try await handle.runMasInstall(
                operationId: operationID,
                appId: appID,
                listener: listener
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func runPkgInstaller(
        operationID: String,
        pkgPath: String,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
        let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
        do {
            return try await handle.runPkgInstaller(
                operationId: operationID,
                pkgPath: pkgPath,
                listener: listener,
                askpass: askpass
            )
        } catch let error as FfiError {
            throw Self.mapError(error)
        }
    }

    public func cancelOperation(operationID: String) -> Bool {
        handle.cancelOperation(operationId: operationID)
    }

    // MARK: - FFI Mappers

    private static func mapItem(_ raw: FfiSoftwareItem) -> SoftwareItem {
        SoftwareItem(
            id: raw.id,
            name: raw.name,
            bundleID: raw.bundleId,
            version: raw.version,
            bundleVersion: raw.bundleVersion,
            source: mapSource(raw.source),
            installPath: raw.installPath,
            resolvedPath: raw.resolvedPath,
            architecture: mapArchitecture(raw.architecture),
            diskBytes: raw.diskBytes,
            isProtected: raw.isProtected,
            brewToken: raw.brewToken,
            brewTap: raw.brewTap,
            installedOnRequest: raw.installedOnRequest,
            isPinned: raw.isPinned,
            masAppID: raw.masAppId,
            sparkleFeedURL: raw.sparkleFeedUrl,
            sparklePublicEDKey: raw.sparklePublicEdKey,
            caskZapPaths: raw.caskZapPaths,
            lastUsedEpoch: raw.lastUsedEpoch,
            appGroupIDs: raw.appGroupIds,
            requiresAdminUpgrade: raw.requiresAdminUpgrade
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

    private static func mapConfidence(_ raw: FfiConfidenceLevel) -> ConfidenceLevel {
        switch raw {
        case .exact: .exact
        case .heuristic: .heuristic
        }
    }

    private static func mapCategory(_ raw: FfiArtifactCategory) -> ArtifactCategory {
        switch raw {
        case .appBinary: .appBinary
        case .cache: .cache
        case .logs: .logs
        case .userData: .userData
        case .preferences: .preferences
        case .container: .container
        case .groupContainer: .groupContainer
        case .launchAgent: .launchAgent
        case .privilegedHelper: .privilegedHelper
        case .shipItUpdater: .shipItUpdater
        case .homebrewCache: .homebrewCache
        }
    }

    private static func mapArtifact(_ raw: FfiAssociatedArtifact) -> AssociatedArtifact {
        AssociatedArtifact(
            id: raw.id,
            path: raw.path,
            displayName: raw.displayName,
            sizeBytes: raw.sizeBytes,
            confidence: mapConfidence(raw.confidence),
            category: mapCategory(raw.category),
            reason: raw.reason,
            isProtected: raw.isProtected,
            requiresAdmin: raw.requiresAdmin,
            safeToClean: raw.safeToClean
        )
    }

    private static func mapBreakdown(_ raw: FfiAppStorageBreakdown) -> AppStorageBreakdown {
        AppStorageBreakdown(
            appID: raw.appId,
            binaryBytes: raw.binaryBytes,
            cacheBytes: raw.cacheBytes,
            userDataBytes: raw.userDataBytes,
            otherBytes: raw.otherBytes,
            artifacts: raw.artifacts.map(mapArtifact),
            restrictedDirCount: raw.restrictedDirCount
        )
    }

    private static func mapGlobalSpace(_ raw: FfiGlobalSpaceReport) -> GlobalSpaceReport {
        GlobalSpaceReport(
            totalCacheBytes: raw.totalCacheBytes,
            totalOrphanBytes: raw.totalOrphanBytes,
            totalQuickCleanBytes: raw.totalQuickCleanBytes,
            appCacheSummaries: raw.appCacheSummaries.map {
                AppCacheSummary(
                    appID: $0.appId,
                    appName: $0.appName,
                    source: mapSource($0.source),
                    installPath: $0.installPath,
                    isProtected: $0.isProtected,
                    cacheBytes: $0.cacheBytes,
                    artifactCount: $0.artifactCount,
                    categoriesSummary: $0.categoriesSummary,
                    artifacts: $0.artifacts.map(mapArtifact)
                )
            },
            orphanGroups: raw.orphanGroups.map {
                OrphanLeftoverGroup(
                    id: $0.id,
                    inferredName: $0.inferredName,
                    bundleID: $0.bundleId,
                    confidence: mapConfidence($0.confidence),
                    totalBytes: $0.totalBytes,
                    artifacts: $0.artifacts.map(mapArtifact)
                )
            },
            quickCleanItems: raw.quickCleanItems.map(mapArtifact),
            restrictedDirCount: raw.restrictedDirCount
        )
    }

    private static func mapLaunchScope(_ raw: FfiLaunchItemScope) -> LaunchItemScope {
        switch raw {
        case .userAgent: .userAgent
        case .globalAgent: .globalAgent
        case .globalDaemon: .globalDaemon
        case .loginItem: .loginItem
        }
    }

    private static func toFfiLaunchScope(_ scope: LaunchItemScope) -> FfiLaunchItemScope {
        switch scope {
        case .userAgent: .userAgent
        case .globalAgent: .globalAgent
        case .globalDaemon: .globalDaemon
        case .loginItem: .loginItem
        }
    }

    private static func mapLaunchItem(_ raw: FfiLaunchItemRecord) -> LaunchItemRecord {
        LaunchItemRecord(
            id: raw.id,
            label: raw.label,
            plistPath: raw.plistPath,
            scope: mapLaunchScope(raw.scope),
            program: raw.program,
            runAtLoad: raw.runAtLoad,
            keepAlive: raw.keepAlive,
            isDisabled: raw.isDisabled,
            isLoaded: raw.isLoaded,
            requiresAdmin: raw.requiresAdmin
        )
    }

    private static func mapBrewOutdated(_ raw: FfiBrewOutdatedEntry) -> BrewOutdatedEntry {
        BrewOutdatedEntry(
            token: raw.token,
            isCask: raw.isCask,
            installedVersions: raw.installedVersions,
            currentVersion: raw.currentVersion,
            pinned: raw.pinned,
            installedOnRequest: raw.installedOnRequest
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

private final class ProgressCallbackBridge: ScanProgressListener, Sendable {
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

private final class OperationLogBridge: OperationLogListener, Sendable {
    private let handler: @Sendable (OperationLogEvent) -> Void

    init(handler: @escaping @Sendable (OperationLogEvent) -> Void) {
        self.handler = handler
    }

    func onLog(event: FfiOperationLogEvent) {
        handler(
            OperationLogEvent(
                operationID: event.operationId,
                stream: event.stream,
                line: event.line,
                progress: event.progress,
                isFinished: event.isFinished,
                succeeded: event.succeeded
            )
        )
    }
}

private final class SudoAskpassBridge: SudoAskpassProvider, Sendable {
    private let handler: @Sendable (SudoPromptRequest) -> String?

    init(handler: @escaping @Sendable (SudoPromptRequest) -> String?) {
        self.handler = handler
    }

    func requestPassword(request: FfiSudoPromptRequest) -> String? {
        handler(
            SudoPromptRequest(
                operationID: request.operationId,
                prompt: request.prompt,
                attempt: request.attempt
            )
        )
    }
}
