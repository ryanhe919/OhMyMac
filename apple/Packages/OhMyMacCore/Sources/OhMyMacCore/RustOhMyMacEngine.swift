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

    public func cachedSoftware() -> [SoftwareItem] {
        displaySnapshot.withLock { $0 } ?? handle.cachedSoftware().map(Self.mapItem)
    }

    public func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem] {
        let listener: ScanProgressListener? = onProgress.map { CallbackBridge(handler: $0) }
        do {
            let rawItems = try await handle.scanSoftware(listener: listener)
            // This nonisolated async method runs off the main actor. Keep cached reads synchronous.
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
