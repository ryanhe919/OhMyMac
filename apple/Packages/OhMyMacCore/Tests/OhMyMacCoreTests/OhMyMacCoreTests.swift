import Foundation
import Testing
@testable import OhMyMacCore

private actor EventRecorder {
    private(set) var events: [ScanProgressEvent] = []
    func append(_ event: ScanProgressEvent) {
        events.append(event)
    }
}

@Suite("OhMyMacCore UniFFI Integration")
struct OhMyMacCoreTests {
    @Test("Rust engine reports health and registered providers")
    func rustEngineHealth() {
        let engine = RustOhMyMacEngine()
        let health = engine.health()

        #expect(!health.engineVersion.isEmpty)
        #expect(health.hostArch == "aarch64")
        #expect(health.registeredProviders.contains("app_bundle"))
        #expect(health.registeredProviders.contains("homebrew"))
    }

    @Test("Rust engine executes async scan and streams progress events")
    func rustEngineAsyncScanStreamsProgress() async throws {
        let engine = RustOhMyMacEngine()
        let recorder = EventRecorder()

        let items = try await engine.scanSoftware { event in
            Task {
                await recorder.append(event)
            }
        }

        // Allow detached listener tasks to flush.
        try await Task.sleep(for: .milliseconds(50))
        let events = await recorder.events

        #expect(!events.isEmpty)
        #expect(engine.cachedSoftware().count == items.count)
    }

    @Test("Rust safety guard blocks system paths and allows normal app paths")
    func rustSafetyGuardEnforcedAcrossFFI() throws {
        let engine = RustOhMyMacEngine()

        let allowed = try engine.validateRemovablePath("/Applications/Example.app")
        #expect(allowed)

        #expect(throws: OhMyMacEngineError.self) {
            _ = try engine.validateRemovablePath("/System/Applications/Safari.app")
        }
    }
}
