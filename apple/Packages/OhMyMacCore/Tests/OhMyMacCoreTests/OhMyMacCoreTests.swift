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

    @Test("Rust safety guard blocks system paths, .git, and top-level user directories")
    func rustSafetyGuardEnforcedAcrossFFI() throws {
        let engine = RustOhMyMacEngine()

        let allowed = try engine.validateRemovablePath("/Applications/Example.app")
        #expect(allowed)

        #expect(throws: OhMyMacEngineError.self) {
            _ = try engine.validateRemovablePath("/System/Applications/Safari.app")
        }

        #expect(throws: OhMyMacEngineError.self) {
            _ = try engine.validateRemovablePath("/Users/example/project/.git")
        }

        let home = FileManager.default.homeDirectoryForCurrentUser.path
        #expect(throws: OhMyMacEngineError.self) {
            _ = try engine.validateRemovablePath("\(home)/Documents")
        }
    }

    @Test("Rust deep cleanup scans temp duplicates and multi-version installers across UniFFI")
    func rustDeepCleanupScanAcrossFFI() async throws {
        let engine = RustOhMyMacEngine()
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ohmymac-cleanup-test-\(UUID().uuidString)", isDirectory: true)
        let docs = tmpRoot.appendingPathComponent("Documents", isDirectory: true)
        let dl = tmpRoot.appendingPathComponent("Downloads", isDirectory: true)
        try FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: dl, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let payload = Data(repeating: 0x5A, count: 4096)
        try payload.write(to: docs.appendingPathComponent("guide.pdf"))
        try payload.write(to: dl.appendingPathComponent("guide (1).pdf"))
        try Data(repeating: 0x11, count: 4096).write(to: dl.appendingPathComponent("Raycast-1.90.0.dmg"))
        try Data(repeating: 0x22, count: 4096).write(to: dl.appendingPathComponent("Raycast-1.95.0.dmg"))

        let cfg = CleanupConfig(
            staleProjectDays: 30,
            projectRoots: [],
            autoDetectProjectRoots: false,
            scanDirectories: [docs.path, dl.path],
            duplicateMinBytes: 1024,
            enabledCategories: [.duplicateFiles, .oldInstallers]
        )

        let recorder = EventRecorder()
        let report = try await engine.scanDeepCleanup(config: cfg) { event in
            Task {
                await recorder.append(event)
            }
        }

        try await Task.sleep(for: .milliseconds(50))
        let events = await recorder.events
        #expect(!events.isEmpty)

        let dupItems = report.items.filter { $0.category == .duplicateFiles }
        #expect(dupItems.count == 2)
        #expect(dupItems.contains(where: { $0.isGroupPrimary && $0.title == "guide.pdf" && !$0.recommendedSelected }))
        #expect(dupItems.contains(where: { !$0.isGroupPrimary && $0.title == "guide (1).pdf" && $0.recommendedSelected }))

        let installerItems = report.items.filter { $0.category == .oldInstallers }
        #expect(installerItems.count == 2)
        #expect(installerItems.contains(where: { $0.isGroupPrimary && $0.title == "Raycast-1.95.0.dmg" }))
        #expect(installerItems.contains(where: { !$0.isGroupPrimary && $0.title == "Raycast-1.90.0.dmg" && $0.recommendedSelected }))
        #expect(report.totalReclaimableBytes > 0)
    }
}
