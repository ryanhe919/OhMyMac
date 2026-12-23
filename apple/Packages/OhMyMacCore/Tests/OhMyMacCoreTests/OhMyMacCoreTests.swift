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
        if FileManager.default.fileExists(atPath: "/Applications/Safari.app") {
            #expect(throws: OhMyMacEngineError.self) {
                _ = try engine.validateRemovablePath("/Applications/Safari.app")
            }
        }
    }

    @Test("VersionComparator handles semantic, comma-build, patch letters, prereleases, and brew revision strings")
    func versionComparatorAccuracy() {
        #expect(VersionComparator.isNewer("3.7.10", than: "3.6.11"))
        #expect(!VersionComparator.isNewer("3.6.11", than: "3.7.10"))
        #expect(VersionComparator.isNewer("2026.2.4,47", than: "2026.2.2,46"))
        #expect(VersionComparator.isNewer("2.0.1", than: "2.0,47"))
        #expect(VersionComparator.isNewer("9.1_1", than: "9.0.2_1"))
        #expect(VersionComparator.isNewer("3.8a", than: "3.8"))
        #expect(VersionComparator.isNewer("1.1.1w", than: "1.1.1"))
        #expect(VersionComparator.isNewer("1.0.0-beta.1", than: "1.0.0-alpha.9"))
        #expect(VersionComparator.isNewer("1.0.0-rc.1", than: "1.0.0-beta.2"))
        #expect(VersionComparator.isNewer("1.0.0", than: "1.0.0-rc.1"))
        #expect(VersionComparator.compare("1.99.0", "1.99") == .orderedSame)
    }

    @Test("UpdateCheckService prevents false outdated alerts for self-updated Cask apps")
    func updateCheckerRespectsSelfUpdatedCasks() async {
        let selfUpdatedITerm = SoftwareItem(
            id: "app:/Applications/iTerm.app",
            name: "iTerm",
            bundleID: "com.googlecode.iterm2",
            version: "3.7.10",
            source: .homebrewCask,
            installPath: "/Applications/iTerm.app",
            brewToken: "iterm2",
            installedOnRequest: true
        )
        let staleBrew = BrewOutdatedEntry(
            token: "iterm2",
            isCask: true,
            installedVersions: ["3.6.11"],
            currentVersion: "3.6.12",
            installedOnRequest: true
        )
        let mock = MockOhMyMacEngine(items: [selfUpdatedITerm], simulatedDelayMs: 0, outdated: [staleBrew])
        let service = UpdateCheckService()
        let statuses = await service.checkUpdates(for: [selfUpdatedITerm], engine: mock)

        if case .upToDate(let latest, let channel, _, _) = statuses[selfUpdatedITerm.id] {
            #expect(latest == "3.7.10")
            #expect(channel == .homebrewCask)
        } else {
            Issue.record("Expected self-updated Cask to report upToDate, got \(String(describing: statuses[selfUpdatedITerm.id]))")
        }
    }

    @Test("UpdateCheckService trusts brew outdated for Formulae with letter suffixes like tmux 3.8 -> 3.8a")
    func updateCheckerReportsLetterSuffixedFormulaUpdates() async {
        let tmux = SoftwareItem(
            id: "brew:formula:tmux",
            name: "tmux",
            version: "3.8",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/tmux",
            brewToken: "tmux",
            installedOnRequest: true
        )
        let outdated = BrewOutdatedEntry(
            token: "tmux",
            isCask: false,
            installedVersions: ["3.8"],
            currentVersion: "3.8a",
            installedOnRequest: true
        )
        let mock = MockOhMyMacEngine(items: [tmux], simulatedDelayMs: 0, outdated: [outdated])
        let service = UpdateCheckService()
        let statuses = await service.checkUpdates(for: [tmux], engine: mock)

        if case .updateAvailable(let latest, let channel, _, _, _, let execution) = statuses[tmux.id] {
            #expect(latest == "3.8a")
            #expect(channel == .homebrewFormula)
            #expect(execution == .brewUpgrade(token: "tmux", isCask: false))
        } else {
            Issue.record("Expected tmux 3.8 -> 3.8a updateAvailable, got \(String(describing: statuses[tmux.id]))")
        }
    }

    @Test("Rust engine inspects app storage breakdown and global space without crashing on TCC dirs")
    func rustStorageAndSpaceInspection() async throws {
        let engine = RustOhMyMacEngine()
        let items = try await engine.scanSoftware(onProgress: nil)
        #expect(!items.isEmpty)
        if let sample = items.first(where: { $0.source == .appBundle || $0.source == .homebrewCask }) {
            let breakdown = try await engine.inspectAppStorage(appID: sample.id)
            #expect(breakdown.appID == sample.id)
            #expect(!breakdown.artifacts.isEmpty)
        }
    }
}
