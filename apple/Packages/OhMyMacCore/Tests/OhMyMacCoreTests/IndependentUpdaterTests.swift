import CryptoKit
import Foundation
import SQLite3
import Synchronization
import Testing
@testable import OhMyMacCore

/// Deterministic URLProtocol for offline testing of Homebrew Cask catalog + Sparkle Appcast feeds.
private final class MockUpdaterURLProtocol: URLProtocol, @unchecked Sendable {
    static let routes = Mutex<[String: (status: Int, data: Data)]>([:])

    override class func canInit(with request: URLRequest) -> Bool {
        guard let key = request.url?.absoluteString else { return false }
        return routes.withLock { $0[key] != nil }
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url,
              let match = Self.routes.withLock({ $0[url.absoluteString] })
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
            return
        }
        let resp = HTTPURLResponse(url: url, statusCode: match.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: match.data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private func makeMockURLSession(routes: [String: Data]) -> URLSession {
    MockUpdaterURLProtocol.routes.withLock { map in
        for (k, v) in routes {
            map[k] = (200, v)
        }
    }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.protocolClasses = [MockUpdaterURLProtocol.self]
    return URLSession(configuration: cfg)
}

@Suite("Independent App Updater (Route A & Route B)", .serialized)
struct IndependentUpdaterTests {
    @Test("Route A has priority over Route B when Homebrew is installed; falls back to Route B when not in Cask")
    func routeAPriorityWithRouteBFallback() async throws {
        let caskURL = "https://formulae.brew.sh/api/cask.json"
        let bothFeedURL = "https://example.test/dual-app/appcast.xml"
        let sparkleOnlyFeedURL = "https://example.test/oneclip/appcast.xml"

        let caskJSON = """
        [
          {
            "token": "dual-app",
            "name": ["DualApp"],
            "version": "3.2.0",
            "desc": "Dual-channel test app",
            "homepage": "https://dualapp.example.com/",
            "disabled": false,
            "deprecated": false,
            "artifacts": [
              {"app": ["DualApp.app"]},
              {"uninstall": [{"quit": "com.dualapp.mac"}]}
            ]
          },
          {
            "token": "dual-app@beta",
            "name": ["DualApp Beta"],
            "version": "3.9.0-beta.1",
            "homepage": "https://dualapp.example.com/",
            "disabled": false,
            "deprecated": false,
            "artifacts": [
              {"app": ["DualApp.app"]},
              {"uninstall": [{"quit": "com.dualapp.mac"}]}
            ]
          }
        ]
        """

        let dualSparkleXML = """
        <?xml version="1.0" encoding="utf-8"?>
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
          <channel>
            <item>
              <sparkle:shortVersionString>3.2.0</sparkle:shortVersionString>
              <sparkle:version>320</sparkle:version>
              <enclosure url="https://example.test/dual-app/DualApp-3.2.0.zip" length="12345" sparkle:edSignature="AAAA"/>
            </item>
          </channel>
        </rss>
        """

        let sparkleOnlyXML = """
        <?xml version="1.0" encoding="utf-8"?>
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
          <channel>
            <item>
              <sparkle:shortVersionString>2.1.4</sparkle:shortVersionString>
              <sparkle:version>214</sparkle:version>
              <sparkle:minimumSystemVersion>12.0</sparkle:minimumSystemVersion>
              <enclosure url="https://example.test/oneclip/OneClip-2.1.4.zip" length="47393455" sparkle:edSignature="SIG123=="/>
              <sparkle:deltas>
                <enclosure url="https://example.test/oneclip/OneClip-2.1.4-from-2.1.1.delta" length="1024"/>
              </sparkle:deltas>
            </item>
          </channel>
        </rss>
        """

        let session = makeMockURLSession(routes: [
            caskURL: Data(caskJSON.utf8),
            bothFeedURL: Data(dualSparkleXML.utf8),
            sparkleOnlyFeedURL: Data(sparkleOnlyXML.utf8),
        ])

        let dualApp = SoftwareItem(
            id: "app:/Applications/DualApp.app",
            name: "DualApp",
            bundleID: "com.dualapp.mac",
            version: "3.0.0",
            bundleVersion: "300",
            source: .appBundle,
            installPath: "/Applications/DualApp.app",
            sparkleFeedURL: bothFeedURL
        )
        let sparkleOnlyApp = SoftwareItem(
            id: "app:/Applications/OneClip.app",
            name: "OneClip",
            bundleID: "wcowin.OneClip",
            version: "2.1.1",
            bundleVersion: "211",
            source: .appBundle,
            installPath: "/Applications/OneClip.app",
            sparkleFeedURL: sparkleOnlyFeedURL
        )

        // 1. With Homebrew installed: DualApp picks Route A (primary `dual-app`, NOT `@beta`); OneClip falls back to Route B!
        let brewEngine = MockOhMyMacEngine(items: [dualApp, sparkleOnlyApp], simulatedDelayMs: 0, outdated: [], homebrewInstalled: true)
        let serviceWithBrew = UpdateCheckService(session: session)
        let withBrewStatuses = await serviceWithBrew.checkUpdates(for: [dualApp, sparkleOnlyApp], engine: brewEngine)

        if case .updateAvailable(let latest, let channel, _, _, _, let execution) = withBrewStatuses[dualApp.id] {
            #expect(latest == "3.2.0")
            #expect(channel == .caskCatalog)
            #expect(execution == .brewCaskAdopt(token: "dual-app", requiresAdmin: false, forceOverwrite: true))
        } else {
            Issue.record("Expected DualApp to choose Route A when Brew is installed, got \(String(describing: withBrewStatuses[dualApp.id]))")
        }

        if case .updateAvailable(let latest, let channel, _, _, _, let execution) = withBrewStatuses[sparkleOnlyApp.id] {
            #expect(latest == "2.1.4")
            #expect(channel == .sparkle)
            if case .sparkleDirect(let url, let sig, let len, let minOS, _) = execution {
                #expect(url.absoluteString == "https://example.test/oneclip/OneClip-2.1.4.zip")
                #expect(sig == "SIG123==")
                #expect(len == 47393455)
                #expect(minOS == "12.0")
            } else {
                Issue.record("Expected OneClip to fall back to Route B sparkleDirect, got \(execution)")
            }
        } else {
            Issue.record("Expected OneClip update via Route B, got \(String(describing: withBrewStatuses[sparkleOnlyApp.id]))")
        }

        // 2. Without Homebrew installed: DualApp skips Route A and goes DIRECTLY to Route B (Sparkle)!
        let noBrewEngine = MockOhMyMacEngine(items: [dualApp, sparkleOnlyApp], simulatedDelayMs: 0, outdated: [], homebrewInstalled: false)
        let serviceNoBrew = UpdateCheckService(session: session)
        let noBrewStatuses = await serviceNoBrew.checkUpdates(for: [dualApp, sparkleOnlyApp], engine: noBrewEngine)

        if case .updateAvailable(let latest, let channel, _, _, _, let execution) = noBrewStatuses[dualApp.id] {
            #expect(latest == "3.2.0")
            #expect(channel == .sparkle)
            #expect(execution.isRouteBSparkleDirect)
        } else {
            Issue.record("Expected DualApp to go directly to Route B when Homebrew is absent, got \(String(describing: noBrewStatuses[dualApp.id]))")
        }
    }

    @Test("Cask matcher filters disabled/deprecated casks, prevents cross-vendor collisions, and respects build numbers")
    func caskMatchingSafetyAndBuildAwareness() {
        let rawJSON = """
        [
          {
            "token": "orca",
            "name": ["Orca"],
            "version": "1.3.1",
            "homepage": "https://other-vendor.example.com/",
            "disabled": true,
            "artifacts": [{"app": ["Orca.app"]}]
          },
          {
            "token": "impostor-notes",
            "name": ["Impostor"],
            "version": "9.0.0",
            "homepage": "https://impostor.example.com/",
            "disabled": false,
            "artifacts": [
              {"app": ["MyTool.app"]},
              {"uninstall": [{"quit": "com.othervendor.impostor"}]}
            ]
          },
          {
            "token": "wechat",
            "name": ["WeChat"],
            "version": "4.2.1.100,270692",
            "homepage": "https://weixin.qq.com/",
            "artifacts": [
              {"app": ["WeChat.app"]},
              {"uninstall": [{"quit": "com.tencent.xinWeChat"}]}
            ]
          },
          {
            "token": "tencent-meeting",
            "name": ["Tencent Meeting"],
            "version": "3.50.0.440,56832c6f3b",
            "homepage": "https://meeting.tencent.com/",
            "artifacts": [
              {"app": ["TencentMeeting.app"]},
              {"uninstall": [{"quit": "com.tencent.meeting"}]}
            ]
          }
        ]
        """
        let catalog = UpdateCheckService.parsePublicCaskCatalogJSON(Data(rawJSON.utf8))

        // Disabled cask `orca` is excluded
        #expect(catalog["orca.app"] == nil)

        // Cross-vendor impostor is rejected
        let myTool = SoftwareItem(
            id: "app:/Applications/MyTool.app",
            name: "MyTool",
            bundleID: "com.myrealcompany.mytool",
            version: "1.0.0",
            source: .appBundle,
            installPath: "/Applications/MyTool.app"
        )
        #expect(UpdateCheckService.selectVerifiedCask(for: myTool, candidates: catalog["mytool.app"] ?? []) == nil)

        // WeChat build 270692 matches 4.2.1.100,270692 -> NOT outdated
        let wechatRecord = catalog["wechat.app"]!.first!
        #expect(!UpdateCheckService.isCaskVersionNewer(wechatRecord, installedShort: "4.2.1", installedBuild: "270692"))
        #expect(UpdateCheckService.isCaskVersionNewer(wechatRecord, installedShort: "4.2.0", installedBuild: "260000"))

        // TencentMeeting 3.50.0 + build 440 == 3.50.0.440 -> NOT outdated
        let tmRecord = catalog["tencentmeeting.app"]!.first!
        #expect(!UpdateCheckService.isCaskVersionNewer(tmRecord, installedShort: "3.50.0", installedBuild: "440"))
        #expect(UpdateCheckService.isCaskVersionNewer(tmRecord, installedShort: "3.49.0", installedBuild: "410"))
    }

    @Test("SparkleUpdaterService verifies Ed25519 signatures and rejects tampered archives")
    func sparkleEd25519VerificationAndTamperRejection() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-ed25519-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let archiveURL = tmpDir.appendingPathComponent("sample.zip")
        let payload = Data("authentic sparkle zip payload 2026".utf8)
        try payload.write(to: archiveURL)

        let privateKey = Curve25519.Signing.PrivateKey()
        let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
        let sigB64 = try privateKey.signature(for: payload).base64EncodedString()

        #expect(try SparkleUpdaterService.verifyEd25519Signature(
            fileURL: archiveURL,
            base64PublicKey: pubKeyB64,
            base64Signature: sigB64
        ) == true)

        // Tamper 1 byte -> must fail verification
        let tamperedURL = tmpDir.appendingPathComponent("tampered.zip")
        try Data("authentic sparkle zip payload 2027".utf8).write(to: tamperedURL)
        #expect(try SparkleUpdaterService.verifyEd25519Signature(
            fileURL: tamperedURL,
            base64PublicKey: pubKeyB64,
            base64Signature: sigB64
        ) == false)
    }

    @Test("SparkleUpdaterService performs end-to-end download, Ed25519 verify, zip extract, and atomic replacement")
    func sparkleEndToEndLocalZipUpdate() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-sparkle-e2e-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let privateKey = Curve25519.Signing.PrivateKey()
        let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()

        // Create installed v1.0.0 `.app`
        let installedApp = tmpDir.appendingPathComponent("DemoTool.app", isDirectory: true)
        try createMinimalAppBundle(at: installedApp, bundleID: "dev.ohmymac.demotool", version: "1.0.0", pubEDKey: pubKeyB64)

        // Create v1.2.0 `.app`, zip it with ditto, and Ed25519-sign the zip
        let buildRoot = tmpDir.appendingPathComponent("build-v12", isDirectory: true)
        let newApp = buildRoot.appendingPathComponent("DemoTool.app", isDirectory: true)
        try createMinimalAppBundle(at: newApp, bundleID: "dev.ohmymac.demotool", version: "1.2.0", pubEDKey: pubKeyB64)

        let zipURL = tmpDir.appendingPathComponent("DemoTool-1.2.0.zip")
        let ditto = Process()
        ditto.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        ditto.arguments = ["-c", "-k", "--keepParent", newApp.path, zipURL.path]
        try ditto.run()
        ditto.waitUntilExit()
        #expect(ditto.terminationStatus == 0)

        let zipData = try Data(contentsOf: zipURL)
        let sigB64 = try privateKey.signature(for: zipData).base64EncodedString()

        let downloadEndpoint = "https://example.test/demotool/DemoTool-1.2.0.zip"
        MockUpdaterURLProtocol.routes.withLock {
            $0[downloadEndpoint] = (200, zipData)
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockUpdaterURLProtocol.self]

        let updater = SparkleUpdaterService(sessionConfiguration: cfg)
        let item = SoftwareItem(
            id: "app:\(installedApp.path)",
            name: "DemoTool",
            bundleID: "dev.ohmymac.demotool",
            version: "1.0.0",
            bundleVersion: "100",
            source: .appBundle,
            installPath: installedApp.path,
            sparkleFeedURL: "https://example.test/demotool/appcast.xml",
            sparklePublicEDKey: pubKeyB64
        )
        let engine = MockOhMyMacEngine(items: [item], simulatedDelayMs: 0, outdated: [])

        let recordedLogs = Mutex<[OperationLogEvent]>([])
        let ok = await updater.updateApp(
            operationID: "op-e2e-sparkle",
            item: item,
            latestVersion: "1.2.0",
            downloadURL: URL(string: downloadEndpoint)!,
            edSignature: sigB64,
            expectedLength: UInt64(zipData.count),
            minimumSystemVersion: "12.0",
            engine: engine,
            onLog: { evt in recordedLogs.withLock { $0.append(evt) } }
        )

        #expect(ok == true)
        #expect(SparkleUpdaterService.readInfoPlistString(at: installedApp, key: "CFBundleShortVersionString") == "1.2.0")
        let logs = recordedLogs.withLock { $0 }
        #expect(logs.contains { $0.line.contains("Ed25519 签名校验通过") })
        #expect(logs.last?.succeeded == true)
    }

    @Test("UpdateRulesStore persists version ignore, auto-resets on newer versions, and persists auto-clean flag")
    func updateRulesStorePersistenceAndVersionFiltering() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-rules-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let fileURL = tmpDir.appendingPathComponent("rules.json")

        let store = UpdateRulesStore(fileURL: fileURL)
        #expect(store.autoCleanBrewCacheAfterUpgrade == false)
        store.autoCleanBrewCacheAfterUpgrade = true
        store.setRule(UserUpdateRule(targetKey: "brew:formula:tmux", appName: "tmux", kind: .ignoreVersion("3.8a")))
        store.setRule(UserUpdateRule(targetKey: "bundle:com.example.foo", appName: "Foo", kind: .ignoreAll))

        let reloaded = UpdateRulesStore(fileURL: fileURL)
        #expect(reloaded.autoCleanBrewCacheAfterUpgrade == true)
        #expect(reloaded.matchesIgnoreRule(for: "brew:formula:tmux", latestVersion: "3.8a") != nil)
        #expect(reloaded.matchesIgnoreRule(for: "brew:formula:tmux", latestVersion: "3.9") == nil)
        #expect(reloaded.matchesIgnoreRule(for: "bundle:com.example.foo", latestVersion: "99.0") != nil)

        reloaded.removeRule(for: "brew:formula:tmux")
        #expect(UpdateRulesStore(fileURL: fileURL).rule(for: "brew:formula:tmux") == nil)
    }

    @Test("UpdateCheckService handles duplicate brew tokens, pinned/ignored statuses, adoptable up-to-date casks, mas upgrades, and multi-enclosure Sparkle XML")
    func updateCheckServiceHardeningAndTopFeatures() async throws {
        let caskURL = "https://formulae.brew.sh/api/cask.json"
        let multiEncFeedURL = "https://example.test/multi/appcast.xml"

        let caskJSON = """
        [
          {
            "token": "current-indie",
            "name": ["CurrentIndie"],
            "version": "2.0.0",
            "homepage": "https://currentindie.example.com/",
            "artifacts": [
              {"app": ["CurrentIndie.app"]},
              {"uninstall": [{"quit": "com.currentindie.app"}]}
            ]
          }
        ]
        """

        let multiEncXML = """
        <?xml version="1.0" encoding="utf-8"?>
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
          <channel>
            <item>
              <sparkle:channel>beta</sparkle:channel>
              <sparkle:shortVersionString>9.0.0-beta.1</sparkle:shortVersionString>
              <enclosure url="https://example.test/multi/beta.zip" sparkle:os="macos"/>
            </item>
            <item>
              <sparkle:shortVersionString>5.0.0</sparkle:shortVersionString>
              <enclosure url="https://example.test/multi/win.exe" sparkle:os="windows"/>
            </item>
            <item>
              <sparkle:shortVersionString>4.2.0</sparkle:shortVersionString>
              <enclosure url="https://example.test/multi/win-42.exe" sparkle:os="windows"/>
              <enclosure url="https://example.test/multi/mac-42.zip" sparkle:os="macos" sparkle:edSignature="MACSIG=="/>
            </item>
          </channel>
        </rss>
        """

        let session = makeMockURLSession(routes: [
            caskURL: Data(caskJSON.utf8),
            multiEncFeedURL: Data(multiEncXML.utf8),
        ])

        let pinnedFormula = SoftwareItem(
            id: "brew:formula:git",
            name: "git",
            version: "2.48.0",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/git",
            brewToken: "git",
            installedOnRequest: true,
            isPinned: true
        )
        let ignoredFormula = SoftwareItem(
            id: "brew:formula:fd",
            name: "fd",
            version: "10.1.0",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/fd",
            brewToken: "fd",
            installedOnRequest: true
        )
        let upToDateIndie = SoftwareItem(
            id: "app:/Applications/CurrentIndie.app",
            name: "CurrentIndie",
            bundleID: "com.currentindie.app",
            version: "2.0.0",
            source: .appBundle,
            installPath: "/Applications/CurrentIndie.app"
        )
        let masApp = SoftwareItem(
            id: "app:/Applications/Pages.app",
            name: "Pages",
            bundleID: "com.apple.iWork.Pages",
            version: "14.1",
            source: .appStore,
            installPath: "/Applications/Pages.app",
            masAppID: 409201541
        )
        let multiEncApp = SoftwareItem(
            id: "app:/Applications/MultiEnc.app",
            name: "MultiEnc",
            bundleID: "com.multienc.mac",
            version: "4.0.0",
            source: .appBundle,
            installPath: "/Applications/MultiEnc.app",
            sparkleFeedURL: multiEncFeedURL
        )

        // Include duplicate tokens in outdated list to verify zero crash
        let dupBrew = [
            BrewOutdatedEntry(token: "git", isCask: false, installedVersions: ["2.48.0"], currentVersion: "2.49.0", pinned: true),
            BrewOutdatedEntry(token: "git", isCask: false, installedVersions: ["2.48.0"], currentVersion: "2.49.0", pinned: true),
            BrewOutdatedEntry(token: "fd", isCask: false, installedVersions: ["10.1.0"], currentVersion: "10.2.0"),
        ]
        let masOutdated = [
            MasOutdatedEntry(appID: 409201541, name: "Pages", installedVersion: "14.1", latestVersion: "14.2"),
        ]

        let tmpRuleURL = FileManager.default.temporaryDirectory.appendingPathComponent("omm-rules-svc-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tmpRuleURL) }
        let rules = UpdateRulesStore(fileURL: tmpRuleURL)
        rules.setRule(UserUpdateRule(targetKey: ignoredFormula.stableRuleKey, appName: "fd", kind: .ignoreVersion("10.2.0")))

        let engine = MockOhMyMacEngine(
            items: [pinnedFormula, ignoredFormula, upToDateIndie, masApp, multiEncApp],
            simulatedDelayMs: 0,
            outdated: dupBrew,
            masOutdated: masOutdated,
            homebrewInstalled: true,
            masInstalled: true
        )
        let service = UpdateCheckService(session: session)
        let statuses = await service.checkUpdates(
            for: [pinnedFormula, ignoredFormula, upToDateIndie, masApp, multiEncApp],
            engine: engine,
            rulesStore: rules
        )

        if case .pinned(let latest, .homebrewFormula, "git", false) = statuses[pinnedFormula.id] {
            #expect(latest == "2.49.0")
        } else {
            Issue.record("Expected git to be .pinned, got \(String(describing: statuses[pinnedFormula.id]))")
        }

        if case .ignored(let latest, .homebrewFormula, let rule) = statuses[ignoredFormula.id] {
            #expect(latest == "10.2.0")
            #expect(rule.kind == UserUpdateRule.Kind.ignoreVersion("10.2.0"))
        } else {
            Issue.record("Expected fd to be .ignored, got \(String(describing: statuses[ignoredFormula.id]))")
        }

        if case .upToDate(let latest, .caskCatalog, _, let adoptable) = statuses[upToDateIndie.id] {
            #expect(latest == "2.0.0")
            #expect(adoptable == "current-indie")
        } else {
            Issue.record("Expected upToDateIndie to expose adoptableCaskToken, got \(String(describing: statuses[upToDateIndie.id]))")
        }

        if case .updateAvailable(let latest, .appStore, _, _, _, let exec) = statuses[masApp.id] {
            #expect(latest == "14.2")
            #expect(exec == .masUpgrade(appID: 409201541))
        } else {
            Issue.record("Expected Pages to plan .masUpgrade, got \(String(describing: statuses[masApp.id]))")
        }

        if case .updateAvailable(let latest, .sparkle, _, _, _, .sparkleDirect(let url, let sig, _, _, _)) = statuses[multiEncApp.id] {
            #expect(latest == "4.2.0")
            #expect(url.absoluteString == "https://example.test/multi/mac-42.zip")
            #expect(sig == "MACSIG==")
        } else {
            Issue.record("Expected MultiEnc to select macOS enclosure 4.2.0 and skip beta/Windows-only items, got \(String(describing: statuses[multiEncApp.id]))")
        }
    }

    @Test("SparkleUpdaterService sanitizes filenames and fails closed when SUPublicEDKey exists without edSignature")
    func sparkleSecurityFailClosed() async throws {
        #expect(SparkleUpdaterService.sanitizeArchiveFilename("..", fallback: "update.archive") == "update.archive")
        #expect(SparkleUpdaterService.sanitizeArchiveFilename("-malicious.zip", fallback: "update.archive") == "update.archive")
        #expect(SparkleUpdaterService.sanitizeArchiveFilename("App/../../evil.zip", fallback: "update.archive") == "evil.zip")
        #expect(SparkleUpdaterService.sanitizeArchiveFilename("Good-1.2.zip", fallback: "update.archive") == "Good-1.2.zip")

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-sparkle-failclosed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let privateKey = Curve25519.Signing.PrivateKey()
        let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
        let installedApp = tmpDir.appendingPathComponent("LockedApp.app", isDirectory: true)
        try createMinimalAppBundle(at: installedApp, bundleID: "dev.ohmymac.locked", version: "1.0.0", pubEDKey: pubKeyB64)

        let downloadEndpoint = "https://example.test/locked/LockedApp-2.0.zip"
        MockUpdaterURLProtocol.routes.withLock { $0[downloadEndpoint] = (200, Data("unsigned".utf8)) }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockUpdaterURLProtocol.self]

        let updater = SparkleUpdaterService(sessionConfiguration: cfg)
        let item = SoftwareItem(
            id: "app:\(installedApp.path)",
            name: "LockedApp",
            bundleID: "dev.ohmymac.locked",
            version: "1.0.0",
            source: .appBundle,
            installPath: installedApp.path,
            sparklePublicEDKey: pubKeyB64
        )
        let ok = await updater.updateApp(
            operationID: "op-fail-closed",
            item: item,
            latestVersion: "2.0.0",
            downloadURL: URL(string: downloadEndpoint)!,
            edSignature: nil,
            expectedLength: nil,
            minimumSystemVersion: nil,
            engine: MockOhMyMacEngine(items: [item], simulatedDelayMs: 0),
            onLog: { _ in }
        )
        #expect(ok == false)
    }

    @Test("TccPermissionInspector reads SQLite access table read-only and maps known services")
    func tccPermissionInspectorReadsFixtureDatabase() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("omm-tcc-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let dbPath = tmpDir.appendingPathComponent("TCC.db").path
        var db: OpaquePointer?
        #expect(sqlite3_open(dbPath, &db) == SQLITE_OK)
        let setupSQL = """
        CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, auth_value INTEGER NOT NULL);
        INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'dev.ohmymac.sample', 2);
        INSERT INTO access VALUES ('kTCCServiceCamera', 'dev.ohmymac.sample', 0);
        INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.other.app', 2);
        """
        #expect(sqlite3_exec(db, setupSQL, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let result = await TccPermissionInspector.inspect(
            bundleID: "dev.ohmymac.sample",
            userDBPath: dbPath,
            systemDBPath: tmpDir.appendingPathComponent("missing-sys.db").path
        )
        #expect(!result.userDBRestricted)
        #expect(result.permissions.count == 2)
        #expect(result.permissions.first?.service == "kTCCServiceScreenCapture")
        #expect(result.permissions.first?.allowed == true)
        #expect(result.permissions.first?.tccutilServiceName == "ScreenCapture")
        #expect(result.permissions.last?.service == "kTCCServiceCamera")
        #expect(result.permissions.last?.allowed == false)
    }

    @Test("ManifestService exports JSON + Brewfile and computes accurate restore diffs")
    func manifestExportAndRestoreDiff() throws {
        let items: [SoftwareItem] = [
            SoftwareItem(id: "f1", name: "ripgrep", version: "14.1.0", source: .homebrewFormula, installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep", brewTap: "homebrew/core", installedOnRequest: true, isPinned: true),
            SoftwareItem(id: "f2", name: "libomp", version: "19.0", source: .homebrewFormula, installPath: "/opt/homebrew/Cellar/libomp", brewToken: "libomp", installedOnRequest: false),
            SoftwareItem(id: "c1", name: "Docker", bundleID: "com.docker.docker", version: "4.40.0", source: .homebrewCask, installPath: "/Applications/Docker.app", brewToken: "docker", brewTap: "homebrew/cask"),
            SoftwareItem(id: "m1", name: "Xcode", bundleID: "com.apple.dt.Xcode", version: "16.2", source: .appStore, installPath: "/Applications/Xcode.app", masAppID: 497799835),
            SoftwareItem(id: "i1", name: "Notion", bundleID: "notion.id", version: "4.1.0", source: .appBundle, installPath: "/Applications/Notion.app"),
            SoftwareItem(id: "i2", name: "CustomTool", bundleID: "com.custom.tool", version: "1.0", source: .appBundle, installPath: "/Applications/CustomTool.app"),
        ]
        let statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
            "i1": .upToDate(latestVersion: "4.1.0", channel: .caskCatalog, adoptableCaskToken: "notion"),
        ]

        let manifest = ManifestService.exportManifest(from: items, updateStatuses: statuses)
        #expect(manifest.formulae.map(\.token) == ["ripgrep"]) // transitive dependency excluded
        #expect(manifest.casks.map(\.token) == ["docker"])
        #expect(manifest.masApps.first?.appID == 497799835)
        #expect(manifest.independentApps.first(where: { $0.name == "Notion" })?.suggestedBrewCask == "notion")

        let data = try ManifestService.encodeJSON(manifest)
        let decoded = try ManifestService.decodeJSON(data)
        #expect(decoded.formulae == manifest.formulae)

        let brewfile = ManifestService.renderBrewfile(manifest)
        #expect(brewfile.contains("brew \"ripgrep\""))
        #expect(brewfile.contains("cask \"docker\""))
        #expect(brewfile.contains("cask \"notion\""))
        #expect(brewfile.contains("mas \"Xcode\", id: 497799835"))

        // Plan restore against a machine that already has Docker installed, has Homebrew + mas
        let plan = ManifestService.planRestore(
            manifest: decoded,
            installedItems: [items[2]], // only Docker present
            hasHomebrew: true,
            hasMas: true
        )
        #expect(plan.alreadyInstalled.map(\.name) == ["Docker"])
        #expect(plan.installableMissing.count == 3) // ripgrep, Xcode (mas), Notion (suggested cask)
        #expect(plan.manualOnly.map(\.name) == ["CustomTool"])
    }

    @Test("MacOSHostServices token validation and shell preview quoting block injection")
    func brewTokenValidationAndShellQuoting() {
        #expect(MacOSHostServices.isValidBrewToken("ripgrep"))
        #expect(MacOSHostServices.isValidBrewToken("homebrew/cask/iterm2"))
        #expect(!MacOSHostServices.isValidBrewToken("../evil"))
        #expect(!MacOSHostServices.isValidBrewToken("/tmp/evil.rb"))
        #expect(!MacOSHostServices.isValidBrewToken("foo;rm -rf /"))
        #expect(!MacOSHostServices.isValidBrewToken("$(touch /tmp/pwn)"))
        let preview = MacOSHostServices.formatBrewCommandPreview(
            token: "visual-studio-code",
            isCask: true,
            isAdoptCask: true,
            forceOverwrite: false,
            appdir: "/Users/test/My Apps"
        )
        #expect(preview.contains("--adopt"))
        #expect(preview.contains("'--appdir=/Users/test/My Apps'"))
    }

    private func createMinimalAppBundle(at appURL: URL, bundleID: String, version: String, pubEDKey: String) throws {
        let contents = appURL.appendingPathComponent("Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "CFBundleName": "DemoTool",
            "CFBundleIdentifier": bundleID,
            "CFBundleShortVersionString": version,
            "CFBundleVersion": version,
            "SUPublicEDKey": pubEDKey,
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try data.write(to: contents.appendingPathComponent("Info.plist"))
    }
}
