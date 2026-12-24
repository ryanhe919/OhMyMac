import AppKit
import FeatureSoftware
@testable import FeatureUninstaller
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension OhMyMacVisualTests {
    @Test("Stitch screens at native window size, light and dark")
    func designReferenceWindows() throws {
        _ = NSApplication.shared
        let out = Self.outputDirectory
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let window = CGSize(width: 1140, height: 720)
        let records = referenceApps
        let engine = MockOhMyMacEngine(items: records)
        let store = SoftwareStore(
            engine: engine, autoRefreshOnAppear: false,
            initialSelection: records.first?.id, initialSort: .sizeDescending
        )
        let status = FullDiskAccessStatus(
            isGranted: false, checkedProbePath: "",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"), isInApplicationsFolder: true
        )

        for dark in [false, true] {
            let suffix = dark ? "dark.png" : "light.png"
            try capture(RootSplitView(engine: engine, softwareStore: store),
                        filename: "21_inventory_" + suffix, size: window, dark: dark, in: out)
            try capture(RootSplitView(engine: engine, initialSection: .uninstaller, uninstallerHasFDA: false),
                        filename: "22_safety_" + suffix, size: window, dark: dark, in: out)
            try capture(RootSplitView(engine: engine, initialSection: .diagnostics),
                        filename: "23_diagnostics_" + suffix, size: window, dark: dark, in: out)
            try capture(FullDiskAccessGuideView(initialStatus: status, onRefreshStatus: { status }),
                        filename: "24_guide_" + suffix, size: .init(width: 660, height: 558), dark: dark, in: out)
            try capture(MacSettingsView(),
                        filename: "25_settings_" + suffix, size: .init(width: 460, height: 352), dark: dark, in: out)
            try capture(RemovalPreviewView(),
                        filename: "26_review_" + suffix, size: .init(width: 570, height: 484), dark: dark, in: out)
        }
        try capture(coachCompositePreview(status: status, step: .addApp, dark: false),
                    filename: "27_coach_light.png", size: .init(width: 1120, height: 600), dark: false, in: out)
        let session = FDACoachSession(fdaStatus: status, requiresManualDrillDown: true, initialStep: .addApp)
        try capture(FullDiskAccessCoachCardView(session: session), filename: "30_coach_panel.png",
                    size: .init(width: 356, height: 392), dark: false, in: out)
        let longName = SoftwareItem(
            id: "insiders", name: "Visual Studio Code — Insiders",
            bundleID: "com.microsoft.VSCodeInsiders", version: "1.98.2", source: .appBundle,
            installPath: "/Applications/Visual Studio Code - Insiders.app",
            architecture: .universal, diskBytes: 784_000_000
        )
        let compact = SoftwareStore(
            engine: engine, autoRefreshOnAppear: false, initialItems: records + [longName],
            initialSelection: longName.id, initialSort: .sizeDescending
        )
        try capture(RootSplitView(engine: engine, softwareStore: compact),
                    filename: "28_drawer_dark.png", size: .init(width: 920, height: 600), dark: true, in: out)
        let empty = SoftwareStore(engine: engine, autoRefreshOnAppear: false, initialItems: [])
        try capture(RootSplitView(engine: engine, softwareStore: empty),
                    filename: "29_first_run_light.png", size: window, dark: false, in: out)
    }

    @Test("Counts, sorting, arrow navigation, filtering and hidden selection")
    func inventorySelection() {
        let items = MockOhMyMacEngine.sampleItems
        let engine = MockOhMyMacEngine(items: items)
        let store = SoftwareStore(engine: engine, initialSort: .sizeDescending)
        #expect(store.count(for: .all) == 6)
        #expect(store.count(for: .apps) == 3)
        #expect(store.count(for: .appStore) == 1)
        #expect(store.count(for: .brewFormula) == 2)
        #expect(store.count(for: .brewCask) == 1)
        #expect(store.moveSelection(by: 1) == items[1].id)
        #expect(store.selectedItem?.name == "Xcode")
        #expect(store.moveSelection(by: -1) == items[1].id)
        #expect(store.moveSelection(by: 1) == items[2].id)
        store.selectedItemID = nil
        #expect(store.focusedItemID == items[2].id)
        #expect(store.moveSelection(by: -1) == items[1].id)
        #expect(store.moveSelection(by: 1) == items[2].id)
        store.selectedFilter = .appStore
        store.reconcileSelection()
        #expect(store.selectedItem == nil)
        for query in ["  XCODE ", "com.apple.dt.", "/Applications/Xcode", "27.3"] {
            store.searchText = query
            #expect(store.filteredItems == [items[1]])
        }
        store.searchText = "absent"
        #expect(store.moveSelection(by: 1) == nil)
        store.clearFilters()
        #expect(store.filteredItems.count == items.count)
    }

    @Test("At 1028 pt the inspector docks, and unknown sizes sort after known zeroes")
    func compactBoundary() {
        #expect(MacLayout(size: .init(width: 1027, height: 600)).floatingInspector)
        #expect(!MacLayout(size: .init(width: 1028, height: 600)).floatingInspector)
        let store = SoftwareStore(engine: MockOhMyMacEngine(items: [
            SoftwareItem(id: "1", name: "A", source: .unknown, installPath: "/A"),
            SoftwareItem(id: "2", name: "B", source: .unknown, installPath: "/B", diskBytes: 0),
        ]), initialSort: .sizeDescending)
        #expect(store.filteredItems.map(\.id) == ["2", "1"])
    }

    @Test("Only exact associations are initially checked in the removal preview")
    func reviewTotals() {
        var review = RemovalPreviewSelection()
        #expect(review.selected == [.application, .cache])
        #expect(review.megabytes == 13_040)
        review.selected.insert(.uncertain)
        #expect(review.megabytes == 13_056)
        review.selected.removeAll()
        #expect(review.megabytes == 0)
    }

    @Test("Application Management renders all 5 new Liquid Glass screens (light, dark, files cleaner, updater, space cleanup)")
    func appManagementScreensRenderCleanly() async throws {
        _ = NSApplication.shared
        let out = Self.outputDirectory
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let window = CGSize(width: 1140, height: 720)

        let records = referenceApps
        let engine = MockOhMyMacEngine(items: records, simulatedDelayMs: 0)
        let spaceReport = try await engine.scanGlobalSpace()
        let dockerBreakdown = try await engine.inspectAppStorage(appID: "Docker")
        let xcodeBreakdown = try await engine.inspectAppStorage(appID: "Xcode")

        let statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
            "Xcode": .updateAvailable(latestVersion: "16.3", channel: .appStore, releaseNotes: "修复 macOS 26 模拟器构建稳定性并提升 Swift 6 增量编译速度。"),
            "Docker": .updateAvailable(latestVersion: "4.41.2", channel: .homebrewCask, releaseNotes: "• 优化 Apple Silicon 虚拟化内存回收\n• 修复 macOS 26 文件共享权限同步异常\n• 升级内置 Compose 与 Buildx", execution: .brewUpgrade(token: "docker", isCask: true)),
            "Visual Studio Code": .updateAvailable(latestVersion: "1.99.0", channel: .caskCatalog, releaseNotes: "新版编辑器性能与终端集成改进", execution: .brewCaskAdopt(token: "visual-studio-code", requiresAdmin: false)),
            "Blender": .updateAvailable(latestVersion: "5.3.1", channel: .sparkle, releaseNotes: "Cycles 渲染性能提升与 Metal 加速改进", execution: .sparkleDirect(downloadURL: URL(string: "https://example.com/Blender-5.3.1.dmg")!, edSignature: nil, expectedLength: nil, minimumSystemVersion: "13.0", releaseNotesURL: nil)),
            "ripgrep": .updateAvailable(latestVersion: "14.2.0", channel: .homebrewFormula, execution: .brewUpgrade(token: "ripgrep", isCask: false)),
            "Google Chrome": .upToDate(latestVersion: "134.0.6998.89", channel: .caskCatalog),
            "Notion": .upToDate(latestVersion: "4.1.0", channel: .sparkle),
            "Safari": .systemManaged,
            "ffmpeg": .upToDate(latestVersion: "7.1.1", channel: .homebrewFormula),
        ]

        // 11 & 12: Overview Light & Dark
        let overviewStore = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: records,
            initialSelection: "Xcode",
            initialSort: .sizeDescending,
            initialMode: .allApps,
            initialUpdateStatuses: statuses,
            initialSpaceReport: spaceReport,
            initialBreakdowns: ["Xcode": xcodeBreakdown, "Docker": dockerBreakdown]
        )
        try capture(RootSplitView(engine: engine, softwareStore: overviewStore),
                    filename: "31_appmgr_overview_light.png", size: window, dark: false, in: out)
        try capture(RootSplitView(engine: engine, softwareStore: overviewStore),
                    filename: "32_appmgr_overview_dark.png", size: window, dark: true, in: out)

        // 13: Associated Files & Cache Cleaner
        let cleanerStore = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: records,
            initialSelection: "Docker",
            initialSort: .sizeDescending,
            initialMode: .allApps,
            initialUpdateStatuses: statuses,
            initialSpaceReport: spaceReport,
            initialBreakdowns: ["Docker": dockerBreakdown],
            initialInspectingFilesForAppID: "Docker"
        )
        try capture(RootSplitView(engine: engine, softwareStore: cleanerStore),
                    filename: "33_appmgr_files_cleaner_light.png", size: window, dark: false, in: out)

        // 14: Updater & Live Homebrew Stream (Light + Dark with Per-Token Queue & Live Download Telemetry)
        let logs = [
            OperationLogEvent(operationID: "op1", stream: "status", line: "── [1/2] 开始升级 Docker (docker) ──"),
            OperationLogEvent(operationID: "op1", stream: "status", line: "$ brew upgrade --cask docker", progress: 0.05),
            OperationLogEvent(operationID: "op1", stream: "stderr", line: "==> Fetching downloads for: docker", progress: 0.18),
            OperationLogEvent(operationID: "op1", stream: "stderr", line: "✔︎ Bottle Manifest docker (4.41.2)", progress: 0.26),
        ]
        let updaterStore = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: records,
            initialSort: .sizeDescending,
            initialMode: .updates,
            initialUpdateStatuses: statuses,
            initialSpaceReport: spaceReport,
            initialOperationLogs: logs,
            initialIsUpgrading: true,
            initialOperationProgress: 0.24,
            initialUpgradeItemStates: [
                "Docker": .running(stage: "下载中", progress: 0.48),
                "ripgrep": .queued(position: 2, total: 2),
            ],
            initialActiveUpgradeItemID: "Docker",
            initialActiveUpgradeStatusText: "正在下载 docker（已下载 142.8 MB · 4.6 MB/s）",
            initialUpgradeTotalCount: 2,
            initialUpgradeCompletedCount: 0
        )
        updaterStore.focusedUpdateAppID = "Docker"
        updaterStore.selectedUpdateAppIDs = ["Docker", "ripgrep"]
        try capture(RootSplitView(engine: engine, softwareStore: updaterStore),
                    filename: "34_appmgr_updater_stream_light.png", size: window, dark: false, in: out)
        try capture(RootSplitView(engine: engine, softwareStore: updaterStore),
                    filename: "36_appmgr_updater_queue_dark.png", size: window, dark: true, in: out)

        // 15: Global Space & Leftovers Cleanup
        let spaceStore = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: records,
            initialSort: .sizeDescending,
            initialMode: .spaceCleanup,
            initialUpdateStatuses: statuses,
            initialSpaceReport: spaceReport
        )
        try capture(RootSplitView(engine: engine, softwareStore: spaceStore),
                    filename: "35_appmgr_space_leftovers_light.png", size: window, dark: false, in: out)

        // 16: Sudo Administrator Authorization Sheet (Light & Dark)
        let prosysItem = SoftwareItem(
            id: "brew:cask:prosys-opc-ua-browser",
            name: "prosys-opc-ua-browser",
            version: "2026.2.2,46",
            source: .homebrewCask,
            installPath: "/opt/homebrew/Caskroom/prosys-opc-ua-browser",
            brewToken: "prosys-opc-ua-browser",
            installedOnRequest: true,
            requiresAdminUpgrade: true
        )
        let sudoPrompt = PendingSudoPrompt(
            operationID: "brew-cask-demo",
            item: prosysItem,
            prompt: "Password:",
            attempt: 1,
            isRetry: false
        )
        let sudoSheet = SudoPasswordSheet(
            prompt: sudoPrompt,
            onSubmit: { _, _ in .valid },
            onCancel: {},
            onOpenInTerminal: {}
        )
        try capture(sudoSheet, filename: "37_sudo_password_sheet_light.png", size: CGSize(width: 510, height: 420), dark: false, in: out)
        try capture(sudoSheet, filename: "38_sudo_password_sheet_dark.png", size: CGSize(width: 510, height: 420), dark: true, in: out)

        // 17: High-Risk Secondary Confirmation Sheet (Light & Dark)
        let highRiskAction = PendingHighRiskAction(
            title: "确认批量更新 2 项软件",
            subtitle: "请核对更新渠道、目标版本与影响范围后再继续",
            riskLevel: .destructive,
            confirmButtonTitle: "确认批量更新 (2)",
            warnings: [
                "包含「路线 A 覆写纳管（--force）」项：将使用 Homebrew Cask 覆盖替换本地 .app 本体并纳入统一管理（用户数据保留）。",
                "包含「路线 B Sparkle 直装」项：下载验签后将直接替换 .app，旧版移入废纸篓。",
            ],
            targets: [
                .init(id: "vscode", name: "Visual Studio Code", badge: "路线 A · 覆写纳管", detail: "1.98.2 → 1.99.0（匹配 Cask visual-studio-code）", commandPreview: "/opt/homebrew/bin/brew install --cask --force visual-studio-code", requiresAdmin: false, isRunning: true),
                .init(id: "blender", name: "Blender", badge: "路线 B · Sparkle 直装", detail: "4.4.1 → 5.3.1（Ed25519 + 开发者签名校验）", commandPreview: "https://example.com/Blender-5.3.1.dmg", requiresAdmin: false, isRunning: false),
            ],
            copyableCommand: "/opt/homebrew/bin/brew install --cask --force visual-studio-code",
            kind: .upgradeItems([])
        )
        let highRiskSheet = HighRiskConfirmationSheet(action: highRiskAction, onConfirm: {}, onCancel: {})
        try capture(highRiskSheet, filename: "39_high_risk_confirm_sheet_light.png", size: CGSize(width: 580, height: 500), dark: false, in: out)
        try capture(highRiskSheet, filename: "40_high_risk_confirm_sheet_dark.png", size: CGSize(width: 580, height: 500), dark: true, in: out)

        // 18: OhMyMac Manifest Export & Restore Sheet (Light)
        let manifestStore = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: records,
            initialUpdateStatuses: statuses
        )
        let manifestSheet = ManifestSheet(store: manifestStore, initialTab: .export, onClose: {})
        try capture(manifestSheet, filename: "41_manifest_sheet_light.png", size: CGSize(width: 650, height: 560), dark: false, in: out)
    }

    @Test("Formula transitive dependency toggle and safe space defaults behave accurately")
    func formulaDepsAndSafeSpaceDefaults() async throws {
        let explicitFormula = SoftwareItem(
            id: "f1", name: "ripgrep", source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep", installedOnRequest: true
        )
        let depFormula = SoftwareItem(
            id: "f2", name: "libomp", source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/libomp", brewToken: "libomp", installedOnRequest: false
        )
        let engine = MockOhMyMacEngine(items: [explicitFormula, depFormula], simulatedDelayMs: 0)
        let store = SoftwareStore(engine: engine, autoRefreshOnAppear: false)

        // Transitive dependencies are hidden by default
        #expect(store.visibleUniverse.count == 1)
        #expect(store.transitiveDependencyCount == 1)
        store.showFormulaDependencies = true
        #expect(store.visibleUniverse.count == 2)

        // Space defaults NEVER auto-select Heuristic OR non-safeToClean UserData orphan leftovers
        let heuristicOrphan = OrphanLeftoverGroup(
            id: "o-h", inferredName: "MaybeApp", bundleID: nil, confidence: .heuristic, totalBytes: 10_000_000,
            artifacts: [AssociatedArtifact(id: "art-h", path: "/tmp/maybe", displayName: "maybe", sizeBytes: 10_000_000, confidence: .heuristic, category: .userData, reason: "heuristic", safeToClean: false)]
        )
        let exactUserDataOrphan = OrphanLeftoverGroup(
            id: "o-e", inferredName: "Slack", bundleID: "com.tinyspeck.slackmacgap", confidence: .exact, totalBytes: 50_000_000,
            artifacts: [
                AssociatedArtifact(id: "art-e-data", path: "/tmp/slack-data", displayName: "slack data", sizeBytes: 40_000_000, confidence: .exact, category: .userData, reason: "exact user data", safeToClean: false),
                AssociatedArtifact(id: "art-e-cache", path: "/tmp/slack-cache", displayName: "slack cache", sizeBytes: 10_000_000, confidence: .exact, category: .cache, reason: "exact cache", safeToClean: true),
            ]
        )
        let report = GlobalSpaceReport(
            totalCacheBytes: 0, totalOrphanBytes: 60_000_000, totalQuickCleanBytes: 0,
            appCacheSummaries: [], orphanGroups: [heuristicOrphan, exactUserDataOrphan], quickCleanItems: []
        )
        let defaults = SoftwareStore.defaultSafeSpaceSelection(from: report, includeSystem: true)
        #expect(defaults.contains("art-e-cache"))
        #expect(!defaults.contains("art-e-data"))
        #expect(!defaults.contains("art-h"))
    }

    @Test("Batch brew upgrade executes per-token with distinct states, in-place progress heartbeat, failure isolation, and Homebrew cache guard")
    func batchBrewUpgradeQueueAndCacheGuard() async throws {
        let act = SoftwareItem(
            id: "brew:formula:act", name: "act", version: "0.2.97", source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/act", brewToken: "act", installedOnRequest: true
        )
        let cloc = SoftwareItem(
            id: "brew:formula:cloc", name: "cloc", version: "2.10", source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/cloc", brewToken: "cloc", installedOnRequest: true
        )
        let jdk = SoftwareItem(
            id: "brew:formula:openjdk@21", name: "openjdk@21", version: "21.0.13.0.3", source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/openjdk@21", brewToken: "openjdk@21", installedOnRequest: true
        )

        final class RecordingUpgradeEngine: OhMyMacEngineProtocol, @unchecked Sendable {
            private let items: [SoftwareItem]
            private let lock = NSLock()
            private(set) var invokedTokenBatches: [[String]] = []
            var onTokenStarted: (@Sendable (String) -> Void)?

            init(items: [SoftwareItem]) {
                self.items = items
            }

            func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }
            func cachedSoftware() -> [SoftwareItem] { items }
            func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws -> [SoftwareItem] { items }
            func validateRemovablePath(_ path: String) throws -> Bool { true }
            func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
                AppStorageBreakdown(appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
            }
            func scanGlobalSpace() async throws -> GlobalSpaceReport {
                GlobalSpaceReport(
                    totalCacheBytes: 0,
                    totalOrphanBytes: 0,
                    totalQuickCleanBytes: 200_000_000,
                    appCacheSummaries: [],
                    orphanGroups: [],
                    quickCleanItems: [
                        AssociatedArtifact(
                            id: "q-brew",
                            path: "/tmp/ohmymac-test-homebrew-cache",
                            displayName: "Homebrew",
                            sizeBytes: 200_000_000,
                            confidence: .exact,
                            category: .homebrewCache,
                            reason: "Homebrew 下载缓存",
                            safeToClean: true
                        ),
                    ]
                )
            }
            func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
                [BrewOutdatedEntry(token: "cloc", isCask: false, installedVersions: ["2.10"], currentVersion: "2.12")]
            }
            func runBrewUpgrade(
                operationID: String,
                tokens: [String],
                isCask: Bool,
                onLog: (@Sendable (OperationLogEvent) -> Void)?,
                onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
            ) async throws -> Bool {
                lock.withLock { invokedTokenBatches.append(tokens) }
                let token = tokens.first ?? ""
                onTokenStarted?(token)
                onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ brew upgrade \(token)", progress: 0.05))
                onLog?(OperationLogEvent(operationID: operationID, stream: "stderr", line: "==> Fetching downloads for: \(token)", progress: 0.18))
                onLog?(OperationLogEvent(operationID: operationID, stream: "progress", line: "正在下载 \(token)（已下载 12.0 MB · 4.0 MB/s）", progress: 0.32))
                onLog?(OperationLogEvent(operationID: operationID, stream: "progress", line: "正在下载 \(token)（已下载 28.0 MB · 5.2 MB/s）", progress: 0.48))
                try? await Task.sleep(for: .milliseconds(35))
                if token == "cloc" {
                    onLog?(OperationLogEvent(operationID: operationID, stream: "stderr", line: "Error: checksum mismatch for cloc"))
                    onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew 升级失败", progress: 0.0, isFinished: true, succeeded: false))
                    return false
                }
                onLog?(OperationLogEvent(operationID: operationID, stream: "stdout", line: "==> Pouring \(token)--latest.bottle.tar.gz", progress: 0.82))
                onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew 升级完成", progress: 1.0, isFinished: true, succeeded: true))
                return true
            }
            func cancelOperation(operationID: String) -> Bool { true }
        }

        let engine = RecordingUpgradeEngine(items: [act, cloc, jdk])
        let spaceReport = try await engine.scanGlobalSpace()
        let store = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: [act, cloc, jdk],
            initialSpaceReport: spaceReport
        )

        var observedActRunningAndJdkQueued = false
        var observedBrewCacheExcludedWhileUpgrading = false

        let upgradeTask = Task { @MainActor in
            await store.upgradeBrewItems([act, cloc, jdk])
        }

        // Poll briefly during execution to verify live mid-flight queue state & cache protection
        for _ in 0..<25 {
            if case .running(_, let p) = store.upgradeItemStates[act.id],
               case .queued(let pos, let total) = store.upgradeItemStates[jdk.id]
            {
                if p >= 0.05 && pos == 3 && total == 3 {
                    observedActRunningAndJdkQueued = true
                }
            }
            if store.isUpgrading && store.selectedSpaceArtifacts().allSatisfy({ $0.category != .homebrewCache }) {
                observedBrewCacheExcludedWhileUpgrading = true
            }
            try await Task.sleep(for: .milliseconds(10))
        }

        await upgradeTask.value

        // 1. Each token was upgraded sequentially (1 token per brew call, never monolithic batch)
        #expect(engine.invokedTokenBatches == [["act"], ["cloc"], ["openjdk@21"]])
        #expect(observedActRunningAndJdkQueued)
        #expect(observedBrewCacheExcludedWhileUpgrading)

        // 2. Failure on `cloc` did not block `openjdk@21`, and failed badge is retained for retry
        if case .failed(let msg) = store.upgradeItemStates[cloc.id] {
            #expect(msg.contains("checksum mismatch"))
        } else {
            Issue.record("Expected cloc to retain .failed state, got \(String(describing: store.upgradeItemStates[cloc.id]))")
        }
        #expect(store.upgradeCompletedCount == 2)

        // 3. Transient "progress" heartbeat lines were kept out of terminal scrollback (rendered in dedicated strip)
        let progressLines = store.operationLogs.filter { $0.stream == "progress" }
        #expect(progressLines.isEmpty)
    }

    @Test("Sudo askpass sheet validates before closing, reuses in-memory session across multi-step cask, and clears on finish")
    func sudoAskpassSessionCachingAndZeroize() async throws {
        let prosys = SoftwareItem(
            id: "brew:cask:prosys-opc-ua-browser",
            name: "prosys-opc-ua-browser",
            version: "2026.2.2,46",
            source: .homebrewCask,
            installPath: "/opt/homebrew/Caskroom/prosys-opc-ua-browser",
            brewToken: "prosys-opc-ua-browser",
            installedOnRequest: true,
            requiresAdminUpgrade: true
        )

        final class TwoStepSudoEngine: OhMyMacEngineProtocol, @unchecked Sendable {
            let item: SoftwareItem
            let lock = NSLock()
            private(set) var receivedPasswords: [String?] = []

            init(item: SoftwareItem) { self.item = item }
            func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }
            func cachedSoftware() -> [SoftwareItem] { [item] }
            func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws -> [SoftwareItem] { [item] }
            func validateRemovablePath(_ path: String) throws -> Bool { true }
            func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
                AppStorageBreakdown(appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
            }
            func scanGlobalSpace() async throws -> GlobalSpaceReport {
                GlobalSpaceReport(totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [], orphanGroups: [], quickCleanItems: [])
            }
            func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
            func runBrewUpgrade(
                operationID: String,
                tokens: [String],
                isCask: Bool,
                onLog: (@Sendable (OperationLogEvent) -> Void)?,
                onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
            ) async throws -> Bool {
                await withCheckedContinuation { cont in
                    DispatchQueue.global(qos: .userInitiated).async {
                        // Simulate Homebrew invoking sudo twice in one cask (uninstall + installer) on a non-MainActor OS thread.
                        let p1 = onSudoPrompt?(SudoPromptRequest(operationID: operationID, prompt: "Password:", attempt: 1))
                        guard let p1 else {
                            self.lock.withLock { self.receivedPasswords.append(nil) }
                            cont.resume(returning: false)
                            return
                        }
                        let p2 = onSudoPrompt?(SudoPromptRequest(operationID: operationID, prompt: "Password:", attempt: 2))
                        self.lock.withLock {
                            self.receivedPasswords.append(p1)
                            self.receivedPasswords.append(p2)
                        }
                        cont.resume(returning: p1 == "valid-admin-pw" && p2 == "valid-admin-pw")
                    }
                }
            }
            func cancelOperation(operationID: String) -> Bool { true }
        }

        let engine = TwoStepSudoEngine(item: prosys)
        let store = SoftwareStore(engine: engine, autoRefreshOnAppear: false, initialItems: [prosys])
        store.sudoPasswordValidator = { candidate in
            candidate == "valid-admin-pw" ? .valid : .incorrectPassword
        }
        defer { store.cancelActiveUpgrade() }

        // First upgrade run: prompt appears once, rejects wrong pw inline, accepts valid pw, reuses for step 2.
        let run1 = Task { @MainActor in
            await store.upgradeBrewItems([prosys])
        }

        for _ in 0..<300 where store.pendingSudoPrompt == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(store.pendingSudoPrompt?.item.id == prosys.id)

        let badRes = await store.submitSudoPassword("wrong-pw", rememberForQueue: true)
        #expect(badRes == .incorrectPassword)
        #expect(store.pendingSudoPrompt != nil)

        let goodRes = await store.submitSudoPassword("valid-admin-pw", rememberForQueue: true)
        #expect(goodRes == .valid)
        #expect(store.pendingSudoPrompt == nil)

        await run1.value
        #expect(engine.receivedPasswords == ["valid-admin-pw", "valid-admin-pw"])
        #expect(store.upgradeCompletedCount == 1)

        // Second independent upgrade run: memory cache MUST have been cleared after run 1, so it prompts again.
        let run2 = Task { @MainActor in
            await store.upgradeBrewItems([prosys])
        }
        for _ in 0..<300 where store.pendingSudoPrompt == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(store.pendingSudoPrompt != nil)
        store.cancelSudoPrompt(openInTerminal: false)
        await run2.value
        #expect(engine.receivedPasswords.last == Optional<String>.none)
    }

    @Test("Unified upgrade queue dispatches existing Brew, Route A Cask adoption, and respects selection counts")
    func unifiedUpgradeQueueDispatchesRouteA() async throws {
        let blender = SoftwareItem(
            id: "app:/Applications/Blender.app",
            name: "Blender",
            bundleID: "org.blenderfoundation.blender",
            version: "5.2.0",
            source: .appBundle,
            installPath: "/Applications/Blender.app"
        )
        let tmux = SoftwareItem(
            id: "brew:formula:tmux",
            name: "tmux",
            version: "3.8",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/tmux",
            brewToken: "tmux",
            installedOnRequest: true
        )

        final class RouteRecordingEngine: OhMyMacEngineProtocol, @unchecked Sendable {
            let items: [SoftwareItem]
            let lock = NSLock()
            private(set) var upgradedTokens: [String] = []
            private(set) var adoptedCasks: [(token: String, appdir: String?)] = []

            init(items: [SoftwareItem]) { self.items = items }
            func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }
            func isHomebrewInstalled() -> Bool { true }
            func cachedSoftware() -> [SoftwareItem] { items }
            func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws -> [SoftwareItem] { items }
            func validateRemovablePath(_ path: String) throws -> Bool { true }
            func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
                AppStorageBreakdown(appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
            }
            func scanGlobalSpace() async throws -> GlobalSpaceReport {
                GlobalSpaceReport(totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [], orphanGroups: [], quickCleanItems: [])
            }
            func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
            func runBrewUpgrade(
                operationID: String,
                tokens: [String],
                isCask: Bool,
                onLog: (@Sendable (OperationLogEvent) -> Void)?,
                onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
            ) async throws -> Bool {
                lock.withLock { upgradedTokens.append(contentsOf: tokens) }
                onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew 升级完成", progress: 1.0, isFinished: true, succeeded: true))
                return true
            }
            func runBrewAdoptCask(
                operationID: String,
                token: String,
                appdir: String?,
                forceOverwrite: Bool,
                onLog: (@Sendable (OperationLogEvent) -> Void)?,
                onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
            ) async throws -> Bool {
                lock.withLock { adoptedCasks.append((token, appdir)) }
                onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew Cask 纳管并更新完成", progress: 1.0, isFinished: true, succeeded: true))
                return true
            }
            func cancelOperation(operationID: String) -> Bool { true }
        }

        let engine = RouteRecordingEngine(items: [blender, tmux])
        let initialStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
            blender.id: .updateAvailable(
                latestVersion: "5.3.1",
                channel: .caskCatalog,
                execution: .brewCaskAdopt(token: "blender", requiresAdmin: false)
            ),
            tmux.id: .updateAvailable(
                latestVersion: "3.8a",
                channel: .homebrewFormula,
                execution: .brewUpgrade(token: "tmux", isCask: false)
            ),
        ]

        let store = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialItems: [blender, tmux],
            initialUpdateStatuses: initialStatuses
        )
        await store.upgradeItems([blender, tmux])

        #expect(engine.adoptedCasks.count == 1)
        #expect(engine.adoptedCasks.first?.token == "blender")
        #expect(engine.adoptedCasks.first?.appdir == nil)
        #expect(engine.upgradedTokens == ["tmux"])
        #expect(store.upgradeCompletedCount == 2)
    }

    @Test("All high-risk actions require secondary confirmation and Top 1/2/3 governance + auto-clean + batch prune behave safely")
    func highRiskConfirmationGatesAndTopFeatures() async throws {
        let app = SoftwareItem(
            id: "app:/Applications/Docker.app",
            name: "Docker",
            bundleID: "com.docker.docker",
            version: "4.39.0",
            source: .appBundle,
            installPath: "/Applications/Docker.app"
        )
        let formula = SoftwareItem(
            id: "brew:formula:ripgrep",
            name: "ripgrep",
            version: "14.1.0",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/ripgrep",
            brewToken: "ripgrep",
            installedOnRequest: true
        )

        final class GovernanceRecordingEngine: OhMyMacEngineProtocol, @unchecked Sendable {
            let items: [SoftwareItem]
            let lock = NSLock()
            private(set) var pinnedCalls: [(String, Bool, Bool)] = []
            private(set) var cleanedTokens: [String] = []
            private(set) var launchToggleCalls: [(String, Bool)] = []
            private(set) var tccResetCalls: [(String, String)] = []
            private(set) var defaultsClearedBundles: [String] = []

            init(items: [SoftwareItem]) { self.items = items }
            func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }
            func isHomebrewInstalled() -> Bool { true }
            func isMasInstalled() -> Bool { true }
            func cachedSoftware() -> [SoftwareItem] { items }
            func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws -> [SoftwareItem] { items }
            func validateRemovablePath(_ path: String) throws -> Bool { true }
            func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
                AppStorageBreakdown(appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
            }
            func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
                [LaunchItemRecord(id: "la1", label: "com.docker.helper", plistPath: "/Users/test/Library/LaunchAgents/com.docker.helper.plist", scope: .userAgent, isDisabled: false, isLoaded: true)]
            }
            func setLaunchItemEnabled(operationID: String, label: String, plistPath: String, scope: LaunchItemScope, enabled: Bool, onLog: (@Sendable (OperationLogEvent) -> Void)?, onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?) async throws -> Bool {
                lock.withLock { launchToggleCalls.append((label, enabled)) }
                return true
            }
            func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
                lock.withLock { tccResetCalls.append((service, bundleID)) }
                return true
            }
            func clearAppDefaultsCache(bundleID: String) async throws -> Bool {
                lock.withLock { defaultsClearedBundles.append(bundleID) }
                return true
            }
            func scanGlobalSpace() async throws -> GlobalSpaceReport {
                GlobalSpaceReport(totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [], orphanGroups: [], quickCleanItems: [])
            }
            func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }
            func runBrewUpgrade(operationID: String, tokens: [String], isCask: Bool, onLog: (@Sendable (OperationLogEvent) -> Void)?, onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?) async throws -> Bool { true }
            func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
                lock.withLock { pinnedCalls.append((token, isCask, pin)) }
                return true
            }
            func runBrewCleanupTokens(operationID: String, tokens: [String], onLog: (@Sendable (OperationLogEvent) -> Void)?) async throws -> Bool {
                lock.withLock { cleanedTokens.append(contentsOf: tokens) }
                return true
            }
            func cancelOperation(operationID: String) -> Bool { true }
        }

        let tmpRules = FileManager.default.temporaryDirectory.appendingPathComponent("omm-store-rules-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tmpRules) }

        let engine = GovernanceRecordingEngine(items: [app, formula])
        let store = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            updateRulesStore: UpdateRulesStore(fileURL: tmpRules),
            initialItems: [app, formula],
            initialUpdateStatuses: [
                app.id: .updateAvailable(latestVersion: "4.41.0", channel: .caskCatalog, execution: .brewCaskAdopt(token: "docker", requiresAdmin: false, forceOverwrite: true)),
                formula.id: .updateAvailable(latestVersion: "14.2.0", channel: .homebrewFormula, execution: .brewUpgrade(token: "ripgrep", isCask: false)),
            ]
        )

        // 1. Secondary confirmation gates NEVER execute immediately
        store.requestUpgradeConfirmation(for: [app])
        #expect(store.pendingHighRiskAction != nil)
        #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
        #expect(!store.isUpgrading)
        store.cancelPendingHighRiskAction()
        #expect(store.pendingHighRiskAction == nil)

        // 2. Terminal launch requires secondary confirmation with command preview
        store.requestOpenUpgradeInTerminal(for: formula)
        #expect(store.pendingHighRiskAction?.copyableCommand?.contains("ripgrep") == true)
        store.cancelPendingHighRiskAction()

        // 3. Top 2: LaunchItem toggle & TCC reset gate behind confirmation, then execute cleanly
        await store.loadGovernance(for: app)
        let launchRec = try #require(store.launchItemsByAppID[app.id]?.first)
        store.requestToggleLaunchItem(app: app, record: launchRec, enabled: false)
        #expect(store.pendingHighRiskAction != nil)
        store.confirmPendingHighRiskAction()
        try await Task.sleep(for: .milliseconds(50))
        #expect(engine.launchToggleCalls.count == 1)
        #expect(engine.launchToggleCalls.first?.0 == "com.docker.helper")
        #expect(engine.launchToggleCalls.first?.1 == false)

        let tccRec = TccPermissionRecord(service: "kTCCServiceScreenCapture", tccutilServiceName: "ScreenCapture", displayName: "屏幕录制", symbolName: "rectangle", allowed: true, scope: .system, settingsURL: nil)
        store.requestResetTccPermission(app: app, permission: tccRec)
        #expect(store.pendingHighRiskAction?.copyableCommand == "/usr/bin/tccutil reset ScreenCapture com.docker.docker")
        store.confirmPendingHighRiskAction()
        try await Task.sleep(for: .milliseconds(50))
        #expect(engine.tccResetCalls.count == 1)
        #expect(engine.tccResetCalls.first?.0 == "ScreenCapture")

        // 4. Top 1: Pin + Auto-clean Brew cache after upgrade
        await store.toggleBrewPin(for: formula)
        #expect(engine.pinnedCalls.count == 1)
        #expect(engine.pinnedCalls.first?.0 == "ripgrep")

        store.autoCleanBrewCacheAfterUpgrade = true
        await store.upgradeItems([formula])
        #expect(engine.cleanedTokens == ["ripgrep"])

        // 5. Audit fix: batchSelectedAppIDs prunes hidden items when filter changes
        store.batchSelectedAppIDs = [app.id, formula.id]
        store.selectedFilter = .brewFormula
        store.reconcileSelection()
        #expect(store.batchSelectedAppIDs == [formula.id])
    }

    private var referenceApps: [SoftwareItem] {
        let examples: [(String, String, InstallSource, Int)] = [
            ("Xcode", "16.2", .appStore, 12800), ("Docker", "4.39.0", .homebrewCask, 2820),
            ("Google Chrome", "134.0.6998.89", .appBundle, 1150),
            ("Visual Studio Code", "1.98.2", .appBundle, 784),
            ("Blender", "4.4.1", .appBundle, 636), ("Postman", "11.36.1", .appBundle, 490),
            ("Notion", "4.1.0", .homebrewCask, 341), ("Safari", "18.3", .system, 180),
            ("iTerm", "3.5.5", .homebrewCask, 118), ("Music", "1.5.3", .system, 64),
            ("Notes", "4.11", .system, 34), ("Shortcuts", "7.0", .system, 28),
            ("Terminal", "2.14", .system, 11), ("Maps", "3.0", .system, 32),
            ("Freeform", "3.3", .system, 58), ("Preview", "11.0", .system, 46),
            ("git", "2.48.1", .homebrewFormula, 57), ("fd", "10.2.0", .homebrewFormula, 3),
            ("ripgrep", "14.1.1", .homebrewFormula, 6), ("zstd", "1.5.7", .homebrewFormula, 2),
            ("just", "1.39.0", .homebrewFormula, 5), ("ffmpeg", "7.1.1", .homebrewFormula, 81),
        ]
        return examples.map { name, version, source, mb in
            let path = source == .homebrewFormula ? "/opt/homebrew/Cellar/\(name)" : "/Applications/\(name).app"
            return SoftwareItem(
                id: name, name: name, bundleID: name == "Xcode" ? "com.apple.dt.Xcode" : nil,
                version: version, source: source, installPath: path,
                architecture: .universal, diskBytes: UInt64(mb) * 1_000_000, isProtected: source == .system,
                brewToken: (source == .homebrewCask || source == .homebrewFormula) ? name.lowercased() : nil,
                requiresAdminUpgrade: name == "Docker"
            )
        }
    }
}
