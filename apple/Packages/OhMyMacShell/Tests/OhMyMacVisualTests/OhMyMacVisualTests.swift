import AppKit
import FeatureCleanup
import FeatureSoftware
import FeatureUninstaller
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// Deterministic controllable mock engine for verifying zero window/layout jitter during refresh.
private final class GatedRefreshEngine: OhMyMacEngineProtocol, @unchecked Sendable {
    private let baseItems: [SoftwareItem]
    private let nextItems: [SoftwareItem]

    init(baseItems: [SoftwareItem], nextItems: [SoftwareItem]) {
        self.baseItems = baseItems
        self.nextItems = nextItems
    }

    func health() -> CoreHealthInfo {
        MockOhMyMacEngine.defaultHealth
    }

    func cachedSoftware() -> [SoftwareItem] {
        baseItems
    }

    func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem] {
        onProgress?(
            ScanProgressEvent(
                stage: "app_bundle",
                message: "正在并行扫描 /Applications 与 ~/Applications...",
                completedSteps: 1,
                totalSteps: 2,
                discoveredCount: UInt32(baseItems.count)
            )
        )
        try await Task.sleep(for: .milliseconds(90))
        onProgress?(
            ScanProgressEvent(
                stage: "completed",
                message: "扫描完成，共 \(nextItems.count) 项",
                completedSteps: 2,
                totalSteps: 2,
                discoveredCount: UInt32(nextItems.count)
            )
        )
        return nextItems
    }

    func validateRemovablePath(_ path: String) throws -> Bool {
        true
    }

    func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
        AppStorageBreakdown(appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
    }

    func scanGlobalSpace() async throws -> GlobalSpaceReport {
        GlobalSpaceReport(totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [], orphanGroups: [], quickCleanItems: [])
    }

    func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
        []
    }

    func runBrewUpgrade(
        operationID: String,
        tokens: [String],
        isCask: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        true
    }

    func cancelOperation(operationID: String) -> Bool {
        true
    }

    func cleanupConfig() -> CleanupConfig {
        CleanupConfig()
    }

    func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
        config
    }

    func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
        var cfg = CleanupConfig()
        cfg.ignoredPaths.append(pathOrID)
        return cfg
    }

    func cachedCleanupReport() -> CleanupScanReport? {
        nil
    }

    func scanDeepCleanup(
        config: CleanupConfig?,
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> CleanupScanReport {
        MockOhMyMacEngine.sampleCleanupReport
    }

    func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
        CleanupActionOutcome(itemID: request.itemID, succeeded: true, reclaimedBytes: 0, message: "ok")
    }
}

@MainActor
@Suite("OhMyMac Visual & Stability Verification", .serialized)
struct OhMyMacVisualTests {
    static var outputDirectory: URL {
        if let env = ProcessInfo.processInfo.environment["OHMYMAC_VISUAL_OUT"], !env.isEmpty {
            return URL(fileURLWithPath: env, isDirectory: true)
        }
        // Derive repo root from this test source file path:
        // <repo>/apple/Packages/OhMyMacShell/Tests/OhMyMacVisualTests/OhMyMacVisualTests.swift
        let thisFile = URL(fileURLWithPath: #filePath)
        let repoRoot = thisFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        return repoRoot.appendingPathComponent("build/visual-tests", isDirectory: true)
    }

    @Test("Refresh click causes zero NSWindow frame jitter across idle -> scanning -> completed")
    func refreshCausesZeroWindowJitter() async throws {
        _ = NSApplication.shared

        let engine = GatedRefreshEngine(
            baseItems: MockOhMyMacEngine.sampleItems,
            nextItems: MockOhMyMacEngine.sampleItems + MockOhMyMacEngine.longNameItems
        )
        let store = SoftwareStore(
            engine: engine,
            autoRefreshOnAppear: false,
            initialSelection: MockOhMyMacEngine.sampleItems.first?.id
        )
        let rootView = RootSplitView(engine: engine, initialSection: .software, softwareStore: store)
        let size = CGSize(width: 1140, height: 720)
        let (window, hostingView) = makeWindow(rootView: rootView, size: size, dark: true)
        defer { window.close() }

        // Allow initial layout to settle before measuring baseline geometry.
        try await Task.sleep(for: .milliseconds(50))
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()

        let initialWindowFrame = window.frame
        let initialContentSize = hostingView.frame.size
        #expect(initialContentSize == size)

        // Trigger two consecutive refreshes and verify 0.0pt frame delta throughout.
        for _ in 0..<2 {
            let refreshTask = Task { @MainActor in
                await store.refresh()
            }

            try await Task.sleep(for: .milliseconds(35))
            window.layoutIfNeeded()
            hostingView.layoutSubtreeIfNeeded()
            let midScanWindowFrame = window.frame
            let midScanContentSize = hostingView.frame.size

            // Existing items & inspector selection stay intact while scanning (stale-while-revalidate).
            #expect(store.isScanning == true)
            #expect(!store.items.isEmpty)
            #expect(store.selectedItemID == MockOhMyMacEngine.sampleItems.first?.id)

            await refreshTask.value
            window.layoutIfNeeded()
            hostingView.layoutSubtreeIfNeeded()
            let postScanWindowFrame = window.frame
            let postScanContentSize = hostingView.frame.size

            #expect(midScanWindowFrame == initialWindowFrame)
            #expect(postScanWindowFrame == initialWindowFrame)
            #expect(midScanContentSize == initialContentSize)
            #expect(postScanContentSize == initialContentSize)
        }
        #expect(store.items.count == MockOhMyMacEngine.sampleItems.count + MockOhMyMacEngine.longNameItems.count)
    }

    @Test("Render full visual scenario matrix across all pages, cards, themes, and edge cases")
    func renderVisualScenarioMatrix() throws {
        _ = NSApplication.shared
        let outDir = Self.outputDirectory
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        // 1. Software Dashboard — Populated (Dark, Inspector Open)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .populated),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false,
                    initialSelection: MockOhMyMacEngine.sampleItems.first?.id
                )
            ),
            filename: "01_software_populated_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 2. Software Dashboard — Populated (Light, Inspector Open)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .populated),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false,
                    initialSelection: MockOhMyMacEngine.sampleItems[1].id
                )
            ),
            filename: "02_software_populated_light.png",
            size: CGSize(width: 1140, height: 720),
            dark: false,
            in: outDir
        )

        // 3. Software Dashboard — Empty Data (0 items)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .empty),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .empty),
                    autoRefreshOnAppear: false
                )
            ),
            filename: "03_software_empty_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 4. Software Dashboard — No Search Match (Populated Data + Non-Matching Filter)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .populated),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false,
                    initialSearch: "不存在的软件XYZ-2026"
                )
            ),
            filename: "04_software_no_filter_match_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 5. Software Dashboard — Refreshing / Scanning Mid-Flight
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .populated),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false,
                    initialIsScanning: true,
                    initialProgress: ScanProgressEvent(
                        stage: "homebrew",
                        message: "正在读取 Homebrew 元数据 (1/2)...",
                        completedSteps: 1,
                        totalSteps: 2,
                        discoveredCount: 55
                    ),
                    initialSelection: MockOhMyMacEngine.sampleItems.first?.id
                )
            ),
            filename: "05_software_refreshing_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 6. Software Dashboard — Extreme Long Names / Paths / Bundle IDs (Standard Window)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .longNames),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .longNames),
                    autoRefreshOnAppear: false,
                    initialSelection: MockOhMyMacEngine.longNameItems.first?.id
                )
            ),
            filename: "06_software_long_names_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 7. Software Dashboard — Extreme Long Names at Minimum Window Size (920×600)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .longNames),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .longNames),
                    autoRefreshOnAppear: false,
                    initialSelection: MockOhMyMacEngine.longNameItems.first?.id
                )
            ),
            filename: "07_software_long_names_compact_920x600.png",
            size: CGSize(width: 920, height: 600),
            dark: true,
            in: outDir
        )

        // 8. Software Dashboard — Recoverable error with cached results
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .error("扫描 /opt/homebrew 失败：权限不足")),
                initialSection: .software,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false,
                    initialError: "扫描 /opt/homebrew 失败：目录读取权限不足"
                )
            ),
            filename: "08_software_error_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 9. Uninstaller — FDA Not Granted + Protected System Path Blocked (Dark)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .populated),
                initialSection: .uninstaller,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false
                ),
                uninstallerProbePath: "/System/Applications/Safari.app",
                uninstallerProbeResult: .init(
                    allowed: false,
                    message: "已拦截：受保护的系统路径不可修改：/System/Applications/Safari.app"
                ),
                uninstallerHasFDA: false
            ),
            filename: "09_uninstaller_fda_denied_blocked_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 10. Uninstaller — FDA Granted + Extra-Long Allowed Path (Light)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .populated),
                initialSection: .uninstaller,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .populated),
                    autoRefreshOnAppear: false
                ),
                uninstallerProbePath: "/Users/heyufan/Library/Application Support/Super Ultra Long Enterprise Organization Suite/Nested Subfolder/Cache Data 2026",
                uninstallerProbeResult: .init(
                    allowed: true,
                    message: "通过 Rust SafetyGuard 校验：允许在用户确认后移入废纸篓（/Users/heyufan/Library/Application Support/Super Ultra Long Enterprise Organization Suite/Nested Subfolder/Cache Data 2026）。"
                ),
                uninstallerHasFDA: true
            ),
            filename: "10_uninstaller_fda_granted_allowed_light.png",
            size: CGSize(width: 1140, height: 720),
            dark: false,
            in: outDir
        )

        // 11. Diagnostics — Long Version + 9 Wrapped Providers (Dark)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .longNames),
                initialSection: .diagnostics,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .longNames),
                    autoRefreshOnAppear: false
                )
            ),
            filename: "11_diagnostics_many_providers_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 12. Diagnostics — Empty Providers State (Light)
        try capture(
            RootSplitView(
                engine: MockOhMyMacEngine(scenario: .empty),
                initialSection: .diagnostics,
                softwareStore: SoftwareStore(
                    engine: MockOhMyMacEngine(scenario: .empty),
                    autoRefreshOnAppear: false
                )
            ),
            filename: "12_diagnostics_empty_providers_light.png",
            size: CGSize(width: 1140, height: 720),
            dark: false,
            in: outDir
        )

        // 13. Isolated Scene Metric Cards Edge-Case Stress Grid
        let cardStressView = ZStack {
            UnifiedAppBackdrop()
            VStack(alignment: .leading, spacing: 14) {
                Text("场景卡边界可视化矩阵（有数据 / 无数据 / 选中态 / 超大数值 / 超长名称）")
                    .font(.system(size: 16, weight: .semibold, design: .rounded))

                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
                    spacing: 10
                ) {
                    SceneMetricCard(
                        title: "全部软件（选中态）",
                        value: "150",
                        subtitle: "已纳管",
                        systemImage: "square.grid.2x2.fill",
                        tint: OhMyMacTheme.accentBlue,
                        isSelected: true
                    )
                    SceneMetricCard(
                        title: "无数据状态卡片",
                        value: "0",
                        subtitle: "暂无数据",
                        systemImage: "tray.fill",
                        tint: OhMyMacTheme.storeIndigo,
                        isDimmed: true
                    )
                    SceneMetricCard(
                        title: "超大体积统计",
                        value: "99,999+",
                        subtitle: "1.28 TB APFS",
                        systemImage: "internaldrive.fill",
                        tint: OhMyMacTheme.brewAmber
                    )
                    SceneMetricCard(
                        title: "超长场景卡片标题测试不会撑破卡片高度或挤压数值",
                        value: "v2026.12.23-beta.99",
                        subtitle: "超长副标题截断与悬停完整显示测试",
                        systemImage: "sparkles",
                        tint: OhMyMacTheme.caskViolet
                    )
                }

                HStack(spacing: 10) {
                    FixedStatusPill(mode: .idle(text: "已同步 · 150 项", tint: OhMyMacTheme.safeEmerald))
                    FixedStatusPill(mode: .busy(message: "正在扫描超长目录名称 /Users/heyufan/Applications...", fraction: 0.55))
                    FixedStatusPill(mode: .error(message: "读取受保护路径失败：Operation not permitted (EPERM)"))
                }
            }
            .padding(24)
        }

        try capture(
            cardStressView,
            filename: "13_scene_cards_matrix_dark.png",
            size: CGSize(width: 1040, height: 260),
            dark: true,
            in: outDir
        )

        // 14. Zoomed Header Control Alignment Check (Light Mode)
        let headerAlignView = ZStack {
            UnifiedAppBackdrop()
            HStack(spacing: 10) {
                GlassSearchField(text: .constant(""), prompt: "搜索名称、Bundle ID、路径")
                    .frame(width: 220)
                GlassBubbleMenu("按名称 A–Z", systemImage: "arrow.up.arrow.down") {
                    Button("按名称 A–Z") {}
                    Button("按来源分组") {}
                }
                GlassBubbleButton("刷新", systemImage: "arrow.clockwise", tint: OhMyMacTheme.accentBlue, fixedWidth: 88) {}
            }
            .padding(24)
        }

        try capture(
            headerAlignView,
            filename: "14_header_controls_alignment_light.png",
            size: CGSize(width: 560, height: 96),
            dark: false,
            in: outDir
        )

        // 15. Active Floating Overlay Scrollbar (Zero Page Squeeze Verification)
        let overlayScrollView = ZStack {
            UnifiedAppBackdrop()
            OhMyMacScrollView(trailingInset: 4, forceVisibleForPreview: true) {
                VStack(spacing: 10) {
                    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
                        HStack {
                            Text("悬浮滚动条测试卡片（滚动时渐显，不挤压页面）")
                                .font(.system(size: 13, weight: .semibold))
                            Spacer()
                            StatusBadge("0pt 挤压", systemImage: "checkmark.circle", tint: OhMyMacTheme.safeEmerald)
                        }
                    }
                    ForEach(1...14, id: \.self) { idx in
                        GlassSurfaceCard(padding: 10, cornerRadius: 12) {
                            HStack {
                                Text("已安装应用示例 #\(idx)")
                                    .font(.system(size: 12.5, weight: .medium))
                                Spacer()
                                Text("68.4 MB")
                                    .font(.system(size: 11.5))
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 14)
            }
        }

        try capture(
            overlayScrollView,
            filename: "15_overlay_scrollbar_active_dark.png",
            size: CGSize(width: 640, height: 380),
            dark: true,
            in: outDir
        )

        // 16–20. Codex-Style Live Floating Spotlight + Step-by-Step Coach Card Composite Previews
        let fdaDeniedStatus = FullDiskAccessStatus(
            isGranted: false,
            checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
            isInApplicationsFolder: true
        )
        let fdaGrantedStatus = FullDiskAccessStatus(
            isGranted: true,
            checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
            isInApplicationsFolder: true
        )

        try capture(
            coachCompositePreview(status: fdaDeniedStatus, step: .openFullDiskAccessPane, dark: false),
            filename: "16_fda_coach_step0_open_subpane_light.png",
            size: CGSize(width: 1120, height: 600),
            dark: false,
            in: outDir
        )

        try capture(
            coachCompositePreview(status: fdaDeniedStatus, step: .addApp, dark: true),
            filename: "17_fda_coach_step1_add_app_dark.png",
            size: CGSize(width: 1120, height: 600),
            dark: true,
            in: outDir
        )

        try capture(
            coachCompositePreview(status: fdaDeniedStatus, step: .enableToggle, dark: true),
            filename: "18_fda_coach_step2_toggle_dark.png",
            size: CGSize(width: 1120, height: 600),
            dark: true,
            in: outDir
        )

        try capture(
            coachCompositePreview(status: fdaDeniedStatus, step: .relaunch, dark: false),
            filename: "19_fda_coach_step3_relaunch_light.png",
            size: CGSize(width: 1120, height: 600),
            dark: false,
            in: outDir
        )

        try capture(
            coachCompositePreview(status: fdaGrantedStatus, step: .granted, dark: true),
            filename: "20_fda_coach_step4_granted_dark.png",
            size: CGSize(width: 1120, height: 600),
            dark: true,
            in: outDir
        )

        // 51. Deep Cleanup — Pre-Scan Overview (Dark)
        let preScanEngine = MockOhMyMacEngine(cleanupReport: nil)
        try capture(
            RootSplitView(
                engine: preScanEngine,
                initialSection: .deepCleanup,
                cleanupStore: CleanupStore(engine: preScanEngine, initialReport: nil)
            ),
            filename: "51_deep_cleanup_prescan_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 52. Deep Cleanup — Populated All Categories + Protected Service Inspector (Dark)
        let cleanupEngine = MockOhMyMacEngine(scenario: .populated)
        try capture(
            RootSplitView(
                engine: cleanupEngine,
                initialSection: .deepCleanup,
                cleanupStore: CleanupStore(
                    engine: cleanupEngine,
                    initialReport: MockOhMyMacEngine.sampleCleanupReport,
                    initialSelection: MockOhMyMacEngine.sampleCleanupItems[2].id
                )
            ),
            filename: "52_deep_cleanup_populated_protected_inspector_dark.png",
            size: CGSize(width: 1140, height: 720),
            dark: true,
            in: outDir
        )

        // 53. Deep Cleanup — Duplicates Group Comparison Inspector (Light)
        try capture(
            RootSplitView(
                engine: cleanupEngine,
                initialSection: .deepCleanup,
                cleanupStore: CleanupStore(
                    engine: cleanupEngine,
                    initialReport: MockOhMyMacEngine.sampleCleanupReport,
                    initialFilter: .category(.duplicateFiles),
                    initialSelection: MockOhMyMacEngine.sampleCleanupItems[4].id
                )
            ),
            filename: "53_deep_cleanup_duplicates_light.png",
            size: CGSize(width: 1140, height: 720),
            dark: false,
            in: outDir
        )

        // 54. Deep Cleanup — Compact Window (920×600) Floating Inspector (Dark)
        try capture(
            RootSplitView(
                engine: cleanupEngine,
                initialSection: .deepCleanup,
                cleanupStore: CleanupStore(
                    engine: cleanupEngine,
                    initialReport: MockOhMyMacEngine.sampleCleanupReport,
                    initialFilter: .category(.dockerSlimming),
                    initialSelection: MockOhMyMacEngine.sampleCleanupItems[8].id
                )
            ),
            filename: "54_deep_cleanup_docker_compact_920x600.png",
            size: CGSize(width: 920, height: 600),
            dark: true,
            in: outDir
        )

        // 55. Deep Cleanup — Settings Sheet (Light)
        try capture(
            CleanupSettingsSheet(
                initialConfig: CleanupConfig(
                    projectRoots: ["/Users/heyufan/Projects", "/Users/heyufan/Workspaces"],
                    ignoredPaths: ["/Users/heyufan/Projects/prod-bot/.venv"]
                ),
                onSave: { _ in },
                onReset: {},
                onCancel: {}
            ),
            filename: "55_deep_cleanup_settings_light.png",
            size: CGSize(width: 740, height: 620),
            dark: false,
            in: outDir
        )

        // 56. Deep Cleanup — Confirmation Sheet (Trash + Irreversible Docker CLI Warning, Dark)
        try capture(
            CleanupConfirmSheet(
                store: CleanupStore(
                    engine: cleanupEngine,
                    initialReport: MockOhMyMacEngine.sampleCleanupReport
                ),
                onClose: {}
            ),
            filename: "56_deep_cleanup_confirm_dark.png",
            size: CGSize(width: 620, height: 520),
            dark: true,
            in: outDir
        )

        let pngFiles = try FileManager.default.contentsOfDirectory(atPath: outDir.path)
            .filter { $0.hasSuffix(".png") }
        #expect(pngFiles.count >= 26)
    }

    @Test("CleanupStore protects running services and enforces keeping at least one duplicate copy")
    func cleanupStoreSafetyInvariants() {
        let engine = MockOhMyMacEngine(scenario: .populated)
        let store = CleanupStore(
            engine: engine,
            initialReport: MockOhMyMacEngine.sampleCleanupReport
        )

        // Protected running Python local service cannot be selected
        let protectedService = MockOhMyMacEngine.sampleCleanupItems[2]
        #expect(!protectedService.isSelectable)
        store.toggleSelection(for: protectedService)
        #expect(!store.selectedIDs.contains(protectedService.id))

        // Duplicate group: copy #2 is pre-selected, primary #1 cannot ALSO be selected simultaneously
        let primaryDup = MockOhMyMacEngine.sampleCleanupItems[3]
        let copyDup = MockOhMyMacEngine.sampleCleanupItems[4]
        #expect(store.selectedIDs.contains(copyDup.id))
        #expect(!store.selectedIDs.contains(primaryDup.id))
        #expect(!store.canSelect(primaryDup))

        store.toggleSelection(for: primaryDup)
        #expect(!store.selectedIDs.contains(primaryDup.id))
        #expect(store.selectionGuardNotice != nil)

        // Once copy #2 is deselected, user CAN swap to select primary #1 instead
        store.toggleSelection(for: copyDup)
        #expect(store.canSelect(primaryDup))
        store.toggleSelection(for: primaryDup)
        #expect(store.selectedIDs.contains(primaryDup.id))
        #expect(!store.canSelect(copyDup))

        // Review-required items (Docker Volume, AI model) are NEVER pre-selected
        let dockerVolume = MockOhMyMacEngine.sampleCleanupItems[8]
        let aiModel = MockOhMyMacEngine.sampleCleanupItems[12]
        #expect(!store.selectedIDs.contains(dockerVolume.id))
        #expect(!store.selectedIDs.contains(aiModel.id))
    }

    @Test("FDACoachSession adapts step progression for macOS 27.3+ manual drill-down vs older macOS")
    func coachSessionAdaptsForMacOS273() {
        let denied = FullDiskAccessStatus(
            isGranted: false,
            checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
            isInApplicationsFolder: true
        )

        let macOS27Session = FDACoachSession(fdaStatus: denied, requiresManualDrillDown: true)
        #expect(macOS27Session.currentStep == .openFullDiskAccessPane)
        #expect(macOS27Session.guideSteps.count == 4)
        macOS27Session.advanceStep()
        #expect(macOS27Session.currentStep == .addApp)
        macOS27Session.advanceStep()
        #expect(macOS27Session.currentStep == .enableToggle)
        macOS27Session.advanceStep()
        #expect(macOS27Session.currentStep == .relaunch)

        let legacySession = FDACoachSession(fdaStatus: denied, requiresManualDrillDown: false)
        #expect(legacySession.currentStep == .addApp)
        #expect(legacySession.guideSteps.count == 3)
    }

    @Test("Coach panel smart docking prefers right edge and flips left when near screen right edge")
    func coachDockPlacementClampsToScreenBounds() {
        let screen = CGRect(x: 0, y: 0, width: 1440, height: 900)
        let panelSize = CGSize(width: 356, height: 392)

        // Centered System Settings -> docks cleanly to right edge.
        let centered = CGRect(x: 220, y: 200, width: 680, height: 520)
        let rightPlacement = MacOSHostServices.computeCoachDockPlacement(
            targetFrame: centered,
            panelSize: panelSize,
            visibleScreenFrame: screen
        )
        #expect(rightPlacement.edge == .trailingOfTarget)
        #expect(rightPlacement.frame.minX == centered.maxX + 14)
        #expect(screen.contains(rightPlacement.frame))

        // Near right edge of screen -> flips automatically to left edge of System Settings.
        let nearRight = CGRect(x: 740, y: 200, width: 680, height: 520)
        let leftPlacement = MacOSHostServices.computeCoachDockPlacement(
            targetFrame: nearRight,
            panelSize: panelSize,
            visibleScreenFrame: screen
        )
        #expect(leftPlacement.edge == .leadingOfTarget)
        #expect(leftPlacement.frame.maxX == nearRight.minX - 14)
        #expect(screen.contains(leftPlacement.frame))
    }

    func coachCompositePreview(
        status: FullDiskAccessStatus,
        step: FDACoachStep,
        dark: Bool
    ) -> some View {
        let session = FDACoachSession(
            fdaStatus: status,
            requiresManualDrillDown: true,
            initialStep: step,
            showSpotlightOverlay: true,
            dockEdge: .trailingOfTarget,
            isSystemSettingsVisible: true
        )

        return ZStack {
            LinearGradient(
                colors: dark
                    ? [Color(red: 0.05, green: 0.07, blue: 0.11), Color(red: 0.09, green: 0.11, blue: 0.17)]
                    : [Color(red: 0.85, green: 0.89, blue: 0.96), Color(red: 0.91, green: 0.93, blue: 0.98)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )

            HStack(alignment: .top, spacing: 14) {
                // Simulated macOS System Settings window with our click-through Spotlight Overlay on top
                ZStack {
                    mockMacOSSystemSettingsWindow(
                        dark: dark,
                        isTopLevelPrivacyList: step == .openFullDiskAccessPane,
                        toggledOn: step == .granted || step == .relaunch
                    )
                    .frame(width: 676, height: 510)

                    SystemSettingsSpotlightOverlayView(session: session, glowPadding: 16)
                        .frame(width: 708, height: 542)
                }

                // Floating Always-On-Top Liquid Glass Coach Panel docked beside System Settings
                FullDiskAccessCoachCardView(session: session)
                    .frame(width: 356)
                    .padding(.top, 16)
            }
            .padding(20)
        }
    }

    private func mockMacOSSystemSettingsWindow(
        dark: Bool,
        isTopLevelPrivacyList: Bool,
        toggledOn: Bool
    ) -> some View {
        let bg = dark ? Color(red: 0.13, green: 0.14, blue: 0.16) : Color(red: 0.96, green: 0.96, blue: 0.97)
        let sidebarBg = dark ? Color(red: 0.16, green: 0.17, blue: 0.19) : Color(red: 0.92, green: 0.92, blue: 0.94)
        let rowBg = dark ? Color.white.opacity(0.05) : Color.white

        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 7) {
                    Circle().fill(Color(red: 0.99, green: 0.38, blue: 0.36)).frame(width: 11, height: 11)
                    Circle().fill(Color(red: 0.99, green: 0.74, blue: 0.25)).frame(width: 11, height: 11)
                    Circle().fill(Color(red: 0.24, green: 0.80, blue: 0.35)).frame(width: 11, height: 11)
                }
                .padding(.top, 14)
                .padding(.bottom, 12)

                ForEach(["Wi-Fi", "网络", "通用", "外观", "隐私与安全性", "桌面与程序坞"], id: \.self) { label in
                    HStack(spacing: 8) {
                        Circle()
                            .fill(label == "隐私与安全性" ? Color.blue : Color.secondary.opacity(0.35))
                            .frame(width: 18, height: 18)
                        Text(label)
                            .font(.system(size: 12.5, weight: label == "隐私与安全性" ? .semibold : .regular))
                            .foregroundStyle(label == "隐私与安全性" ? .white : .primary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        label == "隐私与安全性" ? Color.blue : Color.clear,
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
                }
                Spacer()
            }
            .padding(.horizontal, 12)
            .frame(width: 210)
            .background(sidebarBg)

            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Image(systemName: "chevron.left").foregroundStyle(.secondary)
                    Text(isTopLevelPrivacyList ? "Privacy & Security" : "Full Disk Access")
                        .font(.system(size: 15, weight: .semibold))
                    Spacer()
                }
                .padding(.top, 16)

                if isTopLevelPrivacyList {
                    VStack(spacing: 1) {
                        ForEach([
                            ("Full Disk Access", "7", true),
                            ("Input Monitoring", "0", false),
                            ("Remote Desktop", "0", false),
                            ("Screen & System Audio Recording", "10", false),
                            ("System & App Protection Override", "8", false),
                        ], id: \.0) { name, count, isFDA in
                            HStack {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(isFDA ? Color.gray : Color.blue.opacity(0.3))
                                    .frame(width: 24, height: 24)
                                Text(name)
                                    .font(.system(size: 13, weight: isFDA ? .semibold : .regular))
                                Spacer()
                                Text(count)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.tertiary)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .background(rowBg)
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    Spacer()
                } else {
                    Text("允许以下应用程序访问所有文件（包括系统管理文件与用户文稿）。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)

                    VStack(spacing: 1) {
                        ForEach([
                            ("Terminal", true),
                            ("OhMyMac", toggledOn),
                            ("iTerm", true),
                            ("OrbStack", false),
                        ], id: \.0) { name, enabled in
                            HStack {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(name == "OhMyMac" ? OhMyMacTheme.accentBlue.opacity(0.25) : Color.secondary.opacity(0.2))
                                    .frame(width: 24, height: 24)
                                Text(name)
                                    .font(.system(size: 13, weight: name == "OhMyMac" ? .semibold : .regular))
                                Spacer()
                                ZStack(alignment: enabled ? .trailing : .leading) {
                                    Capsule()
                                        .fill(enabled ? Color.blue : Color.secondary.opacity(0.3))
                                        .frame(width: 34, height: 19)
                                    Circle()
                                        .fill(.white)
                                        .frame(width: 15, height: 15)
                                        .padding(2)
                                }
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .background(rowBg)
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

                    Spacer()

                    HStack(spacing: 10) {
                        Text("+")
                            .font(.system(size: 16, weight: .medium))
                            .frame(width: 24, height: 24)
                        Text("−")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(.secondary)
                            .frame(width: 24, height: 24)
                        Spacer()
                    }
                    .padding(.bottom, 14)
                }
            }
            .padding(.horizontal, 20)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(bg)
        }
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.8)
        }
        .shadow(color: .black.opacity(0.28), radius: 20, y: 10)
    }

    @Test("Header GlassSearchField, GlassBubbleMenu, and GlassBubbleButton render at identical 32pt height")
    func headerControlsRenderAtExact32ptHeight() async throws {
        _ = NSApplication.shared

        var measuredHeights: [String: CGFloat] = [:]
        let probeView = HStack(spacing: 8) {
            GlassSearchField(text: .constant(""), prompt: "搜索")
                .frame(width: 180)
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { measuredHeights["search"] = $0 }
            GlassBubbleMenu("按名称 A–Z", systemImage: "arrow.up.arrow.down") {
                Button("按名称 A–Z") {}
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { measuredHeights["menu"] = $0 }
            GlassBubbleButton("刷新", systemImage: "arrow.clockwise", fixedWidth: 88) {}
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { measuredHeights["refresh"] = $0 }
        }
        .padding(16)

        let (window, hostingView) = makeWindow(rootView: probeView, size: CGSize(width: 520, height: 80), dark: false)
        defer { window.close() }

        try await Task.sleep(for: .milliseconds(60))
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()

        #expect(measuredHeights["search"] == 32.0)
        #expect(measuredHeights["menu"] == 32.0)
        #expect(measuredHeights["refresh"] == 32.0)
    }

    // MARK: - Window-Backed Rendering Helper

    func makeWindow<V: View>(
        rootView: V,
        size: CGSize,
        dark: Bool
    ) -> (NSWindow, NSHostingView<AnyView>) {
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let styledRoot = AnyView(
            rootView
                .environment(\.colorScheme, dark ? .dark : .light)
                .frame(width: size.width, height: size.height)
        )
        let hostingView = NSHostingView(rootView: styledRoot)
        // The fixture already supplies full content coordinates, including the titlebar.
        hostingView.safeAreaRegions = []
        hostingView.sizingOptions = []
        hostingView.frame = CGRect(origin: .zero, size: size)
        hostingView.appearance = appearance

        let window = NSWindow(
            contentRect: CGRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.appearance = appearance
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isOpaque = true
        window.backgroundColor = dark
            ? NSColor(red: 0.075, green: 0.095, blue: 0.135, alpha: 1.0)
            : NSColor(red: 0.935, green: 0.953, blue: 0.982, alpha: 1.0)
        window.contentView = hostingView
        window.setContentSize(size)
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()
        return (window, hostingView)
    }

    func capture<V: View>(
        _ view: V,
        filename: String,
        size: CGSize,
        dark: Bool,
        in directory: URL
    ) throws {
        let (window, hostingView) = makeWindow(rootView: view, size: size, dark: dark)
        defer { window.close() }

        // This offscreen pass verifies content and layout. Liquid Glass is composited
        // by WindowServer, so review its appearance separately in a key app window.
        // Force full SwiftUI layout + display pass at 2x Retina scale.
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()

        let scale: CGFloat = 2.0
        let pixelWidth = Int(size.width * scale)
        let pixelHeight = Int(size.height * scale)

        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelWidth,
            pixelsHigh: pixelHeight,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            Issue.record("Failed to allocate bitmap rep for \(filename)")
            return
        }
        rep.size = size

        hostingView.cacheDisplay(in: hostingView.bounds, to: rep)

        guard let pngData = rep.representation(using: .png, properties: [:]) else {
            Issue.record("Failed to encode PNG for \(filename)")
            return
        }

        let destination = directory.appendingPathComponent(filename)
        try pngData.write(to: destination)
        #expect(FileManager.default.fileExists(atPath: destination.path))
        #expect(pngData.count > 1_000)
    }
}
