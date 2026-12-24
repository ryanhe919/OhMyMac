import Foundation

/// In-memory mock engine for instant SwiftUI Previews, headless Swift tests, and visual edge-case testing.
public final class MockOhMyMacEngine: OhMyMacEngineProtocol, @unchecked Sendable {
    public enum Scenario: Sendable {
        case populated
        case empty
        case longNames
        case error(String)
    }

    private let mockItems: [SoftwareItem]
    private let mockHealth: CoreHealthInfo
    private var mockCleanupConfig: CleanupConfig
    private var mockCleanupReport: CleanupScanReport?
    private let scanError: String?
    private let simulatedDelayMs: UInt64
    private let mockOutdated: [BrewOutdatedEntry]
    private let mockMasOutdated: [MasOutdatedEntry]
    private let homebrewAvailable: Bool
    private let masAvailable: Bool

    public init(
        items: [SoftwareItem] = MockOhMyMacEngine.sampleItems,
        health: CoreHealthInfo = MockOhMyMacEngine.defaultHealth,
        cleanupConfig: CleanupConfig = CleanupConfig(),
        cleanupReport: CleanupScanReport? = MockOhMyMacEngine.sampleCleanupReport,
        scanError: String? = nil,
        simulatedDelayMs: UInt64 = 120,
        outdated: [BrewOutdatedEntry] = MockOhMyMacEngine.sampleBrewOutdated,
        masOutdated: [MasOutdatedEntry] = [],
        homebrewInstalled: Bool = true,
        masInstalled: Bool = false
    ) {
        self.mockItems = items
        self.mockHealth = health
        self.mockCleanupConfig = cleanupConfig
        self.mockCleanupReport = cleanupReport
        self.scanError = scanError
        self.simulatedDelayMs = simulatedDelayMs
        self.mockOutdated = outdated
        self.mockMasOutdated = masOutdated
        self.homebrewAvailable = homebrewInstalled
        self.masAvailable = masInstalled
    }

    public convenience init(scenario: Scenario, simulatedDelayMs: UInt64 = 80) {
        switch scenario {
        case .populated:
            self.init(
                items: Self.sampleItems,
                health: Self.defaultHealth,
                cleanupReport: Self.sampleCleanupReport,
                scanError: nil,
                simulatedDelayMs: simulatedDelayMs
            )
        case .empty:
            self.init(
                items: [],
                health: CoreHealthInfo(
                    engineVersion: "0.1.0-empty",
                    rustTarget: "aarch64-macos",
                    hostArch: "aarch64",
                    registeredProviders: [],
                    uptimeMs: 12
                ),
                cleanupReport: Self.emptyCleanupReport,
                scanError: nil,
                simulatedDelayMs: simulatedDelayMs,
                outdated: []
            )
        case .longNames:
            self.init(
                items: Self.longNameItems,
                health: CoreHealthInfo(
                    engineVersion: "0.1.0-long-names-stress-test-2026.12.23+build.99887766",
                    rustTarget: "aarch64-apple-darwin-macos27.4-experimental",
                    hostArch: "aarch64",
                    registeredProviders: [
                        "app_bundle",
                        "homebrew_cellar_metadata",
                        "homebrew_caskroom_metadata",
                        "mac_app_store_receipt",
                        "launch_agents_user",
                        "launch_daemons_system",
                        "cargo_installed_binaries",
                        "mise_runtime_shims",
                        "nix_profile_packages",
                    ],
                    uptimeMs: 9_876_543
                ),
                cleanupReport: Self.sampleCleanupReport,
                scanError: nil,
                simulatedDelayMs: simulatedDelayMs
            )
        case .error(let message):
            self.init(
                items: Self.sampleItems,
                health: Self.defaultHealth,
                cleanupReport: Self.sampleCleanupReport,
                scanError: message,
                simulatedDelayMs: simulatedDelayMs
            )
        }
    }

    public func health() -> CoreHealthInfo {
        mockHealth
    }

    public func isHomebrewInstalled() -> Bool {
        homebrewAvailable
    }

    public func isMasInstalled() -> Bool {
        masAvailable
    }

    public func checkMasOutdated() async throws -> [MasOutdatedEntry] {
        mockMasOutdated
    }

    public func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
        let item = mockItems.first(where: { $0.id == appID })
        let bid = item?.bundleID ?? "com.example.app"
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return [
            LaunchItemRecord(
                id: "launch:\(bid).helper",
                label: "\(bid).helper",
                plistPath: "\(home)/Library/LaunchAgents/\(bid).helper.plist",
                scope: .userAgent,
                program: "/Applications/\(item?.name ?? "App").app/Contents/MacOS/Helper",
                runAtLoad: true,
                keepAlive: false,
                isDisabled: false,
                isLoaded: true,
                requiresAdmin: false
            ),
        ]
    }

    public func cachedSoftware() -> [SoftwareItem] {
        mockItems
    }

    public func scanSoftware(
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> [SoftwareItem] {
        onProgress?(
            ScanProgressEvent(
                stage: "starting",
                message: "开始扫描已安装软件...",
                completedSteps: 0,
                totalSteps: 2,
                discoveredCount: 0
            )
        )
        if simulatedDelayMs > 0 {
            try await Task.sleep(for: .milliseconds(simulatedDelayMs))
        }
        if let scanError {
            throw OhMyMacEngineError.operationFailed(scanError)
        }
        onProgress?(
            ScanProgressEvent(
                stage: "homebrew",
                message: "正在读取 Homebrew 元数据...",
                completedSteps: 1,
                totalSteps: 2,
                discoveredCount: UInt32(max(mockItems.count / 2, 0))
            )
        )
        if simulatedDelayMs > 0 {
            try await Task.sleep(for: .milliseconds(simulatedDelayMs))
        }
        onProgress?(
            ScanProgressEvent(
                stage: "completed",
                message: "扫描完成，共 \(mockItems.count) 项",
                completedSteps: 2,
                totalSteps: 2,
                discoveredCount: UInt32(mockItems.count)
            )
        )
        return mockItems
    }

    public func validateRemovablePath(_ path: String) throws -> Bool {
        if path.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw OhMyMacEngineError.invalidArgument("路径不能为空")
        }
        if path.hasPrefix("/System/") || path == "/" || path == "/Applications" || path.contains("/.git") {
            throw OhMyMacEngineError.protectedPath("受保护的系统路径不可修改：\(path)")
        }
        return true
    }

    // MARK: - Deep Cleanup Mock

    public func cleanupConfig() -> CleanupConfig {
        mockCleanupConfig
    }

    public func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
        mockCleanupConfig = config
        return config
    }

    public func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
        if !mockCleanupConfig.ignoredPaths.contains(pathOrID) {
            mockCleanupConfig.ignoredPaths.append(pathOrID)
        }
        return mockCleanupConfig
    }

    public func cachedCleanupReport() -> CleanupScanReport? {
        mockCleanupReport
    }

    public func scanDeepCleanup(
        config: CleanupConfig?,
        onProgress: (@Sendable (ScanProgressEvent) -> Void)?
    ) async throws -> CleanupScanReport {
        let effective = config ?? mockCleanupConfig
        let report = mockCleanupReport ?? Self.emptyCleanupReport

        onProgress?(
            ScanProgressEvent(
                stage: "init",
                message: "正在检测活跃进程、常驻服务与 Docker 环境...",
                completedSteps: 0,
                totalSteps: 4,
                discoveredCount: 0
            )
        )
        if simulatedDelayMs > 0 {
            try await Task.sleep(for: .milliseconds(simulatedDelayMs))
        }
        if let scanError {
            throw OhMyMacEngineError.operationFailed(scanError)
        }
        onProgress?(
            ScanProgressEvent(
                stage: "stale_project_artifacts",
                message: "正在扫描休眠项目依赖与构建产物...",
                completedSteps: 1,
                totalSteps: 4,
                discoveredCount: UInt32(min(4, report.items.count))
            )
        )
        if simulatedDelayMs > 0 {
            try await Task.sleep(for: .milliseconds(simulatedDelayMs))
        }
        onProgress?(
            ScanProgressEvent(
                stage: "duplicate_files",
                message: "正在执行 BLAKE3 三阶段重复文件深度比对...",
                completedSteps: 2,
                totalSteps: 4,
                discoveredCount: UInt32(min(8, report.items.count))
            )
        )
        if simulatedDelayMs > 0 {
            try await Task.sleep(for: .milliseconds(simulatedDelayMs))
        }
        onProgress?(
            ScanProgressEvent(
                stage: "docker_slimming",
                message: "正在检查 Docker 闲置镜像与孤立数据卷...",
                completedSteps: 3,
                totalSteps: 4,
                discoveredCount: UInt32(report.items.count)
            )
        )

        let filteredItems = report.items.filter { item in
            effective.enabledCategories.contains(item.category)
                && !effective.ignoredPaths.contains(item.targetPath)
                && !effective.ignoredPaths.contains(item.resourceID)
        }

        let rebuilt = Self.makeReport(
            items: filteredItems,
            dockerRuntime: report.dockerRuntime,
            dockerAvailable: report.dockerAvailable
        )
        mockCleanupReport = rebuilt

        onProgress?(
            ScanProgressEvent(
                stage: "completed",
                message: "深度清理扫描完成，共发现 \(rebuilt.items.count) 项",
                completedSteps: 4,
                totalSteps: 4,
                discoveredCount: UInt32(rebuilt.items.count)
            )
        )
        return rebuilt
    }

    public func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
        if simulatedDelayMs > 0 {
            try? await Task.sleep(for: .milliseconds(min(simulatedDelayMs, 60)))
        }
        return CleanupActionOutcome(
            itemID: request.itemID,
            succeeded: true,
            reclaimedBytes: 0,
            message: "模拟清理成功：\(request.resourceID)"
        )
    }

    public func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
        let item = mockItems.first(where: { $0.id == appID }) ?? Self.sampleItems[0]
        let binary = item.diskBytes ?? 280_000_000
        let bid = item.bundleID ?? "com.example.\(item.name.lowercased())"
        let home = FileManager.default.homeDirectoryForCurrentUser.path

        let artifacts: [AssociatedArtifact] = [
            AssociatedArtifact(
                id: "cache:\(appID)",
                path: "\(home)/Library/Caches/\(bid)",
                displayName: bid,
                sizeBytes: 612_000_000,
                confidence: .exact,
                category: .cache,
                reason: "精确匹配 Bundle ID (\(bid))",
                safeToClean: true
            ),
            AssociatedArtifact(
                id: "http:\(appID)",
                path: "\(home)/Library/HTTPStorages/\(bid)",
                displayName: "\(bid) HTTPStorages",
                sizeBytes: 146_000_000,
                confidence: .exact,
                category: .cache,
                reason: "精确匹配 Bundle ID (\(bid))",
                safeToClean: true
            ),
            AssociatedArtifact(
                id: "logs:\(appID)",
                path: "\(home)/Library/Logs/\(item.name)",
                displayName: "\(item.name) Logs",
                sizeBytes: 82_000_000,
                confidence: .exact,
                category: .logs,
                reason: "精确匹配应用日志目录",
                safeToClean: true
            ),
            AssociatedArtifact(
                id: "group:\(appID)",
                path: "\(home)/Library/Group Containers/group.\(bid)",
                displayName: "group.\(bid)",
                sizeBytes: 1_310_000_000,
                confidence: .exact,
                category: .groupContainer,
                reason: "精确匹配共享容器"
            ),
            AssociatedArtifact(
                id: "support:\(appID)",
                path: "\(home)/Library/Application Support/\(item.name)",
                displayName: "\(item.name) Support",
                sizeBytes: 168_000_000,
                confidence: .exact,
                category: .userData,
                reason: "Homebrew Cask 官方 zap 关联清单"
            ),
            AssociatedArtifact(
                id: "agent:\(appID)",
                path: "\(home)/Library/LaunchAgents/\(bid).helper.plist",
                displayName: "\(bid).helper.plist",
                sizeBytes: 12_000,
                confidence: .exact,
                category: .launchAgent,
                reason: "精确匹配启动项"
            ),
            AssociatedArtifact(
                id: "heuristic:\(appID)",
                path: "\(home)/Library/Application Support/\(item.name) Archive",
                displayName: "\(item.name) Archive",
                sizeBytes: 18_400_000,
                confidence: .heuristic,
                category: .userData,
                reason: "按应用名称启发式匹配（请人工确认）"
            ),
            AssociatedArtifact(
                id: "binary:\(appID)",
                path: item.installPath,
                displayName: URL(fileURLWithPath: item.installPath).lastPathComponent,
                sizeBytes: binary,
                confidence: .exact,
                category: .appBinary,
                reason: "应用本体安装路径",
                isProtected: item.isProtected
            ),
        ]

        return AppStorageBreakdown(
            appID: item.id,
            binaryBytes: binary,
            cacheBytes: 840_000_000,
            userDataBytes: 1_496_400_000,
            otherBytes: 12_000,
            artifacts: artifacts,
            restrictedDirCount: item.isProtected ? 2 : 0
        )
    }

    public func scanGlobalSpace() async throws -> GlobalSpaceReport {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let appSummaries: [AppCacheSummary] = [
            AppCacheSummary(
                appID: "app:/Applications/Xcode.app",
                appName: "Xcode",
                source: .appStore,
                installPath: "/Applications/Xcode.app",
                isProtected: false,
                cacheBytes: 1_800_000_000,
                artifactCount: 3,
                categoriesSummary: "应用缓存 · 运行日志",
                artifacts: [
                    AssociatedArtifact(
                        id: "c-xcode",
                        path: "\(home)/Library/Caches/com.apple.dt.Xcode",
                        displayName: "com.apple.dt.Xcode",
                        sizeBytes: 1_800_000_000,
                        confidence: .exact,
                        category: .cache,
                        reason: "精确匹配 Bundle ID",
                        safeToClean: true
                    )
                ]
            ),
            AppCacheSummary(
                appID: "app:/Applications/Surge.app",
                appName: "Surge",
                source: .appBundle,
                installPath: "/Applications/Surge.app",
                isProtected: false,
                cacheBytes: 640_000_000,
                artifactCount: 2,
                categoriesSummary: "应用缓存 · HTTPStorages",
                artifacts: [
                    AssociatedArtifact(
                        id: "c-surge",
                        path: "\(home)/Library/Caches/com.nssurge.surge-mac",
                        displayName: "com.nssurge.surge-mac",
                        sizeBytes: 640_000_000,
                        confidence: .exact,
                        category: .cache,
                        reason: "精确匹配 Bundle ID",
                        safeToClean: true
                    )
                ]
            ),
            AppCacheSummary(
                appID: "app:/System/Applications/Safari.app",
                appName: "Safari",
                source: .system,
                installPath: "/System/Applications/Safari.app",
                isProtected: true,
                cacheBytes: 360_000_000,
                artifactCount: 1,
                categoriesSummary: "仅清理用户缓存（系统本体受保护）",
                artifacts: [
                    AssociatedArtifact(
                        id: "c-safari",
                        path: "\(home)/Library/Caches/com.apple.Safari",
                        displayName: "com.apple.Safari",
                        sizeBytes: 360_000_000,
                        confidence: .exact,
                        category: .cache,
                        reason: "精确匹配 Bundle ID",
                        safeToClean: true
                    )
                ]
            ),
        ]

        let quickItems: [AssociatedArtifact] = [
            AssociatedArtifact(
                id: "q-orca",
                path: "\(home)/Library/Caches/orca-updater",
                displayName: "orca-updater",
                sizeBytes: 677_500_000,
                confidence: .exact,
                category: .shipItUpdater,
                reason: "Electron 更新暂存包，清理不影响应用数据",
                safeToClean: true
            ),
            AssociatedArtifact(
                id: "q-brew",
                path: "\(home)/Library/Caches/Homebrew",
                displayName: "Homebrew",
                sizeBytes: 184_000_000,
                confidence: .exact,
                category: .homebrewCache,
                reason: "Homebrew 下载缓存与旧安装包",
                safeToClean: true
            ),
        ]

        let orphans: [OrphanLeftoverGroup] = [
            OrphanLeftoverGroup(
                id: "orphan-slack",
                inferredName: "Slack",
                bundleID: "com.tinyspeck.slackmacgap",
                confidence: .exact,
                totalBytes: 684_000_000,
                artifacts: [
                    AssociatedArtifact(
                        id: "o-slack-1",
                        path: "\(home)/Library/Application Support/com.tinyspeck.slackmacgap",
                        displayName: "com.tinyspeck.slackmacgap",
                        sizeBytes: 684_000_000,
                        confidence: .exact,
                        category: .userData,
                        reason: "未在本机已安装应用中找到对应 Bundle ID"
                    )
                ]
            ),
            OrphanLeftoverGroup(
                id: "orphan-figma",
                inferredName: "Figma",
                bundleID: "com.figma.Desktop",
                confidence: .exact,
                totalBytes: 312_000_000,
                artifacts: [
                    AssociatedArtifact(
                        id: "o-figma-1",
                        path: "\(home)/Library/Caches/com.figma.Desktop",
                        displayName: "com.figma.Desktop",
                        sizeBytes: 312_000_000,
                        confidence: .exact,
                        category: .cache,
                        reason: "未在本机已安装应用中找到对应 Bundle ID",
                        safeToClean: true
                    )
                ]
            ),
        ]

        return GlobalSpaceReport(
            totalCacheBytes: 2_800_000_000,
            totalOrphanBytes: 996_000_000,
            totalQuickCleanBytes: 861_500_000,
            appCacheSummaries: appSummaries,
            orphanGroups: orphans,
            quickCleanItems: quickItems,
            restrictedDirCount: 2
        )
    }

    public func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
        mockOutdated
    }

    public func runBrewUpgrade(
        operationID: String,
        tokens: [String],
        isCask: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let joined = tokens.joined(separator: " ")
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ brew upgrade \(isCask ? "--cask " : "")\(joined)", progress: 0.1))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "stdout", line: "==> Downloading \(joined)...", progress: 0.45))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "stdout", line: "==> Verifying SHA-256 checksum...", progress: 0.78))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew 升级完成", progress: 1.0, isFinished: true, succeeded: true))
        return true
    }

    public func runBrewAdoptCask(
        operationID: String,
        token: String,
        appdir: String?,
        forceOverwrite: Bool,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        let flag = forceOverwrite ? "--force" : "--adopt"
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ brew install --cask \(flag) \(token)", progress: 0.1))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "stdout", line: "==> Installing Cask \(token)", progress: 0.82))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew Cask 纳管并更新完成", progress: 1.0, isFinished: true, succeeded: true))
        return true
    }

    public func runBrewInstall(
        operationID: String,
        token: String,
        isCask: Bool,
        appdir: String?,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ brew install \(isCask ? "--cask " : "")\(token)", progress: 0.1))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "Homebrew 安装完成", progress: 1.0, isFinished: true, succeeded: true))
        return true
    }

    public func runMasUpgrade(
        operationID: String,
        appIDs: [UInt64],
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool {
        let ids = appIDs.map(String.init).joined(separator: " ")
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ mas upgrade \(ids)", progress: 0.1))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "App Store 软件更新完成", progress: 1.0, isFinished: true, succeeded: true))
        return true
    }

    public func runMasInstall(
        operationID: String,
        appID: UInt64,
        onLog: (@Sendable (OperationLogEvent) -> Void)?
    ) async throws -> Bool {
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ mas install \(appID)", progress: 0.1))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "App Store 软件更新完成", progress: 1.0, isFinished: true, succeeded: true))
        return true
    }

    public func runPkgInstaller(
        operationID: String,
        pkgPath: String,
        onLog: (@Sendable (OperationLogEvent) -> Void)?,
        onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
    ) async throws -> Bool {
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "$ sudo -A /usr/sbin/installer -verboseR -pkg '\(pkgPath)' -target /", progress: 0.70))
        if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
        onLog?(OperationLogEvent(operationID: operationID, stream: "status", line: "系统安装包更新完成", progress: 1.0, isFinished: true, succeeded: true))
        return true
    }

    public func cancelOperation(operationID: String) -> Bool {
        true
    }

    public static let defaultHealth = CoreHealthInfo(
        engineVersion: "0.1.0",
        rustTarget: "aarch64-macos",
        hostArch: "aarch64",
        registeredProviders: ["app_bundle", "homebrew"],
        uptimeMs: 1_240
    )

    public static let sampleBrewOutdated: [BrewOutdatedEntry] = [
        BrewOutdatedEntry(
            token: "raycast",
            isCask: true,
            installedVersions: ["1.95.0"],
            currentVersion: "1.98.2",
            installedOnRequest: true
        ),
        BrewOutdatedEntry(
            token: "ripgrep",
            isCask: false,
            installedVersions: ["14.1.1"],
            currentVersion: "14.2.0",
            installedOnRequest: true
        ),
    ]

    public static let emptyCleanupReport = makeReport(items: [], dockerRuntime: nil, dockerAvailable: false)

    public static let sampleCleanupItems: [CleanupItem] = [
        // 1. Stale Project Artifacts (Safe + Protected active local service)
        CleanupItem(
            id: "stale:/Users/heyufan/Projects/legacy-nlp-pipeline/.venv",
            category: .staleProjectArtifacts,
            subcategory: "Python (.venv)",
            title: "legacy-nlp-pipeline / .venv",
            targetPath: "/Users/heyufan/Projects/legacy-nlp-pipeline/.venv",
            resourceID: "/Users/heyufan/Projects/legacy-nlp-pipeline/.venv",
            sizeBytes: 3_420_000_000,
            inactiveDays: 87,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "项目「legacy-nlp-pipeline」已 87 天未修改源码（阈值 30 天），且无运行进程/常驻服务占用",
            rebuildHint: "可用 `uv sync` / `python -m venv .venv && pip install -r requirements.txt` 重建虚拟环境",
            groupID: "project:/Users/heyufan/Projects/legacy-nlp-pipeline",
            groupTitle: "休眠项目 · legacy-nlp-pipeline（87 天未开发）",
            projectRoot: "/Users/heyufan/Projects/legacy-nlp-pipeline",
            metadataNotes: ["语言/工具：Python", "源码已休眠：87 天", "活跃检测：无运行进程、Launchd 服务或容器挂载"]
        ),
        CleanupItem(
            id: "stale:/Users/heyufan/Projects/old-admin-portal/node_modules",
            category: .staleProjectArtifacts,
            subcategory: "Node.js (node_modules)",
            title: "old-admin-portal / node_modules",
            targetPath: "/Users/heyufan/Projects/old-admin-portal/node_modules",
            resourceID: "/Users/heyufan/Projects/old-admin-portal/node_modules",
            sizeBytes: 1_180_000_000,
            inactiveDays: 142,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "项目「old-admin-portal」已 142 天未修改源码（阈值 30 天），且无运行进程/常驻服务占用",
            rebuildHint: "可通过 `npm ci` / `pnpm install` 一键恢复依赖",
            groupID: "project:/Users/heyufan/Projects/old-admin-portal",
            groupTitle: "休眠项目 · old-admin-portal（142 天未开发）",
            projectRoot: "/Users/heyufan/Projects/old-admin-portal",
            metadataNotes: ["语言/工具：Node.js", "源码已休眠：142 天", "活跃检测：无运行进程、Launchd 服务或容器挂载"]
        ),
        CleanupItem(
            id: "stale:/Users/heyufan/Projects/home-gateway-daemon/.venv",
            category: .staleProjectArtifacts,
            subcategory: "Python (.venv)",
            title: "home-gateway-daemon / .venv",
            targetPath: "/Users/heyufan/Projects/home-gateway-daemon/.venv",
            resourceID: "/Users/heyufan/Projects/home-gateway-daemon/.venv",
            sizeBytes: 640_000_000,
            inactiveDays: 195,
            risk: .protected,
            action: .advisoryOnly,
            recommendedSelected: false,
            reason: "项目已 195 天未修改，但检测到正在运行或已配置为本地服务，已自动保护",
            rebuildHint: "该目录正在被本地常驻服务使用，禁止自动清理",
            groupID: "project:/Users/heyufan/Projects/home-gateway-daemon",
            groupTitle: "休眠项目 · home-gateway-daemon（195 天未开发 · 运行中保护）",
            projectRoot: "/Users/heyufan/Projects/home-gateway-daemon",
            protectionReason: "依赖目录正在被使用：运行中进程 python3 (PID 4182) & Launchd (com.local.gateway)",
            metadataNotes: ["语言/工具：Python", "保护状态：活跃服务已锁定"]
        ),
        // 2a. Exact Duplicates (group with primary + copy)
        CleanupItem(
            id: "dup:9f82ab10:/Users/heyufan/Documents/Architecture-Slides-2026.pdf",
            category: .duplicateFiles,
            subcategory: "建议保留副本",
            title: "Architecture-Slides-2026.pdf",
            targetPath: "/Users/heyufan/Documents/Architecture-Slides-2026.pdf",
            resourceID: "/Users/heyufan/Documents/Architecture-Slides-2026.pdf",
            sizeBytes: 245_000_000,
            inactiveDays: 45,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: false,
            reason: "同组共 2 份完全一致文件（BLAKE3 校验一致），建议保留此份为主副本",
            rebuildHint: "移入废纸篓可随时还原，且同组至少保留 1 份主副本",
            groupID: "dup:9f82ab10:245000000",
            groupTitle: "完全一致文件 · Architecture-Slides-2026.pdf（共 2 份）",
            isGroupPrimary: true,
            metadataNotes: ["BLAKE3：9f82ab104c11…", "同组副本数：2"]
        ),
        CleanupItem(
            id: "dup:9f82ab10:/Users/heyufan/Downloads/Architecture-Slides-2026 (1).pdf",
            category: .duplicateFiles,
            subcategory: "完全重复副本",
            title: "Architecture-Slides-2026 (1).pdf",
            targetPath: "/Users/heyufan/Downloads/Architecture-Slides-2026 (1).pdf",
            resourceID: "/Users/heyufan/Downloads/Architecture-Slides-2026 (1).pdf",
            sizeBytes: 245_000_000,
            inactiveDays: 42,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "与主副本「Architecture-Slides-2026.pdf」字节 100% 一致，可安全移入废纸篓释放空间",
            rebuildHint: "移入废纸篓可随时还原，且同组至少保留 1 份主副本",
            groupID: "dup:9f82ab10:245000000",
            groupTitle: "完全一致文件 · Architecture-Slides-2026.pdf（共 2 份）",
            isGroupPrimary: false,
            metadataNotes: ["BLAKE3：9f82ab104c11…", "同组副本数：2"]
        ),
        // 2b. Multi-version Installers
        CleanupItem(
            id: "installer:/Users/heyufan/Downloads/Docker-4.38.1-arm64.dmg",
            category: .oldInstallers,
            subcategory: "最新安装包（保留）",
            title: "Docker-4.38.1-arm64.dmg",
            targetPath: "/Users/heyufan/Downloads/Docker-4.38.1-arm64.dmg",
            resourceID: "/Users/heyufan/Downloads/Docker-4.38.1-arm64.dmg",
            sizeBytes: 685_000_000,
            inactiveDays: 12,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: false,
            reason: "该组共 2 个安装包，此文件为最新版本（v4.38.1），默认保留",
            groupID: "installer:docker",
            groupTitle: "多版本安装包 · Docker（共 2 个）",
            isGroupPrimary: true,
            metadataNotes: ["软件归组：Docker", "识别版本：v4.38.1", "格式：.dmg"]
        ),
        CleanupItem(
            id: "installer:/Users/heyufan/Downloads/Docker-4.35.0-arm64.dmg",
            category: .oldInstallers,
            subcategory: "旧版本安装包 (.dmg)",
            title: "Docker-4.35.0-arm64.dmg",
            targetPath: "/Users/heyufan/Downloads/Docker-4.35.0-arm64.dmg",
            resourceID: "/Users/heyufan/Downloads/Docker-4.35.0-arm64.dmg",
            sizeBytes: 662_000_000,
            inactiveDays: 78,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "已存在更新版本安装包（v4.38.1），此旧版本（v4.35.0）可移入废纸篓",
            rebuildHint: "移入废纸篓可随时恢复",
            groupID: "installer:docker",
            groupTitle: "多版本安装包 · Docker（共 2 个）",
            isGroupPrimary: false,
            metadataNotes: ["软件归组：Docker", "识别版本：v4.35.0", "格式：.dmg"]
        ),
        // 3. Docker Slimming
        CleanupItem(
            id: "docker:image:8b3f29c1a014",
            category: .dockerSlimming,
            subcategory: "超期未用镜像",
            title: "pytorch/pytorch:2.4.0-cuda12.1",
            targetPath: "docker://image/8b3f29c1a014",
            resourceID: "sha256:8b3f29c1a014abcdef",
            sizeBytes: 4_850_000_000,
            inactiveDays: 112,
            risk: .safe,
            action: .dockerImageRemove,
            recommendedSelected: true,
            reason: "不被任何容器（含已停止容器）依赖，且已创建 112 天未更新（阈值 30 天）",
            rebuildHint: "若后续需要可通过 `docker pull` 重新拉取（不可移入废纸篓）",
            groupID: "docker:images",
            groupTitle: "Docker 闲置镜像（OrbStack）",
            metadataNotes: ["运行时：OrbStack", "Image ID：8b3f29c1a014", "容器依赖数：0"]
        ),
        CleanupItem(
            id: "docker:volume:old_pg15_staging_data",
            category: .dockerSlimming,
            subcategory: "孤立数据卷 (Volume)",
            title: "old_pg15_staging_data",
            targetPath: "docker://volume/old_pg15_staging_data",
            resourceID: "old_pg15_staging_data",
            sizeBytes: 1_920_000_000,
            risk: .reviewRequired,
            action: .dockerVolumeRemove,
            recommendedSelected: false,
            reason: "未被任何容器挂载的孤立数据卷；可能包含历史数据库或持久化数据，请确认不再需要后再清理",
            rebuildHint: "警告：Docker 数据卷删除不可撤销，无法从废纸篓找回",
            groupID: "docker:volumes",
            groupTitle: "Docker 孤立数据卷（OrbStack）",
            metadataNotes: ["运行时：OrbStack", "驱动：local", "容器挂载数：0"]
        ),
        CleanupItem(
            id: "docker:build_cache",
            category: .dockerSlimming,
            subcategory: "BuildKit 构建缓存",
            title: "Docker Buildx / BuildKit 构建缓存",
            targetPath: "docker://build-cache",
            resourceID: "docker:build_cache",
            sizeBytes: 2_340_000_000,
            risk: .safe,
            action: .dockerBuildCachePrune,
            recommendedSelected: true,
            reason: "镜像构建阶段产生的可回收缓存层，清理不影响任何已构建镜像和运行容器",
            rebuildHint: "下次执行 `docker build` 时会自动按需重新缓存层",
            metadataNotes: ["运行时：OrbStack", "执行命令：docker builder prune --force"]
        ),
        // 4a. Dev Tool Caches
        CleanupItem(
            id: "devcache:uv_cache",
            category: .devToolCaches,
            subcategory: "Python (uv)",
            title: "uv 包与 Wheel 缓存",
            targetPath: "/Users/heyufan/.cache/uv",
            resourceID: "/Users/heyufan/.cache/uv",
            sizeBytes: 2_680_000_000,
            inactiveDays: 5,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "Astral uv 全局包缓存，随项目增多容易累积数 GB 至数十 GB",
            rebuildHint: "下次运行 `uv sync` / `uv pip install` 自动重新拉取",
            metadataNotes: ["工具链：Python (uv)", "类型：全局包管理下载缓存"]
        ),
        // 4b. Xcode & Apple Dev
        CleanupItem(
            id: "xcode:derived:/Users/heyufan/Library/Developer/Xcode/DerivedData/OldApp-xyz",
            category: .xcodeAppleDev,
            subcategory: "Xcode DerivedData",
            title: "DerivedData · OldApp",
            targetPath: "/Users/heyufan/Library/Developer/Xcode/DerivedData/OldApp-xyz",
            resourceID: "/Users/heyufan/Library/Developer/Xcode/DerivedData/OldApp-xyz",
            sizeBytes: 3_150_000_000,
            inactiveDays: 38,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "Xcode 索引与增量编译缓存，已 38 天未更新（阈值 14 天），可安全清理",
            rebuildHint: "Xcode 打开工程编译时会自动重新生成 DerivedData",
            metadataNotes: ["闲置阈值：14 天"]
        ),
        // 4c. AI Models
        CleanupItem(
            id: "ai:hf:models--Qwen--Qwen2.5-14B-Instruct",
            category: .aiModelsAndCaches,
            subcategory: "Hugging Face 模型",
            title: "Qwen/Qwen2.5-14B-Instruct",
            targetPath: "/Users/heyufan/.cache/huggingface/hub/models--Qwen--Qwen2.5-14B-Instruct",
            resourceID: "/Users/heyufan/.cache/huggingface/hub/models--Qwen--Qwen2.5-14B-Instruct",
            sizeBytes: 8_940_000_000,
            inactiveDays: 64,
            risk: .reviewRequired,
            action: .moveToTrash,
            recommendedSelected: false,
            reason: "本地 Hugging Face 模型权重缓存（Qwen/Qwen2.5-14B-Instruct），若不再使用可移入废纸篓释放空间",
            rebuildHint: "移入废纸篓可还原；重新加载时可从 Hugging Face 重新下载",
            metadataNotes: ["仓库：Qwen/Qwen2.5-14B-Instruct"]
        ),
        // 4d. Orphaned App Leftovers
        CleanupItem(
            id: "orphan:/Users/heyufan/Library/Application Support/LegacySketchHelper",
            category: .orphanedAppLeftovers,
            subcategory: "Library/Application Support",
            title: "LegacySketchHelper",
            targetPath: "/Users/heyufan/Library/Application Support/LegacySketchHelper",
            resourceID: "/Users/heyufan/Library/Application Support/LegacySketchHelper",
            sizeBytes: 412_000_000,
            inactiveDays: 210,
            risk: .reviewRequired,
            action: .moveToTrash,
            recommendedSelected: false,
            reason: "在 ~/Library/Application Support 中发现疑似已卸载应用残留（启发式检测请人工确认）",
            rebuildHint: "移入废纸篓可随时还原",
            metadataNotes: ["位置：~/Library/Application Support", "置信度：启发式（需人工复核）"]
        ),
        // 4e. Large & Old Files
        CleanupItem(
            id: "large:/Users/heyufan/Downloads/ubuntu-22.04-desktop-arm64.iso",
            category: .largeOldFiles,
            subcategory: "陈旧大文件 (.iso)",
            title: "ubuntu-22.04-desktop-arm64.iso",
            targetPath: "/Users/heyufan/Downloads/ubuntu-22.04-desktop-arm64.iso",
            resourceID: "/Users/heyufan/Downloads/ubuntu-22.04-desktop-arm64.iso",
            sizeBytes: 2_180_000_000,
            inactiveDays: 165,
            risk: .reviewRequired,
            action: .moveToTrash,
            recommendedSelected: false,
            reason: "单个文件体积超过 500 MB 且已 165 天未修改（阈值 90 天），请按需确认是否归档或清理",
            rebuildHint: "移入废纸篓可随时还原",
            metadataNotes: ["文件格式：.iso", "距上次修改：165 天"]
        ),
        // 4f. System & App Caches + Advisory
        CleanupItem(
            id: "syscache:chrome_cache",
            category: .systemAndAppCaches,
            subcategory: "Google Chrome",
            title: "Chrome 网页与媒体缓存",
            targetPath: "/Users/heyufan/Library/Caches/Google/Chrome",
            resourceID: "/Users/heyufan/Library/Caches/Google/Chrome",
            sizeBytes: 790_000_000,
            inactiveDays: 1,
            risk: .safe,
            action: .moveToTrash,
            recommendedSelected: true,
            reason: "Chrome 临时网页缓存（不影响书签、密码与登录态），重新访问网页自动重建",
            rebuildHint: "可安全重建的缓存；移入废纸篓可撤销",
            metadataNotes: ["应用/来源：Google Chrome"]
        ),
        CleanupItem(
            id: "advisory:tm_snapshots",
            category: .systemAndAppCaches,
            subcategory: "Time Machine 本地快照",
            title: "检测到 3 个本地 Time Machine APFS 快照",
            targetPath: "/",
            resourceID: "advisory:tm_snapshots",
            sizeBytes: 0,
            risk: .protected,
            action: .advisoryOnly,
            recommendedSelected: false,
            reason: "本地快照会占用 macOS「可清除空间」，磁盘紧张时系统通常自动回收；如需立即释放可用 `tmutil deletelocalsnapshots` 按需清理",
            protectionReason: "系统快照只读提醒，需由用户在终端或时间机器中按需管理",
            metadataNotes: ["快照数量：3"]
        ),
    ]

    public static let sampleCleanupReport = makeReport(
        items: sampleCleanupItems,
        dockerRuntime: "OrbStack",
        dockerAvailable: true
    )

    public static func makeReport(
        items: [CleanupItem],
        dockerRuntime: String?,
        dockerAvailable: Bool
    ) -> CleanupScanReport {
        var summaries: [CategorySummary] = []
        var totalReclaimable: UInt64 = 0
        var safeReclaimable: UInt64 = 0

        for cat in CleanupCategory.allCases {
            var count: UInt32 = 0
            var bytes: UInt64 = 0
            var protectedCount: UInt32 = 0

            for item in items where item.category == cat {
                count += 1
                if item.risk == .protected || item.action == .advisoryOnly {
                    protectedCount += 1
                    continue
                }
                if item.isGroupPrimary { continue }
                bytes += item.sizeBytes
                if item.recommendedSelected {
                    safeReclaimable += item.sizeBytes
                }
            }
            totalReclaimable += bytes
            summaries.append(
                CategorySummary(
                    category: cat,
                    itemCount: count,
                    reclaimableBytes: bytes,
                    protectedCount: protectedCount,
                    statusNote: cat == .dockerSlimming
                        ? (dockerAvailable ? "已连接 \(dockerRuntime ?? "Docker")" : "Docker 未运行")
                        : nil
                )
            )
        }

        return CleanupScanReport(
            items: items,
            categorySummaries: summaries,
            totalReclaimableBytes: totalReclaimable,
            safeReclaimableBytes: safeReclaimable,
            scannedProjectRoots: ["/Users/heyufan/Projects"],
            scannedDirectories: ["/Users/heyufan/Documents", "/Users/heyufan/Downloads"],
            dockerRuntime: dockerRuntime,
            dockerAvailable: dockerAvailable,
            warnings: [],
            durationMs: 420
        )
    }

    public static let sampleItems: [SoftwareItem] = [
        SoftwareItem(
            id: "app:/Applications/Surge.app",
            name: "Surge",
            bundleID: "com.nssurge.surge-mac",
            version: "5.11.0",
            source: .appBundle,
            installPath: "/Applications/Surge.app",
            architecture: .appleSilicon,
            diskBytes: 68_400_000,
            isProtected: false,
            sparkleFeedURL: "https://sgupd.com/latest/appcast-signed.xml",
            lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 3600 * 12)
        ),
        SoftwareItem(
            id: "app:/Applications/Xcode.app",
            name: "Xcode",
            bundleID: "com.apple.dt.Xcode",
            version: "27.3",
            source: .appStore,
            installPath: "/Applications/Xcode.app",
            architecture: .universal,
            diskBytes: 12_800_000_000,
            isProtected: false,
            lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 3600 * 48)
        ),
        SoftwareItem(
            id: "app:/Applications/Raycast.app",
            name: "Raycast",
            bundleID: "com.raycast.macos",
            version: "1.95.0",
            source: .homebrewCask,
            installPath: "/Applications/Raycast.app",
            architecture: .appleSilicon,
            diskBytes: 185_000_000,
            isProtected: false,
            brewToken: "raycast",
            installedOnRequest: true,
            lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 3600 * 6)
        ),
        SoftwareItem(
            id: "brew:formula:ripgrep",
            name: "ripgrep",
            version: "14.1.1",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/ripgrep",
            architecture: .appleSilicon,
            diskBytes: 6_200_000,
            isProtected: false,
            brewToken: "ripgrep",
            installedOnRequest: true
        ),
        SoftwareItem(
            id: "brew:formula:just",
            name: "just",
            version: "1.60.0",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/just",
            architecture: .appleSilicon,
            diskBytes: 5_900_000,
            isProtected: false,
            brewToken: "just",
            installedOnRequest: true
        ),
        SoftwareItem(
            id: "app:/System/Applications/Safari.app",
            name: "Safari",
            bundleID: "com.apple.Safari",
            version: "19.4",
            source: .system,
            installPath: "/System/Applications/Safari.app",
            architecture: .appleSilicon,
            diskBytes: 42_000_000,
            isProtected: true
        ),
    ]

    public static let longNameItems: [SoftwareItem] = [
        SoftwareItem(
            id: "app:long-1",
            name: "Super Ultra Hyper Long Enterprise Productivity & Cloud Synchronization Suite Pro Max 2026 超长中文软件名称测试确保不会挤压右侧标签或导致窗口抖动",
            bundleID: "com.very-long-organization-subdomain.enterprise.productivity.suite.macos.universal.client.helper",
            version: "2026.12.23-beta.1029384+build.abcdef1234567890",
            source: .appBundle,
            installPath: "/Users/heyufan/Applications/Very Deeply Nested Organization Folder/Subfolder With Spaces/Another Level/SuperLongApplicationBundleNameWithManyWords.app",
            architecture: .universal,
            diskBytes: 48_920_000_000,
            isProtected: false
        ),
        SoftwareItem(
            id: "brew:cask:long-2",
            name: "jetbrains-toolbox-enterprise-edition-with-extended-plugin-marketplace-preview-channel",
            bundleID: "com.jetbrains.toolbox.enterprise.extended.preview.channel.macos",
            version: "2.9.4.55123-nightly-20261223",
            source: .homebrewCask,
            installPath: "/opt/homebrew/Caskroom/jetbrains-toolbox-enterprise-edition-with-extended-plugin-marketplace-preview-channel/2.9.4.55123",
            architecture: .appleSilicon,
            diskBytes: 912_400_000,
            isProtected: false,
            brewToken: "jetbrains-toolbox-enterprise"
        ),
        SoftwareItem(
            id: "brew:formula:long-3",
            name: "postgresql@18-with-pgvector-and-timescaledb-custom-tap-formula",
            version: "18.2.0_revision_99",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/postgresql@18-with-pgvector-and-timescaledb-custom-tap-formula/18.2.0_revision_99",
            architecture: .appleSilicon,
            diskBytes: 245_000_000,
            isProtected: false,
            brewToken: "postgresql@18",
            installedOnRequest: true
        ),
        SoftwareItem(
            id: "app:long-4",
            name: "极长中文应用程序名称测试工具箱（苹果芯片原生高速引擎专业旗舰版 2026 冬季更新）",
            bundleID: "cn.ohmymac.test.super-long-cjk-application-identifier.desktop",
            version: "9.99.999-rc.12",
            source: .appStore,
            installPath: "/Applications/极长中文应用程序名称测试工具箱（苹果芯片原生高速引擎专业旗舰版 2026 冬季更新）.app",
            architecture: .appleSilicon,
            diskBytes: 1_420_000_000,
            isProtected: true
        ),
    ]
}
