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
    private let scanError: String?
    private let simulatedDelayMs: UInt64
    private let mockOutdated: [BrewOutdatedEntry]
    private let mockMasOutdated: [MasOutdatedEntry]
    private let homebrewAvailable: Bool
    private let masAvailable: Bool

    public init(
        items: [SoftwareItem] = MockOhMyMacEngine.sampleItems,
        health: CoreHealthInfo = MockOhMyMacEngine.defaultHealth,
        scanError: String? = nil,
        simulatedDelayMs: UInt64 = 120,
        outdated: [BrewOutdatedEntry] = MockOhMyMacEngine.sampleBrewOutdated,
        masOutdated: [MasOutdatedEntry] = [],
        homebrewInstalled: Bool = true,
        masInstalled: Bool = false
    ) {
        self.mockItems = items
        self.mockHealth = health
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
                scanError: nil,
                simulatedDelayMs: simulatedDelayMs
            )
        case .error(let message):
            self.init(
                items: Self.sampleItems,
                health: Self.defaultHealth,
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
        if path.hasPrefix("/System/") || path == "/" || path == "/Applications" {
            throw OhMyMacEngineError.protectedPath("受保护的系统路径不可修改：\(path)")
        }
        return true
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
