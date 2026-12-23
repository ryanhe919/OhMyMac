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

    public init(
        items: [SoftwareItem] = MockOhMyMacEngine.sampleItems,
        health: CoreHealthInfo = MockOhMyMacEngine.defaultHealth,
        scanError: String? = nil,
        simulatedDelayMs: UInt64 = 120
    ) {
        self.mockItems = items
        self.mockHealth = health
        self.scanError = scanError
        self.simulatedDelayMs = simulatedDelayMs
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
                simulatedDelayMs: simulatedDelayMs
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

    public static let defaultHealth = CoreHealthInfo(
        engineVersion: "0.1.0",
        rustTarget: "aarch64-macos",
        hostArch: "aarch64",
        registeredProviders: ["app_bundle", "homebrew"],
        uptimeMs: 1_240
    )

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
            isProtected: false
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
            isProtected: false
        ),
        SoftwareItem(
            id: "brew:cask:raycast",
            name: "raycast",
            bundleID: "com.raycast.macos",
            version: "1.95.0",
            source: .homebrewCask,
            installPath: "/opt/homebrew/Caskroom/raycast",
            architecture: .appleSilicon,
            diskBytes: 185_000_000,
            isProtected: false
        ),
        SoftwareItem(
            id: "brew:formula:ripgrep",
            name: "ripgrep",
            version: "14.1.1",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/ripgrep",
            architecture: .appleSilicon,
            diskBytes: 6_200_000,
            isProtected: false
        ),
        SoftwareItem(
            id: "brew:formula:just",
            name: "just",
            version: "1.60.0",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/just",
            architecture: .appleSilicon,
            diskBytes: 5_900_000,
            isProtected: false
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
            isProtected: false
        ),
        SoftwareItem(
            id: "brew:formula:long-3",
            name: "postgresql@18-with-pgvector-and-timescaledb-custom-tap-formula",
            version: "18.2.0_revision_99",
            source: .homebrewFormula,
            installPath: "/opt/homebrew/Cellar/postgresql@18-with-pgvector-and-timescaledb-custom-tap-formula/18.2.0_revision_99",
            architecture: .appleSilicon,
            diskBytes: 245_000_000,
            isProtected: false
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
