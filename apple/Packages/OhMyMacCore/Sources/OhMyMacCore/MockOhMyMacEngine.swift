// 提供用于界面预览、单元测试和视觉边界验证的内存模拟核心引擎
import Foundation

/// 内存态模拟引擎实现
public final class MockOhMyMacEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  /// 预置模拟运行场景类型
  public enum Scenario: Sendable {
    case populated
    case empty
    case longNames
    case error(String)
  }

  let stateLock = NSLock()
  public let spaceLensMock = MockSpaceLensState()
  public let clutterMock = MockClutterState()
  public let shredderMock = MockShredderState()
  public let similarImagesMock = MockSimilarImagesState()
  public let protectionMock = MockProtectionState()
  public let privacyMock = MockPrivacyState()
  public let malwareMock = MockMalwareState()
  public let realtimeProtectionMock = MockRealtimeProtectionState()
  public let cloudMock = MockCloudState()
  public let metricsMock = MockMetricsState()
  public let browserCareMock = MockBrowserCareState()
  public let daemonMock = MockDaemonState()
  let mockItems: [SoftwareItem]
  let mockHealth: CoreHealthInfo
  var mockCleanupConfig: CleanupConfig
  var mockCleanupReport: CleanupScanReport?
  var mockActivityEvents: [ActivityEvent]
  var mockIgnoreRules: [IgnoreRule]
  var mockSmartCarePreferences: SmartCarePreferences
  var mockSmartCareReport: SmartCareReport?
  var mockHealthScore: MacHealthScore
  var mockMaintenanceOverview: MaintenanceOverview
  var mockExtensionInventory: ExtensionInventory
  var mockStartupInventory: GlobalStartupInventory
  var mockProcessSnapshot: ProcessSnapshot
  var mockMailRunning: Bool
  var mockCancelledOperationIDs: Set<String>
  let scanError: String?
  let simulatedDelayMs: UInt64

  var smartCareScanError: String? { scanError }
  var smartCareSimulatedDelayMs: UInt64 { simulatedDelayMs }
  var extensionsScanError: String? { scanError }
  var extensionsSimulatedDelayMs: UInt64 { simulatedDelayMs }
  let mockOutdated: [BrewOutdatedEntry]
  let mockMasOutdated: [MasOutdatedEntry]
  let homebrewAvailable: Bool
  let masAvailable: Bool

  /// 按指定模拟数据集和开关参数初始化模拟引擎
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
    masInstalled: Bool = false,
    smartCareReport: SmartCareReport? = MockOhMyMacEngine.sampleSmartCareReport,
    healthScore: MacHealthScore = MockOhMyMacEngine.sampleHealthScore
  ) {
    self.mockItems = items
    self.mockHealth = health
    self.mockCleanupConfig = cleanupConfig
    self.mockCleanupReport = cleanupReport
    self.mockActivityEvents = Self.sampleActivityEvents
    self.mockIgnoreRules = Self.sampleIgnoreRules
    self.mockSmartCarePreferences = SmartCarePreferences()
    self.mockSmartCareReport = smartCareReport
    self.mockHealthScore = healthScore
    self.mockMaintenanceOverview = Self.sampleMaintenanceOverview
    self.mockExtensionInventory = Self.makeSampleExtensionInventory()
    self.mockStartupInventory = Self.sampleStartupInventory
    self.mockProcessSnapshot = Self.sampleProcessSnapshot
    self.mockMailRunning = false
    self.mockCancelledOperationIDs = []
    self.scanError = scanError
    self.simulatedDelayMs = simulatedDelayMs
    self.mockOutdated = outdated
    self.mockMasOutdated = masOutdated
    self.homebrewAvailable = homebrewInstalled
    self.masAvailable = masInstalled
  }

  /// 按预置测试场景便捷初始化模拟引擎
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
        outdated: [],
        smartCareReport: Self.emptySmartCareReport,
        healthScore: Self.emptyHealthScore
      )
      self.mockActivityEvents = []
      self.mockExtensionInventory = ExtensionInventory()
      self.mockStartupInventory = Self.emptyStartupInventory
      self.mockProcessSnapshot = Self.emptyProcessSnapshot
      self.clutterMock.configureEmpty()
      self.protectionMock.configureEmpty()
      self.privacyMock.configureEmpty()
      self.malwareMock.configureEmpty()
      self.realtimeProtectionMock.configureEmpty()
      self.cloudMock.configureEmpty()
      self.browserCareMock.configureEmpty()
      self.daemonMock.configureEmpty()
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
}
