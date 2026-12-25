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
  public let metricsMock = MockMetricsState()
  private let mockItems: [SoftwareItem]
  private let mockHealth: CoreHealthInfo
  private var mockCleanupConfig: CleanupConfig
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
  private let scanError: String?
  private let simulatedDelayMs: UInt64

  var smartCareScanError: String? { scanError }
  var smartCareSimulatedDelayMs: UInt64 { simulatedDelayMs }
  var extensionsScanError: String? { scanError }
  var extensionsSimulatedDelayMs: UInt64 { simulatedDelayMs }
  private let mockOutdated: [BrewOutdatedEntry]
  private let mockMasOutdated: [MasOutdatedEntry]
  private let homebrewAvailable: Bool
  private let masAvailable: Bool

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

  /// 返回模拟引擎的健康信息
  public func health() -> CoreHealthInfo {
    mockHealth
  }

  /// 返回模拟环境中的 Homebrew 可用状态
  public func isHomebrewInstalled() -> Bool {
    homebrewAvailable
  }

  /// 返回模拟环境中的 mas 工具可用状态
  public func isMasInstalled() -> Bool {
    masAvailable
  }

  /// 返回模拟环境中的 Mac App Store 过期列表
  public func checkMasOutdated() async throws -> [MasOutdatedEntry] {
    mockMasOutdated
  }

  /// 返回指定应用的模拟后台启动项列表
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
      )
    ]
  }

  /// 返回当前内存缓存的模拟软件清单
  public func cachedSoftware() -> [SoftwareItem] {
    mockItems
  }

  /// 模拟异步扫描已安装软件并按阶段推送进度事件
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

  /// 模拟异步补齐未知应用条目的静态代码签名与公证状态
  public func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem] {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(simulatedDelayMs, 60)))
    }
    let requested = appIDs.map(Set.init)
    return mockItems.map { item in
      guard item.isAppBundleCandidate else { return item }
      if let requested, !requested.contains(item.id) { return item }
      if item.codeSignStatus != .unknown && item.notarizationStatus != .unknown {
        return item
      }
      if item.source == .system {
        return item.withSecurityMetadata(
          codeSignStatus: .signedValid,
          signingTeamID: nil,
          notarizationStatus: .systemBuiltIn
        )
      }
      return item.withSecurityMetadata(
        codeSignStatus: .signedValid,
        signingTeamID: item.signingTeamID ?? "MOCKTEAM01",
        notarizationStatus: .notarized
      )
    }
  }

  /// 校验模拟移除路径是否合法且不属于受保护路径
  public func validateRemovablePath(_ path: String) throws -> Bool {
    if path.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      throw OhMyMacEngineError.invalidArgument("路径不能为空")
    }
    if path.hasPrefix("/System/") || path == "/" || path == "/Applications"
      || path.contains("/.git")
    {
      throw OhMyMacEngineError.protectedPath("受保护的系统路径不可修改：\(path)")
    }
    return true
  }

  /// 获取当前内存中的模拟深度清理配置
  public func cleanupConfig() -> CleanupConfig {
    stateLock.withLock { mockCleanupConfig }
  }

  /// 更新并返回内存中的模拟深度清理配置
  public func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
    stateLock.withLock {
      mockCleanupConfig = config
      return config
    }
  }

  /// 向模拟深度清理配置追加忽略路径并返回最新配置
  public func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    stateLock.withLock {
      if !mockCleanupConfig.ignoredPaths.contains(pathOrID) {
        mockCleanupConfig.ignoredPaths.append(pathOrID)
      }
      return mockCleanupConfig
    }
  }

  /// 返回最近一次缓存的模拟深度清理报告
  public func cachedCleanupReport() -> CleanupScanReport? {
    stateLock.withLock { mockCleanupReport }
  }

  /// 模拟执行深度清理扫描并按配置过滤返回汇总报告
  public func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    let effective = config ?? cleanupConfig()
    let report = cachedCleanupReport() ?? Self.emptyCleanupReport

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
    stateLock.withLock { mockCleanupReport = rebuilt }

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

  /// 模拟执行单项命令行清理任务并返回成功结果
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

  /// 生成指定应用的模拟存储占用明细报告
  public func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    let item = mockItems.first(where: { $0.id == appID }) ?? Self.sampleItems[0]
    let binary = item.diskBytes ?? 280_000_000
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let artifacts = Self.makeSampleAppArtifacts(
      appID: appID,
      item: item,
      binaryBytes: binary,
      home: home
    )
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

  /// 生成全局磁盘缓存与孤立残留的模拟扫描报告
  public func scanGlobalSpace() async throws -> GlobalSpaceReport {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    return GlobalSpaceReport(
      totalCacheBytes: 2_800_000_000,
      totalOrphanBytes: 996_000_000,
      totalQuickCleanBytes: 861_500_000,
      appCacheSummaries: Self.makeSampleAppCacheSummaries(home: home),
      orphanGroups: Self.makeSampleOrphanGroups(home: home),
      quickCleanItems: Self.makeSampleQuickCleanItems(home: home),
      restrictedDirCount: 2
    )
  }

  /// 返回模拟环境中的 Homebrew 过期软件包列表
  public func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    mockOutdated
  }

  /// 模拟执行 Homebrew 软件包升级并推送阶段日志
  public func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let joined = tokens.joined(separator: " ")
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status",
        line: "$ brew upgrade \(isCask ? "--cask " : "")\(joined)", progress: 0.1))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "stdout", line: "==> Downloading \(joined)...",
        progress: 0.45))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "stdout", line: "==> Verifying SHA-256 checksum...",
        progress: 0.78))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "Homebrew 升级完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟执行独立应用纳管至 Homebrew Cask 的安装更新流程
  public func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let flag = forceOverwrite ? "--force" : "--adopt"
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "$ brew install --cask \(flag) \(token)",
        progress: 0.1))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "stdout", line: "==> Installing Cask \(token)",
        progress: 0.82))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "Homebrew Cask 纳管并更新完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟执行 Homebrew 软件包安装并推送结果日志
  public func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status",
        line: "$ brew install \(isCask ? "--cask " : "")\(token)", progress: 0.1))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "Homebrew 安装完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟执行 Mac App Store 批量更新并推送结果日志
  public func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let ids = appIDs.map(String.init).joined(separator: " ")
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "$ mas upgrade \(ids)", progress: 0.1))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "App Store 软件更新完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟执行单个 Mac App Store 应用安装并推送结果日志
  public func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "$ mas install \(appID)", progress: 0.1))
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "App Store 软件更新完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟执行系统 pkg 安装包安装并推送结果日志
  public func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status",
        line: "$ sudo -A /usr/sbin/installer -verboseR -pkg '\(pkgPath)' -target /", progress: 0.70)
    )
    if simulatedDelayMs > 0 { try await Task.sleep(for: .milliseconds(simulatedDelayMs)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "系统安装包更新完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟取消正在执行的操作并记录取消编号供长耗时任务感知
  public func cancelOperation(operationID: String) -> Bool {
    _ = stateLock.withLock {
      mockCancelledOperationIDs.insert(operationID)
    }
    return true
  }
}
