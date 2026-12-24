// 高危操作二次确认门禁、应用治理动作与升级后自动清理测试。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Testing

/// 记录应用治理、版本固定与缓存清理调用的测试引擎。
private final class GovernanceRecordingEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let items: [SoftwareItem]
  let lock = NSLock()
  private(set) var pinnedCalls: [(String, Bool, Bool)] = []
  private(set) var cleanedTokens: [String] = []
  private(set) var launchToggleCalls: [(String, Bool)] = []
  private(set) var tccResetCalls: [(String, String)] = []
  private(set) var defaultsClearedBundles: [String] = []

  /// 初始化治理记录模拟引擎。
  init(items: [SoftwareItem]) { self.items = items }

  /// 返回默认核心健康信息。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 声明测试环境中 Homebrew 可用。
  func isHomebrewInstalled() -> Bool { true }

  /// 声明测试环境中 mas 工具可用。
  func isMasInstalled() -> Bool { true }

  /// 返回预设软件条目列表。
  func cachedSoftware() -> [SoftwareItem] { items }

  /// 返回预设软件扫描结果。
  func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws
    -> [SoftwareItem]
  { items }

  /// 允许指定路径执行移除校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空的应用存储占用分解。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0,
      artifacts: [])
  }

  /// 返回预设的应用后台启动项记录。
  func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
    [
      LaunchItemRecord(
        id: "la1", label: "com.docker.helper",
        plistPath: "/Users/test/Library/LaunchAgents/com.docker.helper.plist",
        scope: .userAgent, isDisabled: false, isLoaded: true)
    ]
  }

  /// 记录启动项启停调用并返回成功。
  func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    lock.withLock { launchToggleCalls.append((request.label, request.enabled)) }
    return true
  }

  /// 记录隐私权限重置调用并返回成功。
  func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    lock.withLock { tccResetCalls.append((service, bundleID)) }
    return true
  }

  /// 记录偏好设置缓存清理调用并返回成功。
  func clearAppDefaultsCache(bundleID: String) async throws -> Bool {
    lock.withLock { defaultsClearedBundles.append(bundleID) }
    return true
  }

  /// 返回空的全局空间扫描报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [],
      orphanGroups: [], quickCleanItems: [])
  }

  /// 返回空的过期软件列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 模拟常规升级成功完成。
  func runBrewUpgrade(
    operationID: String, tokens: [String], isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 记录版本固定状态变更调用并返回成功。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
    lock.withLock { pinnedCalls.append((token, isCask, pin)) }
    return true
  }

  /// 记录升级后自动清理缓存的包名并返回成功。
  func runBrewCleanupTokens(
    operationID: String, tokens: [String], onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    lock.withLock { cleanedTokens.append(contentsOf: tokens) }
    return true
  }

  /// 模拟取消正在执行的操作。
  func cancelOperation(operationID: String) -> Bool { true }
}

extension OhMyMacVisualTests {
  /// 验证高危操作二次确认门禁、启动项与隐私治理、版本固定、自动清理及筛选裁剪行为。
  @Test(
    "All high-risk actions require secondary confirmation and Top 1/2/3 governance + auto-clean + batch prune behave safely"
  )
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

    let tmpRules = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-store-rules-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: tmpRules) }

    let engine = GovernanceRecordingEngine(items: [app, formula])
    let store = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      updateRulesStore: UpdateRulesStore(fileURL: tmpRules),
      initialItems: [app, formula],
      initialUpdateStatuses: [
        app.id: .updateAvailable(
          latestVersion: "4.41.0", channel: .caskCatalog,
          execution: .brewCaskAdopt(token: "docker", requiresAdmin: false, forceOverwrite: true)),
        formula.id: .updateAvailable(
          latestVersion: "14.2.0", channel: .homebrewFormula,
          execution: .brewUpgrade(token: "ripgrep", isCask: false)),
      ]
    )

    store.requestUpgradeConfirmation(for: [app])
    #expect(store.pendingHighRiskAction != nil)
    #expect(store.pendingHighRiskAction?.riskLevel == .destructive)
    #expect(!store.isUpgrading)
    store.cancelPendingHighRiskAction()
    #expect(store.pendingHighRiskAction == nil)

    store.requestOpenUpgradeInTerminal(for: formula)
    #expect(store.pendingHighRiskAction?.copyableCommand?.contains("ripgrep") == true)
    store.cancelPendingHighRiskAction()

    await store.loadGovernance(for: app)
    let launchRec = try #require(store.launchItemsByAppID[app.id]?.first)
    store.requestToggleLaunchItem(app: app, record: launchRec, enabled: false)
    #expect(store.pendingHighRiskAction != nil)
    store.confirmPendingHighRiskAction()
    try await Self.waitForGovernanceCompletion(store) { engine.launchToggleCalls.count == 1 }
    #expect(engine.launchToggleCalls.count == 1)
    #expect(engine.launchToggleCalls.first?.0 == "com.docker.helper")
    #expect(engine.launchToggleCalls.first?.1 == false)

    let tccRec = TccPermissionRecord(
      service: "kTCCServiceScreenCapture", tccutilServiceName: "ScreenCapture", displayName: "屏幕录制",
      symbolName: "rectangle", allowed: true, scope: .system, settingsURL: nil)
    store.requestResetTccPermission(app: app, permission: tccRec)
    #expect(
      store.pendingHighRiskAction?.copyableCommand
        == "/usr/bin/tccutil reset ScreenCapture com.docker.docker")
    store.confirmPendingHighRiskAction()
    try await Self.waitForGovernanceCompletion(store) { engine.tccResetCalls.count == 1 }
    #expect(engine.tccResetCalls.count == 1)
    #expect(engine.tccResetCalls.first?.0 == "ScreenCapture")

    await store.toggleBrewPin(for: formula)
    #expect(engine.pinnedCalls.count == 1)
    #expect(engine.pinnedCalls.first?.0 == "ripgrep")

    store.autoCleanBrewCacheAfterUpgrade = true
    await store.upgradeItems([formula])
    #expect(engine.cleanedTokens == ["ripgrep"])

    store.batchSelectedAppIDs = [app.id, formula.id]
    store.selectedFilter = .brewFormula
    store.reconcileSelection()
    #expect(store.batchSelectedAppIDs == [formula.id])
  }

  /// 等待治理异步任务完全结束并满足预期调用条件。
  private static func waitForGovernanceCompletion(
    _ store: SoftwareStore,
    condition: () -> Bool
  ) async throws {
    for _ in 0..<250 {
      if condition() && !store.isExecutingGovernanceAction {
        return
      }
      try await Task.sleep(for: .milliseconds(20))
    }
  }
}
