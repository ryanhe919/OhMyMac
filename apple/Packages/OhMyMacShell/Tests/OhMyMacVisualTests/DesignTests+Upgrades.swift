// 批量更新队列调度、管理员密码会话复用与跨渠道升级派发测试。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Testing

/// 记录逐项升级批次并模拟失败隔离的测试引擎。
private final class RecordingUpgradeEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let items: [SoftwareItem]
  private let lock = NSLock()
  private(set) var invokedTokenBatches: [[String]] = []
  var onTokenStarted: (@Sendable (String) -> Void)?

  /// 初始化记录型批量升级测试引擎。
  init(items: [SoftwareItem]) {
    self.items = items
  }

  /// 返回默认核心健康信息。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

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

  /// 返回包含 Homebrew 缓存项的全局空间报告。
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
        )
      ]
    )
  }

  /// 返回包含待重试条目的过期软件列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    [
      BrewOutdatedEntry(
        token: "cloc", isCask: false, installedVersions: ["2.10"], currentVersion: "2.12")
    ]
  }

  /// 记录调用批次并模拟单包下载进度、失败隔离与完成事件。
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
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "$ brew upgrade \(token)",
        progress: 0.05))
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "stderr",
        line: "==> Fetching downloads for: \(token)", progress: 0.18))
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "progress",
        line: "正在下载 \(token)（已下载 12.0 MB · 4.0 MB/s）", progress: 0.32))
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "progress",
        line: "正在下载 \(token)（已下载 28.0 MB · 5.2 MB/s）", progress: 0.48))
    try? await Task.sleep(for: .milliseconds(35))
    if token == "cloc" {
      onLog?(
        OperationLogEvent(
          operationID: operationID, stream: "stderr", line: "Error: checksum mismatch for cloc")
      )
      onLog?(
        OperationLogEvent(
          operationID: operationID, stream: "status", line: "Homebrew 升级失败", progress: 0.0,
          isFinished: true, succeeded: false))
      return false
    }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "stdout",
        line: "==> Pouring \(token)--latest.bottle.tar.gz", progress: 0.82))
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "Homebrew 升级完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 模拟取消正在执行的更新操作。
  func cancelOperation(operationID: String) -> Bool { true }
}

/// 模拟同一更新任务内两次请求管理员密码的测试引擎。
private final class TwoStepSudoEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let item: SoftwareItem
  let lock = NSLock()
  private(set) var receivedPasswords: [String?] = []

  /// 初始化两阶段提权模拟引擎。
  init(item: SoftwareItem) { self.item = item }

  /// 返回默认核心健康信息。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 返回单项预设软件列表。
  func cachedSoftware() -> [SoftwareItem] { [item] }

  /// 返回单项预设软件扫描结果。
  func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws
    -> [SoftwareItem]
  { [item] }

  /// 允许指定路径移除校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空的应用存储占用分解。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0,
      artifacts: [])
  }

  /// 返回空的全局空间扫描报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [],
      orphanGroups: [], quickCleanItems: [])
  }

  /// 返回空的过期软件清单。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 在后台线程连续触发两次管理员密码回调并记录输入结果。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    await withCheckedContinuation { cont in
      DispatchQueue.global(qos: .userInitiated).async {
        let p1 = onSudoPrompt?(
          SudoPromptRequest(operationID: operationID, prompt: "Password:", attempt: 1))
        guard let p1 else {
          self.lock.withLock { self.receivedPasswords.append(nil) }
          cont.resume(returning: false)
          return
        }
        let p2 = onSudoPrompt?(
          SudoPromptRequest(operationID: operationID, prompt: "Password:", attempt: 2))
        self.lock.withLock {
          self.receivedPasswords.append(p1)
          self.receivedPasswords.append(p2)
        }
        cont.resume(returning: p1 == "valid-admin-pw" && p2 == "valid-admin-pw")
      }
    }
  }

  /// 模拟取消正在执行的操作。
  func cancelOperation(operationID: String) -> Bool { true }
}

/// 记录常规升级与路线 A 纳管升级调用明细的测试引擎。
private final class RouteRecordingEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let items: [SoftwareItem]
  let lock = NSLock()
  private(set) var upgradedTokens: [String] = []
  private(set) var adoptedCasks: [(token: String, appdir: String?)] = []

  /// 初始化路由记录模拟引擎。
  init(items: [SoftwareItem]) { self.items = items }

  /// 返回默认核心健康信息。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 声明测试环境中 Homebrew 可用。
  func isHomebrewInstalled() -> Bool { true }

  /// 返回预设软件列表。
  func cachedSoftware() -> [SoftwareItem] { items }

  /// 返回预设软件扫描结果。
  func scanSoftware(onProgress: (@Sendable (ScanProgressEvent) -> Void)?) async throws
    -> [SoftwareItem]
  { items }

  /// 允许指定路径移除校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空的应用存储占用分解。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0,
      artifacts: [])
  }

  /// 返回空的全局空间扫描报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [],
      orphanGroups: [], quickCleanItems: [])
  }

  /// 返回空的过期软件清单。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 记录常规 Homebrew 升级调用并回调完成日志。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    lock.withLock { upgradedTokens.append(contentsOf: tokens) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "Homebrew 升级完成", progress: 1.0,
        isFinished: true, succeeded: true))
    return true
  }

  /// 记录 Cask 纳管更新调用并回调完成日志。
  func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    lock.withLock { adoptedCasks.append((token, appdir)) }
    onLog?(
      OperationLogEvent(
        operationID: operationID, stream: "status", line: "Homebrew Cask 纳管并更新完成",
        progress: 1.0, isFinished: true, succeeded: true))
    return true
  }

  /// 模拟取消正在执行的操作。
  func cancelOperation(operationID: String) -> Bool { true }
}

extension OhMyMacVisualTests {
  /// 验证批量更新逐包串行执行、状态隔离、进度过滤及升级期缓存保护。
  @Test(
    "Batch brew upgrade executes per-token with distinct states, in-place progress heartbeat, failure isolation, and Homebrew cache guard"
  )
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
      id: "brew:formula:openjdk@21", name: "openjdk@21", version: "21.0.13.0.3",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/openjdk@21", brewToken: "openjdk@21",
      installedOnRequest: true
    )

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
      await store.upgradeItems([act, cloc, jdk])
    }

    for _ in 0..<25 {
      if case .running(_, let p) = store.upgradeItemStates[act.id],
        case .queued(let pos, let total) = store.upgradeItemStates[jdk.id]
      {
        if p >= 0.05 && pos == 3 && total == 3 {
          observedActRunningAndJdkQueued = true
        }
      }
      if store.isUpgrading
        && store.selectedSpaceArtifacts().allSatisfy({ $0.category != .homebrewCache })
      {
        observedBrewCacheExcludedWhileUpgrading = true
      }
      try await Task.sleep(for: .milliseconds(10))
    }

    await upgradeTask.value

    #expect(engine.invokedTokenBatches == [["act"], ["cloc"], ["openjdk@21"]])
    #expect(observedActRunningAndJdkQueued)
    #expect(observedBrewCacheExcludedWhileUpgrading)

    if case .failed(let msg) = store.upgradeItemStates[cloc.id] {
      #expect(msg.contains("checksum mismatch"))
    } else {
      Issue.record(
        "Expected cloc to retain .failed state, got \(String(describing: store.upgradeItemStates[cloc.id]))"
      )
    }
    #expect(store.upgradeCompletedCount == 2)

    let progressLines = store.operationLogs.filter { $0.stream == "progress" }
    #expect(progressLines.isEmpty)
  }

  /// 验证管理员授权弹窗的密码校验、队列内会话复用及任务结束后清零机制。
  @Test(
    "Sudo askpass sheet validates before closing, reuses in-memory session across multi-step cask, and clears on finish"
  )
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

    let engine = TwoStepSudoEngine(item: prosys)
    let store = SoftwareStore(engine: engine, autoRefreshOnAppear: false, initialItems: [prosys])
    store.sudoPasswordValidator = { candidate in
      candidate == "valid-admin-pw" ? .valid : .incorrectPassword
    }
    defer { store.cancelActiveUpgrade() }

    let run1 = Task { @MainActor in
      await store.upgradeItems([prosys])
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

    let run2 = Task { @MainActor in
      await store.upgradeItems([prosys])
    }
    for _ in 0..<300 where store.pendingSudoPrompt == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    try #require(store.pendingSudoPrompt != nil)
    store.cancelSudoPrompt(openInTerminal: false)
    await run2.value
    #expect(engine.receivedPasswords.last == Optional<String>.none)
  }

  /// 验证统一更新队列准确派发常规升级与路线 A 纳管升级任务。
  @Test(
    "Unified upgrade queue dispatches existing Brew, Route A Cask adoption, and respects selection counts"
  )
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
}
