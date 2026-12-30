// 扩展与插件加载筛选、PlugInKit 启停控制、Apple 只读安全保护及可逆移入废纸篓单元测试。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Synchronization
import Testing

/// 记录扩展启停与活动落盘调用的轻量扩展测试引擎包装器。
private final class RecordingExtensionsEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private let base: MockOhMyMacEngine
  private var toggleCallsStorage: [(extensionID: String, identifier: String, enabled: Bool)] = []
  private var recordedActivitiesStorage: [NewActivityEvent] = []

  /// 使用内置模拟引擎与可选自定义扩展清单及扫描延迟初始化记录型测试引擎。
  init(inventory: ExtensionInventory? = nil, scanDelayMs: UInt64 = 0) {
    let mock = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    self.base = mock
    self.customInventory = inventory
    self.scanDelayMs = scanDelayMs
  }

  private let customInventory: ExtensionInventory?
  private let scanDelayMs: UInt64

  var toggleCalls: [(extensionID: String, identifier: String, enabled: Bool)] {
    lock.withLock { toggleCallsStorage }
  }

  var recordedActivities: [NewActivityEvent] {
    lock.withLock { recordedActivitiesStorage }
  }

  /// 返回基础模拟引擎健康状态。
  func health() -> CoreHealthInfo { base.health() }

  /// 返回缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }

  /// 透传模拟软件扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }

  /// 透传路径安全护栏校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try base.validateRemovablePath(path)
  }

  /// 透传应用存储明细分析。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }

  /// 透传全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await base.scanGlobalSpace()
  }

  /// 透传 Homebrew 过期列表查询。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
  }

  /// 透传 Homebrew 升级调用。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    true
  }

  /// 透传任务取消调用。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }

  /// 返回自定义或默认预置扩展清单并按配置模拟异步扫描延迟。
  func scanExtensions() async throws -> ExtensionInventory {
    if scanDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(scanDelayMs))
    }
    if let customInventory {
      return customInventory
    }
    return try await base.scanExtensions()
  }

  /// 记录启停参数并转发至模拟引擎执行保护校验。
  func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult {
    lock.withLock {
      toggleCallsStorage.append((extensionID, identifier, enabled))
    }
    return try await base.toggleExtension(
      extensionID: extensionID,
      identifier: identifier,
      enabled: enabled
    )
  }

  /// 透传扩展移除安全护栏校验。
  func validateRemovableExtension(_ item: ExtensionItem) throws -> Bool {
    try base.validateRemovableExtension(item)
  }

  /// 捕获并记录写入持久化活动历史的事件载荷。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    lock.withLock {
      recordedActivitiesStorage.append(event)
    }
    return try base.recordActivity(event)
  }
}

extension SoftwareStoreUnitTests {
  /// 验证扩展盘点加载、六组分类筛选计数、关键字检索与隐藏 Apple 内置过滤。
  @Test("Extensions load, category filters, search, and Apple built-in filter work accurately")
  func extensionsLoadFilterAndSearch() async throws {
    let engine = RecordingExtensionsEngine()
    let store = makeTestStore(items: [], engine: engine)

    await store.loadExtensions()
    let inventory = try #require(store.extensionInventory)
    #expect(inventory.items.count == 14)
    #expect(store.extensionCount(for: .all) == 14)
    #expect(store.extensionCount(for: .appExtensions) == 3)
    #expect(store.extensionCount(for: .browserExtensions) == 3)
    #expect(store.extensionCount(for: .audioPlugins) == 2)
    #expect(store.extensionCount(for: .spotlightAndQuickLook) == 2)
    #expect(store.extensionCount(for: .systemCustomization) == 4)

    store.selectedExtensionFilter = .browserExtensions
    #expect(store.filteredExtensions.count == 3)
    #expect(store.filteredExtensions.allSatisfy { $0.category == .browserExtension })

    store.selectedExtensionFilter = .all
    store.hideAppleBuiltInExtensions = true
    #expect(store.filteredExtensions.count == 13)
    #expect(store.filteredExtensions.allSatisfy { $0.scope != .appleBuiltIn })

    store.hideAppleBuiltInExtensions = false
    store.searchText = "Valhalla"
    #expect(store.filteredExtensions.count == 1)
    #expect(store.filteredExtensions.first?.category == .audioPlugin)

    store.searchText = "Firefox"
    #expect(store.filteredExtensions.count == 1)
    #expect(store.filteredExtensions.first?.browserName == "Firefox")
  }

  /// 验证第三方 PlugInKit 扩展在线启停可更新内存状态、计数并输出反馈文案。
  @Test("Toggling third-party PlugInKit extension updates enabled state and counts")
  func toggleThirdPartyPluginkitExtensionSucceeds() async throws {
    let engine = RecordingExtensionsEngine()
    let store = makeTestStore(items: [], engine: engine)
    await store.loadExtensions()

    let telegram = try #require(
      store.extensionInventory?.items.first {
        $0.identifier == "ru.keepcoder.Telegram.TelegramShare"
      }
    )
    let beforeEnabled = try #require(store.extensionInventory?.enabledCount)
    #expect(telegram.isEnabled)
    #expect(telegram.canToggle)

    await store.toggleExtension(telegram, enabled: false)
    #expect(engine.toggleCalls.count == 1)
    #expect(engine.toggleCalls.first?.enabled == false)
    let updated = try #require(
      store.extensionInventory?.items.first { $0.id == telegram.id }
    )
    #expect(!updated.isEnabled)
    #expect(store.extensionInventory?.enabledCount == beforeEnabled - 1)
    #expect(store.extensionStatusMessage != nil)
    #expect(store.lastError == nil)
  }

  /// 验证 Apple 内置受保护扩展、系统级插件与浏览器托管扩展均严禁启停或直接移除。
  @Test("Security: Apple built-in, system, and browser-managed extensions block mutation")
  func securityProtectedAndReadOnlyExtensionsBlockToggleAndRemoval() async throws {
    let engine = RecordingExtensionsEngine()
    let store = makeTestStore(items: [], engine: engine)
    await store.loadExtensions()

    let items = try #require(store.extensionInventory?.items)
    let appleBuiltIn = try #require(items.first { $0.scope == .appleBuiltIn })
    #expect(appleBuiltIn.isProtected)
    #expect(!appleBuiltIn.canToggle)
    #expect(!appleBuiltIn.canRemove)

    await store.toggleExtension(appleBuiltIn, enabled: false)
    #expect(engine.toggleCalls.isEmpty)
    #expect(store.lastError != nil)

    store.dismissError()
    store.requestRemoveExtension(appleBuiltIn)
    #expect(store.pendingExtensionRemoval == nil)
    #expect(store.lastError != nil)

    let systemPane = try #require(items.first { $0.name == "Wacom Tablet" })
    store.dismissError()
    store.requestRemoveExtension(systemPane)
    #expect(store.pendingExtensionRemoval == nil)
    #expect(store.lastError != nil)

    let chromeExt = try #require(items.first { $0.browserName == "Google Chrome" })
    store.dismissError()
    store.requestRemoveExtension(chromeExt)
    #expect(store.pendingExtensionRemoval == nil)
    #expect(store.lastError != nil)

    let forgedApple = ExtensionItem(
      id: "forged:apple",
      name: "Forged Apple",
      identifier: "com.apple.forged.plugin",
      category: .quickLookPlugin,
      scope: .user,
      path: "/Users/demo/Library/QuickLook/Forged.qlgenerator",
      canRemove: true,
      isProtected: false
    )
    store.dismissError()
    store.requestRemoveExtension(forgedApple)
    #expect(store.pendingExtensionRemoval == nil)
    #expect(store.lastError != nil)
  }

  /// 验证用户级非受保护插件经确认后通过废纸篓可逆移除并写入应用管理活动历史。
  @Test("Removable user plugin moves safely to Trash and records applications ActivityEvent")
  func removeUserPluginMovesToTrashAndRecordsActivity() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ext-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let canonicalRoot = tempRoot.resolvingSymlinksInPath()
    let pluginURL = canonicalRoot.appendingPathComponent("SynthDemo.qlgenerator", isDirectory: true)
    try FileManager.default.createDirectory(at: pluginURL, withIntermediateDirectories: true)
    try Data(repeating: 0x2A, count: 4096).write(
      to: pluginURL.appendingPathComponent("payload.bin")
    )

    let removableItem = ExtensionItem(
      id: "quick_look_plugin:\(pluginURL.path)",
      name: "SynthDemo",
      identifier: "com.demo.synthql",
      category: .quickLookPlugin,
      scope: .user,
      path: pluginURL.path,
      version: "1.0.0",
      sizeBytes: 4096,
      isEnabled: true,
      canToggle: false,
      canRemove: true,
      isProtected: false
    )
    let engine = RecordingExtensionsEngine(
      inventory: ExtensionInventory.rebuilt(items: [removableItem])
    )
    let store = makeTestStore(items: [], engine: engine)
    let trashedURLs = Mutex<[URL]>([])
    store.extensionTrashMover = { path, validator in
      let trashed = try MacOSHostServices.moveToTrash(path: path, validatedBy: validator)
      trashedURLs.withLock { $0.append(trashed) }
      return trashed
    }
    defer {
      let cleanup = trashedURLs.withLock { $0 }
      for url in cleanup {
        try? FileManager.default.removeItem(at: url)
      }
    }

    await store.loadExtensions()
    store.requestRemoveExtension(removableItem)
    #expect(store.pendingExtensionRemoval?.item.id == removableItem.id)

    await store.confirmRemovePendingExtension()
    #expect(store.pendingExtensionRemoval == nil)
    #expect(!FileManager.default.fileExists(atPath: pluginURL.path))
    #expect(store.extensionInventory?.items.isEmpty == true)
    #expect(store.lastTrashReceipt?.movedCount == 1)
    #expect(store.lastTrashReceipt?.freedBytes == 4096)
    #expect(store.lastError == nil)

    let activity = try #require(engine.recordedActivities.last)
    #expect(activity.module == .applications)
    #expect(activity.action == "remove_extension")
    #expect(activity.status == .succeeded)
    #expect(activity.reclaimedBytes == 4096)
    #expect(activity.itemCount == 1)
  }

  /// 验证在途扩展扫描在落盘前若发生较新的启停变更则不会用过期快照覆盖最新状态。
  @Test("In-flight extension scan does not overwrite fresher toggle mutation")
  func inFlightExtensionScanDoesNotClobberToggleMutation() async throws {
    let staleItem = ExtensionItem(
      id: "pluginkit:com.demo.share",
      name: "Demo Share",
      identifier: "com.demo.share",
      category: .appExtensionAndWidget,
      scope: .system,
      path: "/Applications/Demo.app/Contents/PlugIns/DemoShare.appex",
      isEnabled: true,
      canToggle: true,
      canRemove: false,
      isProtected: false
    )
    let staleInventory = ExtensionInventory.rebuilt(items: [staleItem])
    let engine = RecordingExtensionsEngine(inventory: staleInventory, scanDelayMs: 120)
    let store = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialExtensionInventory: staleInventory, mutationBus: WorkspaceMutationBus()
    )

    let scanTask = Task { await store.loadExtensions(force: true) }
    try await Task.sleep(for: .milliseconds(25))
    await store.toggleExtension(staleItem, enabled: false)
    await scanTask.value

    let current = try #require(
      store.extensionInventory?.items.first { $0.id == staleItem.id }
    )
    #expect(!current.isEnabled)
  }
}
