// 验证 CloudCleanupStore 扫描过滤、选择、实时上传预检、冻结快照驱逐与彻底删除确认门禁。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 模拟可控挂起扫描与结果下发的并发测试引擎，用于零休眠验证取消与扫描代际竞态。
final class ControlledCloudScanEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private var scanContinuations: [CheckedContinuation<CloudScanReport, any Error>] = []
  private var scanWaiters: [CheckedContinuation<Void, Never>] = []
  private var cancelledIDs: [String] = []
  private var startedCount = 0

  /// 等待指定次数的扫描请求进入挂起状态。
  func waitForStartedScans(_ target: Int) async {
    while lock.withLock({ startedCount < target }) {
      await withCheckedContinuation { cont in
        lock.withLock {
          if startedCount >= target {
            cont.resume()
          } else {
            scanWaiters.append(cont)
          }
        }
      }
    }
  }

  /// 唤醒指定序号的挂起扫描并返回指定报告。
  func resumeScan(at index: Int, with result: Result<CloudScanReport, any Error>) {
    let cont = lock.withLock { scanContinuations[index] }
    cont.resume(with: result)
  }

  /// 返回已收到取消通知的操作编号列表。
  func recordedCancelledOperationIDs() -> [String] {
    lock.withLock { cancelledIDs }
  }

  /// 返回占位引擎健康信息。
  func health() -> CoreHealthInfo {
    MockOhMyMacEngine.defaultHealth
  }

  /// 返回空缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] {
    []
  }

  /// 返回空软件扫描结果。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    []
  }

  /// 默认放行非系统测试路径。
  func validateRemovablePath(_ path: String) throws -> Bool {
    !path.hasPrefix("/System/")
  }

  /// 返回占位应用存储占用。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID,
      binaryBytes: 0,
      cacheBytes: 0,
      userDataBytes: 0,
      otherBytes: 0,
      artifacts: [],
      restrictedDirCount: 0
    )
  }

  /// 返回空全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0,
      totalOrphanBytes: 0,
      totalQuickCleanBytes: 0,
      appCacheSummaries: [],
      orphanGroups: [],
      quickCleanItems: [],
      restrictedDirCount: 0
    )
  }

  /// 返回空过期包列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    []
  }

  /// 返回占位升级结果。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    true
  }

  /// 记录取消操作编号并返回成功。
  func cancelOperation(operationID: String) -> Bool {
    lock.withLock { cancelledIDs.append(operationID) }
    return true
  }

  /// 挂起云盘扫描直到测试驱动显式放行，实现零定时休眠的竞态与取消确定性测试。
  func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    try await withCheckedThrowingContinuation { cont in
      let waiters = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
        startedCount += 1
        scanContinuations.append(cont)
        let pending = scanWaiters
        scanWaiters.removeAll()
        return pending
      }
      for waiter in waiters {
        waiter.resume()
      }
    }
  }
}

/// 模拟可控 iCloud 上传状态、驱逐失败与废纸篓结果的测试控制器。
final class StoreTestUbiquitousController: UbiquitousFileControlling, @unchecked Sendable {
  private let lock = NSLock()
  private var statuses: [String: UbiquitousItemStatus] = [:]
  private var failTrashForPaths: Set<String> = []
  private var evictedPaths: [String] = []
  private var trashedPaths: [String] = []

  /// 注册指定路径的模拟 iCloud 状态。
  func setStatus(_ status: UbiquitousItemStatus, forPath path: String) {
    lock.withLock { statuses[path] = status }
  }

  /// 标记指定路径在调用废纸篓时抛出失败异常。
  func setTrashFailure(forPath path: String) {
    lock.withLock { _ = failTrashForPaths.insert(path) }
  }

  /// 返回已调用驱逐与废纸篓的路径列表快照。
  func snapshot() -> (evicted: [String], trashed: [String]) {
    lock.withLock { (evictedPaths, trashedPaths) }
  }

  /// 返回指定路径预设的 iCloud 状态。
  func ubiquitousStatus(at url: URL) throws -> UbiquitousItemStatus {
    lock.withLock {
      statuses[url.path]
        ?? UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: true,
          hasUnresolvedConflicts: false,
          uploadingErrorDescription: nil,
          downloadState: .current
        )
    }
  }

  /// 记录驱逐调用路径。
  func evictUbiquitousItem(at url: URL) throws {
    lock.withLock { evictedPaths.append(url.path) }
  }

  /// 按配置抛出失败异常或模拟移除文件并返回废纸篓路径。
  func trashItem(at url: URL) throws -> URL {
    let shouldFail = lock.withLock { failTrashForPaths.contains(url.path) }
    if shouldFail {
      throw OhMyMacEngineError.operationFailed("Simulated trash failure")
    }
    lock.withLock { trashedPaths.append(url.path) }
    try? FileManager.default.removeItem(at: url)
    return URL(fileURLWithPath: "/Users/demo/.Trash/\(url.lastPathComponent)")
  }
}

/// 覆盖云盘工作台状态管理、过滤、驱逐冻结快照与并发代际取消逻辑的单元测试套件。
@MainActor
@Suite("Unit: FeatureCloudEmail CloudCleanupStore")
struct CloudCleanupStoreUnitTests {
  /// 构造包含本地与云端文件的沙盒目录并返回路径元组。
  func makeCloudSandbox() throws -> (
    root: URL, iCloudRoot: URL, cloudDocs: URL, cloudStorage: URL
  ) {
    let rawRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cloud-ui-unit-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true)
    let root = rawRoot.resolvingSymlinksInPath()
    let iCloudRoot = root.appendingPathComponent("Library/Mobile Documents", isDirectory: true)
    let cloudDocs = iCloudRoot.appendingPathComponent("com~apple~CloudDocs", isDirectory: true)
    let cloudStorage = root.appendingPathComponent("Library/CloudStorage", isDirectory: true)
    try FileManager.default.createDirectory(at: cloudDocs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(
      at: cloudStorage.appendingPathComponent("GoogleDrive-unit@example.com", isDirectory: true),
      withIntermediateDirectories: true
    )
    return (root, iCloudRoot, cloudDocs, cloudStorage)
  }

  /// 向指定沙盒文件写入非零字节块。
  func createFile(at url: URL, bytes: Int = 16_384) throws {
    try FileManager.default.createDirectory(
      at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try Data(repeating: 0x33, count: bytes).write(to: url, options: .atomic)
  }

  /// 验证提供方、下载态、体积阈值与搜索筛选以及全选清空状态按预期联动。
  @Test("Filters by provider, availability, size threshold, and search query accurately")
  func scanFilterAndSelectionBehavior() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = CloudCleanupStore(
      engine: engine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())

    await store.refresh()
    #expect(store.providers.count == 4)
    #expect(store.availabilityFilter == .downloadedOnly)
    #expect(store.filteredItems.allSatisfy { !$0.isDataless })

    store.availabilityFilter = .allIncludingCloudOnly
    #expect(store.filteredItems.contains(where: { $0.isDataless }))

    store.providerFilter = .iCloudDrive
    #expect(store.filteredItems.allSatisfy { $0.provider == .iCloudDrive })

    store.sizeThreshold = .over1GB
    #expect(
      store.filteredItems.allSatisfy { item in
        let size = item.isDataless ? item.logicalBytes : item.physicalBytes
        return size >= 1_000_000_000
      })

    store.searchText = "Keynote"
    #expect(store.filteredItems.count == 1)
    #expect(store.filteredItems[0].displayName.contains("Keynote"))

    store.selectAllFiltered()
    #expect(store.areAllFilteredSelected)
    #expect(store.selectedEvictableItems.count == 1)

    store.clearSelection()
    #expect(store.selectedItemIDs.isEmpty)

    store.resetFilters()
    #expect(store.providerFilter == .all)
    #expect(store.availabilityFilter == .allIncludingCloudOnly)
    #expect(store.sizeThreshold == .all)
    #expect(store.searchText.isEmpty)
  }

  /// 构造包含一项已上传与一项待上传 iCloud 条目的沙盒扫描报告。
  private func makeTwoItemICloudReport(
    uploadedURL: URL,
    pendingURL: URL,
    cloudDocs: URL
  ) -> (report: CloudScanReport, uploaded: CloudStorageItem, pending: CloudStorageItem) {
    let uploadedItem = CloudStorageItem(
      id: "cloud:icloud:uploaded",
      provider: .iCloudDrive,
      displayName: "UploadedVideo.mov",
      path: uploadedURL.path,
      relativePath: "UploadedVideo.mov",
      logicalBytes: 32_768,
      physicalBytes: 32_768,
      isDataless: false,
      supportsSafeEviction: true
    )
    let pendingItem = CloudStorageItem(
      id: "cloud:icloud:pending",
      provider: .iCloudDrive,
      displayName: "PendingDraft.key",
      path: pendingURL.path,
      relativePath: "PendingDraft.key",
      logicalBytes: 32_768,
      physicalBytes: 32_768,
      isDataless: false,
      supportsSafeEviction: true
    )
    let report = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .iCloudDrive,
          displayName: "iCloud Drive",
          mountPath: cloudDocs.path,
          downloadedFileCount: 2,
          datalessFileCount: 0,
          localPhysicalBytes: 65_536,
          cloudOnlyLogicalBytes: 0,
          totalLogicalBytes: 65_536,
          supportsSafeEviction: true
        )
      ],
      items: [uploadedItem, pendingItem],
      totalLocalPhysicalBytes: 65_536,
      totalCloudOnlyLogicalBytes: 0,
      totalDownloadedFiles: 2,
      totalDatalessFiles: 0
    )
    return (report, uploadedItem, pendingItem)
  }

  /// 验证安全驱逐确认弹窗冻结选区、隔离未上传保护项并在执行后仅驱逐已上传安全项。
  @Test(
    "Evict confirmation probes live upload state, excludes pending uploads, and freezes snapshot")
  func evictionPreflightAndFrozenSnapshotExecution() async throws {
    let sandbox = try makeCloudSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let uploadedFile = sandbox.cloudDocs.appendingPathComponent("UploadedVideo.mov")
    let pendingFile = sandbox.cloudDocs.appendingPathComponent("PendingDraft.key")
    try createFile(at: uploadedFile, bytes: 32_768)
    try createFile(at: pendingFile, bytes: 32_768)

    let controller = StoreTestUbiquitousController()
    controller.setStatus(
      UbiquitousItemStatus(
        isUbiquitousItem: true,
        isUploaded: true,
        hasUnresolvedConflicts: false,
        uploadingErrorDescription: nil,
        downloadState: .current
      ),
      forPath: uploadedFile.path
    )
    controller.setStatus(
      UbiquitousItemStatus(
        isUbiquitousItem: true,
        isUploaded: false,
        hasUnresolvedConflicts: false,
        uploadingErrorDescription: nil,
        downloadState: .current
      ),
      forPath: pendingFile.path
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let evictionService = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorage
    )
    let fixture = makeTwoItemICloudReport(
      uploadedURL: uploadedFile,
      pendingURL: pendingFile,
      cloudDocs: sandbox.cloudDocs
    )

    let store = CloudCleanupStore(
      engine: engine,
      evictionService: evictionService,
      initialReport: fixture.report,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    store.toggleSelection(for: fixture.uploaded)
    store.toggleSelection(for: fixture.pending)

    await store.requestEvictConfirmation()
    let confirmation = try #require(store.pendingEvictConfirmation)
    #expect(confirmation.safeRows.count == 1)
    #expect(confirmation.safeRows[0].item.id == fixture.uploaded.id)
    #expect(confirmation.blockedRows.count == 1)
    #expect(confirmation.blockedRows[0].check.blockReason == .notUploaded)
    #expect(store.cachedSafetyCheck(for: fixture.pending)?.blockReason == .notUploaded)
    #expect(store.isMutationLocked)

    store.requestDeleteConfirmation(for: [fixture.uploaded])
    #expect(store.pendingDeleteConfirmation == nil)
    store.clearSelection()
    #expect(store.selectedItemIDs.count == 2)

    await store.executeConfirmedEviction()

    #expect(store.pendingEvictConfirmation == nil)
    #expect(controller.snapshot().evicted == [uploadedFile.path])
    #expect(store.report?.totalDownloadedFiles == 1)
    #expect(store.report?.totalDatalessFiles == 1)
    #expect(store.cachedSafetyCheck(for: fixture.uploaded) == nil)
    let updatedUploaded = store.report?.items.first(where: { $0.id == fixture.uploaded.id })
    #expect(updatedUploaded?.isDataless == true)
    #expect(updatedUploaded?.physicalBytes == 0)
  }

  /// 验证彻底删除确认门禁拒绝未勾选云端风险确认的提交、展示内联错误并在确认后正确移除。
  @Test("Delete confirmation gate enforces explicit acknowledgement and keeps sheet open on error")
  func deleteConfirmationGateAndInlineErrors() async throws {
    let sandbox = try makeCloudSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let targetFile = sandbox.cloudDocs.appendingPathComponent("TrashMe.zip")
    try createFile(at: targetFile, bytes: 16_384)

    let controller = StoreTestUbiquitousController()
    controller.setTrashFailure(forPath: targetFile.path)

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let evictionService = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorage
    )
    let item = CloudStorageItem(
      id: "cloud:icloud:trashme",
      provider: .iCloudDrive,
      displayName: "TrashMe.zip",
      path: targetFile.path,
      relativePath: "TrashMe.zip",
      logicalBytes: 16_384,
      physicalBytes: 16_384,
      isDataless: false,
      supportsSafeEviction: true
    )
    let report = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .iCloudDrive,
          displayName: "iCloud Drive",
          mountPath: sandbox.cloudDocs.path,
          downloadedFileCount: 1,
          localPhysicalBytes: 16_384,
          totalLogicalBytes: 16_384,
          supportsSafeEviction: true
        )
      ],
      items: [item],
      totalLocalPhysicalBytes: 16_384,
      totalDownloadedFiles: 1
    )

    let store = CloudCleanupStore(
      engine: engine,
      evictionService: evictionService,
      initialReport: report,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    store.requestDeleteConfirmation(for: [item])
    #expect(store.pendingDeleteConfirmation?.items.count == 1)

    await store.executeConfirmedDelete(acknowledgedCloudLoss: false)
    #expect(store.pendingDeleteConfirmation != nil)
    #expect(store.sheetErrorMessage != nil)
    #expect(controller.snapshot().trashed.isEmpty)

    await store.executeConfirmedDelete(acknowledgedCloudLoss: true)
    #expect(store.pendingDeleteConfirmation != nil)
    #expect(store.sheetErrorMessage?.contains("Simulated trash failure") == true)

    let succeedingController = StoreTestUbiquitousController()
    let succeedingService = ICloudEvictionService(
      engine: engine,
      controller: succeedingController,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorage
    )
    let cleanStore = CloudCleanupStore(
      engine: engine,
      evictionService: succeedingService,
      initialReport: report,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    cleanStore.requestDeleteConfirmation(for: [item])
    await cleanStore.executeConfirmedDelete(acknowledgedCloudLoss: true)
    #expect(cleanStore.pendingDeleteConfirmation == nil)
    #expect(cleanStore.report?.items.isEmpty == true)
    #expect(succeedingController.snapshot().trashed == [targetFile.path])
  }

  /// 验证并发重启扫描会取消上一代任务并严格丢弃过期扫描结果而不污染最新状态。
  @Test("Concurrent scan restart cancels prior operation and ignores stale generation results")
  func concurrentScanCancellationAndGenerationIsolation() async {
    let engine = ControlledCloudScanEngine()
    let store = CloudCleanupStore(
      engine: engine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())

    store.startScan()
    await engine.waitForStartedScans(1)
    #expect(store.isScanning)
    #expect(store.hasActiveOperations)

    store.startScan()
    await engine.waitForStartedScans(2)
    #expect(engine.recordedCancelledOperationIDs().count == 1)

    let freshReport = CloudScanReport(
      providers: [],
      items: [],
      totalLocalPhysicalBytes: 42_000,
      totalDownloadedFiles: 1
    )
    let staleReport = CloudScanReport(
      providers: [],
      items: [],
      totalLocalPhysicalBytes: 999_999,
      totalDownloadedFiles: 99
    )

    engine.resumeScan(at: 1, with: .success(freshReport))
    for _ in 0..<200 where store.isScanning {
      await Task.yield()
    }
    #expect(!store.isScanning)
    #expect(store.totalLocalPhysicalBytes == 42_000)

    engine.resumeScan(at: 0, with: .success(staleReport))
    for _ in 0..<20 {
      await Task.yield()
    }
    #expect(store.totalLocalPhysicalBytes == 42_000)
  }
}
