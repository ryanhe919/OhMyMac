// 覆盖本地云盘类型枚举、主题色、格式化工具、自动加载、驱逐与删除异常回退及跨模块同步全部边界路径的单元测试。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI
import Testing

@testable import FeatureCloudEmail

/// 模拟按预设结果返回或抛错的可编程本地云盘扫描引擎。
private final class ProgrammableCloudScanEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let base: MockOhMyMacEngine
  private let lock = NSLock()
  private var nextError: (any Error)?
  private var customReport: CloudScanReport?
  private var scanCount = 0

  /// 初始化可编程本地云盘扫描引擎。
  init(base: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)) {
    self.base = base
  }

  /// 配置下一次云盘扫描抛出的错误。
  func setNextError(_ error: (any Error)?) {
    lock.withLock { nextError = error }
  }

  /// 配置下一次云盘扫描返回的自定义报告。
  func setCustomReport(_ report: CloudScanReport?) {
    lock.withLock { customReport = report }
  }

  /// 返回累计执行的云盘扫描次数。
  func recordedScanCount() -> Int {
    lock.withLock { scanCount }
  }

  /// 返回基础引擎健康信息。
  func health() -> CoreHealthInfo { base.health() }
  /// 返回基础引擎缓存软件。
  func cachedSoftware() -> [SoftwareItem] { base.cachedSoftware() }
  /// 委托基础引擎扫描软件。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await base.scanSoftware(onProgress: onProgress)
  }
  /// 放行测试路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool { !path.hasPrefix("/System/") }
  /// 委托基础引擎检查应用占用。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await base.inspectAppStorage(appID: appID)
  }
  /// 委托基础引擎扫描全局空间。
  func scanGlobalSpace() async throws -> GlobalSpaceReport { try await base.scanGlobalSpace() }
  /// 委托基础引擎查询过期包。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await base.checkBrewOutdated(greedy: greedy)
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
  /// 转发取消操作。
  func cancelOperation(operationID: String) -> Bool {
    base.cancelOperation(operationID: operationID)
  }
  /// 转发活动记录写入。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try base.recordActivity(event)
  }
  /// 转发云盘驱逐路径对账。
  func reconcileEvictedCloudPaths(evictedPaths: [String]) throws -> SmartCareReport? {
    try base.reconcileEvictedCloudPaths(evictedPaths: evictedPaths)
  }
  /// 转发移除路径对账。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    try base.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }

  /// 执行可注入报错与自定义报告的本地云盘扫描。
  func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    let outcome = lock.withLock { () -> (error: (any Error)?, report: CloudScanReport?) in
      scanCount += 1
      let err = nextError
      nextError = nil
      return (err, customReport)
    }
    if let err = outcome.error {
      throw err
    }
    if let report = outcome.report {
      return report
    }
    return try await base.scanCloudStorage(request, operationID: operationID)
  }
}

/// 在主线程按单调时钟等待条件成立，用于验证无休眠异步扫描完成。
@MainActor
func waitForCloudCondition(
  timeout: Duration = .seconds(3),
  pollInterval: Duration = .milliseconds(10),
  condition: @MainActor () -> Bool
) async -> Bool {
  let clock = ContinuousClock()
  let deadline = clock.now.advanced(by: timeout)
  while !condition() {
    if clock.now >= deadline {
      return false
    }
    try? await Task.sleep(for: pollInterval)
  }
  return true
}

/// 覆盖本地云盘类型、格式化、异常驱逐/删除与跨模块同步分支的单元测试套件。
@MainActor
@Suite("Coverage: FeatureCloudEmail CloudCleanupStore & Types")
struct CloudCleanupCoverageTests {
  /// 验证本地云盘全部枚举元数据、冻结确认体积估算、格式化边界与提供方主题色映射。
  @Test("CloudCleanupTypes enums, confirmation byte estimates, formatting, and theme tints")
  func cloudTypesConfirmationEstimatesAndThemeTints() {
    for mode in CloudWorkspaceMode.allCases {
      #expect(mode.id == mode.rawValue)
      #expect(!mode.displayName.isEmpty)
    }
    for provider in CloudProviderKind.allCases {
      let filter = CloudProviderFilter.from(provider)
      #expect(filter.id == filter.rawValue)
      #expect(filter.providerKind == provider)
      #expect(!filter.displayName.isEmpty)
    }
    #expect(CloudProviderFilter.all.providerKind == nil)
    #expect(!CloudProviderFilter.all.displayName.isEmpty)

    for avail in CloudAvailabilityFilter.allCases {
      #expect(avail.id == avail.rawValue)
      #expect(!avail.displayName.isEmpty)
      #expect(!avail.systemImage.isEmpty)
    }
    for threshold in CloudSizeThreshold.allCases {
      #expect(threshold.id == threshold.rawValue)
      #expect(!threshold.displayName.isEmpty)
    }
    #expect(CloudSizeThreshold.over10MB.minBytes == 10_000_000)
    #expect(CloudSizeThreshold.over100MB.minBytes == 100_000_000)
    #expect(CloudSizeThreshold.over500MB.minBytes == 500_000_000)
    #expect(CloudSizeThreshold.over1GB.minBytes == 1_000_000_000)

    let itemA = CloudStorageItem(
      id: "i-a", provider: .iCloudDrive, displayName: "A.mov", path: "/tmp/A.mov",
      relativePath: "A.mov", logicalBytes: 300, physicalBytes: 250, isDataless: false,
      supportsSafeEviction: true
    )
    let itemB = CloudStorageItem(
      id: "i-b", provider: .iCloudDrive, displayName: "B.mov", path: "/tmp/B.mov",
      relativePath: "B.mov", logicalBytes: 500, physicalBytes: 400, isDataless: false,
      supportsSafeEviction: true
    )
    let rowA = CloudEvictionPreflightRow(
      item: itemA,
      check: CloudEvictionSafetyCheck(path: itemA.path, canEvict: true, physicalBytes: 280)
    )
    let rowB = CloudEvictionPreflightRow(
      item: itemB,
      check: CloudEvictionSafetyCheck(path: itemB.path, canEvict: true, physicalBytes: 0)
    )
    let rowBlocked = CloudEvictionPreflightRow(
      item: itemA,
      check: CloudEvictionSafetyCheck(
        path: itemA.path, canEvict: false, blockReason: .notUploaded, physicalBytes: 250
      )
    )
    #expect(rowA.id == itemA.id)
    let evictConf = CloudEvictConfirmation(rows: [rowA, rowB, rowBlocked])
    #expect(evictConf.safeRows.count == 2)
    #expect(evictConf.blockedRows.count == 1)
    #expect(evictConf.estimatedReclaimBytes == 680)

    let delConf = CloudDeleteConfirmation(items: [itemA, itemB])
    #expect(delConf.estimatedLocalBytes == 650)
    #expect(delConf.estimatedLogicalBytes == 800)

    #expect(CloudFormatting.formatBytes(0) == "0 B")
    #expect(CloudFormatting.formatBytes(512) == "512 B")
    #expect(CloudFormatting.formatBytes(12_000) == "12 KB")
    #expect(CloudFormatting.formatBytes(5_500_000) == "5.5 MB")
    #expect(CloudFormatting.formatBytes(2_500_000_000) == "2.50 GB")
    #expect(!CloudFormatting.formatAgeDays(0).isEmpty)
    #expect(!CloudFormatting.formatAgeDays(15).isEmpty)

    #expect(RemoteCloudProvider.googleDrive.remoteThemeTint == OhMyMacTheme.safeEmerald)
    #expect(RemoteCloudProvider.oneDrive.remoteThemeTint == OhMyMacTheme.storeIndigo)
    #expect(RemoteCloudProvider.dropbox.remoteThemeTint == OhMyMacTheme.caskViolet)
    #expect(
      CloudProviderKind.allCases.map(\.cloudThemeTint).count == CloudProviderKind.allCases.count)
    #expect(
      MailProviderPresetKind.allCases.map(\.mailThemeTint).count
        == MailProviderPresetKind.allCases.count)
  }

  /// 验证自动加载幂等、反选、无安全可驱逐项提示、全受阻驱逐报错、取消确认补刷外部移除、QuickLook 选中回退与扫描报错/取消分支。
  @Test(
    "CloudCleanupStore loadIfNeeded, eviction guards, cancel flush, QuickLook fallback, and scan errors"
  )
  func cloudStoreLoadGuardsQuickLookAndScanErrors() async throws {
    let engine = ProgrammableCloudScanEngine()
    var previewed: [String] = []
    let store = CloudCleanupStore(
      engine: engine,
      autoScanOnAppear: true,
      mutationBus: WorkspaceMutationBus(),
      quickLookPreviewer: { path in
        previewed.append(path)
        return true
      }
    )

    #expect(store.restrictedDirCount == 0)
    #expect(store.totalCloudOnlyLogicalBytes == 0)
    store.loadIfNeeded()
    store.loadIfNeeded()
    let loaded = await waitForCloudCondition { !store.isScanning && store.report != nil }
    #expect(loaded)
    #expect(engine.recordedScanCount() == 1)

    let firstLocal = try #require(store.filteredItems.first { !$0.isDataless })
    store.toggleSelection(for: firstLocal)
    #expect(store.selectedItemIDs.contains(firstLocal.id))
    store.toggleSelection(for: firstLocal)
    #expect(!store.selectedItemIDs.contains(firstLocal.id))

    store.focusedItemID = nil
    #expect(!store.quickLookFocusedItem())
    store.toggleSelection(for: firstLocal)
    store.focusedItemID = nil
    #expect(store.quickLookFocusedItem())
    #expect(previewed == [firstLocal.path])

    store.clearSelection()
    await store.requestEvictConfirmation(for: [])
    #expect(store.pendingEvictConfirmation == nil)
    #expect(store.noticeSeverity == .warning)
    #expect(store.lastNotice != nil)
    store.dismissNotice()
    #expect(store.lastNotice == nil)

    let blockedRow = CloudEvictionPreflightRow(
      item: firstLocal,
      check: CloudEvictionSafetyCheck(
        path: firstLocal.path, canEvict: false, blockReason: .unresolvedConflicts,
        physicalBytes: 1_024
      )
    )
    store.pendingEvictConfirmation = CloudEvictConfirmation(rows: [blockedRow])
    await store.executeConfirmedEviction()
    #expect(store.sheetErrorMessage == L10n.tr("cloud.evict.sheet.noneSafeError"))
    store.cancelEvictConfirmation()
    #expect(store.pendingEvictConfirmation == nil)
    #expect(store.sheetErrorMessage == nil)

    store.requestDeleteConfirmation(for: [firstLocal])
    store.cancelDeleteConfirmation()
    #expect(store.pendingDeleteConfirmation == nil)

    store.focusedItemID = "stale-focused-id"
    engine.setCustomReport(CloudScanReport(providers: [], items: [], restrictedDirCount: 3))
    await store.refresh()
    #expect(store.focusedItemID == nil)
    #expect(store.restrictedDirCount == 3)

    engine.setNextError(CancellationError())
    await store.refresh()
    #expect(!store.isScanning)
    #expect(store.lastError == nil)

    engine.setNextError(OhMyMacEngineError.operationFailed("Cloud provider index unavailable"))
    await store.refresh()
    #expect(!store.isScanning)
    #expect(store.lastError?.contains("Cloud provider index unavailable") == true)
    store.dismissError()
    #expect(store.lastError == nil)
  }

  /// 构造包含 OneDrive 与 Dropbox 两套挂载卷及下载文件的本地云盘同步测试报告夹具。
  private func makeDualProviderSyncFixture() -> (
    report: CloudScanReport,
    itemA: CloudStorageItem,
    itemB: CloudStorageItem
  ) {
    let oneDriveMount = "/Users/demo/Library/CloudStorage/OneDrive-Personal"
    let dropboxMount = "/Users/demo/Library/CloudStorage/Dropbox"
    let itemA = CloudStorageItem(
      id: "sync:a", provider: .oneDrive, displayName: "A.zip",
      path: "\(oneDriveMount)/A.zip", relativePath: "A.zip",
      logicalBytes: 50_000, physicalBytes: 50_000, isDataless: false, supportsSafeEviction: true
    )
    let itemB = CloudStorageItem(
      id: "sync:b", provider: .dropbox, displayName: "B.zip",
      path: "\(dropboxMount)/B.zip", relativePath: "B.zip",
      logicalBytes: 60_000, physicalBytes: 60_000, isDataless: false, supportsSafeEviction: true
    )
    let report = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .oneDrive, displayName: "OneDrive", mountPath: oneDriveMount,
          downloadedFileCount: 1, localPhysicalBytes: 50_000, totalLogicalBytes: 50_000
        ),
        CloudProviderSummary(
          provider: .dropbox, displayName: "Dropbox", mountPath: dropboxMount,
          downloadedFileCount: 1, localPhysicalBytes: 60_000, totalLogicalBytes: 60_000
        ),
      ],
      items: [itemA, itemB],
      totalLocalPhysicalBytes: 110_000,
      totalDownloadedFiles: 2
    )
    return (report, itemA, itemB)
  }

  /// 验证驱逐与彻底删除在全已消失、混合失联剪枝及部分成功告警场景下的确认窗与横幅行为。
  @Test("CloudCleanupStore sync handles alreadyGone-only, mixed prune, and partial warnings")
  func cloudSyncAlreadyGoneAndPartialNotices() async {
    let engine = ProgrammableCloudScanEngine()
    let fixture = makeDualProviderSyncFixture()
    let store = CloudCleanupStore(
      engine: engine,
      initialWorkspaceMode: .localDrives,
      initialReport: fixture.report,
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )

    store.pendingEvictConfirmation = CloudEvictConfirmation(rows: [
      CloudEvictionPreflightRow(
        item: fixture.itemA,
        check: CloudEvictionSafetyCheck(
          path: fixture.itemA.path, canEvict: true, physicalBytes: 50_000
        )
      )
    ])
    await store.applyEvictExecutionResult(
      CloudEvictReport(
        outcomes: [
          CloudEvictItemOutcome(
            path: fixture.itemA.path, succeeded: false, blockedReason: .missingFile
          )
        ],
        evictedCount: 0,
        blockedCount: 0,
        failedCount: 0,
        alreadyGoneCount: 1
      )
    )
    #expect(store.pendingEvictConfirmation == nil)
    #expect(store.noticeSeverity == .info)

    await store.applyEvictExecutionResult(
      CloudEvictReport(
        outcomes: [
          CloudEvictItemOutcome(path: fixture.itemB.path, succeeded: true, bytesReclaimed: 60_000),
          CloudEvictItemOutcome(
            path: "/tmp/blocked", succeeded: false, blockedReason: .notUploaded),
        ],
        evictedCount: 1,
        blockedCount: 1,
        failedCount: 0,
        alreadyGoneCount: 1,
        totalReclaimedBytes: 60_000
      )
    )
    #expect(store.noticeSeverity == .warning)

    store.pendingDeleteConfirmation = CloudDeleteConfirmation(items: [fixture.itemA, fixture.itemB])
    await store.applyDeleteExecutionResult(
      CloudTrashReport(
        outcomes: [
          CloudTrashItemOutcome(path: fixture.itemA.path, succeeded: false, alreadyGone: true),
          CloudTrashItemOutcome(
            path: fixture.itemB.path, succeeded: false, error: "Permission denied"
          ),
        ],
        trashedCount: 0,
        failedCount: 1,
        alreadyGoneCount: 1
      )
    )
    #expect(store.pendingDeleteConfirmation?.items.map(\.id) == [fixture.itemB.id])
    #expect(store.sheetErrorMessage == "Permission denied")

    await store.applyDeleteExecutionResult(
      CloudTrashReport(
        outcomes: [
          CloudTrashItemOutcome(path: fixture.itemB.path, succeeded: false, alreadyGone: true)
        ],
        trashedCount: 0,
        failedCount: 0,
        alreadyGoneCount: 1
      )
    )
    #expect(store.pendingDeleteConfirmation == nil)
    #expect(store.noticeSeverity == .info)

    await store.applyDeleteExecutionResult(
      CloudTrashReport(
        outcomes: [
          CloudTrashItemOutcome(path: fixture.itemA.path, succeeded: true, bytesReclaimed: 50_000),
          CloudTrashItemOutcome(path: fixture.itemB.path, succeeded: false, error: "Locked"),
        ],
        trashedCount: 1,
        failedCount: 1,
        alreadyGoneCount: 1,
        totalReclaimedBytes: 50_000
      )
    )
    #expect(store.noticeSeverity == .warning)
  }

  /// 验证远端 OneDrive/Dropbox 变更事件在空闲时立即刷新、在变更锁期间置位并在解锁后补刷。
  @Test("Remote cloud change bus events trigger immediate and deferred local sync refreshes")
  func cloudSyncRemoteProviderImmediateAndDeferredRefresh() async {
    let engine = ProgrammableCloudScanEngine()
    let bus = WorkspaceMutationBus()
    let fixture = makeDualProviderSyncFixture()
    engine.setCustomReport(fixture.report)
    let store = CloudCleanupStore(
      engine: engine,
      initialWorkspaceMode: .localDrives,
      initialReport: fixture.report,
      autoScanOnAppear: false,
      mutationBus: bus
    )

    let scansBefore = engine.recordedScanCount()
    bus.publish(.remoteCloudChanged(source: .cloud, provider: .oneDrive, trashedCount: 1))
    let refreshed = await waitForCloudCondition {
      !store.isScanning && engine.recordedScanCount() == scansBefore + 1
    }
    #expect(refreshed)

    store.pendingDeleteConfirmation = CloudDeleteConfirmation(items: [fixture.itemB])
    bus.publish(.remoteCloudChanged(source: .cloud, provider: .dropbox, trashedCount: 1))
    #expect(store.needsLocalSyncRefresh)
    store.cancelDeleteConfirmation()
    let deferredRefresh = await waitForCloudCondition {
      !store.isScanning && !store.needsLocalSyncRefresh
        && engine.recordedScanCount() == scansBefore + 2
    }
    #expect(deferredRefresh)
  }
}
