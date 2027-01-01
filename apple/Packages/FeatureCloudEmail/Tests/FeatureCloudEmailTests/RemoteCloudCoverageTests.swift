// 覆盖第三方云盘直连枚举与指标统计、多维筛选排序、OAuth 授权失败脱敏、断连兜底擦除及回收站异常路径的单元测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 支持注入连接、断连、扫描与移入回收站错误且可关闭服务级报告缓存的第三方云盘测试替身。
private final class ProgrammableRemoteCloudService: RemoteCloudServicing, @unchecked Sendable {
  private let base: MockRemoteCloudService
  private let lock = NSLock()
  private var connectError: (any Error)?
  private var disconnectError: (any Error)?
  private var scanError: (any Error)?
  private var trashError: (any Error)?
  private var suppressCachedReport = false

  /// 使用底层模拟服务初始化可编程第三方云盘测试替身。
  init(base: MockRemoteCloudService) {
    self.base = base
  }

  /// 配置下一次 OAuth 连接抛出的错误。
  func setConnectError(_ error: (any Error)?) {
    lock.withLock { connectError = error }
  }

  /// 配置下一次断连吊销抛出的错误。
  func setDisconnectError(_ error: (any Error)?) {
    lock.withLock { disconnectError = error }
  }

  /// 配置下一次云盘扫描抛出的错误。
  func setScanError(_ error: (any Error)?) {
    lock.withLock { scanError = error }
  }

  /// 配置下一次移入回收站抛出的错误。
  func setTrashError(_ error: (any Error)?) {
    lock.withLock { trashError = error }
  }

  /// 控制 cachedReport 是否返回空以验证 Store 本地纯函数投影回退路径。
  func setSuppressCachedReport(_ suppress: Bool) {
    lock.withLock { suppressCachedReport = suppress }
  }

  /// 委托基础服务返回账号连接快照。
  func accountSnapshots() async -> [RemoteCloudAccountSnapshot] {
    await base.accountSnapshots()
  }

  /// 委托基础服务查询 OAuth 客户端配置状态。
  func oauthClientStatus(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus {
    base.oauthClientStatus(for: provider)
  }

  /// 委托基础服务保存 BYO Client ID。
  func saveBYOClientID(
    _ clientID: String,
    for provider: RemoteCloudProvider
  ) throws -> RemoteCloudClientConfigStatus {
    try base.saveBYOClientID(clientID, for: provider)
  }

  /// 委托基础服务清除 BYO Client ID。
  func clearBYOClientID(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus {
    base.clearBYOClientID(for: provider)
  }

  /// 执行支持错误注入的 OAuth 授权连接。
  func connect(provider: RemoteCloudProvider) async throws -> RemoteCloudAccountSnapshot {
    let err = lock.withLock { () -> (any Error)? in
      let current = connectError
      connectError = nil
      return current
    }
    if let err { throw err }
    return try await base.connect(provider: provider)
  }

  /// 执行支持错误注入的断开授权与令牌吊销（模拟本地已擦除后远端吊销网络失败）。
  func disconnectAndRevoke(
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudAccountSnapshot {
    let err = lock.withLock { () -> (any Error)? in
      let current = disconnectError
      disconnectError = nil
      return current
    }
    let snapshot = try await base.disconnectAndRevoke(provider: provider)
    if let err { throw err }
    return snapshot
  }

  /// 执行支持错误与取消注入的云端扫描。
  func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport {
    let err = lock.withLock { () -> (any Error)? in
      let current = scanError
      scanError = nil
      return current
    }
    if let err { throw err }
    return try await base.scanProvider(provider, config: config)
  }

  /// 执行支持异常抛出的移入云端回收站调用。
  func trashItems(
    _ items: [RemoteCloudFile],
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudTrashReport {
    let err = lock.withLock { () -> (any Error)? in
      let current = trashError
      trashError = nil
      return current
    }
    if let err { throw err }
    return try await base.trashItems(items, provider: provider)
  }

  /// 按开关返回底层内存报告缓存或 nil 以触发 Store 局部投影。
  func cachedReport(for provider: RemoteCloudProvider) -> RemoteCloudAnalysisReport? {
    if lock.withLock({ suppressCachedReport }) {
      return nil
    }
    return base.cachedReport(for: provider)
  }
}

/// 覆盖 RemoteCloudStore 全部枚举、筛选排序、KPI 统计、OAuth 授权与断连兜底逻辑的单元测试套件。
@MainActor
@Suite("Coverage: FeatureCloudEmail RemoteCloudStore & Actions")
struct RemoteCloudCoverageTests {
  /// 验证第三方云盘标签/提供方枚举元数据、跨提供方 KPI 汇总、陈旧文件多键排序、重复搜索及四标签全选行为。
  @Test(
    "RemoteCloudStore enums, scoped KPIs, stale/duplicate sorting, and selectAllVisible across tabs"
  )
  func remoteEnumsKPIsSortingAndSelectionAcrossTabs() async throws {
    for tab in RemoteCloudFindingsTab.allCases {
      #expect(tab.id == tab.rawValue)
      #expect(!tab.displayName.isEmpty)
      #expect(!tab.systemImage.isEmpty)
    }
    for provider in RemoteCloudProvider.allCases {
      let filter = RemoteCloudProviderFilter.from(provider)
      #expect(filter.id == filter.rawValue)
      #expect(filter.provider == provider)
      #expect(!filter.displayName.isEmpty)
    }
    #expect(RemoteCloudProviderFilter.all.provider == nil)
    #expect(!RemoteCloudProviderFilter.all.displayName.isEmpty)

    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let mockService = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let tieOlder = RemoteCloudFile(
      remoteID: "st-b", provider: .dropbox, name: "EqualSizeOld.zip", pathDisplay: "/B.zip",
      sizeBytes: 500_000, modifiedEpochSecs: 1_700_000_000, ageDays: 320
    )
    let tieNewer = RemoteCloudFile(
      remoteID: "st-a", provider: .dropbox, name: "EqualSizeNew.zip", pathDisplay: "/A.zip",
      sizeBytes: 500_000, modifiedEpochSecs: 1_720_000_000, ageDays: 200
    )
    let tieSameAge = RemoteCloudFile(
      remoteID: "st-c", provider: .dropbox, name: "EqualSizeSameAge.zip", pathDisplay: "/C.zip",
      sizeBytes: 500_000, modifiedEpochSecs: 1_700_000_000, ageDays: 320
    )
    let baseDropbox = try #require(mockService.cachedReport(for: .dropbox))
    let customDropbox = RemoteCloudAnalysisReport(
      provider: .dropbox,
      quota: baseDropbox.quota,
      totalScannedFiles: baseDropbox.totalScannedFiles,
      totalScannedBytes: baseDropbox.totalScannedBytes,
      largeFiles: baseDropbox.largeFiles,
      staleFiles: [tieNewer, tieSameAge, tieOlder],
      duplicateGroups: baseDropbox.duplicateGroups,
      trashedFiles: baseDropbox.trashedFiles,
      reclaimableLargeBytes: baseDropbox.reclaimableLargeBytes,
      reclaimableStaleBytes: 1_500_000,
      reclaimableDuplicateBytes: baseDropbox.reclaimableDuplicateBytes,
      trashBytes: baseDropbox.trashBytes
    )
    mockService.setReport(customDropbox, for: .dropbox)

    let store = RemoteCloudStore(
      engine: engine,
      service: mockService,
      autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(!store.hasAnyReport)
    await store.refreshAccounts()
    #expect(store.hasAnyReport)
    #expect(store.totalLargeCount > 0)
    #expect(store.totalReclaimableLargeBytes > 0)
    #expect(store.totalStaleCount > 0)
    #expect(store.totalReclaimableStaleBytes > 0)
    #expect(store.totalDuplicateGroupCount == 3)
    #expect(store.totalReclaimableDuplicateBytes > 0)
    #expect(store.totalTrashBytes > 0)

    store.providerFilter = .dropbox
    store.selectedTab = .staleFiles
    #expect(store.filteredStaleFiles.map(\.remoteID) == ["st-b", "st-c", "st-a"])

    store.selectAllVisible()
    #expect(store.areAllVisibleSelected)
    let firstStale = try #require(store.filteredStaleFiles.first)
    store.toggleSelection(for: firstStale)
    #expect(!store.areAllVisibleSelected)
    store.clearSelection()

    store.providerFilter = .all
    store.selectedTab = .duplicates
    store.searchText = "BrandKit"
    #expect(store.filteredDuplicateGroups.count == 1)
    store.searchText = "no-duplicate-match-xyz"
    #expect(store.filteredDuplicateGroups.isEmpty)
    store.searchText = ""
    store.selectAllVisible()
    #expect(store.selectedActiveFiles.count == 2)

    let conf = RemoteCloudTrashConfirmation(items: store.selectedActiveFiles)
    #expect(conf.totalBytes == store.selectedActiveFiles.reduce(UInt64(0)) { $0 &+ $1.sizeBytes })

    store.selectedTab = .cloudTrash
    #expect(!store.areAllVisibleSelected)
    store.dismissNotice()
    store.dismissError()
    #expect(store.lastNotice == nil && store.lastError == nil)
  }

  /// 验证 OAuth 配置弹窗、成功连接自动扫描、弹窗内外失败脱敏、断连抛错仍本地擦除与回收站异常回退路径。
  @Test("RemoteCloudStore connect, OAuth setup sheets, disconnect error wipe, and trash fallback")
  func remoteConnectOAuthSheetsDisconnectErrorAndTrashFallback() async throws {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let mockService = MockRemoteCloudService(engine: engine, initiallyConnected: false)
    let service = ProgrammableRemoteCloudService(base: mockService)
    let bus = WorkspaceMutationBus()
    let store = RemoteCloudStore(
      engine: engine,
      service: service,
      autoLoadOnAppear: true,
      mutationBus: bus
    )

    store.loadIfNeeded()
    let loaded = await waitForCloudCondition {
      !store.isLoadingAccounts && store.accounts.count == 3
    }
    #expect(loaded)

    store.openOAuthSetup(for: .googleDrive)
    #expect(store.setupSheetProvider == .googleDrive)
    service.setConnectError(
      RemoteCloudError.networkFailure("OAuth failed with Bearer ya29.sheet_secret_111")
    )
    await store.connect(provider: .googleDrive)
    #expect(store.sheetErrorMessage?.contains("[REDACTED]") == true)
    #expect(store.sheetErrorMessage?.contains("ya29.sheet_secret_111") == false)
    #expect(store.lastError == nil)

    store.closeOAuthSetup()
    #expect(store.setupSheetProvider == nil)
    #expect(store.sheetErrorMessage == nil)

    service.setConnectError(
      RemoteCloudError.networkFailure("OAuth failed with Bearer ya29.banner_secret_222")
    )
    await store.connect(provider: .googleDrive)
    #expect(store.lastError?.contains("[REDACTED]") == true)
    #expect(store.lastError?.contains("ya29.banner_secret_222") == false)
    store.dismissError()

    await store.connect(provider: .googleDrive)
    #expect(store.lastError == nil)
    #expect(store.reportsByProvider[.googleDrive] != nil)
    #expect(store.noticeSeverity == .info)
    store.dismissNotice()

    service.setScanError(CancellationError())
    await store.scanProvider(.googleDrive)
    #expect(!store.isScanning)
    #expect(store.lastError == nil)

    let targetFile = try #require(store.filteredLargeFiles.first)
    store.requestMoveToCloudTrash(for: [targetFile])
    service.setTrashError(
      RemoteCloudError.networkFailure("Trash 401 Bearer ya29.trash_secret_333")
    )
    await store.executeConfirmedMoveToCloudTrash()
    #expect(store.pendingTrashConfirmation != nil)
    #expect(store.sheetErrorMessage?.contains("[REDACTED]") == true)
    #expect(store.sheetErrorMessage?.contains("ya29.trash_secret_333") == false)

    service.setSuppressCachedReport(true)
    await store.executeConfirmedMoveToCloudTrash()
    #expect(store.pendingTrashConfirmation == nil)
    #expect(!store.filteredLargeFiles.contains { $0.remoteID == targetFile.remoteID })
    service.setSuppressCachedReport(false)

    var wipedCount = 0
    store.onAccountWiped = { wipedCount += 1 }
    store.requestDisconnect(provider: .googleDrive)
    store.cancelDisconnect()
    #expect(store.pendingDisconnectProvider == nil)

    store.requestDisconnect(provider: .googleDrive)
    service.setDisconnectError(
      RemoteCloudError.networkFailure("Revoke timeout Bearer ya29.revoke_secret_444")
    )
    await store.confirmDisconnectAndRevoke()
    #expect(store.pendingDisconnectProvider == nil)
    #expect(store.reportsByProvider[.googleDrive] == nil)
    #expect(store.lastError?.contains("[REDACTED]") == true)
    #expect(store.lastError?.contains("ya29.revoke_secret_444") == false)
    #expect(wipedCount == 1)
  }
}
