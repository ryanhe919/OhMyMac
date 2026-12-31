// 验证 RemoteCloudStore 的零休眠代际取消、重复文件智能勾选（保留最新）、BYO 配置与部分失败处理。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 零休眠可控挂起扫描的第三方云盘测试服务，用于确定性验证并发代际取消竞态。
private final class ControlledRemoteCloudService: RemoteCloudServicing, @unchecked Sendable {
  private let lock = NSLock()
  private var scanContinuations: [CheckedContinuation<RemoteCloudAnalysisReport, any Error>] = []
  private var scanWaiters: [CheckedContinuation<Void, Never>] = []
  private var startedCount = 0
  private var reports: [RemoteCloudProvider: RemoteCloudAnalysisReport] = [:]

  /// 等待指定次数的扫描调用进入挂起状态。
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

  /// 按序号唤醒挂起的扫描调用并返回测试指定的结果。
  func resumeScan(at index: Int, with result: Result<RemoteCloudAnalysisReport, any Error>) {
    let cont = lock.withLock { scanContinuations[index] }
    cont.resume(with: result)
  }

  /// 返回全部三大云盘已连接快照。
  func accountSnapshots() async -> [RemoteCloudAccountSnapshot] {
    RemoteCloudProvider.allCases.map { provider in
      RemoteCloudAccountSnapshot(
        provider: provider,
        isConnected: true,
        authMode: .byo,
        accountEmail: "\(provider.rawValue)@test.local",
        accountDisplayName: provider.displayName,
        quota: lock.withLock { reports[provider]?.quota },
        clientConfig: oauthClientStatus(for: provider)
      )
    }
  }

  /// 返回占位 BYO 客户端配置状态。
  func oauthClientStatus(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus {
    RemoteCloudClientConfigStatus(
      provider: provider,
      officialClientID: nil,
      byoClientID: "controlled-byo-client-1234",
      redirectURI: "ohmymac://oauth/callback/\(provider.slug)"
    )
  }

  /// 返回保存后的占位配置状态。
  func saveBYOClientID(
    _ clientID: String,
    for provider: RemoteCloudProvider
  ) throws -> RemoteCloudClientConfigStatus {
    oauthClientStatus(for: provider)
  }

  /// 返回清除后的占位配置状态。
  func clearBYOClientID(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus {
    oauthClientStatus(for: provider)
  }

  /// 返回已连接账号快照。
  func connect(provider: RemoteCloudProvider) async throws -> RemoteCloudAccountSnapshot {
    RemoteCloudAccountSnapshot(
      provider: provider,
      isConnected: true,
      authMode: .byo,
      clientConfig: oauthClientStatus(for: provider)
    )
  }

  /// 返回断连后的账号快照并清空缓存。
  func disconnectAndRevoke(
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudAccountSnapshot {
    _ = lock.withLock { reports.removeValue(forKey: provider) }
    return RemoteCloudAccountSnapshot(
      provider: provider,
      isConnected: false,
      authMode: .byo,
      clientConfig: oauthClientStatus(for: provider)
    )
  }

  /// 挂起扫描请求直到测试驱动显式放行，杜绝使用任何 Task.sleep。
  func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport {
    let report = try await withCheckedThrowingContinuation { cont in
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
    lock.withLock { reports[provider] = report }
    return report
  }

  /// 返回空的移入回收站报告。
  func trashItems(
    _ items: [RemoteCloudFile],
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudTrashReport {
    RemoteCloudTrashReport(provider: provider)
  }

  /// 返回当前内存缓存报告。
  func cachedReport(for provider: RemoteCloudProvider) -> RemoteCloudAnalysisReport? {
    lock.withLock { reports[provider] }
  }
}

/// 覆盖 RemoteCloudStore 业务状态流转、代际取消、重复保留最新与部分失败处理的单元测试套件。
@MainActor
@Suite("Unit: RemoteCloudStore")
struct RemoteCloudStoreUnitTests {
  /// 验证重复文件“勾选冗余副本（保留最新）”永远不选中首位最新副本与仅凭同名同大小匹配的启发式分组，仅选中已核验内容哈希的冗余副本。
  @Test(
    "Smart duplicate selection keeps newest primary copy unselected and selects verified redundant copies"
  )
  func smartDuplicateSelectionKeepsNewestUnselected() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()
    store.selectedTab = .duplicates

    #expect(store.filteredDuplicateGroups.count == 3)
    if let firstNewest = store.filteredDuplicateGroups.first?.primaryFile {
      store.toggleSelection(for: firstNewest)
      #expect(store.selectedFileIDs.contains(firstNewest.id))
    }

    store.selectRedundantDuplicatesKeepNewest()
    for group in store.filteredDuplicateGroups {
      if let newest = group.primaryFile {
        #expect(!store.selectedFileIDs.contains(newest.id))
      }
      for redundant in group.redundantFiles {
        if group.matchKind == .contentHash {
          #expect(store.selectedFileIDs.contains(redundant.id))
        } else {
          #expect(!store.selectedFileIDs.contains(redundant.id))
        }
      }
    }
    #expect(store.selectedActiveFiles.count == 2)
  }

  /// 验证高频切换重扫时较早发出的过期扫描结果因代际号失效而被丢弃，绝不覆写最新结果。
  @Test("Rapid rescan drops stale out-of-order scan generation without Task.sleep")
  func rapidRescanDropsStaleGenerationDeterministically() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let controlled = ControlledRemoteCloudService()
    let store = RemoteCloudStore(
      engine: engine, service: controlled, autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus())
    await store.refreshAccounts()

    store.startScan(for: .googleDrive)
    await controlled.waitForStartedScans(1)

    store.startScan(for: .googleDrive)
    await controlled.waitForStartedScans(2)

    let staleQuota = RemoteCloudQuota(
      provider: .googleDrive,
      accountEmail: "stale@example.com",
      usedBytes: 111,
      totalBytes: 1000
    )
    let freshQuota = RemoteCloudQuota(
      provider: .googleDrive,
      accountEmail: "fresh@example.com",
      usedBytes: 999,
      totalBytes: 1000
    )
    let staleReport = RemoteCloudAnalysisReport(
      provider: .googleDrive,
      quota: staleQuota,
      totalScannedFiles: 1
    )
    let freshReport = RemoteCloudAnalysisReport(
      provider: .googleDrive,
      quota: freshQuota,
      totalScannedFiles: 42
    )

    controlled.resumeScan(at: 1, with: .success(freshReport))
    await Task.yield()
    await Task.yield()
    controlled.resumeScan(at: 0, with: .success(staleReport))
    await Task.yield()
    await Task.yield()

    #expect(store.reportsByProvider[.googleDrive]?.totalScannedFiles == 42)
    #expect(store.reportsByProvider[.googleDrive]?.quota.accountEmail == "fresh@example.com")
    #expect(!store.isScanning)
  }

  /// 验证移入云端回收站全部失败时错误留驻弹窗内，部分失败时关闭弹窗并仅移除已成功条目。
  @Test("Move to Cloud Trash handles full failure inline and partial failure gracefully")
  func moveToCloudTrashFullAndPartialFailures() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let files = store.filteredLargeFiles.filter { $0.provider == .googleDrive }
    #expect(files.count >= 2)
    let failTarget = files[0]
    let okTarget = files[1]

    service.setTrashFailureIDs([failTarget.remoteID])
    store.requestMoveToCloudTrash(for: [failTarget])
    #expect(store.pendingTrashConfirmation != nil)
    await store.executeConfirmedMoveToCloudTrash()
    #expect(store.pendingTrashConfirmation != nil)
    #expect(store.sheetErrorMessage != nil)
    store.cancelMoveToCloudTrash()

    store.requestMoveToCloudTrash(for: [failTarget, okTarget])
    await store.executeConfirmedMoveToCloudTrash()
    #expect(store.pendingTrashConfirmation == nil)
    #expect(store.noticeSeverity == .warning)
    #expect(store.lastNotice != nil)
    #expect(!store.filteredLargeFiles.contains(where: { $0.remoteID == okTarget.remoteID }))
    #expect(store.filteredLargeFiles.contains(where: { $0.remoteID == failTarget.remoteID }))
  }

  /// 验证 BYO Client ID 保存、校验拒绝、同步响应式状态字典更新与错误清理契约。
  @Test("BYO Client ID save, invalid rejection, and clear update observable store state cleanly")
  func byoClientIDSaveRejectAndClear() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: false)
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let rejected = store.saveBYOClientID("GOCSPX-secret_token", for: .oneDrive)
    #expect(!rejected)
    #expect(store.sheetErrorMessage != nil)
    store.clearSheetError()
    #expect(store.sheetErrorMessage == nil)

    let saved = store.saveBYOClientID("12345678-1234-1234-1234-1234567890ab", for: .oneDrive)
    #expect(saved)
    #expect(store.sheetErrorMessage == nil)
    #expect(store.clientConfigStatuses[.oneDrive]?.effectiveMode == .byo)
    #expect(store.clientConfigStatus(for: .oneDrive).effectiveMode == .byo)
    #expect(
      store.accounts.first(where: { $0.provider == .oneDrive })?.clientConfig.effectiveMode == .byo
    )

    store.clearBYOClientID(for: .oneDrive)
    #expect(store.clientConfigStatuses[.oneDrive]?.effectiveMode == .unconfigured)
    #expect(store.clientConfigStatus(for: .oneDrive).effectiveMode == .unconfigured)
  }

  /// 验证 totalCloudUsedBytes 遵循提供方过滤，且批量扫描聚合保留全部失败提供方错误。
  @Test("Cloud used KPI respects providerFilter and scanAllConnectedProviders aggregates errors")
  func cloudUsedFilterAndAggregatedScanErrors() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let allUsed = store.totalCloudUsedBytes
    store.providerFilter = .googleDrive
    let gdriveUsed = store.totalCloudUsedBytes
    #expect(gdriveUsed > 0)
    #expect(gdriveUsed < allUsed)
    #expect(store.scopedConnectedAccounts.count == 1)

    service.setScanError("Google quota throttled", for: .googleDrive)
    await store.scanAllConnectedProviders()
    let combinedErr = store.lastError ?? ""
    #expect(combinedErr.contains("Google quota throttled"))
  }

  /// 验证 cancelScan 可直接中止在途的 scanProvider 异步等待任务。
  @Test("cancelScan cancels an in-flight scanProvider task cleanly")
  func cancelScanAbortsInFlightScanProvider() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let controlled = ControlledRemoteCloudService()
    let store = RemoteCloudStore(
      engine: engine, service: controlled, autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus())
    await store.refreshAccounts()

    let waiter = Task {
      await store.scanProvider(.dropbox)
    }
    await controlled.waitForStartedScans(1)
    #expect(store.scanningProviders.contains(.dropbox))
    store.cancelScan(for: .dropbox)
    #expect(!store.scanningProviders.contains(.dropbox))
    controlled.resumeScan(at: 0, with: .failure(CancellationError()))
    await waiter.value
    #expect(!store.isScanning)
  }
}
