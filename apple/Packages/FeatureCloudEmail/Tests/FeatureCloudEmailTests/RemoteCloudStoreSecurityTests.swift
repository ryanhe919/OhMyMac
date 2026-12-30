// 验证 RemoteCloudStore 在断连即刻清空缓存、脱敏错误提示与云端回收站只读保护方面的安全契约。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖断连缓存擦除、错误脱敏与回收站只读隔离的 FeatureCloudEmail 安全测试套件。
@MainActor
@Suite("Security: RemoteCloudStore Cache Wipe & Redaction")
struct RemoteCloudStoreSecurityTests {
  /// 验证断开授权立即清空目标云盘在内存中的全部报告、文件缓存与已选集合。
  @Test("Disconnect immediately clears provider reports and selections from store memory")
  func disconnectImmediatelyWipesReportsAndSelections() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let gdriveFiles = store.filteredLargeFiles.filter { $0.provider == .googleDrive }
    #expect(!gdriveFiles.isEmpty)
    for file in gdriveFiles {
      store.toggleSelection(for: file)
    }
    #expect(store.selectedFileIDs.contains { $0.hasPrefix("google_drive:") })

    store.requestDisconnect(provider: .googleDrive)
    #expect(store.pendingDisconnectProvider == .googleDrive)
    await store.confirmDisconnectAndRevoke()

    #expect(store.pendingDisconnectProvider == nil)
    #expect(store.reportsByProvider[.googleDrive] == nil)
    #expect(!store.selectedFileIDs.contains { $0.hasPrefix("google_drive:") })
    #expect(store.accounts.first(where: { $0.provider == .googleDrive })?.isConnected == false)
    #expect(store.reportsByProvider[.oneDrive] != nil)
  }

  /// 验证底层扫描抛出含 OAuth 令牌明文的异常时，Store 面向界面展示的错误消息必须完成彻底脱敏。
  @Test("Store redacts OAuth tokens before exposing scan errors to UI state")
  func storeRedactsTokensFromErrors() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let leakedToken = "ya29.ui_secret_token_do_not_expose_777"
    service.setScanError(
      "Request failed with Authorization: Bearer \(leakedToken) &refresh_token=1//0g_ref_888",
      for: .googleDrive
    )
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()
    await store.scanProvider(.googleDrive)

    let displayedError = store.lastError ?? ""
    #expect(!displayedError.isEmpty)
    #expect(!displayedError.contains(leakedToken))
    #expect(!displayedError.contains("1//0g_ref_888"))
    #expect(displayedError.contains("[REDACTED]"))
  }

  /// 验证云端回收站标签页中的已删除条目严禁被勾选或加入移入回收站冻结确认队列。
  @Test("Items already in Cloud Trash cannot be selected or queued for mutation")
  func cloudTrashItemsCannotBeSelectedOrMutated() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()
    store.selectedTab = .cloudTrash

    let trashed = store.filteredTrashedFiles
    #expect(!trashed.isEmpty)
    for item in trashed {
      store.toggleSelection(for: item)
    }
    #expect(store.selectedFileIDs.isEmpty)

    store.requestMoveToCloudTrash(for: trashed)
    #expect(store.pendingTrashConfirmation == nil)
  }
}
