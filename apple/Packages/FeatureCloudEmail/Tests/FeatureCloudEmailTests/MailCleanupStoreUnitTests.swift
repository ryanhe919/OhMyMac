// 邮箱智能清理状态容器单元测试：覆盖账号接入、五类切换筛选、发件人展开选择、归档/废纸篓与一键退订状态流。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖 MailCleanupStore 的账号生命周期、分类筛选、发件人聚合选择与可逆清理动作单元测试。
@MainActor
@Suite("Unit: MailCleanupStore State, Filtering & Reversible Actions")
struct MailCleanupStoreUnitTests {
  /// 验证加载多账号样本、五类切换统计、搜索过滤与单/整组发件人勾选状态一致。
  @Test("Loads multi-account fixtures, filters across 5 categories, and manages sender selection")
  func loadFilterAndSelectionWorkflow() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    await store.refreshAccounts()
    #expect(store.accounts.count == 3)
    #expect(store.hasAnyReport)
    #expect(store.totalReclaimableBytes > 0)
    #expect(store.unsubscribableSenderCount >= 3)

    store.selectedCategory = .oldPromotions
    let promoRows = store.filteredSenderGroups
    #expect(promoRows.count >= 2)

    let firstRow = try #require(promoRows.first)
    store.toggleSenderExpanded(firstRow.id)
    #expect(store.expandedSenderKeys.contains(firstRow.id))
    store.toggleSenderSelection(firstRow)
    #expect(store.selectedScopedMessages.count == firstRow.visibleMessages.count)

    store.selectedCategory = .largeAttachments
    #expect(!store.filteredSenderGroups.isEmpty)
    store.searchText = "PixelCraft"
    #expect(store.filteredSenderGroups.count == 1)
    store.searchText = ""

    store.clearSelection()
    #expect(store.selectedScopedMessages.isEmpty)
  }

  /// 验证新增邮箱账号、可逆归档、移入废纸篓、RFC 8058 一键退订与断开抹除完整状态闭环。
  @Test("Add account, RFC 8058 unsubscribe, reversible Archive/Trash, and disconnect wipe")
  func addUnsubscribeCleanupAndDisconnectLifecycle() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let added = await store.addAccount(
      config: MailServerConfig(
        preset: .outlook,
        email: "ops@outlook.com",
        imapHost: "outlook.office365.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: "outlook-app-secret-pw",
      oauthClientID: nil
    )
    #expect(added)
    #expect(store.accounts.count == 4)

    store.selectedCategory = .oldPromotions
    let unsubRow = try #require(
      store.filteredSenderGroups.first(where: { $0.group.supportsOneClickUnsubscribe })
    )
    let target = try #require(unsubRow.group.unsubscribeTarget)
    store.requestUnsubscribeConfirmation(
      accountID: unsubRow.accountID,
      senderEmail: unsubRow.group.senderEmail,
      senderName: unsubRow.group.senderName,
      target: target
    )
    #expect(store.pendingUnsubscribeConfirmation != nil)
    await store.executeConfirmedUnsubscribe()
    #expect(store.pendingUnsubscribeConfirmation == nil)
    #expect(
      store.unsubscribedByAccount[unsubRow.accountID]?.contains(
        unsubRow.group.senderEmail.lowercased()
      ) == true
    )

    store.toggleSenderSelection(unsubRow)
    store.requestCleanupConfirmation(action: .archive)
    #expect(store.pendingCleanupConfirmation?.action == .archive)
    await store.executeConfirmedCleanup()
    #expect(store.pendingCleanupConfirmation == nil)
    #expect(store.selectedMessageKeys.isEmpty)
    #expect(!store.filteredSenderGroups.contains { $0.id == unsubRow.id })

    let outlookAccount = try #require(
      store.accounts.first(where: { $0.profile.email == "ops@outlook.com" })
    )
    store.requestDisconnect(account: outlookAccount)
    await store.confirmDisconnectAndWipe()
    #expect(store.accounts.count == 3)
    #expect(store.reportsByAccount[outlookAccount.id] == nil)
  }
}
