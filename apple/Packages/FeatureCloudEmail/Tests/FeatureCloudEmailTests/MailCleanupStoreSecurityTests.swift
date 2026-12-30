// 邮箱清理状态容器安全测试（基于真实 RustOhMyMacEngine）：验证错误脱敏、防自移废纸篓、KPI 同步与快照冻结。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖 MailCleanupStore 基于真实 Rust 引擎的凭据防泄露、确认快照冻结、废纸篓防自移与退订 KPI 扣减安全测试。
@MainActor
@Suite("Security: MailCleanupStore Real Rust Redaction, Trash Guard & Snapshot Freeze")
struct MailCleanupStoreSecurityTests {
  /// 验证接入失败时通过真实 Rust 脱敏器彻底抹除应用专用密码，绝不回显至弹窗内联错误。
  @Test("Failed addAccount strictly redacts app password via real Rust engine")
  func failedAddAccountRedactsSecretPassword() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let secretPW = "top-secret-app-pw-882199"
    let failingService = FailingAuthMailService(leakingSecret: secretPW)
    let store = MailCleanupStore(
      engine: engine, service: failingService, autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus())

    let ok = await store.addAccount(
      config: MailServerConfig(
        preset: .iCloud,
        email: "alice@icloud.com",
        imapHost: "imap.mail.me.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: secretPW,
      oauthClientID: nil
    )
    #expect(!ok)
    let errText = store.sheetErrorMessage ?? ""
    #expect(!errText.isEmpty)
    #expect(!errText.contains(secretPW))
    #expect(errText.contains("[REDACTED]"))
  }

  /// 验证仅支持 RFC 8058 一键 POST 的目标才可拉起退订确认弹窗，且退订成功后 KPI 计数立即扣减。
  @Test("Non-RFC8058 target is rejected and confirmed unsubscribe immediately decrements KPI count")
  func nonOneClickRejectedAndUnsubscribeDecrementsKPI() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let manualOnly = MailUnsubscribeTarget(
      httpsURL: "https://unsub.example.com/manual",
      oneClickPostBody: nil,
      supportsRFC8058OneClick: false
    )
    store.requestUnsubscribeConfirmation(
      accountID: "mail_icloud_alex",
      senderEmail: "promo@example.com",
      senderName: "Promo",
      target: manualOnly
    )
    #expect(store.pendingUnsubscribeConfirmation == nil)

    let countBefore = store.unsubscribableSenderCount
    let row = try #require(
      store.filteredSenderGroups.first(where: { $0.group.supportsOneClickUnsubscribe })
    )
    let target = try #require(row.group.unsubscribeTarget)
    store.requestUnsubscribeConfirmation(
      accountID: row.accountID,
      senderEmail: row.group.senderEmail,
      senderName: row.group.senderName,
      target: target
    )
    await store.executeConfirmedUnsubscribe()
    #expect(store.unsubscribableSenderCount == countBefore - 1)
  }

  /// 验证已在废纸篓中的邮件会被排除在移入废纸篓确认弹窗之外，而可逆归档仍然可用，且变更锁冻结快照。
  @Test(
    "Already-in-Trash messages are blocked from Move-to-Trash while Archive & snapshot lock hold")
  func alreadyInTrashGuardAndSnapshotFreeze() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    store.selectedCategory = .draftsAndTrash
    let trashRow = try #require(
      store.filteredSenderGroups.first(where: { row in
        row.visibleMessages.contains(where: \.isInTrash)
      })
    )
    store.toggleSenderSelection(trashRow)
    #expect(store.selectedScopedMessages.count == 1)
    #expect(store.selectedTrashableMessages.isEmpty)

    store.requestCleanupConfirmation(action: .moveToTrash)
    #expect(store.pendingCleanupConfirmation == nil)

    store.requestCleanupConfirmation(action: .archive)
    #expect(store.isMutationLocked)
    let frozenCount = try #require(store.pendingCleanupConfirmation?.items.count)
    store.selectAllVisible()
    #expect(store.pendingCleanupConfirmation?.items.count == frozenCount)
    store.cancelCleanupConfirmation()
    #expect(!store.isMutationLocked)

    try await service.disconnectAndWipeAccount(accountID: trashRow.accountID)
    await store.refreshAccounts()
    #expect(store.unsubscribedByAccount[trashRow.accountID] == nil)
  }
}

/// 故意在错误描述中回显应用密码的恶意/故障服务替身，用于检验 Store 层强制脱敏能力。
private final class FailingAuthMailService: MailCleanupServicing, Sendable {
  let leakingSecret: String

  /// 使用待验证脱敏的目标密码初始化故障服务替身。
  init(leakingSecret: String) {
    self.leakingSecret = leakingSecret
  }

  /// 返回空预设列表。
  func presets() -> [MailServerPreset] { [] }
  /// 返回空账号列表。
  func accountSnapshots() async -> [MailAccountSnapshot] { [] }
  /// 模拟携带明文密码的认证失败错误。
  func addAccount(
    config: MailServerConfig,
    appPassword: String?,
    oauthClientID: String?
  ) async throws -> MailAccountSnapshot {
    throw MailCleanupError.imapAuthFailed(
      "A001 LOGIN \"\(config.email)\" \"\(leakingSecret)\" failed: invalid credentials"
    )
  }
  /// 静默完成断开。
  func disconnectAndWipeAccount(accountID: String) async throws {}
  /// 返回空报告。
  func scanAccount(accountID: String, config: MailScanConfig) async throws -> MailAnalysisReport {
    MailAnalysisReport(accountID: accountID, accountEmail: "", provider: .iCloud)
  }
  /// 返回空批量回执。
  func executeCleanupAction(
    accountID: String,
    messages: [MailClassifiedMessage],
    action: MailCleanupActionKind
  ) async throws -> MailActionBatchReport {
    MailActionBatchReport(
      accountID: accountID,
      action: action,
      succeededCount: 0,
      failedCount: 0,
      totalReclaimedBytes: 0,
      outcomes: []
    )
  }
  /// 拒绝退订。
  func unsubscribeOneClick(
    accountID: String,
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult {
    throw MailCleanupError.unsubscribeNotOneClick
  }
  /// 返回空缓存。
  func cachedReport(for accountID: String) -> MailAnalysisReport? { nil }
  /// 返回空退订集合。
  func unsubscribedSenders(for accountID: String) -> Set<String> { [] }
}
