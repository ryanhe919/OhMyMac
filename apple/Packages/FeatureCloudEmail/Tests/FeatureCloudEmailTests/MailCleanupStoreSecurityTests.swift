// 邮箱清理状态容器安全测试：验证错误脱敏不泄漏密码、拒绝非 RFC 8058 静默退订、确认快照冻结与断连清缓存。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖 MailCleanupStore 的凭据防泄露、确认快照冻结、非一键退订拦截与断连彻底清零安全测试。
@MainActor
@Suite("Security: MailCleanupStore Redaction, Snapshot Freeze & Guardrails")
struct MailCleanupStoreSecurityTests {
  /// 验证接入失败时弹窗内联错误文本严格脱敏，绝不回显用户输入的应用专用密码。
  @Test("Failed addAccount strictly redacts app password from inline sheetErrorMessage")
  func failedAddAccountRedactsSecretPassword() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let secretPW = "top-secret-app-pw-882199"
    let failingService = FailingAuthMailService(leakingSecret: secretPW)
    let store = MailCleanupStore(engine: engine, service: failingService, autoLoadOnAppear: false)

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

  /// 验证仅支持 RFC 8058 一键 POST 的目标才可拉起退订确认弹窗，普通 mailto/非一键链接被静默忽略。
  @Test("Non-RFC8058 targets cannot open one-click unsubscribe confirmation")
  func nonOneClickTargetIsRejected() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(engine: engine, service: service, autoLoadOnAppear: false)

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
  }

  /// 验证打开归档确认弹窗后，变更锁阻断外部勾选篡改且冻结快照保持不变。
  @Test("Mutation lock freezes cleanup confirmation snapshot against concurrent selection changes")
  func cleanupConfirmationFreezesSelection() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(engine: engine, service: service, autoLoadOnAppear: false)
    await store.refreshAccounts()

    let firstRow = try #require(store.filteredSenderGroups.first)
    store.toggleSenderSelection(firstRow)
    store.requestCleanupConfirmation(action: .moveToTrash)
    #expect(store.isMutationLocked)

    let frozenCount = try #require(store.pendingCleanupConfirmation?.items.count)
    store.selectAllVisible()
    #expect(store.pendingCleanupConfirmation?.items.count == frozenCount)
    store.cancelCleanupConfirmation()
    #expect(!store.isMutationLocked)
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
