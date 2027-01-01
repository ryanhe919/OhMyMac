// 覆盖邮箱清理状态容器筛选指标、排序平局、异步扫描取消与错误聚合、退订/清理失败脱敏及断连兜底擦除的单元测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 支持挂起扫描、注入报错与取消以及关闭服务缓存回退的可编程邮箱清理测试替身。
private final class ProgrammableMailService: MailCleanupServicing, @unchecked Sendable {
  private let base: MockMailCleanupService
  private let lock = NSLock()
  private var holdScans = false
  private var scanContinuations: [CheckedContinuation<MailAnalysisReport, any Error>] = []
  private var scanWaiters: [CheckedContinuation<Void, Never>] = []
  private var startedScans = 0
  private var scanErrorByAccount: [String: any Error] = [:]
  private var disconnectError: (any Error)?
  private var cleanupError: (any Error)?
  private var unsubscribeError: (any Error)?
  private var suppressCachedReport = false

  /// 使用底层模拟邮箱服务初始化可编程测试替身。
  init(base: MockMailCleanupService) {
    self.base = base
  }

  /// 配置是否挂起扫描调用以便确定性验证并发取消与代际丢弃。
  func setHoldScans(_ hold: Bool) {
    lock.withLock { holdScans = hold }
  }

  /// 等待指定次数的邮箱扫描进入挂起态。
  func waitForScans(_ target: Int) async {
    while lock.withLock({ startedScans < target }) {
      await withCheckedContinuation { cont in
        lock.withLock {
          if startedScans >= target {
            cont.resume()
          } else {
            scanWaiters.append(cont)
          }
        }
      }
    }
  }

  /// 唤醒指定序号的挂起邮箱扫描。
  func resumeScan(at index: Int, with result: Result<MailAnalysisReport, any Error>) {
    let cont = lock.withLock { scanContinuations[index] }
    cont.resume(with: result)
  }

  /// 为指定账号注入下一次扫描抛出的错误。
  func setScanError(_ error: (any Error)?, for accountID: String) {
    lock.withLock {
      if let error {
        scanErrorByAccount[accountID] = error
      } else {
        scanErrorByAccount.removeValue(forKey: accountID)
      }
    }
  }

  /// 注入下一次断开抹除操作抛出的错误。
  func setDisconnectError(_ error: (any Error)?) {
    lock.withLock { disconnectError = error }
  }

  /// 注入下一次批量清理操作抛出的错误。
  func setCleanupError(_ error: (any Error)?) {
    lock.withLock { cleanupError = error }
  }

  /// 注入下一次一键退订抛出的错误。
  func setUnsubscribeError(_ error: (any Error)?) {
    lock.withLock { unsubscribeError = error }
  }

  /// 控制是否屏蔽 cachedReport 返回值以覆盖 Store 局部应用回退分支。
  func setSuppressCachedReport(_ suppress: Bool) {
    lock.withLock { suppressCachedReport = suppress }
  }

  /// 返回底层邮箱预设列表。
  func presets() -> [MailServerPreset] { base.presets() }

  /// 返回底层邮箱账号快照列表。
  func accountSnapshots() async -> [MailAccountSnapshot] { await base.accountSnapshots() }

  /// 委托底层服务新增邮箱账号。
  func addAccount(
    config: MailServerConfig,
    appPassword: String?,
    oauthClientID: String?
  ) async throws -> MailAccountSnapshot {
    try await base.addAccount(
      config: config, appPassword: appPassword, oauthClientID: oauthClientID)
  }

  /// 执行支持错误注入的断开账号并抹除凭据操作（模拟本地已擦除后远端或钥匙串收尾报错）。
  func disconnectAndWipeAccount(accountID: String) async throws {
    let err = lock.withLock { () -> (any Error)? in
      let current = disconnectError
      disconnectError = nil
      return current
    }
    try await base.disconnectAndWipeAccount(accountID: accountID)
    if let err { throw err }
  }

  /// 执行支持按账号报错与确定性挂起的零正文邮箱扫描。
  func scanAccount(
    accountID: String,
    config: MailScanConfig
  ) async throws -> MailAnalysisReport {
    let err = lock.withLock { scanErrorByAccount.removeValue(forKey: accountID) }
    if let err { throw err }
    if lock.withLock({ holdScans }) {
      return try await withCheckedThrowingContinuation { cont in
        let waiters = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
          startedScans += 1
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
    return try await base.scanAccount(accountID: accountID, config: config)
  }

  /// 执行支持错误注入的批量归档或移入废纸篓操作。
  func executeCleanupAction(
    accountID: String,
    messages: [MailClassifiedMessage],
    action: MailCleanupActionKind
  ) async throws -> MailActionBatchReport {
    let err = lock.withLock { () -> (any Error)? in
      let current = cleanupError
      cleanupError = nil
      return current
    }
    if let err { throw err }
    return try await base.executeCleanupAction(
      accountID: accountID,
      messages: messages,
      action: action
    )
  }

  /// 执行支持错误注入的 RFC 8058 一键退订操作。
  func unsubscribeOneClick(
    accountID: String,
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult {
    let err = lock.withLock { () -> (any Error)? in
      let current = unsubscribeError
      unsubscribeError = nil
      return current
    }
    if let err { throw err }
    return try await base.unsubscribeOneClick(
      accountID: accountID,
      senderEmail: senderEmail,
      target: target
    )
  }

  /// 按开关返回底层缓存报告或 nil。
  func cachedReport(for accountID: String) -> MailAnalysisReport? {
    if lock.withLock({ suppressCachedReport }) {
      return nil
    }
    return base.cachedReport(for: accountID)
  }

  /// 返回底层账号已退订发件人集合。
  func unsubscribedSenders(for accountID: String) -> Set<String> {
    base.unsubscribedSenders(for: accountID)
  }
}

/// 覆盖 MailCleanupStore KPI 筛选、排序平局、异步取消、多账号错聚与动作异常路径的单元测试套件。
@MainActor
@Suite("Coverage: FeatureCloudEmail MailCleanupStore & Actions")
struct MailCleanupCoverageTests {
  /// 验证账号筛选、分类统计指标、发件人等体积按邮件数排序、展开折叠、逐封反选与横幅清理行为。
  @Test("MailCleanupStore account filter, category KPIs, tie-break sorting, and selection toggles")
  func mailKPIsFilteringTieBreakSortingAndToggles() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let mockService = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let store = MailCleanupStore(
      engine: engine,
      service: mockService,
      autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    #expect(store.totalScannedMessages > 0)
    #expect(store.oldPromotionsCount > 0)
    #expect(store.oldPromotionsBytes > 0)
    #expect(store.largeAttachmentsCount > 0)
    #expect(store.largeAttachmentsBytes > 0)

    let firstAccount = try #require(store.accounts.first)
    store.selectedAccountIDFilter = firstAccount.id
    #expect(store.scopedReports.count == 1)
    store.selectedAccountIDFilter = "nonexistent-account-id"
    #expect(store.scopedReports.isEmpty)
    await store.refreshAccounts()
    #expect(store.selectedAccountIDFilter == nil)

    let firstRow = try #require(store.filteredSenderGroups.first)
    store.toggleSenderExpanded(firstRow.id)
    #expect(store.expandedSenderKeys.contains(firstRow.id))
    store.toggleSenderExpanded(firstRow.id)
    #expect(!store.expandedSenderKeys.contains(firstRow.id))

    store.toggleSenderSelection(firstRow)
    #expect(store.selectedScopedMessages.count == firstRow.visibleMessages.count)
    store.toggleSenderSelection(firstRow)
    #expect(store.selectedScopedMessages.isEmpty)

    let firstMsg = try #require(firstRow.visibleMessages.first)
    store.toggleMessageSelection(accountID: firstRow.accountID, messageID: firstMsg.id)
    #expect(store.selectedScopedMessages.count == 1)
    store.toggleMessageSelection(accountID: firstRow.accountID, messageID: firstMsg.id)
    #expect(store.selectedScopedMessages.isEmpty)

    store.selectAllVisible()
    #expect(store.areAllVisibleSelected)
    let confirmation = MailCleanupConfirmation(
      action: .archive, items: store.selectedScopedMessages)
    #expect(
      confirmation.totalBytes
        == store.selectedScopedMessages.reduce(UInt64(0)) { $0 &+ $1.message.sizeBytes }
    )

    store.sheetErrorMessage = "err"
    store.clearSheetError()
    #expect(store.sheetErrorMessage == nil)
    store.lastNotice = "notice"
    store.dismissNotice()
    #expect(store.lastNotice == nil)
    store.lastError = "boom"
    store.dismissError()
    #expect(store.lastError == nil)

    let msgOneA = MailClassifiedMessage(
      id: "t1", uid: 1, mailbox: "INBOX", senderEmail: "one@tie.test", senderName: "One",
      subject: "Big", receivedEpochSecs: 1_760_000_000, ageDays: 50, sizeBytes: 100_000,
      attachmentBytes: 0, category: .oldPromotions, reason: "Tie", isSeen: true
    )
    let msgTwoA = MailClassifiedMessage(
      id: "t2", uid: 2, mailbox: "INBOX", senderEmail: "two@tie.test", senderName: "Two",
      subject: "Half 1", receivedEpochSecs: 1_760_000_000, ageDays: 50, sizeBytes: 50_000,
      attachmentBytes: 0, category: .oldPromotions, reason: "Tie", isSeen: true
    )
    let msgTwoB = MailClassifiedMessage(
      id: "t3", uid: 3, mailbox: "INBOX", senderEmail: "two@tie.test", senderName: "Two",
      subject: "Half 2", receivedEpochSecs: 1_760_000_000, ageDays: 50, sizeBytes: 50_000,
      attachmentBytes: 0, category: .oldPromotions, reason: "Tie", isSeen: true
    )
    let tieReport = MailAnalysisReport(
      accountID: firstAccount.id,
      accountEmail: firstAccount.profile.email,
      provider: .iCloud,
      senderGroups: [
        MailSenderGroup(
          senderEmail: "one@tie.test", senderName: "One", primaryCategory: .oldPromotions,
          messageCount: 1, totalBytes: 100_000, attachmentBytes: 0, oldestAgeDays: 50,
          supportsOneClickUnsubscribe: false, unsubscribeTarget: nil, messages: [msgOneA]
        ),
        MailSenderGroup(
          senderEmail: "two@tie.test", senderName: "Two", primaryCategory: .oldPromotions,
          messageCount: 2, totalBytes: 100_000, attachmentBytes: 0, oldestAgeDays: 50,
          supportsOneClickUnsubscribe: false, unsubscribeTarget: nil, messages: [msgTwoA, msgTwoB]
        ),
      ]
    )
    store.reportsByAccount = [firstAccount.id: tieReport]
    store.selectedAccountIDFilter = firstAccount.id
    #expect(
      store.filteredSenderGroups.map(\.group.senderEmail) == ["two@tie.test", "one@tie.test"])
  }

  /// 验证邮箱配置弹窗、自动加载、多账号扫描聚合错误、分代取消与断开失败兜底本地擦除逻辑。
  @Test(
    "MailCleanupStore sheets, loadIfNeeded, startScan cancel, scanAllAccounts errors, and disconnect error wipe"
  )
  func mailSheetsAsyncScanCancelAllErrorsAndDisconnectWipe() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let mockService = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let service = ProgrammableMailService(base: mockService)
    let store = MailCleanupStore(
      engine: engine,
      service: service,
      autoLoadOnAppear: true,
      mutationBus: WorkspaceMutationBus()
    )

    store.loadIfNeeded()
    let loaded = await waitForCloudCondition {
      !store.isLoadingAccounts && store.accounts.count == 3
    }
    #expect(loaded)

    store.openAddAccountSheet(preset: .qqMail)
    #expect(store.isSetupSheetPresented)
    #expect(store.setupInitialPreset == .qqMail)
    store.closeAddAccountSheet()
    #expect(!store.isSetupSheetPresented)

    let acct0 = store.accounts[0]
    let acct1 = store.accounts[1]
    service.setScanError(MailCleanupError.imapConnectionFailed("Timeout A"), for: acct0.id)
    service.setScanError(MailCleanupError.imapConnectionFailed("Timeout B"), for: acct1.id)
    await store.scanAllAccounts()
    let combinedErr = store.lastError ?? ""
    #expect(combinedErr.contains("Timeout A"))
    #expect(combinedErr.contains("Timeout B"))

    service.setScanError(CancellationError(), for: acct0.id)
    await store.scanAccount(acct0.id)
    #expect(store.lastError == nil)
    #expect(!store.isScanning)

    service.setScanError(MailCleanupError.imapAuthFailed("Bad token"), for: acct0.id)
    await store.scanAccount(acct0.id)
    #expect(store.lastError?.contains("Bad token") == true)

    service.setHoldScans(true)
    store.startScan(accountID: acct0.id)
    await service.waitForScans(1)
    #expect(store.scanningAccountIDs.contains(acct0.id))
    store.cancelAllScans()
    #expect(!store.isScanning)
    service.resumeScan(
      at: 0,
      with: .success(
        MailAnalysisReport(
          accountID: acct0.id, accountEmail: acct0.profile.email, provider: .iCloud))
    )
    service.setHoldScans(false)

    var wiped = 0
    store.onAccountWiped = { wiped += 1 }
    store.requestDisconnect(account: acct0)
    store.cancelDisconnect()
    #expect(store.pendingDisconnectAccount == nil)

    store.requestDisconnect(account: acct0)
    service.setDisconnectError(MailCleanupError.imapConnectionFailed("Keychain busy"))
    await store.confirmDisconnectAndWipe()
    #expect(store.pendingDisconnectAccount == nil)
    #expect(store.reportsByAccount[acct0.id] == nil)
    #expect(store.lastError?.contains("Keychain busy") == true)
    #expect(wiped == 1)
  }

  /// 验证移入废纸篓成功、部分成功告警、全失败内联错误、无服务缓存本地裁剪及一键退订取消/失败路径。
  @Test(
    "MailCleanupStore trash success, partial warning, full error, local prune fallback, and unsubscribe error"
  )
  func mailTrashPartialFailuresLocalPruneAndUnsubscribeErrors() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let mockService = MockMailCleanupService(engine: engine, initiallyPopulated: true)
    let service = ProgrammableMailService(base: mockService)
    let store = MailCleanupStore(
      engine: engine,
      service: service,
      autoLoadOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    store.selectedCategory = .oldPromotions
    let unsubRow = try #require(
      store.filteredSenderGroups.first { $0.group.supportsOneClickUnsubscribe }
    )
    let target = try #require(unsubRow.group.unsubscribeTarget)
    store.requestUnsubscribeConfirmation(
      accountID: unsubRow.accountID,
      senderEmail: unsubRow.group.senderEmail,
      senderName: unsubRow.group.senderName,
      target: target
    )
    store.cancelUnsubscribeConfirmation()
    #expect(store.pendingUnsubscribeConfirmation == nil)

    store.requestUnsubscribeConfirmation(
      accountID: unsubRow.accountID,
      senderEmail: unsubRow.group.senderEmail,
      senderName: unsubRow.group.senderName,
      target: target
    )
    service.setUnsubscribeError(MailCleanupError.imapProtocolError("HTTP 503 unsubscribe failed"))
    await store.executeConfirmedUnsubscribe()
    #expect(store.pendingUnsubscribeConfirmation != nil)
    #expect(store.sheetErrorMessage?.contains("503") == true)
    store.cancelUnsubscribeConfirmation()

    let promoScoped = try #require(store.visibleScopedMessages.first { !$0.message.isInTrash })
    store.requestCleanupConfirmation(action: .moveToTrash, explicitItems: [promoScoped])
    service.setCleanupError(MailCleanupError.imapProtocolError("IMAP connection reset"))
    await store.executeConfirmedCleanup()
    #expect(store.pendingCleanupConfirmation != nil)
    #expect(store.sheetErrorMessage?.contains("IMAP connection reset") == true)

    service.setSuppressCachedReport(true)
    await store.executeConfirmedCleanup()
    #expect(store.pendingCleanupConfirmation == nil)
    #expect(store.noticeSeverity == .info)
    #expect(!store.visibleScopedMessages.contains { $0.id == promoScoped.id })
    service.setSuppressCachedReport(false)

    let acct = try #require(store.accounts.first { $0.id == promoScoped.accountID })
    let alreadyInArchive = MailClassifiedMessage(
      id: "already-arch-1", uid: 901, mailbox: acct.profile.archiveMailbox,
      senderEmail: "s@test.example", senderName: "S", subject: "In archive",
      receivedEpochSecs: 1_760_000_000, ageDays: 60, sizeBytes: 10_000,
      attachmentBytes: 0, category: .oldPromotions, reason: "Rule", isSeen: true
    )
    let okInbox = MailClassifiedMessage(
      id: "ok-inbox-1", uid: 902, mailbox: "INBOX",
      senderEmail: "s@test.example", senderName: "S", subject: "In inbox",
      receivedEpochSecs: 1_760_000_000, ageDays: 60, sizeBytes: 15_000,
      attachmentBytes: 0, category: .oldPromotions, reason: "Rule", isSeen: true
    )
    let scopedArchive = MailScopedMessage(
      accountID: acct.id, accountEmail: acct.profile.email, provider: acct.profile.provider,
      message: alreadyInArchive
    )
    let scopedInbox = MailScopedMessage(
      accountID: acct.id, accountEmail: acct.profile.email, provider: acct.profile.provider,
      message: okInbox
    )
    store.requestCleanupConfirmation(action: .archive, explicitItems: [scopedArchive, scopedInbox])
    await store.executeConfirmedCleanup()
    #expect(store.pendingCleanupConfirmation == nil)
    #expect(store.noticeSeverity == .warning)
    #expect(store.lastNotice != nil)
  }
}
