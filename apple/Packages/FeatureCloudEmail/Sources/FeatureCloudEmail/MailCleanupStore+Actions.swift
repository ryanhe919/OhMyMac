// 邮箱智能清理状态容器的异步动作扩展：账号接入与抹除、分代扫描、可逆清理与 RFC 8058 一键退订。

import Foundation
import OhMyMacCore

extension MailCleanupStore {
  /// 首次进入邮箱清理工作区时按需拉取已连接账号快照并同步内存缓存报告。
  public func loadIfNeeded() {
    guard autoLoadOnAppear, !hasLoadedInitialAccounts else { return }
    hasLoadedInitialAccounts = true
    Task { await refreshAccounts() }
  }

  /// 刷新全部已连接邮箱账号快照、内存报告缓存与已退订发件人集合。
  public func refreshAccounts() async {
    isLoadingAccounts = true
    let snapshots = await service.accountSnapshots()
    accounts = snapshots
    let validIDs = Set(snapshots.map(\.id))
    for snapshot in snapshots {
      if let cached = service.cachedReport(for: snapshot.id) {
        reportsByAccount[snapshot.id] = cached
      }
      unsubscribedByAccount[snapshot.id] = service.unsubscribedSenders(for: snapshot.id)
    }
    reportsByAccount = reportsByAccount.filter { validIDs.contains($0.key) }
    unsubscribedByAccount = unsubscribedByAccount.filter { validIDs.contains($0.key) }
    if let filterID = selectedAccountIDFilter, !validIDs.contains(filterID) {
      selectedAccountIDFilter = nil
    }
    isLoadingAccounts = false
  }

  /// 打开新增邮箱账号配置弹窗并清空内联错误信息。
  public func openAddAccountSheet(preset: MailProviderPresetKind = .iCloud) {
    guard !isMutationLocked else { return }
    setupInitialPreset = preset
    sheetErrorMessage = nil
    isSetupSheetPresented = true
  }

  /// 关闭新增邮箱账号配置弹窗。
  public func closeAddAccountSheet() {
    guard !isAddingAccount else { return }
    isSetupSheetPresented = false
    sheetErrorMessage = nil
  }

  /// 校验服务器配置与凭据、接入新邮箱账号并自动触发首轮零正文头部扫描。
  @discardableResult
  public func addAccount(
    config: MailServerConfig,
    appPassword: String?,
    oauthClientID: String?
  ) async -> Bool {
    guard !isAddingAccount, !isMutating else { return false }
    isAddingAccount = true
    sheetErrorMessage = nil
    lastError = nil
    let extraSecrets = [appPassword].compactMap { $0 }.filter { !$0.isEmpty }
    do {
      let snapshot = try await service.addAccount(
        config: config,
        appPassword: appPassword,
        oauthClientID: oauthClientID
      )
      isAddingAccount = false
      isSetupSheetPresented = false
      await refreshAccounts()
      setNotice(
        L10n.tr("mail.notice.accountConnected", snapshot.profile.email),
        severity: .info
      )
      await scanAccount(snapshot.id)
      return true
    } catch {
      isAddingAccount = false
      let safeMessage = engine.redactMailSecrets(
        error.localizedDescription,
        extraSecrets: extraSecrets
      )
      sheetErrorMessage = safeMessage
      return false
    }
  }

  /// 打开断开邮箱账号并彻底抹除 Keychain 凭据确认弹窗。
  public func requestDisconnect(account: MailAccountSnapshot) {
    guard !isMutationLocked else { return }
    sheetErrorMessage = nil
    pendingDisconnectAccount = account
  }

  /// 关闭断开邮箱账号确认弹窗。
  public func cancelDisconnect() {
    guard !isMutating else { return }
    pendingDisconnectAccount = nil
    sheetErrorMessage = nil
  }

  /// 立即终止在途扫描、抹除 Keychain 密文凭据与全部本地内存缓存并触发关联 AI 结论清理。
  public func confirmDisconnectAndWipe() async {
    guard !isMutating, let account = pendingDisconnectAccount else { return }
    cancelScan(accountID: account.id)
    isMutating = true
    sheetErrorMessage = nil
    let accountID = account.id
    let email = account.profile.email
    do {
      try await service.disconnectAndWipeAccount(accountID: accountID)
      pendingDisconnectAccount = nil
      reportsByAccount.removeValue(forKey: accountID)
      unsubscribedByAccount.removeValue(forKey: accountID)
      pruneSelections(forAccountID: accountID)
      await refreshAccounts()
      setNotice(L10n.tr("mail.notice.accountDisconnected", email), severity: .info)
    } catch {
      pendingDisconnectAccount = nil
      reportsByAccount.removeValue(forKey: accountID)
      unsubscribedByAccount.removeValue(forKey: accountID)
      pruneSelections(forAccountID: accountID)
      await refreshAccounts()
      lastError = engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
    }
    isMutating = false
    onAccountWiped?()
  }

  /// 启动单个邮箱账号的异步分代零正文扫描任务。
  public func startScan(accountID: String) {
    guard !isMutationLocked else { return }
    cancelScan(accountID: accountID)
    let generation = nextScanGeneration(for: accountID)
    scanningAccountIDs.insert(accountID)
    lastError = nil
    activeScanTasks[accountID] = Task { [weak self] in
      guard let self else { return }
      _ = await self.performAccountScan(
        accountID: accountID,
        generation: generation,
        publishError: true
      )
    }
  }

  /// 同步等待单个邮箱账号完成零正文头部扫描与本地分类分析。
  public func scanAccount(
    _ accountID: String,
    config: MailScanConfig = MailScanConfig()
  ) async {
    guard !isMutationLocked else { return }
    cancelScan(accountID: accountID)
    let generation = nextScanGeneration(for: accountID)
    scanningAccountIDs.insert(accountID)
    lastError = nil
    let task = Task { [weak self] in
      guard let self else { return }
      _ = await self.performAccountScan(
        accountID: accountID,
        generation: generation,
        config: config,
        publishError: true
      )
    }
    activeScanTasks[accountID] = task
    await task.value
  }

  /// 顺序扫描全部已连接邮箱账号并汇总保留全部非致命错误。
  public func scanAllAccounts() async {
    guard !isMutationLocked else { return }
    lastError = nil
    let targetAccounts = accounts
    var errors: [String] = []
    for account in targetAccounts {
      guard !isMutationLocked else { break }
      cancelScan(accountID: account.id)
      let generation = nextScanGeneration(for: account.id)
      scanningAccountIDs.insert(account.id)
      var accountError: String?
      let task = Task { [weak self] in
        guard let self else { return }
        accountError = await self.performAccountScan(
          accountID: account.id,
          generation: generation,
          publishError: false
        )
      }
      activeScanTasks[account.id] = task
      await task.value
      if let accountError {
        errors.append("\(account.profile.email): \(accountError)")
      }
    }
    if !errors.isEmpty {
      lastError = errors.joined(separator: " · ")
    }
  }

  /// 取消指定邮箱账号正在进行的扫描任务并递增代际号以丢弃过期回调。
  public func cancelScan(accountID: String) {
    _ = nextScanGeneration(for: accountID)
    activeScanTasks[accountID]?.cancel()
    activeScanTasks.removeValue(forKey: accountID)
    scanningAccountIDs.remove(accountID)
  }

  /// 取消全部邮箱账号正在进行的扫描任务。
  public func cancelAllScans() {
    for accountID in Array(activeScanTasks.keys) {
      cancelScan(accountID: accountID)
    }
  }

  /// 冻结待归档或移入废纸篓的邮件选区并打开可逆操作确认弹窗（移入废纸篓自动过滤已在废纸篓的邮件）。
  public func requestCleanupConfirmation(
    action: MailCleanupActionKind,
    explicitItems: [MailScopedMessage]? = nil
  ) {
    guard !isMutationLocked else { return }
    let rawTargets = explicitItems ?? selectedScopedMessages
    let targets =
      action == .moveToTrash ? rawTargets.filter { !$0.message.isInTrash } : rawTargets
    guard !targets.isEmpty else { return }
    sheetErrorMessage = nil
    pendingCleanupConfirmation = MailCleanupConfirmation(action: action, items: targets)
  }

  /// 关闭可逆清理动作确认弹窗。
  public func cancelCleanupConfirmation() {
    guard !isMutating else { return }
    pendingCleanupConfirmation = nil
    sheetErrorMessage = nil
  }

  /// 按邮箱账号分组执行冻结快照的可逆归档或移入废纸篓动作并即时更新本地内存报告。
  public func executeConfirmedCleanup() async {
    guard !isMutating, let confirmation = pendingCleanupConfirmation else { return }
    cancelAllScans()
    isMutating = true
    sheetErrorMessage = nil

    let grouped = Dictionary(grouping: confirmation.items, by: \.accountID)
    var succeededTotal: UInt32 = 0
    var failedTotal: UInt32 = 0
    var reclaimedBytes: UInt64 = 0
    var didRecordActivity = false
    var firstError: String?

    for (accountID, batch) in grouped.sorted(by: { $0.key < $1.key }) {
      do {
        let result = try await service.executeCleanupAction(
          accountID: accountID,
          messages: batch.map(\.message),
          action: confirmation.action
        )
        if result.succeededCount > 0 || result.failedCount > 0 {
          didRecordActivity = true
        }
        succeededTotal = MailMath.saturatingAdd(succeededTotal, result.succeededCount)
        failedTotal = MailMath.saturatingAdd(failedTotal, result.failedCount)
        reclaimedBytes = MailMath.saturatingAdd(reclaimedBytes, result.totalReclaimedBytes)
        let removedMessageIDs = Set(result.outcomes.filter(\.succeeded).map(\.messageID))
        applyRemovedMessagesLocally(accountID: accountID, messageIDs: removedMessageIDs)
        if firstError == nil {
          firstError = result.outcomes.first(where: { !$0.succeeded })?.error
        }
      } catch {
        failedTotal = MailMath.saturatingAdd(failedTotal, UInt32(clamping: batch.count))
        if firstError == nil {
          firstError = engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
        }
      }
    }

    isMutating = false
    if didRecordActivity {
      mutationBus.publish(.activityRecorded(source: .cloud))
    }
    if succeededTotal == 0 {
      sheetErrorMessage = firstError ?? L10n.tr("mail.confirm.failedFallback")
      return
    }

    pendingCleanupConfirmation = nil
    await refreshAccounts()
    let noticeKey =
      if confirmation.action == .archive {
        failedTotal > 0 ? "mail.notice.archivePartial" : "mail.notice.archiveSucceeded"
      } else {
        failedTotal > 0 ? "mail.notice.trashPartial" : "mail.notice.trashSucceeded"
      }
    if failedTotal > 0 {
      setNotice(
        L10n.tr(
          noticeKey,
          Int64(succeededTotal),
          CloudFormatting.formatBytes(reclaimedBytes),
          Int64(failedTotal)
        ),
        severity: .warning
      )
    } else {
      setNotice(
        L10n.tr(noticeKey, Int64(succeededTotal), CloudFormatting.formatBytes(reclaimedBytes)),
        severity: .info
      )
    }
  }

  /// 打开 RFC 8058 一键安全退订确认弹窗（严格校验支持一键退订与 HTTPS 地址）。
  public func requestUnsubscribeConfirmation(
    accountID: String,
    senderEmail: String,
    senderName: String,
    target: MailUnsubscribeTarget
  ) {
    guard !isMutationLocked, target.supportsRFC8058OneClick else { return }
    sheetErrorMessage = nil
    pendingUnsubscribeConfirmation = MailUnsubscribeConfirmation(
      accountID: accountID,
      senderEmail: senderEmail,
      senderName: senderName,
      target: target
    )
  }

  /// 关闭 RFC 8058 一键退订确认弹窗。
  public func cancelUnsubscribeConfirmation() {
    guard !isMutating else { return }
    pendingUnsubscribeConfirmation = nil
    sheetErrorMessage = nil
  }

  /// 执行冻结发件人的 RFC 8058 一键 HTTPS POST 退订请求并标记发件人已退订状态。
  public func executeConfirmedUnsubscribe() async {
    guard !isMutating, let confirmation = pendingUnsubscribeConfirmation else { return }
    isMutating = true
    sheetErrorMessage = nil
    do {
      let result = try await service.unsubscribeOneClick(
        accountID: confirmation.accountID,
        senderEmail: confirmation.senderEmail,
        target: confirmation.target
      )
      var set = unsubscribedByAccount[confirmation.accountID] ?? []
      set.insert(confirmation.senderEmail.lowercased())
      unsubscribedByAccount[confirmation.accountID] = set
      isMutating = false
      pendingUnsubscribeConfirmation = nil
      if result.succeeded {
        mutationBus.publish(.activityRecorded(source: .cloud))
      }
      await refreshAccounts()
      setNotice(
        L10n.tr("mail.notice.unsubscribeSucceeded", confirmation.senderName),
        severity: .info
      )
    } catch {
      isMutating = false
      sheetErrorMessage = engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
    }
  }

  /// 执行单账号扫描并在代际一致且未取消时提交本地分类报告。
  private func performAccountScan(
    accountID: String,
    generation: UInt64,
    config: MailScanConfig = MailScanConfig(),
    publishError: Bool
  ) async -> String? {
    do {
      let report = try await service.scanAccount(accountID: accountID, config: config)
      guard scanGenerations[accountID] == generation, !Task.isCancelled else { return nil }
      reportsByAccount[accountID] = report
      scanningAccountIDs.remove(accountID)
      activeScanTasks.removeValue(forKey: accountID)
      accounts = await service.accountSnapshots()
      return nil
    } catch is CancellationError {
      guard scanGenerations[accountID] == generation else { return nil }
      scanningAccountIDs.remove(accountID)
      activeScanTasks.removeValue(forKey: accountID)
      return nil
    } catch {
      guard scanGenerations[accountID] == generation, !Task.isCancelled else { return nil }
      scanningAccountIDs.remove(accountID)
      activeScanTasks.removeValue(forKey: accountID)
      let redacted = engine.redactMailSecrets(error.localizedDescription, extraSecrets: [])
      if publishError {
        lastError = redacted
      }
      return redacted
    }
  }

  /// 递增指定邮箱账号的扫描代际号以作废过期回调。
  private func nextScanGeneration(for accountID: String) -> UInt64 {
    let next = (scanGenerations[accountID] ?? 0) &+ 1
    scanGenerations[accountID] = next
    return next
  }

  /// 移除指定账号下已归档或移入废纸篓的邮件勾选键并同步内存报告。
  private func applyRemovedMessagesLocally(accountID: String, messageIDs: Set<String>) {
    guard !messageIDs.isEmpty else { return }
    for id in messageIDs {
      selectedMessageKeys.remove(Self.messageSelectionKey(accountID: accountID, messageID: id))
    }
    if let serviceCached = service.cachedReport(for: accountID) {
      reportsByAccount[accountID] = serviceCached
      return
    }
    if let current = reportsByAccount[accountID] {
      reportsByAccount[accountID] = current.applyingRemovedMessageIDs(messageIDs)
    }
  }

  /// 移除归属于指定邮箱账号的全部已勾选条目与展开状态键。
  private func pruneSelections(forAccountID accountID: String) {
    let prefix = "\(accountID)::"
    selectedMessageKeys = selectedMessageKeys.filter { !$0.hasPrefix(prefix) }
    expandedSenderKeys = expandedSenderKeys.filter { !$0.hasPrefix(prefix) }
  }

  /// 更新顶部通知横幅文案与视觉严重度。
  private func setNotice(_ message: String, severity: CloudNoticeSeverity) {
    lastNotice = message
    noticeSeverity = severity
  }
}
