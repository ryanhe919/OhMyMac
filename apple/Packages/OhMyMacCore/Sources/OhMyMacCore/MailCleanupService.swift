// 协调邮箱账号接入（通用 IMAPS 993 + 可选 Gmail BYO OAuth 2.0 PKCE）、零正文扫描、可逆清理与一键退订服务。

import Foundation

/// 抽象邮箱清理核心业务服务边界（生产为真实 IMAPS TLS + Keychain 服务，预览与测试可注入确定性模拟服务）。
public protocol MailCleanupServicing: Sendable {
  /// 返回全部内置纯 TLS IMAPS 993 及可选 Gmail BYO OAuth 预设列表。
  func presets() -> [MailServerPreset]
  /// 返回当前所有已连接邮箱账号的状态与统计快照列表。
  func accountSnapshots() async -> [MailAccountSnapshot]
  /// 校验并连接新邮箱账号（应用密码或可选 Gmail BYO OAuth 2.0 PKCE），凭证独占加密存入 Keychain。
  func addAccount(
    config: MailServerConfig,
    appPassword: String?,
    oauthClientID: String?
  ) async throws -> MailAccountSnapshot
  /// 立即断开指定邮箱账号、提交可选 OAuth 吊销并彻底抹除 Keychain 凭证与全部内存缓存。
  func disconnectAndWipeAccount(accountID: String) async throws
  /// 以零正文头部方式扫描指定邮箱账号并在本地 Rust 引擎完成五大分类与发件人聚合。
  func scanAccount(
    accountID: String,
    config: MailScanConfig
  ) async throws -> MailAnalysisReport
  /// 对选定邮件执行可逆归档或移入邮箱废纸篓动作并即时更新内存报告与脱敏活动日志。
  func executeCleanupAction(
    accountID: String,
    messages: [MailClassifiedMessage],
    action: MailCleanupActionKind
  ) async throws -> MailActionBatchReport
  /// 执行严格防 SSRF 与无重定向的 RFC 8058 一键 HTTPS POST 退订请求。
  func unsubscribeOneClick(
    accountID: String,
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult
  /// 读取指定账号最近一次内存缓存的分析报告（断连后恒返回 nil）。
  func cachedReport(for accountID: String) -> MailAnalysisReport?
  /// 读取指定账号已完成 RFC 8058 一键退订的发件人邮箱集合。
  func unsubscribedSenders(for accountID: String) -> Set<String>
}

/// 生产级邮箱清理服务：严格分离非敏感档案与 Keychain 密文凭据，所有分类 100% 本地完成且零正文落盘。
public final class LiveMailCleanupService: MailCleanupServicing, @unchecked Sendable {
  static let googleAuthorizeURL =  // Google OAuth 授权地址
    "https://accounts.google.com/o/oauth2/v2/auth"
  static let googleTokenURL = "https://oauth2.googleapis.com/token"  // Google OAuth 令牌地址
  static let googleRevokeURL = "https://oauth2.googleapis.com/revoke"  // Google OAuth 吊销地址
  static let gmailIMAPScope = "https://mail.google.com/"  // Gmail XOAUTH2 IMAP 作用域
  static let oauthTimeoutSeconds: TimeInterval = 120  // Gmail BYO OAuth 浏览器回调超时秒数
  static let tokenRefreshMarginSecs: Int64 = 60  // 访问令牌提前刷新的过期安全余量秒数
  static let minSecondaryMailboxBudget = 200  // 草稿箱与废纸篓默认最低保底配额

  let engine: any OhMyMacEngineProtocol
  let profileStore: MailAccountProfileStore
  let credentialStore: any MailCredentialStoring
  let imapClient: MailIMAPClient
  let unsubscribeClient: any MailUnsubscribeExecuting
  let httpTransport: any CloudHTTPTransporting
  let loopbackListener: any CloudOAuthLoopbackListening
  let externalURLOpener: any CloudOAuthExternalURLOpening
  let nowProvider: @Sendable () -> Int64
  let refreshCoalescer = MailOAuthRefreshCoalescer()
  private let cacheLock = NSLock()
  private var reportsByAccount: [String: MailAnalysisReport] = [:]
  private var lastScannedByAccount: [String: Int64] = [:]
  private var unsubscribedByAccount: [String: Set<String>] = [:]

  /// 初始化生产级邮箱清理服务，支持为安全与单元测试注入 Keychain、IMAP、DNS 与 OAuth 替身。
  public init(
    engine: any OhMyMacEngineProtocol,
    profileStore: MailAccountProfileStore = MailAccountProfileStore(),
    credentialStore: any MailCredentialStoring = KeychainMailCredentialStore(),
    imapClient: MailIMAPClient? = nil,
    unsubscribeClient: (any MailUnsubscribeExecuting)? = nil,
    httpTransport: any CloudHTTPTransporting = RedirectBlockingCloudHTTPTransport(),
    loopbackListener: any CloudOAuthLoopbackListening = POSIXLoopbackOAuthListener(),
    externalURLOpener: any CloudOAuthExternalURLOpening = WorkspaceExternalURLOpener(),
    nowProvider: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
  ) {
    self.engine = engine
    self.profileStore = profileStore
    self.credentialStore = credentialStore
    self.imapClient = imapClient ?? MailIMAPClient(engine: engine)
    self.unsubscribeClient = unsubscribeClient ?? MailUnsubscribeClient(engine: engine)
    self.httpTransport = httpTransport
    self.loopbackListener = loopbackListener
    self.externalURLOpener = externalURLOpener
    self.nowProvider = nowProvider
  }

  /// 返回 Rust 核心维护的全部内置纯 TLS IMAPS 993 邮箱预设列表。
  public func presets() -> [MailServerPreset] {
    engine.listMailProviderPresets()
  }

  /// 汇总返回所有已保存邮箱账号的连接凭据存在状态与最近一次内存扫描统计。
  public func accountSnapshots() async -> [MailAccountSnapshot] {
    let profiles = profileStore.loadAll()
    return profiles.map { buildSnapshot(for: $0) }
  }

  /// 校验服务器配置与凭据、通过 TLS IMAPS 实测鉴权并将密文凭据独占保存至 macOS Keychain。
  public func addAccount(
    config: MailServerConfig,
    appPassword: String?,
    oauthClientID: String?
  ) async throws -> MailAccountSnapshot {
    let validated: MailServerConfig
    do {
      validated = try engine.validateMailServerConfig(config)
    } catch {
      throw MailCleanupError.invalidConfig(error.localizedDescription)
    }

    let accountID = makeAccountID(
      provider: validated.preset,
      email: validated.email,
      imapHost: validated.imapHost
    )
    let credential: MailCredentialRecord
    if validated.preset.usesGmailOAuthBYO {
      credential = try await acquireGmailBYOOAuthCredential(
        accountID: accountID,
        rawClientID: oauthClientID ?? ""
      )
    } else {
      let rawPassword = appPassword ?? ""
      guard !Self.containsForbiddenControlChars(rawPassword) else {
        throw MailCleanupError.invalidConfig(
          "IMAP App Password contains forbidden CRLF or control characters."
        )
      }
      let secret = rawPassword.trimmingCharacters(in: .whitespaces)
      guard !secret.isEmpty else {
        throw MailCleanupError.missingCredential(
          "Please enter your IMAP App-Specific Password or Authorization Code."
        )
      }
      do {
        _ = try engine.buildIMAPQuotedString(secret)
      } catch {
        throw MailCleanupError.invalidConfig(
          "IMAP App Password must be printable ASCII without control characters."
        )
      }
      credential = MailCredentialRecord(
        accountID: accountID,
        authKind: .imapPassword,
        appPassword: secret
      )
    }

    try await imapClient.verifyConnection(config: validated, credential: credential)
    try credentialStore.save(credential, forAccountID: accountID)

    let profile = MailAccountProfile(
      id: accountID,
      email: validated.email,
      provider: validated.preset,
      imapHost: validated.imapHost,
      imapPort: validated.imapPort,
      authKind: credential.authKind,
      archiveMailbox: validated.archiveMailbox,
      trashMailbox: validated.trashMailbox,
      addedAtEpochSecs: nowProvider()
    )
    do {
      try profileStore.upsert(profile)
    } catch {
      try? credentialStore.delete(forAccountID: accountID)
      throw error
    }
    return buildSnapshot(for: profile)
  }

  /// 吊销可选 Gmail OAuth 令牌并无条件抹除 Keychain 密文凭据、非敏感档案及全部内存报告缓存。
  public func disconnectAndWipeAccount(accountID: String) async throws {
    let existingCredential = try? credentialStore.load(forAccountID: accountID)
    if let token = existingCredential?.oauthRefreshToken ?? existingCredential?.oauthAccessToken,
      existingCredential?.authKind == .gmailXOAuth2Byo
    {
      await revokeGoogleTokenBestEffort(token)
    }
    defer { clearInMemoryCaches(for: accountID) }
    try credentialStore.delete(forAccountID: accountID)
    try profileStore.remove(accountID: accountID)
    clearInMemoryCaches(for: accountID)
  }

  /// 按公平多文件夹配额仅拉取邮件头与 BODYSTRUCTURE 元数据，并在 Rust 本地完成五大分类。
  public func scanAccount(
    accountID: String,
    config: MailScanConfig
  ) async throws -> MailAnalysisReport {
    let profile = try resolveProfile(accountID: accountID)
    let credential = try await resolveValidCredential(for: profile)
    let serverConfig = makeServerConfig(from: profile)
    let maxMsgs = Int(
      config.maxMessages == 0
        ? MailScanConfig.defaultMaxMessages
        : min(config.maxMessages, MailScanConfig.hardMaxMessages)
    )
    let mailboxBudgets = buildScanMailboxBudgets(for: profile, totalLimit: maxMsgs)
    let envelopes = try await imapClient.fetchHeaderEnvelopes(
      config: serverConfig,
      credential: credential,
      mailboxBudgets: mailboxBudgets,
      totalLimit: maxMsgs
    )
    let effectiveConfig = MailScanConfig(
      promotionMinAgeDays: config.promotionMinAgeDays,
      forgottenMinAgeDays: config.forgottenMinAgeDays,
      largeAttachmentMinBytes: config.largeAttachmentMinBytes,
      maxMessages: UInt32(clamping: maxMsgs),
      nowEpochSecs: config.nowEpochSecs > 0 ? config.nowEpochSecs : nowProvider()
    )
    let report = try await engine.analyzeMailEnvelopes(
      accountID: profile.id,
      accountEmail: profile.email,
      provider: profile.provider,
      envelopes: envelopes,
      config: effectiveConfig
    )
    cacheLock.withLock {
      reportsByAccount[accountID] = report
      lastScannedByAccount[accountID] = nowProvider()
    }
    return report
  }

  /// 执行可逆归档或移入邮箱废纸篓动作（禁止同目录自移动），更新内存报告并写入脱敏活动日志。
  public func executeCleanupAction(
    accountID: String,
    messages: [MailClassifiedMessage],
    action: MailCleanupActionKind
  ) async throws -> MailActionBatchReport {
    let profile = try resolveProfile(accountID: accountID)
    let credential = try await resolveValidCredential(for: profile)
    let serverConfig = makeServerConfig(from: profile)
    let destination = action == .archive ? profile.archiveMailbox : profile.trashMailbox
    let groupedByMailbox = Dictionary(grouping: messages, by: \.mailbox)
    var outcomes: [MailActionItemOutcome] = []
    var succeededCount: UInt32 = 0
    var failedCount: UInt32 = 0
    var totalBytes: UInt64 = 0
    var removedIDs: Set<String> = []

    for (sourceMailbox, batch) in groupedByMailbox.sorted(by: { $0.key < $1.key }) {
      if sourceMailbox.caseInsensitiveCompare(destination) == .orderedSame {
        let failedBatch = Self.makeFailedOutcomes(
          batch: batch,
          error: "Messages are already in '\(destination)'."
        )
        failedCount = MailMath.saturatingAdd(failedCount, UInt32(clamping: failedBatch.count))
        outcomes.append(contentsOf: failedBatch)
        continue
      }
      do {
        try await imapClient.moveMessages(
          config: serverConfig,
          credential: credential,
          sourceMailbox: sourceMailbox,
          uids: batch.map(\.uid),
          destinationMailbox: destination
        )
        for msg in batch {
          succeededCount = MailMath.saturatingAdd(succeededCount, 1)
          totalBytes = MailMath.saturatingAdd(totalBytes, msg.sizeBytes)
          removedIDs.insert(msg.id)
          outcomes.append(
            MailActionItemOutcome(
              messageID: msg.id,
              uid: msg.uid,
              mailbox: msg.mailbox,
              succeeded: true,
              sizeBytes: msg.sizeBytes
            )
          )
        }
      } catch {
        let safeErr = engine.redactMailSecrets(
          error.localizedDescription,
          extraSecrets: credential.sensitiveValues
        )
        let failedBatch = Self.makeFailedOutcomes(batch: batch, error: safeErr)
        failedCount = MailMath.saturatingAdd(failedCount, UInt32(clamping: failedBatch.count))
        outcomes.append(contentsOf: failedBatch)
      }
    }

    if !removedIDs.isEmpty {
      cacheLock.withLock {
        if let current = reportsByAccount[accountID] {
          reportsByAccount[accountID] = current.applyingRemovedMessageIDs(removedIDs)
        }
      }
    }
    recordPrivacySafeCleanupActivity(
      provider: profile.provider,
      action: action,
      succeeded: succeededCount,
      failed: failedCount,
      reclaimedBytes: totalBytes
    )
    return MailActionBatchReport(
      accountID: accountID,
      action: action,
      succeededCount: succeededCount,
      failedCount: failedCount,
      totalReclaimedBytes: totalBytes,
      outcomes: outcomes
    )
  }

  /// 通过严格防 SSRF 与无重定向客户端发送 RFC 8058 一键退订请求并记录脱敏审计日志。
  public func unsubscribeOneClick(
    accountID: String,
    senderEmail: String,
    target: MailUnsubscribeTarget
  ) async throws -> MailUnsubscribeResult {
    let profile = try resolveProfile(accountID: accountID)
    let result = try await unsubscribeClient.executeOneClickUnsubscribe(
      senderEmail: senderEmail,
      target: target
    )
    if result.succeeded {
      cacheLock.withLock {
        var set = unsubscribedByAccount[accountID] ?? []
        set.insert(senderEmail.lowercased())
        unsubscribedByAccount[accountID] = set
      }
      let event = NewActivityEvent(
        module: .email,
        action: "unsubscribe_rfc8058",
        title: "Email RFC 8058 One-Click Unsubscribe (\(profile.provider.displayName))",
        detail: "Submitted SSRF-checked RFC 8058 one-click HTTPS POST unsubscribe.",
        reclaimedBytes: 0,
        itemCount: 1,
        status: .succeeded
      )
      _ = try? engine.recordActivity(event)
    }
    return result
  }

  /// 返回指定账号的内存分析报告缓存。
  public func cachedReport(for accountID: String) -> MailAnalysisReport? {
    cacheLock.withLock { reportsByAccount[accountID] }
  }

  /// 返回指定账号已成功一键退订的发件人集合。
  public func unsubscribedSenders(for accountID: String) -> Set<String> {
    cacheLock.withLock { unsubscribedByAccount[accountID] ?? [] }
  }

  /// 将同一批次失败的邮件列表统一映射为带脱敏错误信息的执行回执数组。
  private static func makeFailedOutcomes(
    batch: [MailClassifiedMessage],
    error: String
  ) -> [MailActionItemOutcome] {
    batch.map { msg in
      MailActionItemOutcome(
        messageID: msg.id,
        uid: msg.uid,
        mailbox: msg.mailbox,
        succeeded: false,
        sizeBytes: 0,
        error: error
      )
    }
  }

  /// 检查原始凭据文本是否包含任意 ASCII 控制字符（如 `\r`、`\n`、`\0` 或 DEL）。
  private static func containsForbiddenControlChars(_ value: String) -> Bool {
    value.unicodeScalars.contains { scalar in
      scalar.value < 0x20 || scalar.value == 0x7F
    }
  }

  /// 查找指定账号标识对应的非敏感档案，不存在时报错。
  private func resolveProfile(accountID: String) throws -> MailAccountProfile {
    guard let profile = profileStore.loadAll().first(where: { $0.id == accountID }) else {
      throw MailCleanupError.accountNotFound(accountID)
    }
    return profile
  }

  /// 从非敏感档案构造 IMAPS 服务器连接配置。
  private func makeServerConfig(from profile: MailAccountProfile) -> MailServerConfig {
    MailServerConfig(
      preset: profile.provider,
      email: profile.email,
      imapHost: profile.imapHost,
      imapPort: profile.imapPort,
      tlsRequired: true,
      archiveMailbox: profile.archiveMailbox,
      trashMailbox: profile.trashMailbox
    )
  }

  /// 为草稿箱与废纸篓预留保底扫描配额并将未用余量全部顺延给收件箱，杜绝大收件箱饿死次级文件夹。
  private func buildScanMailboxBudgets(
    for profile: MailAccountProfile,
    totalLimit: Int
  ) -> [(mailbox: String, limit: Int)] {
    let draftMailbox =
      profile.provider.usesGmailOAuthBYO || profile.provider == .gmailAppPassword
      ? "[Gmail]/Drafts"
      : "Drafts"
    var secondaries: [String] = []
    for candidate in [draftMailbox, profile.trashMailbox]
    where
      !candidate.isEmpty
      && candidate.caseInsensitiveCompare("INBOX") != .orderedSame
      && !secondaries.contains(where: { $0.caseInsensitiveCompare(candidate) == .orderedSame })
    {
      secondaries.append(candidate)
    }
    let sliceCap = max(0, totalLimit / max(1, secondaries.count + 1))
    let secondaryBudget = min(
      max(Self.minSecondaryMailboxBudget, totalLimit / 6),
      sliceCap
    )
    var budgets: [(mailbox: String, limit: Int)] = secondaries.compactMap { box in
      secondaryBudget > 0 ? (mailbox: box, limit: secondaryBudget) : nil
    }
    budgets.append((mailbox: "INBOX", limit: totalLimit))
    return budgets
  }

  /// 汇总单条账号的 Keychain 存在性与内存分析指标快照（扣除已退订发件人）。
  private func buildSnapshot(for profile: MailAccountProfile) -> MailAccountSnapshot {
    let hasCred = (try? credentialStore.load(forAccountID: profile.id)) != nil
    let (report, scannedAt, unsubSet) = cacheLock.withLock {
      (
        reportsByAccount[profile.id],
        lastScannedByAccount[profile.id],
        unsubscribedByAccount[profile.id] ?? []
      )
    }
    let remainingUnsubCount: UInt64 =
      report?.senderGroups.reduce(into: UInt64(0)) { acc, group in
        if group.supportsOneClickUnsubscribe
          && !unsubSet.contains(group.senderEmail.lowercased())
        {
          acc = MailMath.saturatingAdd(acc, 1)
        }
      } ?? 0
    return MailAccountSnapshot(
      profile: profile,
      hasStoredCredential: hasCred,
      lastScannedEpochSecs: scannedAt,
      scannedMessageCount: report?.totalScannedMessages ?? 0,
      reclaimableBytes: report?.totalReclaimableBytes ?? 0,
      unsubscribableSenderCount: remainingUnsubCount
    )
  }

  /// 清除指定账号的全部内存报告、扫描时间与退订缓存。
  private func clearInMemoryCaches(for accountID: String) {
    cacheLock.withLock {
      reportsByAccount.removeValue(forKey: accountID)
      lastScannedByAccount.removeValue(forKey: accountID)
      unsubscribedByAccount.removeValue(forKey: accountID)
    }
  }

  /// 记录严禁包含密码、令牌、主题或发件人隐私的脱敏邮箱清理活动日志。
  private func recordPrivacySafeCleanupActivity(
    provider: MailProviderPresetKind,
    action: MailCleanupActionKind,
    succeeded: UInt32,
    failed: UInt32,
    reclaimedBytes: UInt64
  ) {
    let verb = action == .archive ? "Archive" : "Move to Mail Trash"
    let status: ActivityStatus =
      if failed == 0 {
        .succeeded
      } else if succeeded > 0 {
        .partial
      } else {
        .failed
      }
    let event = NewActivityEvent(
      module: .email,
      action: action == .archive ? "mail_archive" : "mail_move_to_trash",
      title: "Email \(verb) (\(provider.displayName))",
      detail: "Processed \(succeeded) message(s), failed \(failed).",
      reclaimedBytes: reclaimedBytes,
      itemCount: succeeded,
      status: status
    )
    _ = try? engine.recordActivity(event)
  }

  /// 为指定提供方与邮箱生成稳定脱敏账号标识（自定义 IMAPS 附加规范主机名防止同邮箱冲突）。
  private func makeAccountID(
    provider: MailProviderPresetKind,
    email: String,
    imapHost: String
  ) -> String {
    let clean = email.lowercased().replacingOccurrences(of: "@", with: "_at_")
    if provider == .customImap {
      let safeHost = imapHost.lowercased().replacingOccurrences(of: ".", with: "_")
      return "mail_\(provider.rawValue)_\(safeHost)_\(clean)"
    }
    return "mail_\(provider.rawValue)_\(clean)"
  }
}
