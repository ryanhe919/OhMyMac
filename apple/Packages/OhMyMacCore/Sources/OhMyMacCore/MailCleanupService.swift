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

  let engine: any OhMyMacEngineProtocol
  let profileStore: MailAccountProfileStore
  let credentialStore: any MailCredentialStoring
  let imapClient: MailIMAPClient
  let unsubscribeClient: any MailUnsubscribeExecuting
  let httpTransport: any CloudHTTPTransporting
  let loopbackListener: any CloudOAuthLoopbackListening
  let externalURLOpener: any CloudOAuthExternalURLOpening
  let nowProvider: @Sendable () -> Int64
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

    let accountID = makeAccountID(provider: validated.preset, email: validated.email)
    let credential: MailCredentialRecord
    if validated.preset.usesGmailOAuthBYO {
      credential = try await acquireGmailBYOOAuthCredential(
        accountID: accountID,
        rawClientID: oauthClientID ?? ""
      )
    } else {
      let secret = (appPassword ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      guard !secret.isEmpty else {
        throw MailCleanupError.missingCredential(
          "Please enter your IMAP App-Specific Password or Authorization Code."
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
    try profileStore.upsert(profile)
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

  /// 仅拉取邮件头与 BODYSTRUCTURE 元数据并在 Rust 本地完成五大分类与发件人聚合。
  public func scanAccount(
    accountID: String,
    config: MailScanConfig
  ) async throws -> MailAnalysisReport {
    let profile = try resolveProfile(accountID: accountID)
    let credential = try await resolveValidCredential(for: profile)
    let serverConfig = makeServerConfig(from: profile)
    let mailboxes = buildScanMailboxList(for: profile)
    let maxMsgs = Int(
      config.maxMessages == 0
        ? MailScanConfig.defaultMaxMessages
        : min(config.maxMessages, MailScanConfig.hardMaxMessages)
    )
    let envelopes = try await imapClient.fetchHeaderEnvelopes(
      config: serverConfig,
      credential: credential,
      mailboxes: mailboxes,
      maxMessages: maxMsgs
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

  /// 执行可逆归档或移入邮箱废纸篓动作，更新内存报告并写入零敏感信息审计事件。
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
      let uids = batch.map(\.uid)
      do {
        try await imapClient.moveMessages(
          config: serverConfig,
          credential: credential,
          sourceMailbox: sourceMailbox,
          uids: uids,
          destinationMailbox: destination
        )
        for msg in batch {
          succeededCount &+= 1
          totalBytes &+= msg.sizeBytes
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
        for msg in batch {
          failedCount &+= 1
          outcomes.append(
            MailActionItemOutcome(
              messageID: msg.id,
              uid: msg.uid,
              mailbox: msg.mailbox,
              succeeded: false,
              sizeBytes: 0,
              error: safeErr
            )
          )
        }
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

  /// 构造单次扫描需要只读检查的文件夹集合（INBOX + 废纸篓 + 草稿箱，自动去重）。
  private func buildScanMailboxList(for profile: MailAccountProfile) -> [String] {
    var result = ["INBOX"]
    let draftMailbox =
      profile.provider.usesGmailOAuthBYO || profile.provider == .gmailAppPassword
      ? "[Gmail]/Drafts"
      : "Drafts"
    for candidate in [draftMailbox, profile.trashMailbox]
    where !candidate.isEmpty && !result.contains(candidate) {
      result.append(candidate)
    }
    return result
  }

  /// 汇总单条账号的 Keychain 存在性与内存分析指标快照。
  private func buildSnapshot(for profile: MailAccountProfile) -> MailAccountSnapshot {
    let hasCred = (try? credentialStore.load(forAccountID: profile.id)) != nil
    let (report, scannedAt) = cacheLock.withLock {
      (reportsByAccount[profile.id], lastScannedByAccount[profile.id])
    }
    return MailAccountSnapshot(
      profile: profile,
      hasStoredCredential: hasCred,
      lastScannedEpochSecs: scannedAt,
      scannedMessageCount: report?.totalScannedMessages ?? 0,
      reclaimableBytes: report?.totalReclaimableBytes ?? 0,
      unsubscribableSenderCount: report?.unsubscribableSenderCount ?? 0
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

  /// 为指定提供方与邮箱生成稳定脱敏账号标识。
  private func makeAccountID(provider: MailProviderPresetKind, email: String) -> String {
    let clean = email.lowercased().replacingOccurrences(of: "@", with: "_at_")
    return "mail_\(provider.rawValue)_\(clean)"
  }
}
