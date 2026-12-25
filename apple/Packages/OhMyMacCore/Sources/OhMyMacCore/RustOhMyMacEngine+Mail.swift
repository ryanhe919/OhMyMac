// 通过 UniFFI 桥接邮箱预设、IMAPS 安全校验、零正文头部解析、RFC 8058 防 SSRF 校验与本地分类能力。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 返回 Rust 核心维护的全部内置纯 TLS IMAPS 993 邮箱预设列表。
  public func listMailProviderPresets() -> [MailServerPreset] {
    handle.listMailProviderPresets().map(Self.mapMailServerPreset)
  }

  /// 经由 Rust 核心校验并规范化邮箱 IMAPS 服务器连接配置。
  public func validateMailServerConfig(_ config: MailServerConfig) throws -> MailServerConfig {
    do {
      let raw = try handle.validateMailServerConfig(config: Self.toFfiMailServerConfig(config))
      return Self.mapMailServerConfig(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心校验 IMAP 文件夹名称不含 CRLF 或引号命令注入字符。
  public func validateIMAPMailboxName(_ rawName: String) throws -> String {
    do {
      return try handle.validateImapMailboxName(rawName: rawName)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心校验并压缩非空正整数 IMAP UID 序列集合。
  public func validateIMAPUIDs(_ uids: [UInt32]) throws -> String {
    do {
      return try handle.validateImapUids(uids: uids)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心将纯可打印 ASCII 参数安全编码为防 CRLF 注入的 IMAP 引号字符串。
  public func buildIMAPQuotedString(_ value: String) throws -> String {
    do {
      return try handle.buildImapQuotedString(value: value)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心构造零正文 `BODY.PEEK[HEADER.FIELDS ...]` 指令。
  public func buildIMAPHeaderFetchCommand(tag: String, uidSet: String) throws -> String {
    do {
      return try handle.buildImapHeaderFetchCommand(tag: tag, uidSet: uidSet)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心构造防注入的可逆 `UID MOVE` 归档或废纸篓指令。
  public func buildIMAPMoveCommand(
    tag: String,
    uidSet: String,
    targetMailbox: String
  ) throws -> String {
    do {
      return try handle.buildImapMoveCommand(
        tag: tag,
        uidSet: uidSet,
        targetMailbox: targetMailbox
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心执行 RFC 8058 一键退订 URL 防 SSRF 安全校验。
  public func validateMailUnsubscribeURL(_ rawURL: String) throws -> String {
    do {
      return try handle.validateMailUnsubscribeUrl(rawUrl: rawURL)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心对 DNS 解析得到的全部 IP 执行 Fail-Closed 公网单播校验。
  public func validateMailUnsubscribeResolvedIPs(_ ips: [String]) throws -> Bool {
    do {
      return try handle.validateMailUnsubscribeResolvedIps(ips: ips)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心对邮箱日志或错误文本中的密码与 OAuth 令牌执行全量脱敏。
  public func redactMailSecrets(_ input: String, extraSecrets: [String]) -> String {
    handle.redactMailSecrets(input: input, extraSecrets: extraSecrets)
  }

  /// 经由 Rust 核心有界解析 JSON 格式的零正文邮件头或原始 IMAP FETCH 元数据块。
  public func parseMailHeadersJSON(_ rawJSON: String) throws -> [MailHeaderEnvelope] {
    do {
      return try handle.parseMailHeadersJson(rawJson: rawJSON).map(Self.mapMailHeaderEnvelope)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由 Rust 核心异步执行 100% 本地邮箱五大规则分类与发件人聚合分析。
  public func analyzeMailEnvelopes(
    accountID: String,
    accountEmail: String,
    provider: MailProviderPresetKind,
    envelopes: [MailHeaderEnvelope],
    config: MailScanConfig
  ) async throws -> MailAnalysisReport {
    do {
      let raw = try await handle.analyzeMailEnvelopes(
        accountId: accountID,
        accountEmail: accountEmail,
        provider: Self.toFfiMailProviderPresetKind(provider),
        envelopes: envelopes.map(Self.toFfiMailHeaderEnvelope),
        config: Self.toFfiMailScanConfig(config)
      )
      return Self.mapMailAnalysisReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 邮箱预设枚举转换为 FFI 枚举。
  static func toFfiMailProviderPresetKind(
    _ kind: MailProviderPresetKind
  ) -> FfiMailProviderPresetKind {
    switch kind {
    case .iCloud: .iCloud
    case .outlook: .outlook
    case .qqMail: .qqMail
    case .netEase163: .netEase163
    case .gmailAppPassword: .gmailAppPassword
    case .gmailOAuthByo: .gmailOAuthByo
    case .customImap: .customImap
    }
  }

  /// 将 FFI 邮箱预设枚举转换为 Swift 领域枚举。
  static func mapMailProviderPresetKind(
    _ raw: FfiMailProviderPresetKind
  ) -> MailProviderPresetKind {
    switch raw {
    case .iCloud: .iCloud
    case .outlook: .outlook
    case .qqMail: .qqMail
    case .netEase163: .netEase163
    case .gmailAppPassword: .gmailAppPassword
    case .gmailOAuthByo: .gmailOAuthByo
    case .customImap: .customImap
    }
  }

  /// 将 FFI 邮箱认证方式枚举转换为 Swift 领域枚举。
  static func mapMailAuthKind(_ raw: FfiMailAuthKind) -> MailAuthKind {
    switch raw {
    case .imapPassword: .imapPassword
    case .gmailXoAuth2Byo: .gmailXOAuth2Byo
    }
  }

  /// 将 FFI 邮件清理分类枚举转换为 Swift 领域枚举。
  static func mapMailCategory(_ raw: FfiMailCategory) -> MailCategory {
    switch raw {
    case .oldPromotions: .oldPromotions
    case .automatedEmails: .automatedEmails
    case .forgottenEmails: .forgottenEmails
    case .largeAttachments: .largeAttachments
    case .draftsAndTrash: .draftsAndTrash
    }
  }

  /// 将 FFI 邮箱服务器预设转换为 Swift 领域模型。
  static func mapMailServerPreset(_ raw: FfiMailServerPreset) -> MailServerPreset {
    MailServerPreset(
      preset: mapMailProviderPresetKind(raw.preset),
      displayName: raw.displayName,
      imapHost: raw.imapHost,
      imapPort: raw.imapPort,
      tlsRequired: raw.tlsRequired,
      authKind: mapMailAuthKind(raw.authKind),
      defaultArchiveMailbox: raw.defaultArchiveMailbox,
      defaultTrashMailbox: raw.defaultTrashMailbox,
      appPasswordHelpHint: raw.appPasswordHelpHint
    )
  }

  /// 将 Swift 邮箱服务器配置转换为 FFI 模型。
  static func toFfiMailServerConfig(_ config: MailServerConfig) -> FfiMailServerConfig {
    FfiMailServerConfig(
      preset: toFfiMailProviderPresetKind(config.preset),
      email: config.email,
      imapHost: config.imapHost,
      imapPort: config.imapPort,
      tlsRequired: config.tlsRequired,
      archiveMailbox: config.archiveMailbox,
      trashMailbox: config.trashMailbox
    )
  }

  /// 将 FFI 邮箱服务器配置转换为 Swift 领域模型。
  static func mapMailServerConfig(_ raw: FfiMailServerConfig) -> MailServerConfig {
    MailServerConfig(
      preset: mapMailProviderPresetKind(raw.preset),
      email: raw.email,
      imapHost: raw.imapHost,
      imapPort: raw.imapPort,
      tlsRequired: raw.tlsRequired,
      archiveMailbox: raw.archiveMailbox,
      trashMailbox: raw.trashMailbox
    )
  }

  /// 将 Swift 零正文邮件头信封转换为 FFI 模型。
  static func toFfiMailHeaderEnvelope(_ env: MailHeaderEnvelope) -> FfiMailHeaderEnvelope {
    FfiMailHeaderEnvelope(
      uid: env.uid,
      mailbox: env.mailbox,
      messageId: env.messageID,
      senderEmail: env.senderEmail,
      senderName: env.senderName,
      subject: env.subject,
      receivedEpochSecs: env.receivedEpochSecs,
      sizeBytes: env.sizeBytes,
      isSeen: env.isSeen,
      isDraft: env.isDraft,
      isInTrash: env.isInTrash,
      isFlagged: env.isFlagged,
      hasAttachments: env.hasAttachments,
      attachments: env.attachments.map {
        FfiMailAttachmentMeta(
          filename: $0.filename,
          mimeType: $0.mimeType,
          sizeBytes: $0.sizeBytes
        )
      },
      listUnsubscribeRaw: env.listUnsubscribeRaw,
      listUnsubscribePostRaw: env.listUnsubscribePostRaw,
      autoSubmitted: env.autoSubmitted,
      precedence: env.precedence,
      xAutoResponseSuppress: env.xAutoResponseSuppress
    )
  }

  /// 将 FFI 零正文邮件头信封转换为 Swift 领域模型。
  static func mapMailHeaderEnvelope(_ raw: FfiMailHeaderEnvelope) -> MailHeaderEnvelope {
    MailHeaderEnvelope(
      uid: raw.uid,
      mailbox: raw.mailbox,
      messageID: raw.messageId,
      senderEmail: raw.senderEmail,
      senderName: raw.senderName,
      subject: raw.subject,
      receivedEpochSecs: raw.receivedEpochSecs,
      sizeBytes: raw.sizeBytes,
      isSeen: raw.isSeen,
      isDraft: raw.isDraft,
      isInTrash: raw.isInTrash,
      isFlagged: raw.isFlagged,
      hasAttachments: raw.hasAttachments,
      attachments: raw.attachments.map {
        MailAttachmentMeta(filename: $0.filename, mimeType: $0.mimeType, sizeBytes: $0.sizeBytes)
      },
      listUnsubscribeRaw: raw.listUnsubscribeRaw,
      listUnsubscribePostRaw: raw.listUnsubscribePostRaw,
      autoSubmitted: raw.autoSubmitted,
      precedence: raw.precedence,
      xAutoResponseSuppress: raw.xAutoResponseSuppress
    )
  }

  /// 将 Swift 邮箱扫描阈值配置转换为 FFI 模型。
  static func toFfiMailScanConfig(_ config: MailScanConfig) -> FfiMailScanConfig {
    FfiMailScanConfig(
      promotionMinAgeDays: config.promotionMinAgeDays,
      forgottenMinAgeDays: config.forgottenMinAgeDays,
      largeAttachmentMinBytes: config.largeAttachmentMinBytes,
      maxMessages: config.maxMessages,
      nowEpochSecs: config.nowEpochSecs
    )
  }

  /// 将 FFI 退订目标模型转换为 Swift 领域模型。
  static func mapMailUnsubscribeTarget(
    _ raw: FfiMailUnsubscribeTarget
  ) -> MailUnsubscribeTarget {
    MailUnsubscribeTarget(
      httpsURL: raw.httpsUrl,
      oneClickPostBody: raw.oneClickPostBody,
      supportsRFC8058OneClick: raw.supportsRfc8058OneClick
    )
  }

  /// 将 FFI 单封已分类邮件转换为 Swift 领域模型。
  static func mapMailClassifiedMessage(
    _ raw: FfiMailClassifiedMessage
  ) -> MailClassifiedMessage {
    MailClassifiedMessage(
      id: raw.id,
      uid: raw.uid,
      mailbox: raw.mailbox,
      senderEmail: raw.senderEmail,
      senderName: raw.senderName,
      subject: raw.subject,
      receivedEpochSecs: raw.receivedEpochSecs,
      ageDays: raw.ageDays,
      sizeBytes: raw.sizeBytes,
      attachmentBytes: raw.attachmentBytes,
      category: mapMailCategory(raw.category),
      reason: raw.reason,
      isSeen: raw.isSeen,
      isInTrash: raw.isInTrash,
      unsubscribe: raw.unsubscribe.map(mapMailUnsubscribeTarget)
    )
  }

  /// 将 FFI 发件人聚合分组转换为 Swift 领域模型。
  static func mapMailSenderGroup(_ raw: FfiMailSenderGroup) -> MailSenderGroup {
    MailSenderGroup(
      senderEmail: raw.senderEmail,
      senderName: raw.senderName,
      primaryCategory: mapMailCategory(raw.primaryCategory),
      messageCount: raw.messageCount,
      totalBytes: raw.totalBytes,
      attachmentBytes: raw.attachmentBytes,
      oldestAgeDays: raw.oldestAgeDays,
      supportsOneClickUnsubscribe: raw.supportsOneClickUnsubscribe,
      unsubscribeTarget: raw.unsubscribeTarget.map(mapMailUnsubscribeTarget),
      messages: raw.messages.map(mapMailClassifiedMessage)
    )
  }

  /// 将 FFI 邮箱本地分析汇总报告转换为 Swift 领域报告模型。
  static func mapMailAnalysisReport(_ raw: FfiMailAnalysisReport) -> MailAnalysisReport {
    MailAnalysisReport(
      accountID: raw.accountId,
      accountEmail: raw.accountEmail,
      provider: mapMailProviderPresetKind(raw.provider),
      totalScannedMessages: raw.totalScannedMessages,
      totalReclaimableBytes: raw.totalReclaimableBytes,
      totalAttachmentBytes: raw.totalAttachmentBytes,
      unsubscribableSenderCount: raw.unsubscribableSenderCount,
      categorySummaries: raw.categorySummaries.map {
        MailCategorySummary(
          category: mapMailCategory($0.category),
          messageCount: $0.messageCount,
          totalBytes: $0.totalBytes
        )
      },
      senderGroups: raw.senderGroups.map(mapMailSenderGroup),
      truncated: raw.truncated,
      warnings: raw.warnings,
      durationMs: raw.durationMs
    )
  }
}
