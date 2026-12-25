// 定义邮箱智能清理、通用 IMAPS 993 预设、零正文头部信封、分类报告与错误类型等 Swift 领域模型。

import Foundation

/// 标识内置支持的通用 IMAPS 邮箱服务商预设及可选 Gmail BYO OAuth 模式。
public enum MailProviderPresetKind: String, CaseIterable, Identifiable, Sendable, Hashable, Codable
{
  case iCloud = "icloud"
  case outlook = "outlook"
  case qqMail = "qq_mail"
  case netEase163 = "netease_163"
  case gmailAppPassword = "gmail_app_password"
  case gmailOAuthByo = "gmail_oauth_byo"
  case customImap = "custom_imap"

  public var id: String { rawValue }

  /// 返回邮箱服务商预设面向界面的本地化展示名称。
  public var displayName: String {
    switch self {
    case .iCloud: L10n.tr("mail.provider.icloud")
    case .outlook: L10n.tr("mail.provider.outlook")
    case .qqMail: L10n.tr("mail.provider.qq")
    case .netEase163: L10n.tr("mail.provider.netease163")
    case .gmailAppPassword: L10n.tr("mail.provider.gmailAppPassword")
    case .gmailOAuthByo: L10n.tr("mail.provider.gmailOAuthByo")
    case .customImap: L10n.tr("mail.provider.customImap")
    }
  }

  /// 返回邮箱服务商对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .iCloud: "icloud.fill"
    case .outlook: "envelope.badge.shield.half.filled.fill"
    case .qqMail: "paperplane.circle.fill"
    case .netEase163: "tray.full.fill"
    case .gmailAppPassword: "envelope.fill"
    case .gmailOAuthByo: "key.horizontal.fill"
    case .customImap: "server.rack"
    }
  }

  /// 返回服务商默认 IMAPS TLS 993 服务器主机名（自定义模式下为空）。
  public var defaultIMAPHost: String {
    switch self {
    case .iCloud: "imap.mail.me.com"
    case .outlook: "outlook.office365.com"
    case .qqMail: "imap.qq.com"
    case .netEase163: "imap.163.com"
    case .gmailAppPassword, .gmailOAuthByo: "imap.gmail.com"
    case .customImap: ""
    }
  }

  /// 返回服务商默认归档文件夹名称。
  public var defaultArchiveMailbox: String {
    switch self {
    case .gmailAppPassword, .gmailOAuthByo: "[Gmail]/All Mail"
    case .iCloud, .outlook, .qqMail, .netEase163, .customImap: "Archive"
    }
  }

  /// 返回服务商默认可逆废纸篓文件夹名称。
  public var defaultTrashMailbox: String {
    switch self {
    case .iCloud, .qqMail: "Deleted Messages"
    case .outlook: "Deleted"
    case .gmailAppPassword, .gmailOAuthByo: "[Gmail]/Trash"
    case .netEase163, .customImap: "Trash"
    }
  }

  /// 指示该预设是否采用可选的 Gmail BYO OAuth 2.0 PKCE 授权模式。
  public var usesGmailOAuthBYO: Bool {
    self == .gmailOAuthByo
  }

  /// 返回该预设对应的认证方式枚举。
  public var authKind: MailAuthKind {
    usesGmailOAuthBYO ? .gmailXOAuth2Byo : .imapPassword
  }

  /// 返回该邮箱服务商预设本地化后的应用专用密码或授权码获取引导文案。
  public var localizedAppPasswordHelpHint: String {
    switch self {
    case .iCloud: L10n.tr("mail.setup.hint.icloud")
    case .outlook: L10n.tr("mail.setup.hint.outlook")
    case .qqMail: L10n.tr("mail.setup.hint.qq")
    case .netEase163: L10n.tr("mail.setup.hint.netease163")
    case .gmailAppPassword: L10n.tr("mail.setup.hint.gmailAppPassword")
    case .gmailOAuthByo: L10n.tr("mail.setup.hint.gmailOAuthByo")
    case .customImap: L10n.tr("mail.setup.hint.customImap")
    }
  }
}

/// 标识邮箱连接使用的认证协议方式。
public enum MailAuthKind: String, Sendable, Equatable, Hashable, Codable {
  case imapPassword = "imap_password"
  case gmailXOAuth2Byo = "gmail_xoauth2_byo"

  /// 返回认证方式的本地化徽章文案。
  public var badgeTitle: String {
    switch self {
    case .imapPassword: L10n.tr("mail.auth.imapTLS")
    case .gmailXOAuth2Byo: L10n.tr("mail.auth.gmailXOAuth2")
    }
  }
}

/// 描述内置通用 IMAPS 邮箱服务商预设配置。
public struct MailServerPreset: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let preset: MailProviderPresetKind
  public let displayName: String
  public let imapHost: String
  public let imapPort: UInt16
  public let tlsRequired: Bool
  public let authKind: MailAuthKind
  public let defaultArchiveMailbox: String
  public let defaultTrashMailbox: String
  public let appPasswordHelpHint: String

  public var id: String { preset.rawValue }

  /// 初始化内置邮箱服务器预设描述符。
  public init(
    preset: MailProviderPresetKind,
    displayName: String,
    imapHost: String,
    imapPort: UInt16 = 993,
    tlsRequired: Bool = true,
    authKind: MailAuthKind = .imapPassword,
    defaultArchiveMailbox: String,
    defaultTrashMailbox: String,
    appPasswordHelpHint: String
  ) {
    self.preset = preset
    self.displayName = displayName
    self.imapHost = imapHost
    self.imapPort = imapPort
    self.tlsRequired = tlsRequired
    self.authKind = authKind
    self.defaultArchiveMailbox = defaultArchiveMailbox
    self.defaultTrashMailbox = defaultTrashMailbox
    self.appPasswordHelpHint = appPasswordHelpHint
  }
}

/// 描述非敏感的邮箱 IMAPS 服务器连接参数（绝不含密码或令牌）。
public struct MailServerConfig: Sendable, Equatable, Hashable, Codable {
  public let preset: MailProviderPresetKind
  public let email: String
  public let imapHost: String
  public let imapPort: UInt16
  public let tlsRequired: Bool
  public let archiveMailbox: String
  public let trashMailbox: String

  /// 初始化邮箱服务器非敏感连接配置。
  public init(
    preset: MailProviderPresetKind,
    email: String,
    imapHost: String,
    imapPort: UInt16 = 993,
    tlsRequired: Bool = true,
    archiveMailbox: String = "",
    trashMailbox: String = ""
  ) {
    self.preset = preset
    self.email = email
    self.imapHost = imapHost
    self.imapPort = imapPort
    self.tlsRequired = tlsRequired
    self.archiveMailbox = archiveMailbox
    self.trashMailbox = trashMailbox
  }
}

/// 标识五大本地规则邮箱清理分类。
public enum MailCategory: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case oldPromotions = "old_promotions"
  case automatedEmails = "automated_emails"
  case forgottenEmails = "forgotten_emails"
  case largeAttachments = "large_attachments"
  case draftsAndTrash = "drafts_and_trash"

  public var id: String { rawValue }

  /// 返回分类的本地化展示标题。
  public var displayName: String {
    switch self {
    case .oldPromotions: L10n.tr("mail.category.oldPromotions")
    case .automatedEmails: L10n.tr("mail.category.automatedEmails")
    case .forgottenEmails: L10n.tr("mail.category.forgottenEmails")
    case .largeAttachments: L10n.tr("mail.category.largeAttachments")
    case .draftsAndTrash: L10n.tr("mail.category.draftsAndTrash")
    }
  }

  /// 返回分类对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .oldPromotions: "tag.fill"
    case .automatedEmails: "gearshape.2.fill"
    case .forgottenEmails: "envelope.badge.fill"
    case .largeAttachments: "paperclip.circle.fill"
    case .draftsAndTrash: "trash.slash.fill"
    }
  }
}

/// 标识邮箱清理支持的可逆处置动作（绝不执行永久删除）。
public enum MailCleanupActionKind: String, Sendable, Equatable, Hashable, Codable {
  case archive = "archive"
  case moveToTrash = "move_to_trash"
}

/// 描述从 IMAP BODYSTRUCTURE 提取的单条附件元数据（不含附件内容）。
public struct MailAttachmentMeta: Sendable, Equatable, Hashable, Codable {
  public let filename: String
  public let mimeType: String
  public let sizeBytes: UInt64

  /// 初始化单条邮件附件元数据。
  public init(filename: String, mimeType: String, sizeBytes: UInt64) {
    self.filename = filename
    self.mimeType = mimeType
    self.sizeBytes = sizeBytes
  }
}

/// 描述仅含邮件头、IMAP 标志、尺寸与附件元数据的零正文信封模型。
public struct MailHeaderEnvelope: Sendable, Equatable, Hashable, Codable {
  public let uid: UInt32
  public let mailbox: String
  public let messageID: String
  public let senderEmail: String
  public let senderName: String
  public let subject: String
  public let receivedEpochSecs: Int64
  public let sizeBytes: UInt64
  public let isSeen: Bool
  public let isDraft: Bool
  public let isInTrash: Bool
  public let isFlagged: Bool
  public let hasAttachments: Bool
  public let attachments: [MailAttachmentMeta]
  public let listUnsubscribeRaw: String?
  public let listUnsubscribePostRaw: String?
  public let autoSubmitted: String?
  public let precedence: String?
  public let xAutoResponseSuppress: String?

  /// 初始化单条零正文邮件头信封。
  public init(
    uid: UInt32,
    mailbox: String = "INBOX",
    messageID: String = "",
    senderEmail: String,
    senderName: String = "",
    subject: String = "",
    receivedEpochSecs: Int64 = 0,
    sizeBytes: UInt64 = 0,
    isSeen: Bool = false,
    isDraft: Bool = false,
    isInTrash: Bool = false,
    isFlagged: Bool = false,
    hasAttachments: Bool = false,
    attachments: [MailAttachmentMeta] = [],
    listUnsubscribeRaw: String? = nil,
    listUnsubscribePostRaw: String? = nil,
    autoSubmitted: String? = nil,
    precedence: String? = nil,
    xAutoResponseSuppress: String? = nil
  ) {
    self.uid = uid
    self.mailbox = mailbox
    self.messageID = messageID
    self.senderEmail = senderEmail
    self.senderName = senderName
    self.subject = subject
    self.receivedEpochSecs = receivedEpochSecs
    self.sizeBytes = sizeBytes
    self.isSeen = isSeen
    self.isDraft = isDraft
    self.isInTrash = isInTrash
    self.isFlagged = isFlagged
    self.hasAttachments = hasAttachments
    self.attachments = attachments
    self.listUnsubscribeRaw = listUnsubscribeRaw
    self.listUnsubscribePostRaw = listUnsubscribePostRaw
    self.autoSubmitted = autoSubmitted
    self.precedence = precedence
    self.xAutoResponseSuppress = xAutoResponseSuppress
  }
}

/// 描述经严格 HTTPS 与 SSRF 校验的 RFC 8058 退订目标。
public struct MailUnsubscribeTarget: Sendable, Equatable, Hashable, Codable {
  public let httpsURL: String
  public let oneClickPostBody: String?
  public let supportsRFC8058OneClick: Bool

  /// 初始化安全退订目标。
  public init(
    httpsURL: String,
    oneClickPostBody: String? = nil,
    supportsRFC8058OneClick: Bool = false
  ) {
    self.httpsURL = httpsURL
    self.oneClickPostBody = oneClickPostBody
    self.supportsRFC8058OneClick = supportsRFC8058OneClick
  }
}

/// 描述经本地规则引擎完成单类别归属判定后的单封邮件条目。
public struct MailClassifiedMessage: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let uid: UInt32
  public let mailbox: String
  public let senderEmail: String
  public let senderName: String
  public let subject: String
  public let receivedEpochSecs: Int64
  public let ageDays: UInt32
  public let sizeBytes: UInt64
  public let attachmentBytes: UInt64
  public let category: MailCategory
  public let reason: String
  public let isSeen: Bool
  public let isInTrash: Bool
  public let unsubscribe: MailUnsubscribeTarget?

  /// 初始化单封已分类邮件条目。
  public init(
    id: String,
    uid: UInt32,
    mailbox: String,
    senderEmail: String,
    senderName: String,
    subject: String,
    receivedEpochSecs: Int64,
    ageDays: UInt32,
    sizeBytes: UInt64,
    attachmentBytes: UInt64,
    category: MailCategory,
    reason: String,
    isSeen: Bool,
    isInTrash: Bool = false,
    unsubscribe: MailUnsubscribeTarget? = nil
  ) {
    self.id = id
    self.uid = uid
    self.mailbox = mailbox
    self.senderEmail = senderEmail
    self.senderName = senderName
    self.subject = subject
    self.receivedEpochSecs = receivedEpochSecs
    self.ageDays = ageDays
    self.sizeBytes = sizeBytes
    self.attachmentBytes = attachmentBytes
    self.category = category
    self.reason = reason
    self.isSeen = isSeen
    self.isInTrash = isInTrash
    self.unsubscribe = unsubscribe
  }
}

/// 描述按发件人聚合后的可清理邮件分组及最佳一键退订目标。
public struct MailSenderGroup: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let senderEmail: String
  public let senderName: String
  public let primaryCategory: MailCategory
  public let messageCount: UInt64
  public let totalBytes: UInt64
  public let attachmentBytes: UInt64
  public let oldestAgeDays: UInt32
  public let supportsOneClickUnsubscribe: Bool
  public let unsubscribeTarget: MailUnsubscribeTarget?
  public let messages: [MailClassifiedMessage]

  public var id: String { senderEmail }

  /// 初始化按发件人聚合的可清理邮件分组。
  public init(
    senderEmail: String,
    senderName: String,
    primaryCategory: MailCategory,
    messageCount: UInt64,
    totalBytes: UInt64,
    attachmentBytes: UInt64,
    oldestAgeDays: UInt32,
    supportsOneClickUnsubscribe: Bool,
    unsubscribeTarget: MailUnsubscribeTarget?,
    messages: [MailClassifiedMessage]
  ) {
    self.senderEmail = senderEmail
    self.senderName = senderName
    self.primaryCategory = primaryCategory
    self.messageCount = messageCount
    self.totalBytes = totalBytes
    self.attachmentBytes = attachmentBytes
    self.oldestAgeDays = oldestAgeDays
    self.supportsOneClickUnsubscribe = supportsOneClickUnsubscribe
    self.unsubscribeTarget = unsubscribeTarget
    self.messages = messages
  }
}

/// 描述邮箱本地规则分析的阈值与上限参数配置。
public struct MailScanConfig: Sendable, Equatable, Hashable, Codable {
  public static let defaultPromotionMinAgeDays: UInt32 = 30  // 旧促销邮件默认最小留存天数
  public static let defaultForgottenMinAgeDays: UInt32 = 90  // 遗忘未读邮件默认最小留存天数
  public static let defaultLargeAttachmentMinBytes: UInt64 = 5_000_000  // 大附件默认最小体积阈值（5 MB）
  public static let defaultMaxMessages: UInt32 = 2_000  // 单次扫描默认最大消息上限
  public static let hardMaxMessages: UInt32 = 5_000  // 单次扫描允许的最大消息硬上限

  public let promotionMinAgeDays: UInt32
  public let forgottenMinAgeDays: UInt32
  public let largeAttachmentMinBytes: UInt64
  public let maxMessages: UInt32
  public let nowEpochSecs: Int64

  /// 初始化邮箱本地规则扫描配置。
  public init(
    promotionMinAgeDays: UInt32 = defaultPromotionMinAgeDays,
    forgottenMinAgeDays: UInt32 = defaultForgottenMinAgeDays,
    largeAttachmentMinBytes: UInt64 = defaultLargeAttachmentMinBytes,
    maxMessages: UInt32 = defaultMaxMessages,
    nowEpochSecs: Int64 = 0
  ) {
    self.promotionMinAgeDays = promotionMinAgeDays
    self.forgottenMinAgeDays = forgottenMinAgeDays
    self.largeAttachmentMinBytes = largeAttachmentMinBytes
    self.maxMessages = maxMessages
    self.nowEpochSecs = nowEpochSecs
  }
}

/// 描述单个邮件清理分类下的统计汇总信息。
public struct MailCategorySummary: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let category: MailCategory
  public let messageCount: UInt64
  public let totalBytes: UInt64

  public var id: String { category.rawValue }

  /// 初始化单分类汇总统计项。
  public init(category: MailCategory, messageCount: UInt64, totalBytes: UInt64) {
    self.category = category
    self.messageCount = messageCount
    self.totalBytes = totalBytes
  }
}

/// 描述单个邮箱账号完成零正文本地分析后的完整清理报告。
public struct MailAnalysisReport: Sendable, Equatable, Hashable, Codable {
  public let accountID: String
  public let accountEmail: String
  public let provider: MailProviderPresetKind
  public let totalScannedMessages: UInt64
  public let totalReclaimableBytes: UInt64
  public let totalAttachmentBytes: UInt64
  public let unsubscribableSenderCount: UInt64
  public let categorySummaries: [MailCategorySummary]
  public let senderGroups: [MailSenderGroup]
  public let truncated: Bool
  public let warnings: [String]
  public let durationMs: UInt64

  /// 初始化单个邮箱账号的本地分析报告。
  public init(
    accountID: String,
    accountEmail: String,
    provider: MailProviderPresetKind,
    totalScannedMessages: UInt64 = 0,
    totalReclaimableBytes: UInt64 = 0,
    totalAttachmentBytes: UInt64 = 0,
    unsubscribableSenderCount: UInt64 = 0,
    categorySummaries: [MailCategorySummary] = [],
    senderGroups: [MailSenderGroup] = [],
    truncated: Bool = false,
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.accountID = accountID
    self.accountEmail = accountEmail
    self.provider = provider
    self.totalScannedMessages = totalScannedMessages
    self.totalReclaimableBytes = totalReclaimableBytes
    self.totalAttachmentBytes = totalAttachmentBytes
    self.unsubscribableSenderCount = unsubscribableSenderCount
    self.categorySummaries = categorySummaries
    self.senderGroups = senderGroups
    self.truncated = truncated
    self.warnings = warnings
    self.durationMs = durationMs
  }
}
