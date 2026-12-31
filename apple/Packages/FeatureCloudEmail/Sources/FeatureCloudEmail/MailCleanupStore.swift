// 邮箱智能清理工作台的主线程响应式状态容器、筛选聚合模型与确认弹窗冻结快照类型。

import Foundation
import Observation
import OhMyMacCore

/// 封装发件人聚合行在当前分类与搜索条件下的派生渲染视图模型（预计算排序聚合字段避免比较器 O(M) 重算）。
public struct MailSenderGroupRowModel: Identifiable, Equatable, Sendable {
  public let accountID: String
  public let accountEmail: String
  public let provider: MailProviderPresetKind
  public let group: MailSenderGroup
  public let visibleMessages: [MailClassifiedMessage]
  public let isUnsubscribed: Bool
  public let visibleTotalBytes: UInt64
  public let visibleAttachmentBytes: UInt64
  public let oldestVisibleAgeDays: UInt32

  public var id: String { "\(accountID)::\(group.senderEmail)" }

  /// 初始化发件人聚合展示行模型并一次性物化派生体积与账龄字段。
  public init(
    accountID: String,
    accountEmail: String,
    provider: MailProviderPresetKind,
    group: MailSenderGroup,
    visibleMessages: [MailClassifiedMessage],
    isUnsubscribed: Bool
  ) {
    self.accountID = accountID
    self.accountEmail = accountEmail
    self.provider = provider
    self.group = group
    self.visibleMessages = visibleMessages
    self.isUnsubscribed = isUnsubscribed
    var totalBytes: UInt64 = 0
    var attachBytes: UInt64 = 0
    var maxAge: UInt32 = 0
    for msg in visibleMessages {
      totalBytes = MailMath.saturatingAdd(totalBytes, msg.sizeBytes)
      attachBytes = MailMath.saturatingAdd(attachBytes, msg.attachmentBytes)
      if msg.ageDays > maxAge { maxAge = msg.ageDays }
    }
    self.visibleTotalBytes = totalBytes
    self.visibleAttachmentBytes = attachBytes
    self.oldestVisibleAgeDays = visibleMessages.isEmpty ? group.oldestAgeDays : maxAge
  }
}

/// 封装归属特定邮箱账号的单封待处置邮件条目。
public struct MailScopedMessage: Identifiable, Equatable, Sendable {
  public let accountID: String
  public let accountEmail: String
  public let provider: MailProviderPresetKind
  public let message: MailClassifiedMessage

  public var id: String { "\(accountID)::\(message.id)" }

  /// 初始化带账号上下文的单封待处置邮件条目。
  public init(
    accountID: String,
    accountEmail: String,
    provider: MailProviderPresetKind,
    message: MailClassifiedMessage
  ) {
    self.accountID = accountID
    self.accountEmail = accountEmail
    self.provider = provider
    self.message = message
  }
}

/// 封装打开可逆归档或移入邮箱废纸篓确认弹窗时的冻结邮件选区快照。
public struct MailCleanupConfirmation: Identifiable, Equatable, Sendable {
  public let id: UUID
  public let action: MailCleanupActionKind
  public let items: [MailScopedMessage]

  /// 初始化可逆邮箱清理动作确认弹窗的冻结快照。
  public init(
    id: UUID = UUID(),
    action: MailCleanupActionKind,
    items: [MailScopedMessage]
  ) {
    self.id = id
    self.action = action
    self.items = items
  }

  public var totalBytes: UInt64 {
    items.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.message.sizeBytes) }
  }
}

/// 封装打开 RFC 8058 一键安全退订确认弹窗时的冻结发件人与目标 HTTPS 链接快照。
public struct MailUnsubscribeConfirmation: Identifiable, Equatable, Sendable {
  public let id: UUID
  public let accountID: String
  public let senderEmail: String
  public let senderName: String
  public let target: MailUnsubscribeTarget

  /// 初始化 RFC 8058 一键安全退订确认弹窗的冻结快照。
  public init(
    id: UUID = UUID(),
    accountID: String,
    senderEmail: String,
    senderName: String,
    target: MailUnsubscribeTarget
  ) {
    self.id = id
    self.accountID = accountID
    self.senderEmail = senderEmail
    self.senderName = senderName
    self.target = target
  }
}

/// 驱动通用 IMAPS 993 与可选 Gmail BYO OAuth 邮箱智能清理工作台的响应式状态容器。
@Observable
@MainActor
public final class MailCleanupStore {
  public internal(set) var presets: [MailServerPreset]
  public internal(set) var accounts: [MailAccountSnapshot]
  public internal(set) var reportsByAccount: [String: MailAnalysisReport]
  public internal(set) var unsubscribedByAccount: [String: Set<String>] = [:]
  public var selectedCategory: MailCategory = .oldPromotions
  public var selectedAccountIDFilter: String?
  public var searchText = ""
  public internal(set) var selectedMessageKeys: Set<String> = []
  public internal(set) var expandedSenderKeys: Set<String> = []
  public internal(set) var isLoadingAccounts = false
  public internal(set) var scanningAccountIDs: Set<String> = []
  public internal(set) var isAddingAccount = false
  public internal(set) var isMutating = false
  public var isSetupSheetPresented = false
  public var setupInitialPreset: MailProviderPresetKind = .iCloud
  public var pendingCleanupConfirmation: MailCleanupConfirmation?
  public var pendingUnsubscribeConfirmation: MailUnsubscribeConfirmation?
  public var pendingDisconnectAccount: MailAccountSnapshot?
  public internal(set) var sheetErrorMessage: String?
  public internal(set) var lastNotice: String?
  public internal(set) var noticeSeverity: CloudNoticeSeverity = .info
  public internal(set) var lastError: String?

  public let autoLoadOnAppear: Bool
  public var onAccountWiped: (@MainActor () -> Void)?

  let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  let service: any MailCleanupServicing
  var scanGenerations: [String: UInt64] = [:]
  var activeScanTasks: [String: Task<Void, Never>] = [:]
  var hasLoadedInitialAccounts = false

  /// 初始化邮箱智能清理状态容器并支持注入自定义服务、跨模块变更总线、预置快照与解绑回调。
  public init(
    engine: any OhMyMacEngineProtocol,
    service: (any MailCleanupServicing)? = nil,
    initialAccounts: [MailAccountSnapshot]? = nil,
    initialReports: [String: MailAnalysisReport] = [:],
    initialCategory: MailCategory = .oldPromotions,
    initialExpandedSenderKeys: Set<String> = [],
    autoLoadOnAppear: Bool = true,
    mutationBus: WorkspaceMutationBus = .shared,
    onAccountWiped: (@MainActor () -> Void)? = nil
  ) {
    let resolvedService: any MailCleanupServicing =
      service
      ?? (engine is MockOhMyMacEngine
        ? MockMailCleanupService(engine: engine, initiallyPopulated: true)
        : LiveMailCleanupService(engine: engine))
    self.engine = engine
    self.mutationBus = mutationBus
    self.onAccountWiped = onAccountWiped
    self.service = resolvedService
    self.presets = resolvedService.presets()
    self.accounts = initialAccounts ?? []
    self.reportsByAccount = initialReports
    self.selectedCategory = initialCategory
    self.expandedSenderKeys = initialExpandedSenderKeys
    self.autoLoadOnAppear = autoLoadOnAppear
  }

  public var isScanning: Bool {
    !scanningAccountIDs.isEmpty
  }

  public var hasActiveOperations: Bool {
    isLoadingAccounts || isScanning || isAddingAccount || isMutating
  }

  public var isMutationLocked: Bool {
    isMutating
      || isAddingAccount
      || pendingCleanupConfirmation != nil
      || pendingUnsubscribeConfirmation != nil
      || pendingDisconnectAccount != nil
  }

  public var hasAnyReport: Bool {
    !reportsByAccount.isEmpty
  }

  public var scopedReports: [MailAnalysisReport] {
    if let filterID = selectedAccountIDFilter {
      return reportsByAccount[filterID].map { [$0] } ?? []
    }
    return accounts.compactMap { reportsByAccount[$0.id] }
  }

  public var totalReclaimableBytes: UInt64 {
    scopedReports.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.totalReclaimableBytes) }
  }

  public var totalScannedMessages: UInt64 {
    scopedReports.reduce(UInt64(0)) { MailMath.saturatingAdd($0, $1.totalScannedMessages) }
  }

  public var oldPromotionsBytes: UInt64 {
    categoryStats(for: .oldPromotions).bytes
  }

  public var oldPromotionsCount: UInt64 {
    categoryStats(for: .oldPromotions).count
  }

  public var largeAttachmentsBytes: UInt64 {
    categoryStats(for: .largeAttachments).bytes
  }

  public var largeAttachmentsCount: UInt64 {
    categoryStats(for: .largeAttachments).count
  }

  public var unsubscribableSenderCount: UInt64 {
    scopedReports.reduce(UInt64(0)) { total, report in
      let done = unsubscribedByAccount[report.accountID] ?? []
      let remaining = report.senderGroups.reduce(UInt64(0)) { acc, group in
        if group.supportsOneClickUnsubscribe && !done.contains(group.senderEmail.lowercased()) {
          return MailMath.saturatingAdd(acc, 1)
        }
        return acc
      }
      return MailMath.saturatingAdd(total, remaining)
    }
  }

  /// 返回指定分类在当前筛选账号范围内的邮件数量与合计字节数。
  public func categoryStats(for category: MailCategory) -> (count: UInt64, bytes: UInt64) {
    var count: UInt64 = 0
    var bytes: UInt64 = 0
    for report in scopedReports {
      if let summary = report.categorySummaries.first(where: { $0.category == category }) {
        count = MailMath.saturatingAdd(count, summary.messageCount)
        bytes = MailMath.saturatingAdd(bytes, summary.totalBytes)
      }
    }
    return (count, bytes)
  }

  public var filteredSenderGroups: [MailSenderGroupRowModel] {
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    var rows: [MailSenderGroupRowModel] = []
    for report in scopedReports {
      let unsubSet = unsubscribedByAccount[report.accountID] ?? []
      for group in report.senderGroups {
        let matchingMsgs = group.messages.filter { msg in
          guard msg.category == selectedCategory else { return false }
          guard !query.isEmpty else { return true }
          return group.senderName.lowercased().contains(query)
            || group.senderEmail.lowercased().contains(query)
            || msg.subject.lowercased().contains(query)
            || report.accountEmail.lowercased().contains(query)
        }
        guard !matchingMsgs.isEmpty else { continue }
        rows.append(
          MailSenderGroupRowModel(
            accountID: report.accountID,
            accountEmail: report.accountEmail,
            provider: report.provider,
            group: group,
            visibleMessages: matchingMsgs,
            isUnsubscribed: unsubSet.contains(group.senderEmail.lowercased())
          )
        )
      }
    }
    return rows.sorted { lhs, rhs in
      if lhs.visibleTotalBytes != rhs.visibleTotalBytes {
        return lhs.visibleTotalBytes > rhs.visibleTotalBytes
      }
      if lhs.visibleMessages.count != rhs.visibleMessages.count {
        return lhs.visibleMessages.count > rhs.visibleMessages.count
      }
      return lhs.id < rhs.id
    }
  }

  public var visibleScopedMessages: [MailScopedMessage] {
    filteredSenderGroups.flatMap { row in
      row.visibleMessages.map { msg in
        MailScopedMessage(
          accountID: row.accountID,
          accountEmail: row.accountEmail,
          provider: row.provider,
          message: msg
        )
      }
    }
  }

  public var selectedScopedMessages: [MailScopedMessage] {
    guard !selectedMessageKeys.isEmpty else { return [] }
    var collected: [MailScopedMessage] = []
    for report in reportsByAccount.values {
      for group in report.senderGroups {
        for msg in group.messages {
          let key = Self.messageSelectionKey(accountID: report.accountID, messageID: msg.id)
          if selectedMessageKeys.contains(key) {
            collected.append(
              MailScopedMessage(
                accountID: report.accountID,
                accountEmail: report.accountEmail,
                provider: report.provider,
                message: msg
              )
            )
          }
        }
      }
    }
    return collected.sorted { lhs, rhs in
      if lhs.message.sizeBytes != rhs.message.sizeBytes {
        return lhs.message.sizeBytes > rhs.message.sizeBytes
      }
      return lhs.id < rhs.id
    }
  }

  public var selectedTrashableMessages: [MailScopedMessage] {
    selectedScopedMessages.filter { !$0.message.isInTrash }
  }

  public var areAllVisibleSelected: Bool {
    let visible = visibleScopedMessages
    return !visible.isEmpty && visible.allSatisfy { selectedMessageKeys.contains($0.id) }
  }

  /// 生成跨账号稳定的单封邮件勾选键。
  public static func messageSelectionKey(accountID: String, messageID: String) -> String {
    "\(accountID)::\(messageID)"
  }

  /// 切换指定发件人分组的展开/折叠预览状态。
  public func toggleSenderExpanded(_ rowID: String) {
    if expandedSenderKeys.contains(rowID) {
      expandedSenderKeys.remove(rowID)
    } else {
      expandedSenderKeys.insert(rowID)
    }
  }

  /// 切换整组发件人下当前可见邮件的全选/取消勾选状态。
  public func toggleSenderSelection(_ row: MailSenderGroupRowModel) {
    guard !isMutationLocked else { return }
    let keys = row.visibleMessages.map {
      Self.messageSelectionKey(accountID: row.accountID, messageID: $0.id)
    }
    let allSelected = !keys.isEmpty && keys.allSatisfy { selectedMessageKeys.contains($0) }
    if allSelected {
      selectedMessageKeys.subtract(keys)
    } else {
      selectedMessageKeys.formUnion(keys)
    }
  }

  /// 切换单封邮件的勾选状态。
  public func toggleMessageSelection(accountID: String, messageID: String) {
    guard !isMutationLocked else { return }
    let key = Self.messageSelectionKey(accountID: accountID, messageID: messageID)
    if selectedMessageKeys.contains(key) {
      selectedMessageKeys.remove(key)
    } else {
      selectedMessageKeys.insert(key)
    }
  }

  /// 全选当前分类与搜索筛选结果中的全部邮件。
  public func selectAllVisible() {
    guard !isMutationLocked else { return }
    for item in visibleScopedMessages {
      selectedMessageKeys.insert(item.id)
    }
  }

  /// 清空全部已勾选的邮件。
  public func clearSelection() {
    guard !isMutationLocked else { return }
    selectedMessageKeys.removeAll()
  }

  /// 关闭弹窗内联错误提示。
  public func clearSheetError() {
    sheetErrorMessage = nil
  }

  /// 关闭顶部操作反馈横幅。
  public func dismissNotice() {
    lastNotice = nil
  }

  /// 关闭顶部错误提示横幅。
  public func dismissError() {
    lastError = nil
  }
}
