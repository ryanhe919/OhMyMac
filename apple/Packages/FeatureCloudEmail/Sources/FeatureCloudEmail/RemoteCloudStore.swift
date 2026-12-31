// 第三方云盘 OAuth 2.0 直连清理工作台的主线程状态容器与筛选聚合逻辑。

import Foundation
import Observation
import OhMyMacCore

/// 定义第三方云盘直连工作台的四类扫描发现标签页。
public enum RemoteCloudFindingsTab: String, CaseIterable, Identifiable, Sendable, Hashable {
  case largeFiles
  case staleFiles
  case duplicates
  case cloudTrash

  public var id: String { rawValue }

  /// 返回发现标签页的本地化展示标题。
  public var displayName: String {
    switch self {
    case .largeFiles: L10n.tr("cloud.direct.tab.largeFiles")
    case .staleFiles: L10n.tr("cloud.direct.tab.staleFiles")
    case .duplicates: L10n.tr("cloud.direct.tab.duplicates")
    case .cloudTrash: L10n.tr("cloud.direct.tab.cloudTrash")
    }
  }

  /// 返回发现标签页对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .largeFiles: "doc.fill.badge.plus"
    case .staleFiles: "clock.arrow.circlepath"
    case .duplicates: "square.on.square"
    case .cloudTrash: "trash"
    }
  }
}

/// 定义第三方云盘直连文件列表的提供方过滤选项。
public enum RemoteCloudProviderFilter: String, CaseIterable, Identifiable, Sendable, Hashable {
  case all
  case googleDrive
  case oneDrive
  case dropbox

  public var id: String { rawValue }

  /// 返回过滤选项面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .all: L10n.tr("cloud.direct.filter.allProviders")
    case .googleDrive: RemoteCloudProvider.googleDrive.displayName
    case .oneDrive: RemoteCloudProvider.oneDrive.displayName
    case .dropbox: RemoteCloudProvider.dropbox.displayName
    }
  }

  /// 返回过滤选项对应的第三方云盘提供方枚举。
  public var provider: RemoteCloudProvider? {
    switch self {
    case .all: nil
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    }
  }

  /// 从第三方云盘提供方枚举构造对应的筛选选项。
  public static func from(_ provider: RemoteCloudProvider) -> RemoteCloudProviderFilter {
    switch provider {
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    }
  }
}

/// 封装移入云端回收站（可逆）确认弹窗的冻结文件选区快照。
public struct RemoteCloudTrashConfirmation: Identifiable, Equatable, Sendable {
  public let id: UUID
  public let items: [RemoteCloudFile]

  /// 初始化移入云端回收站确认弹窗的冻结快照。
  public init(id: UUID = UUID(), items: [RemoteCloudFile]) {
    self.id = id
    self.items = items
  }

  /// 计算冻结快照中全部待移入云端回收站文件的总字节大小（饱和防溢出）。
  public var totalBytes: UInt64 {
    items.reduce(UInt64(0)) { RemoteCloudMath.saturatingAdd($0, $1.sizeBytes) }
  }
}

/// 驱动 Google Drive、OneDrive 与 Dropbox 客户端 OAuth 2.0 PKCE 直连清理的响应式状态容器。
@Observable
@MainActor
public final class RemoteCloudStore {
  public internal(set) var accounts: [RemoteCloudAccountSnapshot]
  public internal(set) var clientConfigStatuses:
    [RemoteCloudProvider: RemoteCloudClientConfigStatus]
  public internal(set) var reportsByProvider: [RemoteCloudProvider: RemoteCloudAnalysisReport]
  public var selectedTab: RemoteCloudFindingsTab = .largeFiles
  public var providerFilter: RemoteCloudProviderFilter = .all
  public var searchText = ""
  public internal(set) var selectedFileIDs: Set<String> = []
  public internal(set) var isLoadingAccounts = false
  public internal(set) var scanningProviders: Set<RemoteCloudProvider> = []
  public internal(set) var connectingProvider: RemoteCloudProvider?
  public internal(set) var isMutating = false
  public var setupSheetProvider: RemoteCloudProvider?
  public var pendingTrashConfirmation: RemoteCloudTrashConfirmation?
  public var pendingDisconnectProvider: RemoteCloudProvider?
  public internal(set) var sheetErrorMessage: String?
  public internal(set) var lastNotice: String?
  public internal(set) var noticeSeverity: CloudNoticeSeverity = .info
  public internal(set) var lastError: String?

  public let autoLoadOnAppear: Bool
  public var onAccountWiped: (@MainActor () -> Void)?

  let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  let service: any RemoteCloudServicing
  var scanGenerations: [RemoteCloudProvider: UInt64] = [:]
  var activeScanTasks: [RemoteCloudProvider: Task<Void, Never>] = [:]
  var hasLoadedInitialAccounts = false

  /// 初始化第三方云盘直连状态容器并支持注入自定义直连服务、跨模块变更总线与账号解绑回调。
  public init(
    engine: any OhMyMacEngineProtocol,
    service: (any RemoteCloudServicing)? = nil,
    initialAccounts: [RemoteCloudAccountSnapshot]? = nil,
    initialReports: [RemoteCloudProvider: RemoteCloudAnalysisReport] = [:],
    initialTab: RemoteCloudFindingsTab = .largeFiles,
    autoLoadOnAppear: Bool = true,
    mutationBus: WorkspaceMutationBus = .shared,
    onAccountWiped: (@MainActor () -> Void)? = nil
  ) {
    let resolvedService: any RemoteCloudServicing =
      service
      ?? (engine is MockOhMyMacEngine
        ? MockRemoteCloudService(engine: engine, initiallyConnected: true)
        : RemoteCloudAPIClient(engine: engine))
    self.engine = engine
    self.mutationBus = mutationBus
    self.onAccountWiped = onAccountWiped
    self.service = resolvedService
    let resolvedAccounts =
      initialAccounts
      ?? RemoteCloudProvider.allCases.map { provider in
        let status = resolvedService.oauthClientStatus(for: provider)
        return RemoteCloudAccountSnapshot(
          provider: provider,
          isConnected: false,
          authMode: status.effectiveMode,
          clientConfig: status
        )
      }
    self.accounts = resolvedAccounts
    var statusMap: [RemoteCloudProvider: RemoteCloudClientConfigStatus] = [:]
    for snapshot in resolvedAccounts {
      statusMap[snapshot.provider] = snapshot.clientConfig
    }
    self.clientConfigStatuses = statusMap
    self.reportsByProvider = initialReports
    self.selectedTab = initialTab
    self.autoLoadOnAppear = autoLoadOnAppear
  }

  public var isScanning: Bool {
    !scanningProviders.isEmpty
  }

  public var hasActiveOperations: Bool {
    isLoadingAccounts || isScanning || connectingProvider != nil || isMutating
  }

  public var isMutationLocked: Bool {
    isMutating
      || connectingProvider != nil
      || pendingTrashConfirmation != nil
      || pendingDisconnectProvider != nil
  }

  public var connectedAccounts: [RemoteCloudAccountSnapshot] {
    accounts.filter(\.isConnected)
  }

  public var scopedConnectedAccounts: [RemoteCloudAccountSnapshot] {
    if let provider = providerFilter.provider {
      return connectedAccounts.filter { $0.provider == provider }
    }
    return connectedAccounts
  }

  public var hasAnyReport: Bool {
    !reportsByProvider.isEmpty
  }

  public var totalCloudUsedBytes: UInt64 {
    scopedConnectedAccounts.reduce(UInt64(0)) { acc, account in
      let bytes =
        account.quota?.usedBytes
        ?? reportsByProvider[account.provider]?.quota.usedBytes
        ?? 0
      return RemoteCloudMath.saturatingAdd(acc, bytes)
    }
  }

  public var totalReclaimableLargeBytes: UInt64 {
    scopedReports.reduce(UInt64(0)) {
      RemoteCloudMath.saturatingAdd($0, $1.reclaimableLargeBytes)
    }
  }

  public var totalLargeCount: Int {
    scopedReports.reduce(0) { $0 + $1.largeFiles.count }
  }

  public var totalReclaimableStaleBytes: UInt64 {
    scopedReports.reduce(UInt64(0)) {
      RemoteCloudMath.saturatingAdd($0, $1.reclaimableStaleBytes)
    }
  }

  public var totalStaleCount: Int {
    scopedReports.reduce(0) { $0 + $1.staleFiles.count }
  }

  public var totalReclaimableDuplicateBytes: UInt64 {
    scopedReports.reduce(UInt64(0)) {
      RemoteCloudMath.saturatingAdd($0, $1.reclaimableDuplicateBytes)
    }
  }

  public var totalDuplicateGroupCount: Int {
    scopedReports.reduce(0) { $0 + $1.duplicateGroups.count }
  }

  public var totalTrashBytes: UInt64 {
    scopedReports.reduce(UInt64(0)) {
      RemoteCloudMath.saturatingAdd($0, $1.trashBytes)
    }
  }

  public var filteredLargeFiles: [RemoteCloudFile] {
    let all = scopedReports.flatMap(\.largeFiles).filter(matchesSearch)
    return all.sorted { lhs, rhs in
      if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
      return lhs.id < rhs.id
    }
  }

  public var filteredStaleFiles: [RemoteCloudFile] {
    let all = scopedReports.flatMap(\.staleFiles).filter(matchesSearch)
    return all.sorted { lhs, rhs in
      if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
      if lhs.ageDays != rhs.ageDays { return lhs.ageDays > rhs.ageDays }
      return lhs.id < rhs.id
    }
  }

  public var filteredDuplicateGroups: [RemoteCloudDuplicateGroup] {
    let query = normalizedQuery
    let all = scopedReports.flatMap(\.duplicateGroups).filter { group in
      guard !query.isEmpty else { return true }
      return group.files.contains { file in
        file.name.lowercased().contains(query)
          || file.pathDisplay.lowercased().contains(query)
          || file.provider.displayName.lowercased().contains(query)
      }
    }
    return all.sorted { lhs, rhs in
      if lhs.reclaimableBytes != rhs.reclaimableBytes {
        return lhs.reclaimableBytes > rhs.reclaimableBytes
      }
      return lhs.groupID < rhs.groupID
    }
  }

  public var filteredTrashedFiles: [RemoteCloudFile] {
    let all = scopedReports.flatMap(\.trashedFiles).filter(matchesSearch)
    return all.sorted { lhs, rhs in
      if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
      return lhs.id < rhs.id
    }
  }

  public var selectedActiveFiles: [RemoteCloudFile] {
    guard !selectedFileIDs.isEmpty else { return [] }
    var unique: [String: RemoteCloudFile] = [:]
    for report in reportsByProvider.values {
      for file in report.largeFiles + report.staleFiles + report.duplicateGroups.flatMap(\.files)
      where !file.isTrashed && selectedFileIDs.contains(file.id) {
        unique[file.id] = file
      }
    }
    return unique.values.sorted { lhs, rhs in
      if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
      return lhs.id < rhs.id
    }
  }

  public var visibleSelectableFiles: [RemoteCloudFile] {
    switch selectedTab {
    case .largeFiles: filteredLargeFiles
    case .staleFiles: filteredStaleFiles
    case .duplicates: filteredDuplicateGroups.flatMap(\.redundantFiles)
    case .cloudTrash: []
    }
  }

  public var areAllVisibleSelected: Bool {
    let visible = visibleSelectableFiles
    return !visible.isEmpty && visible.allSatisfy { selectedFileIDs.contains($0.id) }
  }

  /// 从响应式状态字典读取指定提供方的当前 OAuth Client ID 配置状态。
  public func clientConfigStatus(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    clientConfigStatuses[provider] ?? service.oauthClientStatus(for: provider)
  }

  /// 切换单条活跃云端文件的勾选状态（已位于回收站的文件不可勾选）。
  public func toggleSelection(for file: RemoteCloudFile) {
    guard !isMutationLocked, !file.isTrashed else { return }
    if selectedFileIDs.contains(file.id) {
      selectedFileIDs.remove(file.id)
    } else {
      selectedFileIDs.insert(file.id)
    }
  }

  /// 智能勾选当前经内容哈希精确验证的重复分组冗余副本（跳过未经哈希核验的仅同名同大小分组），严格保留首位最新文件。
  public func selectRedundantDuplicatesKeepNewest() {
    guard !isMutationLocked else { return }
    for group in filteredDuplicateGroups where group.matchKind == .contentHash {
      if let newest = group.primaryFile {
        selectedFileIDs.remove(newest.id)
      }
      for redundant in group.redundantFiles where !redundant.isTrashed {
        selectedFileIDs.insert(redundant.id)
      }
    }
  }

  /// 全选当前发现标签页中的全部可勾选活跃文件。
  public func selectAllVisible() {
    guard !isMutationLocked else { return }
    if selectedTab == .duplicates {
      selectRedundantDuplicatesKeepNewest()
      return
    }
    for file in visibleSelectableFiles where !file.isTrashed {
      selectedFileIDs.insert(file.id)
    }
  }

  /// 清空全部已勾选的远端文件。
  public func clearSelection() {
    guard !isMutationLocked else { return }
    selectedFileIDs.removeAll()
  }

  /// 清除弹窗内联错误信息（例如用户在 OAuth 配置弹窗切换云盘提供方时）。
  public func clearSheetError() {
    sheetErrorMessage = nil
  }

  /// 关闭当前顶部操作通知横幅。
  public func dismissNotice() {
    lastNotice = nil
  }

  /// 关闭当前顶部错误提示横幅。
  public func dismissError() {
    lastError = nil
  }

  /// 按当前提供方过滤条件返回参与统计与展示的分析报告列表。
  private var scopedReports: [RemoteCloudAnalysisReport] {
    if let provider = providerFilter.provider {
      return reportsByProvider[provider].map { [$0] } ?? []
    }
    return RemoteCloudProvider.allCases.compactMap { reportsByProvider[$0] }
  }

  /// 返回去除首尾空白并转小写的当前搜索关键词。
  private var normalizedQuery: String {
    searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  }

  /// 判断单条云端文件是否匹配当前搜索关键词。
  private func matchesSearch(_ file: RemoteCloudFile) -> Bool {
    let query = normalizedQuery
    guard !query.isEmpty else { return true }
    return file.name.lowercased().contains(query)
      || file.pathDisplay.lowercased().contains(query)
      || file.provider.displayName.lowercased().contains(query)
  }
}
