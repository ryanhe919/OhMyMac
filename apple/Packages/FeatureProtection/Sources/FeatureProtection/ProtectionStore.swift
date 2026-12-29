// 管理安全与隐私工作区的全机 TCC 双向审计状态、筛选搜索、扫描生命周期与宿主跳转动作。

import Foundation
import Observation
import OhMyMacCore

/// 安全与隐私权限审计中心的可观测主线程状态容器。
@Observable
@MainActor
public final class ProtectionStore {
  /// 异步拉取全机 TCC 权限双向审计报告的注入闭包类型。
  public typealias AuditProvider = @Sendable () async -> TccGlobalAuditReport
  /// 打开系统设置深链地址的注入闭包类型。
  public typealias SettingsURLOpener = @MainActor @Sendable (URL) -> Bool
  /// 打开完全磁盘访问权限系统设置面板的注入闭包类型。
  public typealias FullDiskAccessOpener = @MainActor @Sendable () -> Void
  /// 在访达中定位应用安装路径的注入闭包类型。
  public typealias RevealFinderHandler = @MainActor @Sendable (String) -> Void

  private static let fallbackPrivacySettingsURL = URL(  // 隐私与安全性根面板兜底深链地址
    string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension"
  )

  let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  let auditProvider: AuditProvider
  private let settingsURLOpener: SettingsURLOpener
  private let fullDiskAccessOpener: FullDiskAccessOpener
  private let revealFinderHandler: RevealFinderHandler
  private let autoScanOnAppear: Bool

  public let malwareStore: MalwareStore
  public let privacyStore: PrivacyStore
  public var workspaceMode: ProtectionWorkspaceMode
  public var groupingMode: PermissionsGroupingMode
  public var filter: PermissionsAuditFilter
  public var searchText: String
  public internal(set) var report: TccGlobalAuditReport?
  public internal(set) var isScanning = false
  public internal(set) var isRevoking = false
  public internal(set) var revokingEntryIDs: Set<String> = []
  public internal(set) var lastNotice: String?
  public internal(set) var lastError: String?
  public var pendingBatchRevoke: PermissionBatchRevokeRequest?
  public var collapsedGroupIDs: Set<String> = []
  public internal(set) var needsTccRefresh = false

  var scanGeneration: UInt64 = 0
  var activeScanTask: Task<Void, Never>?

  /// 初始化安全与隐私工作区状态容器并支持按测试场景注入审计提供器与初始快照。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialMode: ProtectionWorkspaceMode = .permissions,
    initialGrouping: PermissionsGroupingMode = .byPermission,
    initialFilter: PermissionsAuditFilter = .all,
    initialSearchText: String = "",
    initialReport: TccGlobalAuditReport? = nil,
    privacyStore: PrivacyStore? = nil,
    malwareStore: MalwareStore? = nil,
    realtimeCoordinator: RealtimeProtectionCoordinator? = nil,
    autoScanOnAppear: Bool = true,
    mutationBus: WorkspaceMutationBus = .shared,
    auditProvider: AuditProvider? = nil,
    settingsURLOpener: SettingsURLOpener? = nil,
    fullDiskAccessOpener: FullDiskAccessOpener? = nil,
    revealFinderHandler: RevealFinderHandler? = nil
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    let resolvedFdaOpener =
      fullDiskAccessOpener ?? { MacOSHostServices.openFullDiskAccessSettings() }
    let resolvedReveal = revealFinderHandler ?? { MacOSHostServices.revealInFinder(path: $0) }
    self.malwareStore =
      malwareStore
      ?? MalwareStore(
        engine: engine,
        realtimeCoordinator: realtimeCoordinator,
        autoLoadOnAppear: autoScanOnAppear,
        mutationBus: mutationBus,
        revealFinderHandler: resolvedReveal
      )
    self.privacyStore =
      privacyStore
      ?? PrivacyStore(
        engine: engine,
        autoScanOnAppear: autoScanOnAppear,
        mutationBus: mutationBus,
        fullDiskAccessOpener: resolvedFdaOpener
      )
    self.workspaceMode = initialMode
    self.groupingMode = initialGrouping
    self.filter = initialFilter
    self.searchText = initialSearchText
    self.report = initialReport
    self.autoScanOnAppear = autoScanOnAppear
    self.auditProvider = auditProvider ?? { await engine.auditGlobalTccPermissions() }
    self.settingsURLOpener = settingsURLOpener ?? { MacOSHostServices.openExternalURL($0) }
    self.fullDiskAccessOpener = resolvedFdaOpener
    self.revealFinderHandler = resolvedReveal
    subscribeToWorkspaceMutations()
  }

  /// 判断当前工作区是否存在正在进行的查杀、隔离区变更、权限扫描撤销或隐私痕迹清理任务。
  public var hasActiveOperations: Bool {
    isScanning || isRevoking || privacyStore.hasActiveOperations || malwareStore.hasActiveOperations
  }

  /// 返回供侧边栏展示的综合安全告警徽章数（高危权限应用数与去重后活跃恶意威胁/实时告警数之和）。
  public var totalProtectionBadgeCount: Int {
    highRiskAppCount + malwareStore.threatCount
  }

  /// 返回全机已生效授权条目总数。
  public var totalAllowedCount: Int {
    report?.totalAllowedCount ?? 0
  }

  /// 返回被标注为高危权限、敏感组合或签名异常的应用总数。
  public var highRiskAppCount: Int {
    report?.highRiskAppCount ?? 0
  }

  /// 返回已卸载第三方应用仍残留的生效授权总数。
  public var orphanGrantCount: Int {
    report?.orphanGrantCount ?? 0
  }

  /// 返回存在未签名或签名损坏风险的应用总数。
  public var unsignedAppCount: Int {
    report?.unsignedAppCount ?? 0
  }

  /// 判断系统级 TCC 数据库当前是否因缺少完全磁盘访问权限而受限。
  public var isSystemDBRestricted: Bool {
    report?.systemDBRestricted ?? false
  }

  /// 判断用户级 TCC 数据库当前是否受限。
  public var isUserDBRestricted: Bool {
    report?.userDBRestricted ?? false
  }

  /// 判断是否至少有一个 TCC 数据库处于受限状态。
  public var isPartiallyRestricted: Bool {
    report?.isPartiallyRestricted ?? false
  }

  /// 判断当前是否启用了筛选条件或搜索关键词。
  public var hasActiveFilter: Bool {
    filter != .all || !normalizedSearchQuery.isEmpty
  }

  /// 返回应用当前筛选条件与搜索关键词后的按权限类型分组列表。
  public var filteredServiceGroups: [TccServicePermissionGroup] {
    guard let report else { return [] }
    let query = normalizedSearchQuery
    let appByID = Dictionary(
      report.byApplication.map { ($0.clientBundleID.lowercased(), $0) },
      uniquingKeysWith: { first, _ in first }
    )
    return report.byService.compactMap { group -> TccServicePermissionGroup? in
      let serviceMatchesQuery =
        query.isEmpty
        || group.displayName.lowercased().contains(query)
        || group.service.lowercased().contains(query)
      let matchedEntries = group.entries.filter { entry in
        let appSummary = appByID[entry.clientBundleID.lowercased()]
        guard matchesFilter(entry: entry, appSummary: appSummary) else { return false }
        if serviceMatchesQuery { return true }
        return entry.clientDisplayName.lowercased().contains(query)
          || entry.clientBundleID.lowercased().contains(query)
      }
      guard !matchedEntries.isEmpty else { return nil }
      return TccServicePermissionGroup(
        service: group.service,
        tccutilServiceName: group.tccutilServiceName,
        displayName: group.displayName,
        symbolName: group.symbolName,
        riskLevel: group.riskLevel,
        settingsURL: group.settingsURL,
        entries: matchedEntries,
        allowedCount: matchedEntries.filter(\.allowed).count,
        orphanCount: matchedEntries.filter { $0.allowed && $0.isLeftoverOrphan }.count
      )
    }
  }

  /// 返回应用当前筛选条件与搜索关键词后的按应用程序分组列表。
  public var filteredApplications: [TccAppPermissionSummary] {
    guard let report else { return [] }
    let query = normalizedSearchQuery
    return report.byApplication.filter { app in
      guard matchesFilter(app: app) else { return false }
      guard !query.isEmpty else { return true }
      if app.displayName.lowercased().contains(query)
        || app.clientBundleID.lowercased().contains(query)
      {
        return true
      }
      return app.entries.contains { entry in
        entry.serviceDisplayName.lowercased().contains(query)
          || entry.service.lowercased().contains(query)
      }
    }
  }

  /// 判断指定分组卡片当前是否处于展开状态。
  public func isGroupExpanded(_ groupID: String) -> Bool {
    !collapsedGroupIDs.contains(groupID)
  }

  /// 切换指定权限或应用分组卡片的展开与收起状态。
  public func toggleGroupExpanded(_ groupID: String) {
    if collapsedGroupIDs.contains(groupID) {
      collapsedGroupIDs.remove(groupID)
    } else {
      collapsedGroupIDs.insert(groupID)
    }
  }

  /// 在首次进入页面且尚未存在报告快照时触发一次全机只读审计。
  public func loadIfNeeded() async {
    guard autoScanOnAppear, report == nil, !isScanning, !isRevoking else { return }
    await refresh()
  }

  /// 使用单调递增代际护栏重新执行全机 TCC 只读审计并丢弃过期结果。
  public func refresh() async {
    guard !isRevoking else { return }
    activeScanTask?.cancel()
    scanGeneration &+= 1
    let generation = scanGeneration
    isScanning = true
    lastError = nil

    let provider = auditProvider
    let task = Task {
      let latest = await provider()
      guard !Task.isCancelled else { return }
      await MainActor.run {
        guard self.scanGeneration == generation else { return }
        self.report = latest
        self.needsTccRefresh = false
        self.isScanning = false
      }
    }
    activeScanTask = task
    await task.value
    if scanGeneration == generation {
      isScanning = false
      activeScanTask = nil
    }
  }

  /// 取消当前正在运行的全机权限审计扫描任务。
  public func cancelScan() {
    scanGeneration &+= 1
    activeScanTask?.cancel()
    activeScanTask = nil
    isScanning = false
  }

  /// 打开指定隐私权限项或隐私与安全性总览的系统设置深链。
  @discardableResult
  public func openSystemSettings(url: URL?) -> Bool {
    guard let target = url ?? Self.fallbackPrivacySettingsURL else { return false }
    return settingsURLOpener(target)
  }

  /// 打开系统设置的完全磁盘访问权限授权面板。
  public func openFullDiskAccessSettings() {
    fullDiskAccessOpener()
  }

  /// 在访达中显示已安装应用程序的安装位置。
  public func revealAppInFinder(path: String) {
    revealFinderHandler(path)
  }

  /// 清空当前全部风险筛选条件与搜索关键词。
  public func clearFilters() {
    filter = .all
    searchText = ""
  }

  /// 清除当前展示的操作成功反馈提示。
  public func dismissNotice() {
    lastNotice = nil
  }

  /// 清除当前展示的操作错误提示。
  public func dismissError() {
    lastError = nil
  }

  private var normalizedSearchQuery: String {
    searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  }

  /// 判断单条权限审计记录是否与按应用视图口径一致地满足当前筛选条件。
  private func matchesFilter(
    entry: TccAuditEntry,
    appSummary: TccAppPermissionSummary?
  ) -> Bool {
    switch filter {
    case .all:
      return true
    case .highRisk:
      return !entry.isAppleSystemApp
        && (entry.isUnsignedOrBrokenSignature
          || (entry.allowed
            && (entry.riskLevel == .critical || (appSummary?.hasHighRiskCombo ?? false))))
    case .orphans:
      return entry.allowed && entry.isLeftoverOrphan
    case .unsigned:
      return entry.isUnsignedOrBrokenSignature
    }
  }

  /// 判断按应用聚合的权限汇总记录是否满足当前选中的风险筛选条件。
  private func matchesFilter(app: TccAppPermissionSummary) -> Bool {
    switch filter {
    case .all:
      return true
    case .highRisk:
      return app.isHighRiskApp
    case .orphans:
      return app.isLeftoverOrphan && app.allowedCount > 0
    case .unsigned:
      return app.isUnsignedOrBrokenSignature
    }
  }
}
