// 管理安全与隐私工作区的全机 TCC 双向审计状态、筛选搜索、单条与批量撤销及权限引导流转。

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

  private let engine: any OhMyMacEngineProtocol
  private let auditProvider: AuditProvider
  private let settingsURLOpener: SettingsURLOpener
  private let fullDiskAccessOpener: FullDiskAccessOpener
  private let revealFinderHandler: RevealFinderHandler
  private let autoScanOnAppear: Bool

  public var workspaceMode: ProtectionWorkspaceMode
  public var groupingMode: PermissionsGroupingMode
  public var filter: PermissionsAuditFilter
  public var searchText: String
  public private(set) var report: TccGlobalAuditReport?
  public private(set) var isScanning = false
  public private(set) var isRevoking = false
  public private(set) var revokingEntryIDs: Set<String> = []
  public private(set) var lastNotice: String?
  public private(set) var lastError: String?
  public var pendingBatchRevoke: PermissionBatchRevokeRequest?
  public var collapsedGroupIDs: Set<String> = []

  private var scanGeneration: UInt64 = 0
  private var activeScanTask: Task<Void, Never>?

  /// 初始化安全与隐私工作区状态容器并支持按测试场景注入审计提供器与初始快照。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialMode: ProtectionWorkspaceMode = .permissions,
    initialGrouping: PermissionsGroupingMode = .byPermission,
    initialFilter: PermissionsAuditFilter = .all,
    initialSearchText: String = "",
    initialReport: TccGlobalAuditReport? = nil,
    autoScanOnAppear: Bool = true,
    auditProvider: AuditProvider? = nil,
    settingsURLOpener: SettingsURLOpener? = nil,
    fullDiskAccessOpener: FullDiskAccessOpener? = nil,
    revealFinderHandler: RevealFinderHandler? = nil
  ) {
    self.engine = engine
    self.workspaceMode = initialMode
    self.groupingMode = initialGrouping
    self.filter = initialFilter
    self.searchText = initialSearchText
    self.report = initialReport
    self.autoScanOnAppear = autoScanOnAppear
    self.auditProvider = auditProvider ?? { await engine.auditGlobalTccPermissions() }
    self.settingsURLOpener = settingsURLOpener ?? { MacOSHostServices.openExternalURL($0) }
    self.fullDiskAccessOpener =
      fullDiskAccessOpener ?? { MacOSHostServices.openFullDiskAccessSettings() }
    self.revealFinderHandler =
      revealFinderHandler ?? { MacOSHostServices.revealInFinder(path: $0) }
  }

  /// 判断当前工作区是否存在正在进行的扫描或权限撤销任务。
  public var hasActiveOperations: Bool {
    isScanning || isRevoking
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
      uniqueKeysWithValues: report.byApplication.map { ($0.clientBundleID.lowercased(), $0) }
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
    guard autoScanOnAppear, report == nil, !isScanning else { return }
    await refresh()
  }

  /// 使用单调递增代际护栏重新执行全机 TCC 只读审计并丢弃过期结果。
  public func refresh() async {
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

  /// 在互斥锁与安全白名单校验保护下撤销单条应用隐私权限并刷新审计报告。
  @discardableResult
  public func revokePermission(entry: TccAuditEntry) async -> Bool {
    guard !isRevoking else { return false }
    lastError = nil
    lastNotice = nil

    guard entry.canRevokeViaTccutil, let tccService = entry.tccutilServiceName else {
      if entry.isAppleSystemApp {
        lastError = L10n.tr("tcc.error.appleSystemBlocked", entry.clientBundleID)
      } else {
        lastError = L10n.tr("tcc.error.systemSettingsOnly")
      }
      return false
    }

    do {
      try TccPermissionInspector.validateRevocation(
        service: tccService,
        bundleID: entry.clientBundleID
      )
    } catch {
      lastError = error.localizedDescription
      return false
    }

    isRevoking = true
    revokingEntryIDs.insert(entry.id)
    defer {
      revokingEntryIDs.remove(entry.id)
      isRevoking = false
    }

    do {
      let succeeded = try await engine.resetAppTccPermission(
        service: tccService,
        bundleID: entry.clientBundleID
      )
      guard succeeded else {
        lastError = L10n.tr(
          "protection.error.revokeFailed",
          entry.clientDisplayName,
          entry.serviceDisplayName,
          tccService
        )
        return false
      }
      recordRevocationActivity(
        title: L10n.tr("protection.activity.revokeSingleTitle", entry.clientDisplayName),
        detail: "\(entry.serviceDisplayName) (\(entry.clientBundleID))",
        count: 1,
        status: .succeeded
      )
      lastNotice = L10n.tr(
        "protection.notice.revokedSingle",
        entry.clientDisplayName,
        entry.serviceDisplayName
      )
      await refreshReportDirect()
      return true
    } catch {
      lastError = L10n.tr(
        "protection.error.revokeFailed",
        entry.clientDisplayName,
        entry.serviceDisplayName,
        error.localizedDescription
      )
      return false
    }
  }

  /// 为指定应用弹出批量撤销二次确认表单，仅纳入允许通过 tccutil 撤销的生效权限。
  public func requestBatchRevoke(for app: TccAppPermissionSummary) {
    guard !isRevoking else { return }
    lastError = nil
    if app.isAppleSystemApp {
      lastError = L10n.tr("tcc.error.appleSystemBlocked", app.clientBundleID)
      return
    }
    let revokable = app.revokableEntries
    guard !revokable.isEmpty else {
      lastError = L10n.tr("tcc.error.systemSettingsOnly")
      return
    }
    pendingBatchRevoke = PermissionBatchRevokeRequest(
      app: app,
      revokableEntries: revokable,
      settingsOnlyEntries: app.systemSettingsOnlyEntries
    )
  }

  /// 关闭并取消当前的批量撤销权限确认表单。
  public func cancelBatchRevoke() {
    pendingBatchRevoke = nil
  }

  /// 确认并执行当前确认表单对应的按应用批量撤销权限操作。
  public func confirmBatchRevoke() async {
    guard let request = pendingBatchRevoke else { return }
    pendingBatchRevoke = nil
    _ = await revokeAllPermissions(for: request.app)
  }

  /// 对指定应用的所有可撤销生效权限逐项执行安全校验和撤销并刷新全局审计状态。
  @discardableResult
  public func revokeAllPermissions(for app: TccAppPermissionSummary) async -> Int {
    guard !isRevoking else { return 0 }
    lastError = nil
    lastNotice = nil
    if app.isAppleSystemApp {
      lastError = L10n.tr("tcc.error.appleSystemBlocked", app.clientBundleID)
      return 0
    }
    let targets = app.revokableEntries
    guard !targets.isEmpty else {
      lastError = L10n.tr("tcc.error.systemSettingsOnly")
      return 0
    }

    isRevoking = true
    defer {
      revokingEntryIDs.removeAll()
      isRevoking = false
    }

    var succeededCount = 0
    var failedCount = 0
    for entry in targets {
      guard let tccService = entry.tccutilServiceName else {
        failedCount += 1
        continue
      }
      revokingEntryIDs.insert(entry.id)
      do {
        try TccPermissionInspector.validateRevocation(
          service: tccService,
          bundleID: entry.clientBundleID
        )
        let ok = try await engine.resetAppTccPermission(
          service: tccService,
          bundleID: entry.clientBundleID
        )
        if ok { succeededCount += 1 } else { failedCount += 1 }
      } catch {
        failedCount += 1
      }
      revokingEntryIDs.remove(entry.id)
    }

    finalizeBatchRevoke(app: app, succeeded: succeededCount, failed: failedCount)
    await refreshReportDirect()
    return succeededCount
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

  /// 在权限撤销完成后直接重新审计并更新当前报告快照。
  private func refreshReportDirect() async {
    scanGeneration &+= 1
    let generation = scanGeneration
    let latest = await auditProvider()
    if scanGeneration == generation {
      report = latest
    }
  }

  /// 汇总批量撤销执行结果、写入持久化活动记录并更新界面反馈横幅。
  private func finalizeBatchRevoke(app: TccAppPermissionSummary, succeeded: Int, failed: Int) {
    let status: ActivityStatus =
      failed == 0 ? .succeeded : (succeeded > 0 ? .partial : .failed)
    if succeeded > 0 {
      recordRevocationActivity(
        title: L10n.tr("protection.activity.revokeBatchTitle", app.displayName),
        detail: "\(app.clientBundleID) · \(succeeded)/\(succeeded + failed)",
        count: UInt32(succeeded),
        status: status
      )
    }
    if failed == 0 {
      lastNotice = L10n.tr("protection.notice.revokedBatch", app.displayName, succeeded)
    } else if succeeded > 0 {
      lastNotice = L10n.tr("protection.notice.revokedPartial", app.displayName, succeeded, failed)
    } else {
      lastError = L10n.tr(
        "protection.error.revokeFailed",
        app.displayName,
        L10n.tr("protection.action.revokeAll"),
        "\(failed)"
      )
    }
  }

  /// 将权限撤销事件记录到核心引擎的持久化活动历史日志。
  private func recordRevocationActivity(
    title: String,
    detail: String,
    count: UInt32,
    status: ActivityStatus
  ) {
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .protection,
        action: "revoke_tcc_permission",
        title: title,
        detail: detail,
        reclaimedBytes: 0,
        itemCount: count,
        status: status
      )
    )
  }

  /// 判断单条权限审计记录是否满足当前选中的风险筛选条件。
  private func matchesFilter(
    entry: TccAuditEntry,
    appSummary: TccAppPermissionSummary?
  ) -> Bool {
    switch filter {
    case .all:
      return true
    case .highRisk:
      return !entry.isAppleSystemApp
        && (entry.riskLevel == .critical
          || (appSummary?.hasHighRiskCombo ?? false)
          || entry.isUnsignedOrBrokenSignature)
    case .orphans:
      return entry.isLeftoverOrphan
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
      return app.isLeftoverOrphan
    case .unsigned:
      return app.isUnsignedOrBrokenSignature
    }
  }
}
