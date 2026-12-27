// 管理隐私痕迹清理工作区的异步扫描生命周期、运行态防勾选保护、Cookie 白名单编辑与确认执行状态。

import Foundation
import Observation
import OhMyMacCore

/// 标识隐私痕迹工作区操作反馈横幅的视觉严重度级别。
public enum PrivacyNoticeSeverity: Equatable, Sendable {
  case info
  case warning
  case error
}

/// 封装单个浏览器的隐私痕迹分组视图数据。
public struct PrivacyBrowserGroup: Identifiable, Equatable, Sendable {
  public var id: String { browser.id }
  public let browser: BrowserKind
  public let findings: [PrivacyFinding]
  public let isRunning: Bool
  public let totalBytes: UInt64
  public let totalItems: UInt64

  /// 初始化单个浏览器的隐私痕迹分组汇总模型。
  public init(browser: BrowserKind, findings: [PrivacyFinding]) {
    self.browser = browser
    self.findings = findings
    self.isRunning = findings.contains(where: \.browserRunning)
    self.totalBytes = findings.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    self.totalItems = findings.reduce(UInt64(0)) { $0 &+ $1.itemCount }
  }
}

/// 隐私痕迹清理与 Cookie 白名单管理的可观测主线程状态容器。
@Observable
@MainActor
public final class PrivacyStore {
  /// 打开完全磁盘访问权限系统设置的注入闭包类型。
  public typealias FullDiskAccessOpener = @MainActor @Sendable () -> Void

  private let engine: any OhMyMacEngineProtocol
  private let mutationBus: WorkspaceMutationBus
  private let fullDiskAccessOpener: FullDiskAccessOpener
  private let autoScanOnAppear: Bool

  public var filter: PrivacyFilterMode
  public var searchText: String
  public internal(set) var report: PrivacyScanReport?
  public internal(set) var cookieWhitelist: [String]
  public internal(set) var selectedFindingIDs: Set<String> = []
  public var collapsedGroupIDs: Set<String> = []
  public internal(set) var isScanning = false
  public internal(set) var isCleaning = false
  public internal(set) var isSavingWhitelist = false
  public var isWhitelistSheetPresented = false
  public var isConfirmCleanSheetPresented = false
  public internal(set) var frozenCleanFindings: [PrivacyFinding] = []
  public internal(set) var lastCleanReport: PrivacyCleanReport?
  public internal(set) var lastNotice: String?
  public internal(set) var noticeSeverity: PrivacyNoticeSeverity = .info
  public internal(set) var lastError: String?
  public internal(set) var whitelistError: String?

  private var scanGeneration: UInt64 = 0
  private var activeScanTask: Task<Void, Never>?
  private var activeOperationID: String?

  /// 初始化隐私痕迹清理状态容器并支持注入初始报告供预览与回归测试使用。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialFilter: PrivacyFilterMode = .all,
    initialSearchText: String = "",
    initialReport: PrivacyScanReport? = nil,
    autoScanOnAppear: Bool = true,
    mutationBus: WorkspaceMutationBus = .shared,
    fullDiskAccessOpener: FullDiskAccessOpener? = nil
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    self.filter = initialFilter
    self.searchText = initialSearchText
    self.report = initialReport
    self.cookieWhitelist =
      initialReport?.cookieWhitelist ?? (try? engine.listCookieWhitelist()) ?? []
    self.autoScanOnAppear = autoScanOnAppear
    self.fullDiskAccessOpener =
      fullDiskAccessOpener ?? { MacOSHostServices.openFullDiskAccessSettings() }
    subscribeToWorkspaceMutations()
  }

  /// 订阅跨模块状态变更总线，当其他模块清理了浏览器缓存等重叠路径时原地剪枝隐私列表。
  private func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self, !self.isScanning, !self.isCleaning else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .privacy, !paths.isEmpty else { return }
        self.pruneFindingsMatchingRemovedPaths(paths)
      default:
        break
      }
    }
  }

  /// 按规范路径匹配规则从隐私扫描报告中移除已被外部清理掉的浏览器缓存或最近记录条目。
  private func pruneFindingsMatchingRemovedPaths(_ paths: Set<String>) {
    guard let current = report else { return }
    let normalized = WorkspacePathMatcher.normalizeSet(paths)
    guard !normalized.isEmpty else { return }
    let remaining = current.findings.filter { finding in
      guard let targetPath = finding.targetPath else { return true }
      return !WorkspacePathMatcher.matches(targetPath, against: normalized)
    }
    guard remaining.count != current.findings.count else { return }
    let validIDs = Set(remaining.map(\.id))
    selectedFindingIDs.formIntersection(validIDs)
    report = PrivacyScanReport(
      findings: remaining,
      cookieWhitelist: current.cookieWhitelist,
      runningBrowsers: current.runningBrowsers,
      safariFdaRestricted: current.safariFdaRestricted,
      totalSizeBytes: remaining.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      totalItemCount: remaining.reduce(UInt64(0)) { $0 &+ $1.itemCount },
      warnings: current.warnings,
      durationMs: current.durationMs,
      scannedAtEpochSecs: current.scannedAtEpochSecs
    )
  }

  /// 判断当前是否存在正在执行的隐私扫描、清理或白名单落盘任务。
  public var hasActiveOperations: Bool {
    isScanning || isCleaning || isSavingWhitelist
  }

  /// 判断当前是否处于确认弹窗冻结或正式清理执行期的只读锁定状态。
  public var isMutationLocked: Bool {
    isCleaning || isConfirmCleanSheetPresented
  }

  /// 返回扫描瞬间处于运行状态并受到保护的浏览器列表。
  public var runningBrowsers: [BrowserKind] {
    report?.runningBrowsers ?? []
  }

  /// 返回 Safari 受保护隐私目录是否处于无完全磁盘访问权限的受限状态。
  public var safariFdaRestricted: Bool {
    report?.safariFdaRestricted ?? false
  }

  /// 返回当前报告中可勾选清理的非运行态隐私条目总数。
  public var cleanableFindingCount: Int {
    cleanableFindings.count
  }

  /// 返回全部扫描发现的隐私痕迹总磁盘字节数。
  public var totalSizeBytes: UInt64 {
    report?.totalSizeBytes ?? 0
  }

  /// 返回全部扫描发现的隐私记录总条数。
  public var totalItemCount: UInt64 {
    report?.totalItemCount ?? 0
  }

  /// 判断当前是否启用了分类筛选或搜索关键词。
  public var hasActiveFilter: Bool {
    filter != .all || !normalizedSearchQuery.isEmpty
  }

  /// 返回当前报告中全部允许安全勾选清理的条目列表。
  public var cleanableFindings: [PrivacyFinding] {
    guard let report else { return [] }
    return report.findings.filter { $0.isSelectable && !$0.browserRunning }
  }

  /// 返回当前筛选结果中允许安全勾选清理的非运行态条目列表。
  public var filteredCleanableFindings: [PrivacyFinding] {
    filteredFindings.filter { $0.isSelectable && !$0.browserRunning }
  }

  /// 判断当前筛选结果中所有可清理条目是否均已被勾选。
  public var areAllFilteredCleanableSelected: Bool {
    let cleanable = filteredCleanableFindings
    return !cleanable.isEmpty && cleanable.allSatisfy { selectedFindingIDs.contains($0.id) }
  }

  /// 返回应用当前分类筛选与搜索词过滤后的隐私发现列表。
  public var filteredFindings: [PrivacyFinding] {
    guard let report else { return [] }
    let query = normalizedSearchQuery
    return report.findings.filter { finding in
      guard matchesCategoryFilter(finding) else { return false }
      guard !query.isEmpty else { return true }
      return finding.title.lowercased().contains(query)
        || finding.subtitle.lowercased().contains(query)
        || finding.category.displayName.lowercased().contains(query)
        || (finding.browser?.displayName.lowercased().contains(query) ?? false)
        || (finding.ssid?.lowercased().contains(query) ?? false)
    }
  }

  /// 返回按浏览器标准顺序聚合的可折叠浏览器隐私分组列表。
  public var browserGroups: [PrivacyBrowserGroup] {
    let browserItems = filteredFindings.filter { $0.category.isBrowserCategory }
    return BrowserKind.allCases.compactMap { browser in
      let matched = browserItems.filter { $0.browser == browser }
      return matched.isEmpty ? nil : PrivacyBrowserGroup(browser: browser, findings: matched)
    }
  }

  /// 返回过滤后的系统最近记录隐私条目列表。
  public var recentItemFindings: [PrivacyFinding] {
    filteredFindings.filter { $0.category == .systemRecentItems }
  }

  /// 返回过滤后的首选 Wi-Fi 历史条目列表。
  public var wifiFindings: [PrivacyFinding] {
    filteredFindings.filter { $0.category == .wifiHistory }
  }

  /// 返回当前有效已勾选且非运行中浏览器的待清理条目列表。
  public var selectedFindings: [PrivacyFinding] {
    guard let report else { return [] }
    return report.findings.filter {
      selectedFindingIDs.contains($0.id) && $0.isSelectable && !$0.browserRunning
    }
  }

  /// 返回当前已勾选待清理条目的累计预计释放空间字节数。
  public var selectedTotalBytes: UInt64 {
    selectedFindings.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回确认弹窗中已冻结待清理条目的预计释放总字节数。
  public var frozenTotalBytes: UInt64 {
    frozenCleanFindings.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回确认弹窗中已冻结待清理条目将保留的白名单 Cookie 总条数。
  public var frozenPreservedCookies: UInt64 {
    frozenCleanFindings.reduce(UInt64(0)) { $0 &+ $1.whitelistedCookieCount }
  }

  /// 判断指定分组卡片当前是否处于展开状态。
  public func isGroupExpanded(_ groupID: String) -> Bool {
    !collapsedGroupIDs.contains(groupID)
  }

  /// 切换指定分组卡片的展开或折叠状态。
  public func toggleGroupExpanded(_ groupID: String) {
    if collapsedGroupIDs.contains(groupID) {
      collapsedGroupIDs.remove(groupID)
    } else {
      collapsedGroupIDs.insert(groupID)
    }
  }

  /// 首次进入隐私清理页且尚未存在扫描结果时执行一次只读扫描。
  public func loadIfNeeded() async {
    guard autoScanOnAppear, report == nil, !isScanning, !isMutationLocked else { return }
    await refresh()
  }

  /// 使用单调递增代际护栏重新执行全量隐私只读扫描，并在确认弹窗或清理锁定期间拒绝并发扫描。
  public func refresh() async {
    guard !isMutationLocked else { return }
    if let prevOp = activeOperationID {
      _ = engine.cancelOperation(operationID: prevOp)
    }
    activeScanTask?.cancel()
    scanGeneration &+= 1
    let generation = scanGeneration
    let opID = "privacy-scan-\(generation)-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    isScanning = true
    lastError = nil

    let engineRef = engine
    let task = Task {
      do {
        let latest = try await engineRef.scanPrivacyTraces(operationID: opID)
        guard !Task.isCancelled else { return }
        await MainActor.run {
          guard self.scanGeneration == generation, !self.isMutationLocked else { return }
          self.report = latest
          self.cookieWhitelist = latest.cookieWhitelist
          self.pruneInvalidSelections(using: latest)
          self.isScanning = false
          self.activeOperationID = nil
        }
      } catch is CancellationError {
        await MainActor.run {
          guard self.scanGeneration == generation else { return }
          self.isScanning = false
          self.activeOperationID = nil
        }
      } catch {
        await MainActor.run {
          guard self.scanGeneration == generation else { return }
          self.lastError = L10n.tr("privacy.error.scanFailed", error.localizedDescription)
          self.isScanning = false
          self.activeOperationID = nil
        }
      }
    }
    activeScanTask = task
    await task.value
    if scanGeneration == generation {
      isScanning = false
      activeScanTask = nil
      activeOperationID = nil
    }
  }

  /// 主动取消当前运行中的隐私痕迹扫描任务并推进代际号防止过期回写。
  public func cancelScan() {
    scanGeneration &+= 1
    if let opID = activeOperationID {
      _ = engine.cancelOperation(operationID: opID)
      activeOperationID = nil
    }
    activeScanTask?.cancel()
    activeScanTask = nil
    isScanning = false
  }

  /// 切换单条隐私条目的勾选状态；严格拦截运行中浏览器或不可选条目并弹出告警提示。
  public func toggleSelection(for finding: PrivacyFinding) {
    guard !isMutationLocked else { return }
    if finding.browserRunning || !finding.isSelectable {
      let label = finding.browser?.displayName ?? finding.title
      noticeSeverity = .warning
      lastNotice = L10n.tr("privacy.notice.browserRunningBlocked", label)
      return
    }
    if selectedFindingIDs.contains(finding.id) {
      selectedFindingIDs.remove(finding.id)
    } else {
      selectedFindingIDs.insert(finding.id)
    }
  }

  /// 全选当前筛选结果中所有可安全清理的非运行态隐私条目。
  public func selectAllCleanable() {
    guard !isMutationLocked else { return }
    for finding in filteredCleanableFindings {
      selectedFindingIDs.insert(finding.id)
    }
  }

  /// 清空当前全部隐私清理勾选状态。
  public func deselectAll() {
    guard !isMutationLocked else { return }
    selectedFindingIDs.removeAll()
  }

  /// 取消在途扫描、冻结当前有效选中条目快照并打开清理二次确认表单。
  public func requestCleanConfirmation() {
    guard !isCleaning else { return }
    cancelScan()
    let snapshot = selectedFindings
    guard !snapshot.isEmpty else { return }
    frozenCleanFindings = snapshot
    lastError = nil
    isConfirmCleanSheetPresented = true
  }

  /// 关闭清理确认表单并释放冻结快照。
  public func cancelCleanConfirmation() {
    guard !isCleaning else { return }
    isConfirmCleanSheetPresented = false
    frozenCleanFindings = []
    lastError = nil
  }

  /// 确保在途扫描已完全停止后执行已冻结隐私条目快照清理，并在成功后刷新扫描视图。
  public func confirmClean() async {
    guard !isCleaning, !frozenCleanFindings.isEmpty else { return }
    let inFlightScan = activeScanTask
    cancelScan()
    if let inFlightScan {
      await inFlightScan.value
    }
    guard !isScanning else { return }

    let cleanedPaths = frozenCleanFindings.compactMap(\.targetPath)
    let targetIDs = frozenCleanFindings.map(\.id)
    isCleaning = true
    lastError = nil
    lastNotice = nil
    let opID = "privacy-clean-\(UUID().uuidString.prefix(8))"

    do {
      let cleanReport = try await engine.cleanPrivacyTraces(
        findingIDs: targetIDs,
        dryRun: false,
        operationID: opID
      )
      lastCleanReport = cleanReport
      selectedFindingIDs.subtract(targetIDs)
      frozenCleanFindings = []
      isConfirmCleanSheetPresented = false
      isCleaning = false
      applyCleanFeedback(cleanReport)
      if !cleanedPaths.isEmpty && cleanReport.cleanedCount > 0 {
        let coreEngine = engine
        await Task.detached(priority: .utility) {
          _ = try? coreEngine.reconcileRemovedPaths(
            removedIDs: [],
            removedPaths: cleanedPaths,
            trashEmptied: false
          )
        }.value
        mutationBus.publish(
          .filesRemoved(
            source: .privacy,
            itemIDs: [],
            paths: WorkspacePathMatcher.normalizeSet(cleanedPaths),
            movedToTrash: false
          )
        )
      }
      mutationBus.publish(.privacyCleaned(source: .privacy))
      mutationBus.publish(.activityRecorded(source: .privacy))
      await refresh()
    } catch {
      isCleaning = false
      lastError = L10n.tr("privacy.error.cleanFailed", error.localizedDescription)
    }
  }

  /// 在非清理锁定状态下打开 Cookie 站点白名单编辑器表单。
  public func openWhitelistEditor() {
    guard !isMutationLocked else { return }
    whitelistError = nil
    if let persisted = try? engine.listCookieWhitelist() {
      cookieWhitelist = persisted
    }
    isWhitelistSheetPresented = true
  }

  /// 校验并持久化添加一条 Cookie 白名单域名，成功后刷新白名单计数。
  @discardableResult
  public func addWhitelistDomain(_ rawDomain: String) async -> Bool {
    guard !isMutationLocked, !isSavingWhitelist else { return false }
    whitelistError = nil
    isSavingWhitelist = true
    defer { isSavingWhitelist = false }
    do {
      let updated = try engine.addCookieWhitelistDomain(rawDomain)
      cookieWhitelist = updated
      let normalized =
        rawDomain
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
        .trimmingCharacters(in: CharacterSet(charactersIn: "."))
      noticeSeverity = .info
      lastNotice = L10n.tr("privacy.notice.whitelistAdded", normalized)
      if report != nil {
        await refresh()
      }
      return true
    } catch {
      whitelistError = L10n.tr("privacy.error.invalidDomain")
      return false
    }
  }

  /// 从持久化白名单中移除指定域名并在必要时刷新扫描白名单计数。
  public func removeWhitelistDomain(_ domain: String) async {
    guard !isMutationLocked, !isSavingWhitelist else { return }
    whitelistError = nil
    isSavingWhitelist = true
    defer { isSavingWhitelist = false }
    do {
      let updated = try engine.removeCookieWhitelistDomain(domain)
      cookieWhitelist = updated
      noticeSeverity = .info
      lastNotice = L10n.tr("privacy.notice.whitelistRemoved", domain)
      if report != nil {
        await refresh()
      }
    } catch {
      whitelistError = error.localizedDescription
    }
  }

  /// 打开完全磁盘访问权限系统设置面板以解除 Safari 目录受限。
  public func openFullDiskAccessSettings() {
    fullDiskAccessOpener()
  }

  /// 重置当前分类筛选条件与搜索文本。
  public func clearFilters() {
    filter = .all
    searchText = ""
  }

  /// 关闭当前展示的操作反馈横幅。
  public func dismissNotice() {
    lastNotice = nil
  }

  /// 关闭当前展示的错误提示横幅。
  public func dismissError() {
    lastError = nil
  }

  private var normalizedSearchQuery: String {
    searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  }

  /// 判断单条隐私发现是否命中当前选中的顶部分类筛选模式。
  private func matchesCategoryFilter(_ finding: PrivacyFinding) -> Bool {
    switch filter {
    case .all: return true
    case .browsers: return finding.category.isBrowserCategory
    case .recentItems: return finding.category == .systemRecentItems
    case .wifi: return finding.category == .wifiHistory
    }
  }

  /// 每次刷新扫描后清理已失效或已变为运行中不可勾选的选中条目集合。
  private func pruneInvalidSelections(using latest: PrivacyScanReport) {
    let validIDs = Set(
      latest.findings
        .filter { $0.isSelectable && !$0.browserRunning }
        .map(\.id)
    )
    selectedFindingIDs.formIntersection(validIDs)
  }

  /// 根据清理回执设置准确的横幅严重度级别与结果反馈文案。
  private func applyCleanFeedback(_ report: PrivacyCleanReport) {
    let preserved = report.totalPreservedWhitelistedCookies
    let suffix =
      preserved > 0 ? L10n.tr("privacy.notice.preservedSuffix", Int64(preserved)) : ""
    if report.cleanedCount == 0 && report.failedCount > 0 {
      noticeSeverity = .error
      lastNotice =
        L10n.tr(
          "privacy.notice.cleanPartial",
          Int64(report.cleanedCount),
          Int64(report.skippedCount),
          Int64(report.failedCount)
        ) + suffix
    } else if report.skippedCount > 0 || report.failedCount > 0 || report.cleanedCount == 0 {
      noticeSeverity = .warning
      lastNotice =
        L10n.tr(
          "privacy.notice.cleanPartial",
          Int64(report.cleanedCount),
          Int64(report.skippedCount),
          Int64(report.failedCount)
        ) + suffix
    } else {
      noticeSeverity = .info
      lastNotice =
        L10n.tr(
          "privacy.notice.cleanSucceeded",
          Int64(report.cleanedCount),
          ProtectionFormatting.formatBytes(report.totalReclaimedBytes)
        ) + suffix
    }
  }
}
