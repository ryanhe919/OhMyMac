// 云盘清理工作台的主线程状态容器，协调零回拉元数据扫描、实时上传预检、安全驱逐与废纸篓删除。

import Foundation
import Observation
import OhMyMacCore

/// 驱动 iCloud Drive 安全驱逐与 FileProvider 云盘只读分析工作台的响应式状态容器。
@Observable
@MainActor
public final class CloudCleanupStore {
  public var workspaceMode: CloudWorkspaceMode = .localDrives
  public let remoteStore: RemoteCloudStore
  public let mailStore: MailCleanupStore
  public private(set) var report: CloudScanReport?
  public private(set) var isScanning = false
  public private(set) var isProbingEviction = false
  public private(set) var isMutating = false
  public var providerFilter: CloudProviderFilter = .all
  public var availabilityFilter: CloudAvailabilityFilter = .downloadedOnly
  public var sizeThreshold: CloudSizeThreshold = .all
  public var searchText = ""
  public private(set) var selectedItemIDs: Set<String> = []
  public var focusedItemID: String?
  public private(set) var safetyChecksByPath: [String: CloudEvictionSafetyCheck] = [:]
  public var pendingEvictConfirmation: CloudEvictConfirmation?
  public var pendingDeleteConfirmation: CloudDeleteConfirmation?
  public private(set) var sheetErrorMessage: String?
  public private(set) var lastNotice: String?
  public private(set) var noticeSeverity: CloudNoticeSeverity = .info
  public private(set) var lastError: String?

  public let autoScanOnAppear: Bool

  private let engine: any OhMyMacEngineProtocol
  private let evictionService: ICloudEvictionService
  private let quickLookPreviewer: @MainActor (String) -> Bool
  private var scanGeneration: UInt64 = 0
  private var activeScanTask: Task<Void, Never>?
  private var activeScanOperationID: String?
  private var hasStartedInitialScan = false

  /// 初始化云盘与邮箱清理状态容器并允许注入自定义引擎、驱逐服务、云端直连、邮箱清理与预置报告。
  public init(
    engine: any OhMyMacEngineProtocol,
    evictionService: ICloudEvictionService? = nil,
    remoteStore: RemoteCloudStore? = nil,
    mailStore: MailCleanupStore? = nil,
    initialWorkspaceMode: CloudWorkspaceMode = .localDrives,
    initialReport: CloudScanReport? = nil,
    initialSafetyChecks: [String: CloudEvictionSafetyCheck] = [:],
    initialAvailabilityFilter: CloudAvailabilityFilter = .downloadedOnly,
    autoScanOnAppear: Bool = true,
    quickLookPreviewer: @escaping @MainActor (String) -> Bool = MacOSHostServices.previewInQuickLook
  ) {
    self.engine = engine
    self.evictionService = evictionService ?? ICloudEvictionService(engine: engine)
    self.remoteStore = remoteStore ?? RemoteCloudStore(engine: engine)
    self.mailStore = mailStore ?? MailCleanupStore(engine: engine)
    self.workspaceMode = initialWorkspaceMode
    self.report = initialReport
    self.safetyChecksByPath = initialSafetyChecks
    self.availabilityFilter = initialAvailabilityFilter
    self.autoScanOnAppear = autoScanOnAppear
    self.quickLookPreviewer = quickLookPreviewer
  }

  public var hasActiveOperations: Bool {
    isScanning
      || isProbingEviction
      || isMutating
      || remoteStore.hasActiveOperations
      || mailStore.hasActiveOperations
  }

  public var isMutationLocked: Bool {
    isProbingEviction
      || isMutating
      || pendingEvictConfirmation != nil
      || pendingDeleteConfirmation != nil
  }

  public var providers: [CloudProviderSummary] {
    report?.providers ?? []
  }

  public var totalLocalPhysicalBytes: UInt64 {
    report?.totalLocalPhysicalBytes ?? 0
  }

  public var totalCloudOnlyLogicalBytes: UInt64 {
    report?.totalCloudOnlyLogicalBytes ?? 0
  }

  public var totalDownloadedFiles: UInt64 {
    report?.totalDownloadedFiles ?? 0
  }

  public var totalDatalessFiles: UInt64 {
    report?.totalDatalessFiles ?? 0
  }

  public var restrictedDirCount: UInt32 {
    report?.restrictedDirCount ?? 0
  }

  public var hasThirdPartyProviders: Bool {
    providers.contains { $0.provider != .iCloudDrive }
  }

  public var evictableICloudItems: [CloudStorageItem] {
    (report?.items ?? []).filter { $0.supportsSafeEviction && !$0.isDataless }
  }

  public var evictableICloudCount: UInt64 {
    let iCloudSummaries = providers.filter { $0.provider == .iCloudDrive }
    if !iCloudSummaries.isEmpty {
      return iCloudSummaries.reduce(UInt64(0)) { $0 &+ $1.downloadedFileCount }
    }
    return UInt64(evictableICloudItems.count)
  }

  public var evictableICloudBytes: UInt64 {
    let iCloudSummaries = providers.filter { $0.provider == .iCloudDrive }
    if !iCloudSummaries.isEmpty {
      return iCloudSummaries.reduce(UInt64(0)) { $0 &+ $1.localPhysicalBytes }
    }
    return evictableICloudItems.reduce(UInt64(0)) { $0 &+ $1.physicalBytes }
  }

  public var hasActiveFilter: Bool {
    providerFilter != .all
      || availabilityFilter != .allIncludingCloudOnly
      || sizeThreshold != .all
      || !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
  }

  public var filteredItems: [CloudStorageItem] {
    guard let items = report?.items else { return [] }
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let minBytes = sizeThreshold.minBytes
    return items.filter { item in
      if let targetProvider = providerFilter.providerKind, item.provider != targetProvider {
        return false
      }
      if availabilityFilter == .downloadedOnly && item.isDataless {
        return false
      }
      let effectiveSize = item.isDataless ? item.logicalBytes : item.physicalBytes
      if effectiveSize < minBytes {
        return false
      }
      if !query.isEmpty {
        let nameMatch = item.displayName.lowercased().contains(query)
        let pathMatch = item.relativePath.lowercased().contains(query)
        let providerMatch = item.provider.displayName.lowercased().contains(query)
        if !nameMatch && !pathMatch && !providerMatch {
          return false
        }
      }
      return true
    }
  }

  public var selectedItems: [CloudStorageItem] {
    guard let items = report?.items, !selectedItemIDs.isEmpty else { return [] }
    return items.filter { selectedItemIDs.contains($0.id) }
  }

  public var selectedEvictableItems: [CloudStorageItem] {
    selectedItems.filter { $0.supportsSafeEviction && !$0.isDataless }
  }

  public var areAllFilteredSelected: Bool {
    let visible = filteredItems
    return !visible.isEmpty && visible.allSatisfy { selectedItemIDs.contains($0.id) }
  }

  /// 在视图首次展示时按配置自动触发一次只读云盘扫描。
  public func loadIfNeeded() {
    guard autoScanOnAppear, !hasStartedInitialScan, report == nil else { return }
    hasStartedInitialScan = true
    startScan()
  }

  /// 取消先前未完成扫描并启动新一轮代际递增的异步云盘扫描任务。
  public func startScan() {
    guard !isMutationLocked else { return }
    cancelScanInternal()
    let generation = nextScanGeneration()
    let opID = "ui-cloud-scan-\(generation)-\(UUID().uuidString.prefix(8))"
    activeScanOperationID = opID
    isScanning = true
    lastError = nil

    activeScanTask = Task { [weak self] in
      guard let self else { return }
      await self.performScan(generation: generation, operationID: opID)
    }
  }

  /// 同步等待一轮完整只读云盘扫描结束，便于单元测试与用户主动刷新调用。
  public func refresh() async {
    guard !isMutationLocked else { return }
    cancelScanInternal()
    let generation = nextScanGeneration()
    let opID = "ui-cloud-refresh-\(generation)-\(UUID().uuidString.prefix(8))"
    activeScanOperationID = opID
    isScanning = true
    lastError = nil
    await performScan(generation: generation, operationID: opID)
  }

  /// 主动取消当前正在进行的云盘扫描任务并通知底层引擎立即中止遍历。
  public func cancelScan() {
    cancelScanInternal()
    isScanning = false
  }

  /// 切换单条云盘文件的勾选状态并更新当前焦点项。
  public func toggleSelection(for item: CloudStorageItem) {
    guard !isMutationLocked else { return }
    focusedItemID = item.id
    if selectedItemIDs.contains(item.id) {
      selectedItemIDs.remove(item.id)
    } else {
      selectedItemIDs.insert(item.id)
    }
  }

  /// 全选当前筛选结果中的全部条目。
  public func selectAllFiltered() {
    guard !isMutationLocked else { return }
    for item in filteredItems {
      selectedItemIDs.insert(item.id)
    }
  }

  /// 清空当前全部已勾选的文件条目。
  public func clearSelection() {
    guard !isMutationLocked else { return }
    selectedItemIDs.removeAll()
  }

  /// 重置云盘提供方、下载态、体积阈值与搜索关键字筛选条件。
  public func resetFilters() {
    providerFilter = .all
    availabilityFilter = .allIncludingCloudOnly
    sizeThreshold = .all
    searchText = ""
  }

  /// 为指定或当前选中的 iCloud 本地文件实时探测上传与冲突状态并打开安全驱逐确认弹窗。
  public func requestEvictConfirmation(for explicitItems: [CloudStorageItem]? = nil) async {
    guard !isMutationLocked else { return }
    let candidates = (explicitItems ?? selectedEvictableItems).filter {
      $0.supportsSafeEviction && !$0.isDataless
    }
    guard !candidates.isEmpty else {
      setNotice(L10n.tr("cloud.notice.noEvictableSelection"), severity: .warning)
      return
    }

    isProbingEviction = true
    sheetErrorMessage = nil
    let paths = candidates.map(\.path)
    let checks = await evictionService.probeEvictionSafety(paths: paths)
    let checkByPath = Dictionary(checks.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
    for check in checks {
      safetyChecksByPath[check.path] = check
    }

    let rows = candidates.map { item in
      let check =
        checkByPath[item.path]
        ?? CloudEvictionSafetyCheck(
          path: item.path,
          canEvict: false,
          blockReason: .missingFile,
          physicalBytes: item.physicalBytes
        )
      return CloudEvictionPreflightRow(item: item, check: check)
    }
    isProbingEviction = false
    pendingEvictConfirmation = CloudEvictConfirmation(rows: rows)
  }

  /// 终止在途扫描后执行冻结快照中全部安全项的本地副本驱逐并刷新本地统计。
  public func executeConfirmedEviction() async {
    guard !isMutating, let confirmation = pendingEvictConfirmation else { return }
    let safeRows = confirmation.safeRows
    guard !safeRows.isEmpty else {
      sheetErrorMessage = L10n.tr("cloud.evict.sheet.noneSafeError")
      return
    }

    cancelScanInternal()
    isScanning = false
    isMutating = true
    sheetErrorMessage = nil
    let result: CloudEvictReport
    do {
      result = try await evictionService.evictLocalCopies(paths: safeRows.map(\.item.path))
    } catch {
      isMutating = false
      sheetErrorMessage = error.localizedDescription
      return
    }
    isMutating = false

    let evictedPaths = Set(result.outcomes.filter(\.succeeded).map(\.path))
    if !evictedPaths.isEmpty {
      applyEvictedPathsLocally(evictedPaths)
    }
    for outcome in result.outcomes {
      if let blocked = outcome.blockedReason {
        safetyChecksByPath[outcome.path] = CloudEvictionSafetyCheck(
          path: outcome.path,
          canEvict: false,
          blockReason: blocked,
          physicalBytes: 0
        )
      }
    }

    if result.evictedCount == 0 {
      let firstReason =
        result.outcomes.first?.blockedReason?.localizedDescription
        ?? result.outcomes.first?.error
        ?? L10n.tr("cloud.evict.sheet.failedFallback")
      sheetErrorMessage = firstReason
      return
    }

    pendingEvictConfirmation = nil
    if result.blockedCount > 0 || result.failedCount > 0 {
      setNotice(
        L10n.tr(
          "cloud.notice.evictPartial",
          Int64(result.evictedCount),
          CloudFormatting.formatBytes(result.totalReclaimedBytes),
          Int64(result.blockedCount &+ result.failedCount)
        ),
        severity: .warning
      )
    } else {
      setNotice(
        L10n.tr(
          "cloud.notice.evictSucceeded",
          Int64(result.evictedCount),
          CloudFormatting.formatBytes(result.totalReclaimedBytes)
        ),
        severity: .info
      )
    }
  }

  /// 关闭安全驱逐确认弹窗并清理内联错误提示。
  public func cancelEvictConfirmation() {
    guard !isMutating else { return }
    pendingEvictConfirmation = nil
    sheetErrorMessage = nil
  }

  /// 冻结待彻底删除的文件选区并打开独立的云端删除二次确认弹窗。
  public func requestDeleteConfirmation(for explicitItems: [CloudStorageItem]? = nil) {
    guard !isMutationLocked else { return }
    let targets = explicitItems ?? selectedItems
    guard !targets.isEmpty else { return }
    sheetErrorMessage = nil
    pendingDeleteConfirmation = CloudDeleteConfirmation(items: targets)
  }

  /// 终止在途扫描并在用户显式确认本地与云端同时删除后将冻结快照移入废纸篓。
  public func executeConfirmedDelete(acknowledgedCloudLoss: Bool) async {
    guard !isMutating, let confirmation = pendingDeleteConfirmation else { return }
    cancelScanInternal()
    isScanning = false
    isMutating = true
    sheetErrorMessage = nil

    do {
      let result = try await evictionService.trashCloudItems(
        paths: confirmation.items.map(\.path),
        confirmedCloudDelete: acknowledgedCloudLoss
      )
      isMutating = false

      let trashedPaths = Set(result.outcomes.filter(\.succeeded).map(\.path))
      if !trashedPaths.isEmpty {
        applyRemovedPathsLocally(trashedPaths)
      }

      if result.trashedCount == 0 {
        sheetErrorMessage =
          result.outcomes.first?.error ?? L10n.tr("cloud.delete.sheet.failedFallback")
        return
      }

      pendingDeleteConfirmation = nil
      if result.failedCount > 0 {
        setNotice(
          L10n.tr(
            "cloud.notice.deletePartial",
            Int64(result.trashedCount),
            Int64(result.failedCount)
          ),
          severity: .warning
        )
      } else {
        setNotice(
          L10n.tr(
            "cloud.notice.deleteSucceeded",
            Int64(result.trashedCount),
            CloudFormatting.formatBytes(result.totalReclaimedBytes)
          ),
          severity: .info
        )
      }
    } catch {
      isMutating = false
      sheetErrorMessage = error.localizedDescription
    }
  }

  /// 关闭彻底删除确认弹窗并清理内联错误提示。
  public func cancelDeleteConfirmation() {
    guard !isMutating else { return }
    pendingDeleteConfirmation = nil
    sheetErrorMessage = nil
  }

  /// 在访达中定位并高亮显示指定云盘文件或挂载卷目录。
  public func revealInFinder(path: String) {
    MacOSHostServices.revealInFinder(path: path)
  }

  /// 为本地已下载文件拉起 Quick Look，严格拒绝云端占位文件以杜绝触发自动回拉下载。
  @discardableResult
  public func quickLook(path: String) -> Bool {
    if let item = report?.items.first(where: { $0.path == path }), item.isDataless {
      return false
    }
    return quickLookPreviewer(path)
  }

  /// 为当前焦点或首条已勾选的本地文件触发空格 Quick Look 预览并跳过云端占位文件。
  @discardableResult
  public func quickLookFocusedItem() -> Bool {
    if let focusedID = focusedItemID,
      let item = filteredItems.first(where: { $0.id == focusedID })
    {
      guard !item.isDataless else { return false }
      return quickLookPreviewer(item.path)
    }
    if let firstLocalSelected = selectedItems.first(where: { !$0.isDataless }) {
      return quickLookPreviewer(firstLocalSelected.path)
    }
    return false
  }

  /// 引导用户打开系统设置中的完全磁盘访问权限面板。
  public func openFullDiskAccessSettings() {
    MacOSHostServices.openFullDiskAccessSettings()
  }

  /// 关闭当前顶部操作通知横幅。
  public func dismissNotice() {
    lastNotice = nil
  }

  /// 关闭当前顶部错误提示横幅。
  public func dismissError() {
    lastError = nil
  }

  /// 返回单条文件的已知实时驱逐安全检查缓存（若已探测）。
  public func cachedSafetyCheck(for item: CloudStorageItem) -> CloudEvictionSafetyCheck? {
    safetyChecksByPath[item.path]
  }

  /// 提交局部变更后的云盘报告并同步清理关联已选条目、焦点项与过期探测缓存。
  func commitLocalReportUpdate(
    base: CloudScanReport,
    providers: [CloudProviderSummary],
    items: [CloudStorageItem],
    removedSelectionIDs: Set<String>,
    prunedSafetyPaths: Set<String>,
    clearRemovedFocus: Bool
  ) {
    report = CloudScanReport(
      providers: providers,
      items: items,
      totalLocalPhysicalBytes: providers.reduce(UInt64(0)) { $0 &+ $1.localPhysicalBytes },
      totalCloudOnlyLogicalBytes: providers.reduce(UInt64(0)) { $0 &+ $1.cloudOnlyLogicalBytes },
      totalDownloadedFiles: providers.reduce(UInt64(0)) { $0 &+ $1.downloadedFileCount },
      totalDatalessFiles: providers.reduce(UInt64(0)) { $0 &+ $1.datalessFileCount },
      restrictedDirCount: base.restrictedDirCount,
      warnings: base.warnings,
      durationMs: base.durationMs
    )
    selectedItemIDs.subtract(removedSelectionIDs)
    for path in prunedSafetyPaths {
      safetyChecksByPath.removeValue(forKey: path)
    }
    if clearRemovedFocus, let focusedID = focusedItemID, removedSelectionIDs.contains(focusedID) {
      focusedItemID = nil
    }
  }

  /// 递增扫描代际号并返回最新代际值。
  private func nextScanGeneration() -> UInt64 {
    scanGeneration &+= 1
    return scanGeneration
  }

  /// 递增代际号以作废在途回调，同时取消活跃扫描任务并通知底层引擎立即中止遍历。
  private func cancelScanInternal() {
    scanGeneration &+= 1
    if let opID = activeScanOperationID {
      _ = engine.cancelOperation(operationID: opID)
      activeScanOperationID = nil
    }
    activeScanTask?.cancel()
    activeScanTask = nil
  }

  /// 执行底层零回拉扫描并在代际一致且未取消时提交结果，用户取消绝不闪现错误横幅。
  private func performScan(generation: UInt64, operationID: String) async {
    let request = CloudScanRequest(
      providerFilter: nil,
      minSizeBytes: 0,
      minAgeDays: 0,
      includeDataless: true,
      maxItems: 500
    )
    do {
      let fresh = try await engine.scanCloudStorage(request, operationID: operationID)
      guard generation == scanGeneration, !Task.isCancelled else { return }
      report = fresh
      let validIDs = Set(fresh.items.map(\.id))
      selectedItemIDs.formIntersection(validIDs)
      if let focusedID = focusedItemID, !validIDs.contains(focusedID) {
        focusedItemID = nil
      }
      isScanning = false
      activeScanOperationID = nil
      activeScanTask = nil
    } catch is CancellationError {
      guard generation == scanGeneration else { return }
      isScanning = false
      activeScanOperationID = nil
      activeScanTask = nil
    } catch {
      guard generation == scanGeneration, !Task.isCancelled else { return }
      isScanning = false
      activeScanOperationID = nil
      activeScanTask = nil
      lastError = L10n.tr("cloud.error.scanFailed", error.localizedDescription)
    }
  }

  /// 设置顶部通知横幅文案与视觉严重度。
  private func setNotice(_ message: String, severity: CloudNoticeSeverity) {
    lastNotice = message
    noticeSeverity = severity
  }
}
