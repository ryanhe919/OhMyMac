// 管理个人杂乱文件整理工作区的四维扫描、跨标签主副本锁定、路径去重与并发取消状态。

import Foundation
import Observation
import OhMyMacCore

/// 协调杂乱整理四维扫描、保留策略切换、多维筛选与安全清理状态的主线程状态容器。
@Observable
@MainActor
public final class ClutterStore {
  public let engine: any OhMyMacEngineProtocol
  public var activeTab: ClutterTab
  public var scope: ClutterScanScope
  public var availableVolumes: [ClutterVolumeOption]
  public var report: ClutterScanReport? {
    didSet {
      rebuildCachedReportMetrics()
    }
  }
  public var isScanning = false
  public var isTrashing = false
  public var scanProgress: ScanProgressEvent?
  public var lastError: String?
  public var lastTrashSummary: ClutterTrashSummary?
  public var guardNotice: String?
  public var searchText = ""
  public var selectedIDs: Set<String>
  public var duplicatePolicy: DuplicateRetentionPolicy
  public var downloadSourceFilter: DownloadSourceKind?
  public var downloadKindFilter: DownloadItemKind?
  public var largeSizeFilter: ClutterSizeBucket?
  public var largeAgeFilter: ClutterAgeBucket?
  public var largeKindFilter: ClutterFileKind?
  public var previewURL: URL?
  public let similarState: SimilarImagesState

  let trashExecutor: (@Sendable (String) throws -> Void)?
  let mutationBus: WorkspaceMutationBus
  var thumbnailCache: ClutterSimilarThumbnailCache = .shared
  var cachedLockedPrimaryPaths: Set<String>
  @ObservationIgnored private var cachedMainReclaimableBytes: UInt64 = 0
  @ObservationIgnored private var cachedTotalActionableCount: Int = 0
  private var appliedDuplicatePolicy: DuplicateRetentionPolicy
  private var scanGeneration: UInt64 = 0
  private var activeScanTask: Task<Void, Never>?
  private var activeOperationID: String?

  /// 初始化杂乱整理状态容器并允许注入初始报告、相似图片报告、标签页与废纸篓执行钩子。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialReport: ClutterScanReport? = nil,
    initialSimilarReport: SimilarImagesReport? = nil,
    initialTab: ClutterTab = .downloads,
    initialScope: ClutterScanScope = .home,
    initialVolumes: [ClutterVolumeOption]? = nil,
    mutationBus: WorkspaceMutationBus = .shared,
    trashExecutor: (@Sendable (String) throws -> Void)? = nil
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    self.report = initialReport
    self.cachedLockedPrimaryPaths = Self.buildLockedPrimaryPaths(from: initialReport)
    self.activeTab = initialTab
    self.scope = initialScope
    self.availableVolumes = initialVolumes ?? initialReport?.availableVolumes ?? []
    self.duplicatePolicy = .newestModified
    self.appliedDuplicatePolicy = .newestModified
    self.selectedIDs = Self.defaultSelectedIDs(from: initialReport)
    self.trashExecutor = trashExecutor
    self.similarState = SimilarImagesState(initialReport: initialSimilarReport)
    rebuildCachedReportMetrics()
    subscribeToWorkspaceMutations()
  }

  /// 在杂乱扫描报告更新时一次性物化锁定主副本集合、去重总可回收字节与可清理条目计数，避免渲染期重复排序。
  private func rebuildCachedReportMetrics() {
    let locked = Self.buildLockedPrimaryPaths(from: report)
    cachedLockedPrimaryPaths = locked
    guard let report else {
      cachedMainReclaimableBytes = 0
      cachedTotalActionableCount = 0
      return
    }
    let targets = Self.collectActionableTargets(in: report, locked: locked)
    let deduped = Self.deduplicateTrashTargets(targets)
    cachedMainReclaimableBytes = deduped.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    cachedTotalActionableCount = deduped.count
  }

  /// 返回是否存在正在进行中的扫描或移入废纸篓操作。
  public var hasActiveOperations: Bool {
    isScanning || isTrashing || similarState.isScanning || similarState.isTrashing
  }

  /// 返回杂乱文件与相似图片报告合计的可安全回收字节总数（供侧边栏徽章与总览使用）。
  public var totalReclaimableBytes: UInt64 {
    mainReclaimableBytes &+ totalSimilarReclaimableBytes
  }

  /// 返回下载、重复、大旧与 AI 杂乱四个主标签页按规范路径去重后的可安全回收字节总数。
  var mainReclaimableBytes: UInt64 {
    cachedMainReclaimableBytes
  }

  /// 返回当前四个子维度按规范路径去重后的可移入废纸篓条目总数。
  public var totalActionableCount: Int {
    cachedTotalActionableCount
  }

  /// 返回当前已发现的下载来源种类集合（按数量降序排列）。
  public var availableDownloadSources: [(kind: DownloadSourceKind, count: Int)] {
    guard let report else { return [] }
    var counts: [DownloadSourceKind: Int] = [:]
    for item in report.downloads {
      counts[item.sourceKind, default: 0] += 1
    }
    return
      counts
      .map { (kind: $0.key, count: $0.value) }
      .sorted { lhs, rhs in
        if lhs.count != rhs.count { return lhs.count > rhs.count }
        return lhs.kind.rawValue < rhs.kind.rawValue
      }
  }

  /// 返回经来源、内容类型与关键词过滤后的下载目录条目列表。
  public var filteredDownloads: [DownloadClutterItem] {
    guard let report else { return [] }
    let query = normalizedQuery
    return report.downloads.filter { item in
      if let sourceFilter = downloadSourceFilter, item.sourceKind != sourceFilter {
        return false
      }
      if let kindFilter = downloadKindFilter, item.itemKind != kindFilter {
        return false
      }
      if !query.isEmpty {
        return item.title.localizedCaseInsensitiveContains(query)
          || item.sourceLabel.localizedCaseInsensitiveContains(query)
          || item.path.localizedCaseInsensitiveContains(query)
      }
      return true
    }
  }

  /// 返回按哈希分组并经关键词过滤后的重复文件分组列表。
  public var filteredDuplicateGroups: [ClutterDuplicateGroup] {
    guard let report else { return [] }
    let query = normalizedQuery
    var grouped: [String: [CleanupItem]] = [:]
    var order: [String] = []
    for item in report.duplicates {
      let key = item.groupID ?? item.id
      if grouped[key] == nil {
        order.append(key)
      }
      grouped[key, default: []].append(item)
    }
    return order.compactMap { groupID -> ClutterDuplicateGroup? in
      guard let members = grouped[groupID], members.count >= 2 else { return nil }
      if !query.isEmpty {
        let matched = members.contains {
          $0.title.localizedCaseInsensitiveContains(query)
            || $0.targetPath.localizedCaseInsensitiveContains(query)
        }
        guard matched else { return nil }
      }
      let sortedMembers = members.sorted { lhs, rhs in
        if lhs.isGroupPrimary != rhs.isGroupPrimary { return lhs.isGroupPrimary }
        return lhs.targetPath < rhs.targetPath
      }
      let redundantBytes =
        sortedMembers
        .filter { !$0.isGroupPrimary && $0.isSelectable }
        .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let title = sortedMembers.first?.groupTitle ?? sortedMembers.first?.title ?? groupID
      return ClutterDuplicateGroup(
        id: groupID,
        title: title,
        items: sortedMembers,
        redundantBytes: redundantBytes
      )
    }
  }

  /// 返回当前筛选视图下可清理的冗余重复副本数量。
  public var filteredRedundantDuplicateCount: Int {
    filteredDuplicateGroups.reduce(0) { partial, group in
      partial + group.items.filter { !$0.isGroupPrimary && $0.isSelectable }.count
    }
  }

  /// 返回经体积分档、未活跃时间分档、文件类型与关键词多维过滤后的大旧文件列表。
  public var filteredLargeOldFiles: [CleanupItem] {
    guard let report else { return [] }
    let query = normalizedQuery
    return report.largeOldFiles.filter { item in
      if let sizeBucket = largeSizeFilter, item.sizeBytes < sizeBucket.minBytes {
        return false
      }
      if let ageBucket = largeAgeFilter, (item.inactiveDays ?? 0) < ageBucket.minDays {
        return false
      }
      if let kindFilter = largeKindFilter, ClutterFileKind.classify(item: item) != kindFilter {
        return false
      }
      if !query.isEmpty {
        return item.title.localizedCaseInsensitiveContains(query)
          || item.subcategory.localizedCaseInsensitiveContains(query)
          || item.targetPath.localizedCaseInsensitiveContains(query)
      }
      return true
    }
  }

  /// 返回经关键词过滤后的本地 AI 模型与编程工具可重建缓存列表。
  public var filteredAiClutter: [CleanupItem] {
    guard let report else { return [] }
    let query = normalizedQuery
    return report.aiClutter.filter { item in
      if query.isEmpty { return true }
      return item.title.localizedCaseInsensitiveContains(query)
        || item.subcategory.localizedCaseInsensitiveContains(query)
        || item.targetPath.localizedCaseInsensitiveContains(query)
    }
  }

  /// 返回当前工作区中按规范路径与父子目录去重后的已勾选待移入废纸篓目标集合。
  var selectedTrashTargets: [ClutterTrashTarget] {
    guard let report else { return [] }
    let locked = lockedPrimaryPaths
    var raw: [ClutterTrashTarget] = []
    for item in report.downloads where selectedIDs.contains(item.id) {
      let canon = WorkspacePathMatcher.normalize(item.path)
      guard !canon.isEmpty, !item.isProtected, !locked.contains(canon) else { continue }
      raw.append(
        ClutterTrashTarget(id: item.id, title: item.title, path: canon, sizeBytes: item.sizeBytes)
      )
    }
    let cleanupItems = report.duplicates + report.largeOldFiles + report.aiClutter
    for item in cleanupItems where selectedIDs.contains(item.id) {
      let canon = WorkspacePathMatcher.normalize(item.targetPath)
      guard !canon.isEmpty, !item.isGroupPrimary, item.isSelectable, item.action == .moveToTrash,
        !locked.contains(canon)
      else { continue }
      raw.append(
        ClutterTrashTarget(id: item.id, title: item.title, path: canon, sizeBytes: item.sizeBytes)
      )
    }
    return Self.deduplicateTrashTargets(raw)
  }

  /// 返回当前去重后已勾选待清理条目的总数量。
  public var selectedCount: Int {
    selectedTrashTargets.count
  }

  /// 返回当前去重后已勾选待清理条目的预计释放字节总数。
  public var selectedBytes: UInt64 {
    selectedTrashTargets.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回可清理冗余重复副本的总数量（不含受保护主副本）。
  public var redundantDuplicateCount: Int {
    guard let report else { return 0 }
    return report.duplicates.filter { !$0.isGroupPrimary && $0.isSelectable }.count
  }

  /// 返回可清理冗余重复副本的合计字节数。
  public var redundantDuplicateBytes: UInt64 {
    guard let report else { return 0 }
    return report.duplicates
      .filter { !$0.isGroupPrimary && $0.isSelectable }
      .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 异步刷新已挂载外置磁盘卷列表。
  public func refreshVolumes() async {
    let volumes = await engine.listClutterVolumes()
    availableVolumes = volumes
  }

  /// 切换扫描范围时取消两侧在途扫描、彻底清空旧范围报告与预览状态，并按需启动目标范围扫描。
  public func selectScope(_ nextScope: ClutterScanScope, rescan: Bool = true) {
    guard !isAnyTrashing else { return }
    let changed = scope != nextScope
    scope = nextScope
    if changed {
      resetScopeStateAndCancelScans()
    }
    if rescan {
      if activeTab == .similarImages {
        startSimilarImagesScan()
      } else {
        startScan()
      }
    }
  }

  /// 取消主扫描与相似图片在途扫描并清理两套报告、选区、错误、预览链接与缩略图缓存。
  func resetScopeStateAndCancelScans() {
    cancelScan(revertPendingPolicy: true)
    cancelSimilarImagesScan(revertPendingSensitivity: true)
    report = nil
    selectedIDs.removeAll()
    lastError = nil
    guardNotice = nil
    previewURL = nil
    similarState.report = nil
    similarState.selectedPhotoIDs.removeAll()
    similarState.lastError = nil
    similarState.focusedPhotoPath = nil
    closeSimilarComparison()
    thumbnailCache.clearAll()
  }

  /// 切换重复文件主副本保留策略并仅重算重复副本选择，失败或取消时回滚策略显示。
  public func selectDuplicatePolicy(_ policy: DuplicateRetentionPolicy) {
    guard !isAnyTrashing, duplicatePolicy != policy else { return }
    duplicatePolicy = policy
    if report != nil {
      startScan(preserveOtherTabSelections: true)
    } else {
      appliedDuplicatePolicy = policy
    }
  }

  /// 启动新的异步杂乱整理扫描任务并自动取消上一轮未完成的扫描。
  public func startScan(preserveOtherTabSelections: Bool = false) {
    guard !isAnyTrashing else { return }
    cancelScan(revertPendingPolicy: false)
    let task = Task { [weak self] in
      guard let self else { return }
      await self.scanNow(preserveOtherTabSelections: preserveOtherTabSelections)
    }
    activeScanTask = task
  }

  /// 立即执行个人杂乱文件四维异步扫描（全年龄段大文件）并响应任务取消与代际防竞态保护。
  public func scanNow(preserveOtherTabSelections: Bool = false) async {
    guard !isAnyTrashing else { return }
    if let previousOpID = activeOperationID {
      _ = engine.cancelOperation(operationID: previousOpID)
    }
    scanGeneration &+= 1
    let currentGen = scanGeneration
    let opID = "clutter-ui-\(currentGen)-\(UUID().uuidString.prefix(8))"
    let requestedPolicy = duplicatePolicy
    let previousSelection = selectedIDs
    activeOperationID = opID
    isScanning = true
    lastError = nil
    guardNotice = nil
    scanProgress = ScanProgressEvent(
      stage: "init",
      message: L10n.tr("clutter.status.scanning"),
      completedSteps: 0,
      totalSteps: 5,
      discoveredCount: 0
    )

    let request = ClutterScanRequest(
      scanRoots: scope.scanRoots,
      includeDownloads: true,
      includeDuplicates: true,
      includeLargeOld: true,
      includeAiClutter: scope == .home,
      duplicatePolicy: requestedPolicy,
      largeFileMinBytes: ClutterScanRequest.defaultLargeMinBytes,
      largeFileMinDays: 0,
      operationID: opID
    )
    let engineRef = engine

    do {
      let result = try await withTaskCancellationHandler {
        try await engineRef.scanClutter(request) { [weak self] event in
          Task { @MainActor [weak self] in
            guard let self, self.scanGeneration == currentGen else { return }
            self.scanProgress = event
          }
        }
      } onCancel: {
        _ = engineRef.cancelOperation(operationID: opID)
      }

      guard scanGeneration == currentGen, !Task.isCancelled else {
        revertPolicyIfNeeded(generation: currentGen)
        return
      }
      report = result
      appliedDuplicatePolicy = requestedPolicy
      availableVolumes = result.availableVolumes
      selectedIDs =
        preserveOtherTabSelections
        ? Self.mergeSelectionAfterPolicySwitch(previous: previousSelection, report: result)
        : Self.defaultSelectedIDs(from: result)
      scanProgress = nil
      isScanning = false
      activeOperationID = nil
    } catch is CancellationError {
      finishScanAfterCancel(generation: currentGen)
    } catch {
      guard scanGeneration == currentGen else { return }
      duplicatePolicy = appliedDuplicatePolicy
      if !Task.isCancelled {
        lastError = error.localizedDescription
      }
      scanProgress = nil
      isScanning = false
      activeOperationID = nil
    }
  }

  /// 取消当前正在运行的杂乱整理扫描任务并按需恢复与已展示报告一致的保留策略。
  public func cancelScan(revertPendingPolicy: Bool = true) {
    scanGeneration &+= 1
    if let opID = activeOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    activeScanTask?.cancel()
    activeScanTask = nil
    activeOperationID = nil
    isScanning = false
    scanProgress = nil
    if revertPendingPolicy {
      duplicatePolicy = appliedDuplicatePolicy
    }
  }

  /// 返回去空白后的当前搜索词。
  private var normalizedQuery: String {
    searchText.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  /// 在检测到取消中止时按代际安全复位扫描运行态并恢复策略状态。
  private func finishScanAfterCancel(generation: UInt64) {
    guard scanGeneration == generation else { return }
    duplicatePolicy = appliedDuplicatePolicy
    scanProgress = nil
    isScanning = false
    activeOperationID = nil
  }

  /// 若当前代际仍生效则回滚未成功应用的重复保留策略。
  private func revertPolicyIfNeeded(generation: UInt64) {
    guard scanGeneration == generation else { return }
    duplicatePolicy = appliedDuplicatePolicy
  }

  /// 收集报告中全部可经废纸篓安全清理的目标条目用于去重统计。
  private func allActionableTargets(in report: ClutterScanReport) -> [ClutterTrashTarget] {
    Self.collectActionableTargets(in: report, locked: cachedLockedPrimaryPaths)
  }

  /// 构建重复文件受保护主副本的规范化路径集合供 O(1) 跨标签查表使用。
  static func buildLockedPrimaryPaths(from report: ClutterScanReport?) -> Set<String> {
    guard let report else { return [] }
    var set = Set<String>()
    for item in report.duplicates where item.isGroupPrimary {
      let canon = WorkspacePathMatcher.normalize(item.targetPath)
      if !canon.isEmpty {
        set.insert(canon)
      }
    }
    return set
  }

  /// 收集报告中全部可经废纸篓安全清理的候选目标条目。
  static func collectActionableTargets(
    in report: ClutterScanReport,
    locked: Set<String>
  ) -> [ClutterTrashTarget] {
    var targets: [ClutterTrashTarget] = []
    for item in report.downloads where !item.isProtected {
      let canon = WorkspacePathMatcher.normalize(item.path)
      if !canon.isEmpty, !locked.contains(canon) {
        targets.append(
          ClutterTrashTarget(id: item.id, title: item.title, path: canon, sizeBytes: item.sizeBytes)
        )
      }
    }
    for item in report.duplicates + report.largeOldFiles + report.aiClutter {
      guard !item.isGroupPrimary, item.isSelectable, item.action == .moveToTrash else { continue }
      let canon = WorkspacePathMatcher.normalize(item.targetPath)
      if !canon.isEmpty, !locked.contains(canon) {
        targets.append(
          ClutterTrashTarget(id: item.id, title: item.title, path: canon, sizeBytes: item.sizeBytes)
        )
      }
    }
    return targets
  }

  /// 按路径长度排序并利用祖先哈希表以近线性复杂度去重，防止重复统计与父子目录重复移入废纸篓。
  static func deduplicateTrashTargets(_ targets: [ClutterTrashTarget]) -> [ClutterTrashTarget] {
    let sorted = targets.sorted { lhs, rhs in
      if lhs.path.utf8.count != rhs.path.utf8.count {
        return lhs.path.utf8.count < rhs.path.utf8.count
      }
      if lhs.path != rhs.path { return lhs.path < rhs.path }
      return lhs.sizeBytes > rhs.sizeBytes
    }
    var acceptedPaths = Set<String>()
    acceptedPaths.reserveCapacity(sorted.count)
    var accepted: [ClutterTrashTarget] = []
    accepted.reserveCapacity(sorted.count)

    for target in sorted {
      if acceptedPaths.contains(target.path) || hasAncestor(in: acceptedPaths, for: target.path) {
        continue
      }
      acceptedPaths.insert(target.path)
      accepted.append(target)
    }
    return accepted
  }

  /// 检查目标路径的任意父目录前缀是否已存在于已接受集合中。
  private static func hasAncestor(in accepted: Set<String>, for path: String) -> Bool {
    guard !accepted.isEmpty else { return false }
    var idx = path.startIndex
    while idx < path.endIndex {
      if path[idx] == "/" && idx > path.startIndex {
        if accepted.contains(String(path[..<idx])) {
          return true
        }
      }
      idx = path.index(after: idx)
    }
    return false
  }

  /// 基于报告内去重后的可废纸篓路径集合重算总可回收字节数。
  static func computeReclaimableBytes(for report: ClutterScanReport) -> UInt64 {
    let locked = buildLockedPrimaryPaths(from: report)
    let targets = collectActionableTargets(in: report, locked: locked)
    return deduplicateTrashTargets(targets).reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 切换重复文件策略后保留非重复标签页勾选，同时过滤掉新锁定主副本路径并刷新重复副本推荐选择。
  static func mergeSelectionAfterPolicySwitch(
    previous: Set<String>,
    report: ClutterScanReport
  ) -> Set<String> {
    let locked = buildLockedPrimaryPaths(from: report)
    var next = Set<String>()
    for item in report.downloads where previous.contains(item.id) {
      let canon = WorkspacePathMatcher.normalize(item.path)
      if !canon.isEmpty, !item.isProtected, !locked.contains(canon) {
        next.insert(item.id)
      }
    }
    for item in report.largeOldFiles + report.aiClutter where previous.contains(item.id) {
      let canon = WorkspacePathMatcher.normalize(item.targetPath)
      if !canon.isEmpty, !item.isGroupPrimary, item.isSelectable, item.action == .moveToTrash,
        !locked.contains(canon)
      {
        next.insert(item.id)
      }
    }
    for item in report.duplicates
    where item.recommendedSelected && !item.isGroupPrimary
      && item.isSelectable && item.action == .moveToTrash
    {
      next.insert(item.id)
    }
    return next
  }

  /// 提取报告中默认建议勾选且受安全护栏允许的初始条目集合（严禁包含重复主副本与非废纸篓项）。
  static func defaultSelectedIDs(from report: ClutterScanReport?) -> Set<String> {
    guard let report else { return [] }
    let locked = buildLockedPrimaryPaths(from: report)
    var ids = Set<String>()
    for item in report.duplicates + report.aiClutter {
      let canon = WorkspacePathMatcher.normalize(item.targetPath)
      if !canon.isEmpty, item.recommendedSelected, !item.isGroupPrimary, item.isSelectable,
        item.action == .moveToTrash, !locked.contains(canon)
      {
        ids.insert(item.id)
      }
    }
    return ids
  }
}
