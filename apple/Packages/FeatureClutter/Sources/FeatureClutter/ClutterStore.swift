// 管理个人杂乱文件整理工作区的四维扫描、外置卷切换、多维筛选与取消状态。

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
  public var report: ClutterScanReport?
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

  let trashExecutor: (@Sendable (String) throws -> Void)?
  private var scanGeneration: UInt64 = 0
  private var activeScanTask: Task<Void, Never>?
  private var activeOperationID: String?

  /// 初始化杂乱整理状态容器并允许注入初始报告、标签页与废纸篓执行钩子。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialReport: ClutterScanReport? = nil,
    initialTab: ClutterTab = .downloads,
    initialScope: ClutterScanScope = .home,
    initialVolumes: [ClutterVolumeOption]? = nil,
    trashExecutor: (@Sendable (String) throws -> Void)? = nil
  ) {
    self.engine = engine
    self.report = initialReport
    self.activeTab = initialTab
    self.scope = initialScope
    self.availableVolumes = initialVolumes ?? initialReport?.availableVolumes ?? []
    self.duplicatePolicy = .newestModified
    self.selectedIDs = Self.defaultSelectedIDs(from: initialReport)
    self.trashExecutor = trashExecutor
  }

  /// 返回是否存在正在进行中的扫描或移入废纸篓操作。
  public var hasActiveOperations: Bool {
    isScanning || isTrashing
  }

  /// 返回当前报告估算可安全回收的总字节数。
  public var totalReclaimableBytes: UInt64 {
    report?.totalReclaimableBytes ?? 0
  }

  /// 返回当前全部四个子维度中可清理条目的总数量。
  public var totalActionableCount: Int {
    guard let report else { return 0 }
    let dlCount = report.downloads.filter { !$0.isProtected }.count
    let dupCount = report.duplicates.filter { !$0.isGroupPrimary && $0.isSelectable }.count
    let largeCount = report.largeOldFiles.filter(\.isSelectable).count
    let aiCount = report.aiClutter.filter(\.isSelectable).count
    return dlCount + dupCount + largeCount + aiCount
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
      guard let members = grouped[groupID], !members.isEmpty else { return nil }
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

  /// 返回当前工作区中全部已勾选且符合安全约束的待移入废纸篓目标集合。
  var selectedTrashTargets: [ClutterTrashTarget] {
    guard let report else { return [] }
    var targets: [ClutterTrashTarget] = []
    for item in report.downloads where selectedIDs.contains(item.id) && !item.isProtected {
      targets.append(
        ClutterTrashTarget(
          id: item.id, title: item.title, path: item.path, sizeBytes: item.sizeBytes)
      )
    }
    let cleanupItems = report.duplicates + report.largeOldFiles + report.aiClutter
    for item in cleanupItems where selectedIDs.contains(item.id) && canSelectCleanupItem(item) {
      targets.append(
        ClutterTrashTarget(
          id: item.id,
          title: item.title,
          path: item.targetPath,
          sizeBytes: item.sizeBytes
        )
      )
    }
    return targets
  }

  /// 返回当前已勾选待清理条目的总数量。
  public var selectedCount: Int {
    selectedTrashTargets.count
  }

  /// 返回当前已勾选待清理条目的预计释放字节总数。
  public var selectedBytes: UInt64 {
    selectedTrashTargets.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回可清理冗余重复副本的数量（不含受保护主副本）。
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

  /// 切换扫描范围并在已有报告或主动触发时重新扫描目标范围。
  public func selectScope(_ nextScope: ClutterScanScope, rescan: Bool = true) {
    scope = nextScope
    if rescan {
      startScan()
    }
  }

  /// 切换重复文件主副本保留策略并在已有报告时自动重新计算主副本分配。
  public func selectDuplicatePolicy(_ policy: DuplicateRetentionPolicy) {
    guard duplicatePolicy != policy else { return }
    duplicatePolicy = policy
    if report != nil {
      startScan()
    }
  }

  /// 启动新的异步杂乱整理扫描任务并自动取消上一轮未完成的扫描。
  public func startScan() {
    cancelScan()
    let task = Task { [weak self] in
      guard let self else { return }
      await self.scanNow()
    }
    activeScanTask = task
  }

  /// 立即执行个人杂乱文件四维异步扫描并响应任务取消与代际防竞态保护。
  public func scanNow() async {
    scanGeneration &+= 1
    let currentGen = scanGeneration
    let opID = "clutter-ui-\(currentGen)-\(UUID().uuidString.prefix(8))"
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
      duplicatePolicy: duplicatePolicy,
      largeFileMinBytes: ClutterScanRequest.defaultLargeMinBytes,
      largeFileMinDays: ClutterScanRequest.defaultLargeMinDays,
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

      guard scanGeneration == currentGen, !Task.isCancelled else { return }
      report = result
      availableVolumes = result.availableVolumes
      selectedIDs = Self.defaultSelectedIDs(from: result)
      scanProgress = nil
      isScanning = false
      activeOperationID = nil
    } catch is CancellationError {
      finishScanAfterCancel(generation: currentGen)
    } catch {
      guard scanGeneration == currentGen else { return }
      if !Task.isCancelled {
        lastError = error.localizedDescription
      }
      scanProgress = nil
      isScanning = false
      activeOperationID = nil
    }
  }

  /// 取消当前正在运行的杂乱整理扫描任务。
  public func cancelScan() {
    scanGeneration &+= 1
    if let opID = activeOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    activeScanTask?.cancel()
    activeScanTask = nil
    activeOperationID = nil
    isScanning = false
    scanProgress = nil
  }

  /// 返回去空白后的当前搜索词。
  private var normalizedQuery: String {
    searchText.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  /// 在检测到取消中止时按代际安全复位扫描运行态。
  private func finishScanAfterCancel(generation: UInt64) {
    guard scanGeneration == generation else { return }
    scanProgress = nil
    isScanning = false
    activeOperationID = nil
  }

  /// 提取报告中默认建议勾选且受安全护栏允许的初始条目集合（严禁包含重复主副本）。
  static func defaultSelectedIDs(from report: ClutterScanReport?) -> Set<String> {
    guard let report else { return [] }
    var ids = Set<String>()
    for item in report.duplicates + report.aiClutter {
      if item.recommendedSelected && !item.isGroupPrimary && item.isSelectable
        && item.action == .moveToTrash
      {
        ids.insert(item.id)
      }
    }
    return ids
  }
}
