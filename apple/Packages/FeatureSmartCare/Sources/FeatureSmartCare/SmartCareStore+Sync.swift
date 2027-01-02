// 管理智能养护跨模块事件总线订阅、云盘驱逐与忽略规则作用域同步及实时维度刷新合并队列。

import Foundation
import OhMyMacCore

extension SmartCareStore {
  /// 订阅全局跨模块状态变更总线以原地同步智能养护卡片、健康分与活动历史。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      self?.handleWorkspaceMutation(event)
    }
  }

  /// 按变更事件类别决定原地重载报告、刷新实时维度卡片或更新活动统计与健康评分。
  func handleWorkspaceMutation(_ event: WorkspaceMutationEvent) {
    switch event {
    case .filesRemoved(let source, let itemIDs, let paths, _):
      guard source != .smartCare else { return }
      if !paths.isEmpty {
        hasSyncedAuthoritativeSoftwareUpdates = false
      }
      syncOrDeferExternalRemoval(itemIDs: itemIDs, paths: paths)
    case .cloudFilesEvicted(let paths):
      guard !paths.isEmpty else { return }
      syncOrDeferExternalRemoval(itemIDs: [], paths: WorkspacePathMatcher.normalizeSet(paths))
    case .trashEmptied(let source, let volumePaths):
      guard source != .smartCare else { return }
      syncOrDeferTrashEmptied(volumePaths: volumePaths)
    case .ignoreRulesChanged(let addedTargets):
      hasSyncedAuthoritativeSoftwareUpdates = false
      handleIgnoreRulesUpdate(
        source: nil,
        scope: nil,
        addedTargets: addedTargets,
        removedTargets: []
      )
    case .ignoreRulesUpdated(let source, let scope, let addedTargets, let removedTargets):
      guard source != .smartCare else { return }
      handleIgnoreRulesUpdate(
        source: source,
        scope: scope,
        addedTargets: addedTargets,
        removedTargets: removedTargets
      )
    case .maintenanceCompleted, .malwareStateChanged:
      refreshLiveDimensionsInBackground(invalidateOutdated: false, resolvedUpdates: 0)
    case .softwareUpdatesSynced:
      handleSoftwareUpdatesSynced()
    case .softwareChanged(let uninstalledBundleIDs, let removedPaths, let resolvedUpdateCount):
      if !removedPaths.isEmpty {
        syncOrDeferExternalRemoval(itemIDs: [], paths: removedPaths)
      }
      let hadBinaryRemoval = !uninstalledBundleIDs.isEmpty || !removedPaths.isEmpty
      if hadBinaryRemoval || !hasSyncedAuthoritativeSoftwareUpdates {
        hasSyncedAuthoritativeSoftwareUpdates = false
        refreshLiveDimensionsInBackground(
          invalidateOutdated: true,
          resolvedUpdates: UInt32(max(0, resolvedUpdateCount))
        )
      } else {
        refreshLiveDimensionsInBackground(invalidateOutdated: false, resolvedUpdates: 0)
      }
    case .activityRecorded(let source):
      guard source != .smartCare else { return }
      refreshActivities(refreshHealthScore: Self.sourceCanAffectHealthScore(source))
    case .backgroundSmartCareScanCompleted:
      if isScanning || isExecutingSafeCleanup {
        hasPendingExternalReload = true
      } else {
        reloadCachedReportAndScore()
        refreshActivities(refreshHealthScore: false)
      }
    default:
      break
    }
  }

  /// 在扫描或一键安全清理结束后补刷并发期间暂存的外部事件与合并后的实时维度同步。
  func flushPendingExternalMutations() {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    let shouldReload = hasPendingExternalReload
    let removedIDs = pendingExternalRemovedIDs
    let removedPaths = pendingExternalRemovedPaths
    let ignoredAll = pendingExternalIgnoredTargets
    let ignoredDeclutter = pendingExternalIgnoredDeclutterTargets
    let trashAll = pendingExternalTrashEmptyAll
    let trashVolumes = pendingExternalTrashEmptyVolumes

    hasPendingExternalReload = false
    pendingExternalRemovedIDs.removeAll()
    pendingExternalRemovedPaths.removeAll()
    pendingExternalIgnoredTargets.removeAll()
    pendingExternalIgnoredDeclutterTargets.removeAll()
    pendingExternalTrashEmptyAll = false
    pendingExternalTrashEmptyVolumes.removeAll()

    if shouldReload {
      reloadCachedReportAndScore()
    }
    if !removedIDs.isEmpty || !removedPaths.isEmpty {
      syncAfterExternalRemoval(itemIDs: removedIDs, paths: removedPaths)
    }
    if !ignoredAll.isEmpty {
      syncAfterExternalIgnore(targets: ignoredAll, declutterOnly: false)
    }
    if !ignoredDeclutter.isEmpty {
      syncAfterExternalIgnore(targets: ignoredDeclutter, declutterOnly: true)
    }
    if trashAll {
      applyTrashEmptiedSync(volumePaths: [])
    } else if !trashVolumes.isEmpty {
      applyTrashEmptiedSync(volumePaths: trashVolumes)
    }
    if hasPendingLiveDimensionSync {
      startCoalescedLiveDimensionSync()
    }
  }

  /// 等待当前所有已排队的实时维度后台同步任务执行完毕。
  public func waitForPendingLiveDimensionSync() async {
    while let task = liveDimensionSyncTask {
      await task.value
    }
  }

  /// 合并累积待刷新的过期缓存失效标志与已解决更新数，取消旧任务时不丢失任何待同步变更。
  func refreshLiveDimensionsInBackground(
    invalidateOutdated: Bool,
    resolvedUpdates: UInt32
  ) {
    pendingInvalidateOutdated = pendingInvalidateOutdated || invalidateOutdated
    pendingResolvedUpdates &+= resolvedUpdates
    hasPendingLiveDimensionSync = true

    if liveDimensionSyncTask != nil {
      liveDimensionSyncTask?.cancel()
      liveDimensionSyncTask = nil
      pendingInvalidateOutdated = pendingInvalidateOutdated || inFlightInvalidateOutdated
      pendingResolvedUpdates &+= inFlightResolvedUpdates
      inFlightInvalidateOutdated = false
      inFlightResolvedUpdates = 0
    }

    guard !isScanning, !isExecutingSafeCleanup else { return }
    startCoalescedLiveDimensionSync()
  }

  /// 响应应用管理完成多渠道权威更新同步事件，即时重载报告与评分或排队合并刷新。
  private func handleSoftwareUpdatesSynced() {
    hasSyncedAuthoritativeSoftwareUpdates = true
    if isScanning || isExecutingSafeCleanup {
      hasPendingLiveDimensionSync = true
      return
    }
    if liveDimensionSyncTask != nil {
      liveDimensionSyncTask?.cancel()
      liveDimensionSyncTask = nil
      pendingInvalidateOutdated = false
      pendingResolvedUpdates = 0
      inFlightInvalidateOutdated = false
      inFlightResolvedUpdates = 0
      reloadCachedReportAndScore()
      refreshLiveDimensionsInBackground(invalidateOutdated: false, resolvedUpdates: 0)
      return
    }
    reloadCachedReportAndScore()
  }

  /// 按忽略规则作用域分别触发清理/杂乱维度裁剪与应用更新维度的实时缓存刷新。
  private func handleIgnoreRulesUpdate(
    source: WorkspaceMutationSource?,
    scope: IgnoreScope?,
    addedTargets: Set<String>,
    removedTargets: Set<String>
  ) {
    let affectsCleanupOrDeclutter =
      scope == nil || scope == .global || scope == .cleanup || scope == .clutter
    if affectsCleanupOrDeclutter && !addedTargets.isEmpty {
      syncOrDeferExternalIgnore(targets: addedTargets, declutterOnly: scope == .clutter)
    }

    let affectsUpdates = scope == .applications || scope == .global
    guard affectsUpdates && (!addedTargets.isEmpty || !removedTargets.isEmpty) else { return }
    if source == .software && hasSyncedAuthoritativeSoftwareUpdates {
      return
    }
    hasSyncedAuthoritativeSoftwareUpdates = false
    refreshLiveDimensionsInBackground(invalidateOutdated: true, resolvedUpdates: 0)
  }

  /// 立即同步或暂存外部模块的文件物理删除与云盘本地副本驱逐事件。
  private func syncOrDeferExternalRemoval(itemIDs: Set<String>, paths: Set<String>) {
    guard !itemIDs.isEmpty || !paths.isEmpty else { return }
    if isScanning || isExecutingSafeCleanup {
      pendingExternalRemovedIDs.formUnion(itemIDs)
      pendingExternalRemovedPaths.formUnion(paths)
      return
    }
    syncAfterExternalRemoval(itemIDs: itemIDs, paths: paths)
  }

  /// 立即同步或暂存新增忽略规则引发的清理或杂乱维度裁剪。
  private func syncOrDeferExternalIgnore(targets: Set<String>, declutterOnly: Bool) {
    guard !targets.isEmpty else { return }
    if isScanning || isExecutingSafeCleanup {
      if declutterOnly {
        pendingExternalIgnoredDeclutterTargets.formUnion(targets)
      } else {
        pendingExternalIgnoredTargets.formUnion(targets)
      }
      return
    }
    syncAfterExternalIgnore(targets: targets, declutterOnly: declutterOnly)
  }

  /// 立即同步或暂存外部模块按卷清空废纸篓事件。
  private func syncOrDeferTrashEmptied(volumePaths: Set<String>) {
    if isScanning || isExecutingSafeCleanup {
      if volumePaths.isEmpty {
        pendingExternalTrashEmptyAll = true
      } else {
        pendingExternalTrashEmptyVolumes.formUnion(volumePaths)
      }
      return
    }
    applyTrashEmptiedSync(volumePaths: volumePaths)
  }

  /// 在外部模块移除文件或驱逐云盘副本后优先读取引擎快照并在缺失时原地裁剪本地报告。
  private func syncAfterExternalRemoval(itemIDs: Set<String>, paths: Set<String>) {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    if let latest = try? engine.lastSmartCareReport(), latest != report {
      report = latest
      healthScore = latest.healthScore
    } else if let current = report {
      let matchedIDs = collectMatchingCleanupIDs(
        in: current,
        removedIDs: itemIDs,
        removedPaths: paths
      )
      if !matchedIDs.isEmpty {
        let updatedScore = (try? engine.macHealthScore()) ?? healthScore
        healthScore = updatedScore
        applyLocalFallbackPrune(
          current: current,
          succeededIDs: matchedIDs,
          updatedScore: updatedScore
        )
      }
    }
    refreshActivities(refreshHealthScore: false)
  }

  /// 在新增忽略规则后优先读取引擎最新快照并在离线回退时按作用域精准裁剪本地报告。
  private func syncAfterExternalIgnore(targets: Set<String>, declutterOnly: Bool) {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    if let latest = try? engine.lastSmartCareReport(), latest != report {
      report = latest
      healthScore = latest.healthScore
      return
    }
    guard let current = report else { return }
    let matchedIDs = collectMatchingIgnoredIDs(
      in: current,
      targets: targets,
      declutterOnly: declutterOnly
    )
    guard !matchedIDs.isEmpty else { return }
    let updatedScore = (try? engine.macHealthScore()) ?? healthScore
    healthScore = updatedScore
    applyLocalFallbackPrune(
      current: current,
      succeededIDs: matchedIDs,
      updatedScore: updatedScore
    )
  }

  /// 在外部清倒废纸篓后优先重载引擎快照，离线回退时按卷路径裁剪废纸篓条目。
  private func applyTrashEmptiedSync(volumePaths: Set<String>) {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    if let latest = try? engine.lastSmartCareReport(), latest != report {
      report = latest
      healthScore = latest.healthScore
      return
    }
    guard let current = report else {
      if let score = try? engine.macHealthScore() {
        healthScore = score
      }
      return
    }
    let matchedIDs = collectMatchingTrashIDs(in: current, volumePaths: volumePaths)
    guard !matchedIDs.isEmpty else {
      if let score = try? engine.macHealthScore() {
        healthScore = score
      }
      return
    }
    let updatedScore = (try? engine.macHealthScore()) ?? healthScore
    healthScore = updatedScore
    applyLocalFallbackPrune(
      current: current,
      succeededIDs: matchedIDs,
      updatedScore: updatedScore
    )
  }

  /// 从引擎缓存与持久化快照重载最新智能养护报告与健康分。
  private func reloadCachedReportAndScore() {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    if let latest = try? engine.lastSmartCareReport() {
      report = latest
      healthScore = latest.healthScore
    } else if let score = try? engine.macHealthScore() {
      healthScore = score
    }
  }

  /// 启动单次合并后的实时维度同步任务并在执行期间保持原子代际校验与忙碌回滚重排。
  private func startCoalescedLiveDimensionSync() {
    guard hasPendingLiveDimensionSync, !isScanning, !isExecutingSafeCleanup else { return }
    let nextInvalidate = pendingInvalidateOutdated
    let nextResolved = pendingResolvedUpdates
    pendingInvalidateOutdated = false
    pendingResolvedUpdates = 0
    hasPendingLiveDimensionSync = false
    inFlightInvalidateOutdated = nextInvalidate
    inFlightResolvedUpdates = nextResolved
    liveDimensionSyncGeneration &+= 1
    let generation = liveDimensionSyncGeneration
    let coreEngine = engine

    liveDimensionSyncTask = Task { @MainActor [weak self] in
      guard !Task.isCancelled else { return }
      guard let self, self.liveDimensionSyncGeneration == generation else { return }
      if self.isScanning || self.isExecutingSafeCleanup {
        self.requeueLiveDimensionSync(
          generation: generation,
          invalidateOutdated: nextInvalidate,
          resolvedUpdates: nextResolved
        )
        return
      }
      let updated = try? await coreEngine.syncSmartCareLiveDimensions(
        invalidateOutdatedCache: nextInvalidate,
        resolvedUpdateCount: nextResolved
      )
      guard !Task.isCancelled, self.liveDimensionSyncGeneration == generation else { return }
      if self.isScanning || self.isExecutingSafeCleanup {
        self.requeueLiveDimensionSync(
          generation: generation,
          invalidateOutdated: nextInvalidate,
          resolvedUpdates: nextResolved
        )
        return
      }
      self.inFlightInvalidateOutdated = false
      self.inFlightResolvedUpdates = 0
      self.liveDimensionSyncTask = nil
      if let updated {
        self.report = updated
        self.healthScore = updated.healthScore
        self.refreshActivities(refreshHealthScore: false)
      } else {
        self.refreshActivities(refreshHealthScore: true)
      }
    }
  }

  /// 当实时维度同步任务遇到扫描或安全清理执行期时将本次变更重新合并回待执行队列。
  private func requeueLiveDimensionSync(
    generation: UInt64,
    invalidateOutdated: Bool,
    resolvedUpdates: UInt32
  ) {
    guard liveDimensionSyncGeneration == generation else { return }
    pendingInvalidateOutdated = pendingInvalidateOutdated || invalidateOutdated
    pendingResolvedUpdates &+= resolvedUpdates
    hasPendingLiveDimensionSync = true
    inFlightInvalidateOutdated = false
    inFlightResolvedUpdates = 0
    liveDimensionSyncTask = nil
  }

  /// 匹配智能养护内嵌清理报告中受外部删除或云盘驱逐影响的条目标识集合。
  private func collectMatchingCleanupIDs(
    in current: SmartCareReport,
    removedIDs: Set<String>,
    removedPaths: Set<String>
  ) -> Set<String> {
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(removedPaths)
    var matched = Set<String>()
    for item in current.cleanupReport?.items ?? [] {
      if removedIDs.contains(item.id)
        || WorkspacePathMatcher.matches(item.targetPath, against: normalizedPaths)
      {
        matched.insert(item.id)
      }
    }
    return matched
  }

  /// 匹配智能养护内嵌清理报告中命中忽略目标集合的条目（预标准化路径避免循环内重复构造 URL）。
  private func collectMatchingIgnoredIDs(
    in current: SmartCareReport,
    targets: Set<String>,
    declutterOnly: Bool
  ) -> Set<String> {
    guard !targets.isEmpty else { return [] }
    let normalizedTargets = WorkspacePathMatcher.normalizeSet(targets)
    var matched = Set<String>()
    for item in current.cleanupReport?.items ?? [] {
      if declutterOnly && !item.category.isDeclutterCategory {
        continue
      }
      if WorkspacePathMatcher.matchesIgnored(
        path: item.targetPath,
        itemID: item.id,
        resourceID: item.resourceID,
        rawTargets: targets,
        normalizedPathTargets: normalizedTargets
      ) {
        matched.insert(item.id)
      }
    }
    return matched
  }

  /// 匹配智能养护内嵌清理报告中受废纸篓清倒影响的卷条目集合。
  private func collectMatchingTrashIDs(
    in current: SmartCareReport,
    volumePaths: Set<String>
  ) -> Set<String> {
    let items = current.cleanupReport?.items ?? []
    if volumePaths.isEmpty {
      return Set(items.filter { $0.action == .emptyTrashVolume }.map(\.id))
    }
    let normalizedVolumes = WorkspacePathMatcher.normalizeSet(volumePaths)
    guard !normalizedVolumes.isEmpty else { return [] }
    return Set(
      items
        .filter { item in
          item.action == .emptyTrashVolume
            && WorkspacePathMatcher.matches(item.targetPath, against: normalizedVolumes)
        }
        .map(\.id)
    )
  }

  /// 判断外部记录活动事件的来源模块是否可能影响健康评分中的养护频率或系统状态。
  private static func sourceCanAffectHealthScore(_ source: WorkspaceMutationSource) -> Bool {
    switch source {
    case .deepCleanup, .clutter, .spaceLens, .shredder, .menuBar, .cloud, .software,
      .protection, .malware, .privacy, .performance, .daemon:
      return true
    case .smartCare, .settings:
      return false
    }
  }
}
