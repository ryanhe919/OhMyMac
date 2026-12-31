// 管理深度清理跨模块事件总线订阅、并发脏标记补刷、本地报告裁剪与重复分组主副本维护。

import Foundation
import OhMyMacCore

extension CleanupStore {
  /// 订阅跨模块变更总线以同步外部删除、云盘驱逐、按卷清倒废纸篓、忽略规则与后台扫描事件。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      self?.handleWorkspaceMutation(event)
    }
  }

  /// 按事件语义立即原地更新本地状态，或在扫描/清理执行期间登记待补刷脏标记。
  func handleWorkspaceMutation(_ event: WorkspaceMutationEvent) {
    switch event {
    case .filesRemoved(let source, let itemIDs, let paths, _):
      guard source != .deepCleanup else { return }
      applyOrDeferRemoval(ids: itemIDs, paths: paths)
    case .cloudFilesEvicted(let paths):
      guard !paths.isEmpty else { return }
      applyOrDeferRemoval(ids: [], paths: WorkspacePathMatcher.normalizeSet(paths))
    case .trashEmptied(let source, let volumePaths):
      guard source != .deepCleanup else { return }
      applyOrDeferTrashEmpty(volumePaths: volumePaths)
    case .ignoreRulesChanged(let addedTargets):
      config = engine.cleanupConfig()
      applyOrDeferIgnoredTargets(addedTargets)
    case .ignoreRulesUpdated(let source, let scope, let addedTargets, _):
      guard source != .deepCleanup else { return }
      guard Self.scopeAffectsCleanup(scope) else { return }
      config = engine.cleanupConfig()
      applyOrDeferIgnoredTargets(addedTargets)
    case .backgroundSmartCareScanCompleted:
      handleBackgroundSmartCareScanCompleted()
    default:
      break
    }
  }

  /// 在扫描或清理执行结束后按序补刷并发期间暂存的外部事件与后台扫描刷新请求。
  func flushPendingExternalMutations() {
    guard !isScanning, !isExecutingCleanup else { return }
    let shouldReloadBackground = pendingBackgroundScanReload
    let queuedIDs = pendingRemovedItemIDs
    let queuedPaths = pendingRemovedPaths
    let queuedIgnored = pendingIgnoredTargets
    let queuedTrashAll = pendingTrashEmptiedAllVolumes
    let queuedTrashVolumes = pendingEmptiedTrashVolumes

    pendingBackgroundScanReload = false
    pendingRemovedItemIDs.removeAll()
    pendingRemovedPaths.removeAll()
    pendingIgnoredTargets.removeAll()
    pendingTrashEmptiedAllVolumes = false
    pendingEmptiedTrashVolumes.removeAll()

    if shouldReloadBackground {
      handleBackgroundSmartCareScanCompleted()
    }
    if !queuedIDs.isEmpty || !queuedPaths.isEmpty {
      removeItemsFromLocalReport(ids: queuedIDs, paths: queuedPaths)
    }
    if !queuedIgnored.isEmpty {
      pruneItemsMatchingIgnoredTargets(queuedIgnored)
    }
    if queuedTrashAll {
      pruneTrashItems(volumePaths: [])
    } else if !queuedTrashVolumes.isEmpty {
      pruneTrashItems(volumePaths: queuedTrashVolumes)
    }
  }

  /// 从本地报告中剔除已处理条目或已移除规范路径并重新聚合分类统计。
  func removeItemsFromLocalReport(ids: Set<String>, paths: Set<String> = []) {
    guard let current = report else { return }
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(paths)
    var removedIDs = ids
    if !normalizedPaths.isEmpty {
      for item in current.items
      where WorkspacePathMatcher.matches(item.targetPath, against: normalizedPaths) {
        removedIDs.insert(item.id)
      }
    }
    guard !removedIDs.isEmpty else { return }
    selectedIDs.subtract(removedIDs)
    if let currentID = selectedItemID, removedIDs.contains(currentID) {
      selectedItemID = nil
    }

    let filtered = current.items.filter { !removedIDs.contains($0.id) }
    let remaining = reconcileDuplicateGroupPrimaries(from: filtered)
    let validIDs = Set(remaining.map(\.id))
    selectedIDs.formIntersection(validIDs)
    enforceGroupKeepOneInvariant(for: remaining)
    let aggregated = rebuildCategorySummaries(
      from: remaining,
      previousSummaries: current.categorySummaries
    )

    report = CleanupScanReport(
      items: remaining,
      categorySummaries: aggregated.summaries,
      totalReclaimableBytes: aggregated.totalReclaimable,
      safeReclaimableBytes: aggregated.safeReclaimable,
      scannedProjectRoots: current.scannedProjectRoots,
      scannedDirectories: current.scannedDirectories,
      dockerRuntime: current.dockerRuntime,
      dockerAvailable: current.dockerAvailable,
      warnings: current.warnings,
      durationMs: current.durationMs
    )
  }

  /// 收集当前本地报告中命中新增忽略规则集合的全部条目标识（预标准化忽略路径避免循环内重复构 URL）。
  func matchingItemIDs(forIgnoredTargets targets: Set<String>) -> Set<String> {
    guard !targets.isEmpty else { return [] }
    let normalizedTargets = WorkspacePathMatcher.normalizeSet(targets)
    return Set(
      allItems
        .filter {
          WorkspacePathMatcher.matchesIgnored(
            path: $0.targetPath,
            itemID: $0.id,
            resourceID: $0.resourceID,
            rawTargets: targets,
            normalizedPathTargets: normalizedTargets
          )
        }
        .map(\.id)
    )
  }

  /// 按新增忽略目标集合原地裁剪本地报告中的匹配条目。
  func pruneItemsMatchingIgnoredTargets(_ targets: Set<String>) {
    let matched = matchingItemIDs(forIgnoredTargets: targets)
    removeItemsFromLocalReport(ids: matched)
  }

  /// 按已清倒废纸篓卷路径精准裁剪废纸篓候选项，空路径集合时回退移除全部废纸篓条目。
  func pruneTrashItems(volumePaths: Set<String>) {
    if volumePaths.isEmpty {
      let trashIDs = Set(allItems.filter { $0.action == .emptyTrashVolume }.map(\.id))
      removeItemsFromLocalReport(ids: trashIDs)
      return
    }
    let normalizedVolumes = WorkspacePathMatcher.normalizeSet(volumePaths)
    guard !normalizedVolumes.isEmpty else { return }
    let trashIDs = Set(
      allItems
        .filter { item in
          item.action == .emptyTrashVolume
            && WorkspacePathMatcher.matches(item.targetPath, against: normalizedVolumes)
        }
        .map(\.id)
    )
    removeItemsFromLocalReport(ids: trashIDs)
  }

  /// 保障重复文件与旧安装包分组在保留自定义勾选时仍至少保留一份未选副本。
  func enforceGroupKeepOneInvariant(for items: [CleanupItem]) {
    var grouped: [String: [CleanupItem]] = [:]
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        continue
      }
      grouped["\(item.category.rawValue)::\(gid)", default: []].append(item)
    }
    for members in grouped.values where members.count >= 2 {
      if members.allSatisfy({ selectedIDs.contains($0.id) }) {
        let keeper = members.first(where: \.isGroupPrimary) ?? members[0]
        selectedIDs.remove(keeper.id)
      }
    }
  }

  /// 计算更新前后忽略路径列表的新增与移除差异集合。
  static func diffIgnoredTargets(
    previous: [String],
    updated: [String]
  ) -> (added: Set<String>, removed: Set<String>) {
    let previousMap = canonicalTargetMap(from: previous)
    let updatedMap = canonicalTargetMap(from: updated)
    var added = Set<String>()
    var removed = Set<String>()
    for (key, value) in updatedMap where previousMap[key] == nil {
      added.insert(value)
    }
    for (key, value) in previousMap where updatedMap[key] == nil {
      removed.insert(value)
    }
    return (added, removed)
  }

  /// 判断忽略规则作用域变更是否影响深度清理配置与报告缓存。
  static func scopeAffectsCleanup(_ scope: IgnoreScope?) -> Bool {
    scope == nil || scope == .global || scope == .cleanup
  }

  /// 将原始忽略目标数组映射为规范键到去空白原始值的字典以便无歧义计算差异。
  private static func canonicalTargetMap(from targets: [String]) -> [String: String] {
    var map: [String: String] = [:]
    for raw in targets {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !trimmed.isEmpty else { continue }
      let key: String
      if trimmed.hasPrefix("/") {
        let normalized = WorkspacePathMatcher.normalize(trimmed)
        key = normalized.isEmpty ? trimmed : normalized
      } else {
        key = trimmed
      }
      if map[key] == nil {
        map[key] = trimmed
      }
    }
    return map
  }

  /// 立即应用或暂存外部物理删除与云盘驱逐路径变更。
  private func applyOrDeferRemoval(ids: Set<String>, paths: Set<String>) {
    guard !ids.isEmpty || !paths.isEmpty else { return }
    if isScanning || isExecutingCleanup {
      pendingRemovedItemIDs.formUnion(ids)
      pendingRemovedPaths.formUnion(paths)
      return
    }
    removeItemsFromLocalReport(ids: ids, paths: paths)
  }

  /// 立即应用或暂存外部按卷清倒废纸篓事件。
  private func applyOrDeferTrashEmpty(volumePaths: Set<String>) {
    if isScanning || isExecutingCleanup {
      if volumePaths.isEmpty {
        pendingTrashEmptiedAllVolumes = true
      } else {
        pendingEmptiedTrashVolumes.formUnion(volumePaths)
      }
      return
    }
    pruneTrashItems(volumePaths: volumePaths)
  }

  /// 立即应用或暂存新增忽略规则目标裁剪。
  private func applyOrDeferIgnoredTargets(_ targets: Set<String>) {
    guard !targets.isEmpty else { return }
    if isScanning || isExecutingCleanup {
      pendingIgnoredTargets.formUnion(targets)
      return
    }
    pruneItemsMatchingIgnoredTargets(targets)
  }

  /// 响应后台静默智能扫描完成事件并在用户已自定义勾选时展示温和提示横幅。
  private func handleBackgroundSmartCareScanCompleted() {
    if isScanning || isExecutingCleanup {
      if hasCustomSelection {
        hasPendingBackgroundScan = true
      } else {
        pendingBackgroundScanReload = true
      }
      return
    }
    if !hasCustomSelection {
      reloadCachedReport()
    } else {
      hasPendingBackgroundScan = true
    }
  }

  /// 裁剪仅剩单份的重复文件或旧安装包分组，并在主副本被删时自动提升首个剩余项为主副本。
  private func reconcileDuplicateGroupPrimaries(from items: [CleanupItem]) -> [CleanupItem] {
    var groupCounts: [String: Int] = [:]
    var hasPrimary = Set<String>()
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      groupCounts[key, default: 0] += 1
      if item.isGroupPrimary {
        hasPrimary.insert(key)
      }
    }
    var promoted = Set<String>()
    var result: [CleanupItem] = []
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        result.append(item)
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      guard (groupCounts[key] ?? 0) >= 2 else { continue }
      if !hasPrimary.contains(key), promoted.insert(key).inserted {
        selectedIDs.remove(item.id)
        result.append(promoteItemToPrimary(item))
      } else {
        result.append(item)
      }
    }
    return result
  }

  /// 构造提升为分组主副本后的不可默认勾选条目副本。
  private func promoteItemToPrimary(_ item: CleanupItem) -> CleanupItem {
    CleanupItem(
      id: item.id,
      category: item.category,
      subcategory: item.subcategory,
      title: item.title,
      targetPath: item.targetPath,
      resourceID: item.resourceID,
      sizeBytes: item.sizeBytes,
      lastModifiedEpochSecs: item.lastModifiedEpochSecs,
      inactiveDays: item.inactiveDays,
      risk: item.risk,
      action: item.action,
      recommendedSelected: false,
      reason: item.reason,
      rebuildHint: item.rebuildHint,
      groupID: item.groupID,
      groupTitle: item.groupTitle,
      isGroupPrimary: true,
      projectRoot: item.projectRoot,
      protectionReason: item.protectionReason,
      metadataNotes: item.metadataNotes
    )
  }

  /// 根据剩余条目重新汇总各分类统计及全局可释放空间。
  private func rebuildCategorySummaries(
    from remaining: [CleanupItem],
    previousSummaries: [CategorySummary]
  ) -> (summaries: [CategorySummary], totalReclaimable: UInt64, safeReclaimable: UInt64) {
    var totalReclaimable: UInt64 = 0
    var safeReclaimable: UInt64 = 0
    var summaries: [CategorySummary] = []

    for cat in CleanupCategory.allCases {
      let oldNote = previousSummaries.first(where: { $0.category == cat })?.statusNote
      var count: UInt32 = 0
      var bytes: UInt64 = 0
      var protectedCount: UInt32 = 0

      for item in remaining where item.category == cat {
        count += 1
        if !item.isSelectable {
          protectedCount += 1
          continue
        }
        if item.isGroupPrimary { continue }
        bytes += item.sizeBytes
        if item.recommendedSelected {
          safeReclaimable += item.sizeBytes
        }
      }
      totalReclaimable += bytes
      summaries.append(
        CategorySummary(
          category: cat,
          itemCount: count,
          reclaimableBytes: bytes,
          protectedCount: protectedCount,
          statusNote: oldNote
        )
      )
    }

    return (summaries, totalReclaimable, safeReclaimable)
  }
}
