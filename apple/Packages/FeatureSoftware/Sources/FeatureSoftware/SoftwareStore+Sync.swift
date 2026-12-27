// 为应用管理状态容器提供跨模块变更订阅与外部移除路径原地裁剪扩展。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  /// 订阅全局跨模块状态变更总线以原地裁剪空间报告、扩展列表并失效过期治理缓存。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .software, !paths.isEmpty else { return }
        self.applyExternalRemovedPaths(paths)
      case .tccPermissionsChanged(let source, let bundleID):
        guard source != .software else { return }
        self.invalidateTccCache(forBundleID: bundleID)
      case .launchItemsChanged(let source, _):
        guard source != .software else { return }
        self.launchItemsByAppID.removeAll()
      default:
        break
      }
    }
  }

  /// 按规范路径匹配规则从全局空间清理报告、扩展清单与单应用占用明细中裁剪外部已移除项。
  private func applyExternalRemovedPaths(_ removedPaths: Set<String>) {
    let normalized = WorkspacePathMatcher.normalizeSet(removedPaths)
    guard !normalized.isEmpty else { return }

    pruneGlobalSpaceReport(matching: normalized)
    pruneExtensionInventory(matching: normalized)
    invalidateAffectedBreakdowns(matching: normalized)
  }

  /// 从已缓存的全局空间报告中原地移除命中的缓存与残留文件并重算统计字节数。
  private func pruneGlobalSpaceReport(matching normalized: Set<String>) {
    guard let current = spaceReport else { return }
    let keptSummaries: [AppCacheSummary] = current.appCacheSummaries.compactMap { summary in
      let keptArtifacts = summary.artifacts.filter {
        !WorkspacePathMatcher.matches($0.path, against: normalized)
      }
      guard !keptArtifacts.isEmpty else { return nil }
      let bytes = keptArtifacts.reduce(UInt64(0)) { $0 &+ ($1.sizeBytes ?? 0) }
      return AppCacheSummary(
        appID: summary.appID,
        appName: summary.appName,
        source: summary.source,
        installPath: summary.installPath,
        isProtected: summary.isProtected,
        cacheBytes: bytes,
        artifactCount: UInt32(keptArtifacts.count),
        categoriesSummary: summary.categoriesSummary,
        artifacts: keptArtifacts
      )
    }
    let keptQuick = current.quickCleanItems.filter {
      !WorkspacePathMatcher.matches($0.path, against: normalized)
    }
    let keptOrphans: [OrphanLeftoverGroup] = current.orphanGroups.compactMap { group in
      let keptArtifacts = group.artifacts.filter {
        !WorkspacePathMatcher.matches($0.path, against: normalized)
      }
      guard !keptArtifacts.isEmpty else { return nil }
      let bytes = keptArtifacts.reduce(UInt64(0)) { $0 &+ ($1.sizeBytes ?? 0) }
      return OrphanLeftoverGroup(
        id: group.id,
        inferredName: group.inferredName,
        bundleID: group.bundleID,
        confidence: group.confidence,
        totalBytes: bytes,
        artifacts: keptArtifacts
      )
    }
    let totalAppCaches = keptSummaries.reduce(UInt64(0)) { $0 &+ $1.cacheBytes }
    let totalOrphans = keptOrphans.reduce(UInt64(0)) { $0 &+ $1.totalBytes }
    let totalQuick = keptQuick.reduce(UInt64(0)) { $0 &+ ($1.sizeBytes ?? 0) }

    spaceReport = GlobalSpaceReport(
      totalCacheBytes: totalAppCaches,
      totalOrphanBytes: totalOrphans,
      totalQuickCleanBytes: totalQuick,
      appCacheSummaries: keptSummaries,
      orphanGroups: keptOrphans,
      quickCleanItems: keptQuick,
      restrictedDirCount: current.restrictedDirCount
    )

    var validIDs = Set<String>()
    for summary in keptSummaries {
      for art in summary.artifacts { validIDs.insert(art.id) }
    }
    for quick in keptQuick { validIDs.insert(quick.id) }
    for group in keptOrphans {
      for art in group.artifacts { validIDs.insert(art.id) }
    }
    selectedSpaceArtifactIDs.formIntersection(validIDs)
  }

  /// 从内存扩展清单中剔除已被外部移除的扩展文件路径。
  private func pruneExtensionInventory(matching normalized: Set<String>) {
    guard let inventory = extensionInventory else { return }
    let kept = inventory.items.filter {
      !WorkspacePathMatcher.matches($0.path, against: normalized)
    }
    guard kept.count != inventory.items.count else { return }
    extensionInventoryGeneration &+= 1
    extensionInventory = ExtensionInventory.rebuilt(
      items: kept,
      warnings: inventory.warnings,
      scannedAtEpochSecs: inventory.scannedAtEpochSecs
    )
  }

  /// 失效路径命中已删除文件的单应用存储占用明细缓存。
  private func invalidateAffectedBreakdowns(matching normalized: Set<String>) {
    let affectedIDs = breakdowns.compactMap { appID, breakdown -> String? in
      let hit = breakdown.artifacts.contains {
        WorkspacePathMatcher.matches($0.path, against: normalized)
      }
      return hit ? appID : nil
    }
    for appID in affectedIDs {
      breakdowns.removeValue(forKey: appID)
    }
  }

  /// 失效指定包标识符或全部应用的 TCC 权限查询缓存以便下次打开详情页刷新。
  private func invalidateTccCache(forBundleID bundleID: String?) {
    guard let bundleID, !bundleID.isEmpty else {
      tccResultsByAppID.removeAll()
      return
    }
    let lowered = bundleID.lowercased()
    for item in items where item.bundleID?.lowercased() == lowered {
      tccResultsByAppID.removeValue(forKey: item.id)
    }
  }
}
