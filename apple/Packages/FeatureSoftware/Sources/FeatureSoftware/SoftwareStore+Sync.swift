// 为应用管理状态容器提供跨模块变更订阅与外部移除路径原地裁剪扩展。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  /// 订阅全局跨模块状态变更总线以原地裁剪软件列表、空间报告、扩展与启动项并同步忽略规则与运行态。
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
      case .ignoreRulesChanged:
        self.handleExternalIgnoreRulesMutation(removedTargets: [])
      case .ignoreRulesUpdated(let source, let scope, _, let removedTargets):
        guard source != .software else { return }
        guard scope == nil || scope == .global || scope == .applications else { return }
        self.handleExternalIgnoreRulesMutation(removedTargets: removedTargets)
      case .processTerminated:
        self.refreshRunningApplications()
      default:
        break
      }
    }
  }

  /// 按规范路径匹配规则从软件清单、空间报告、扩展清单、启动项与占用明细中裁剪外部已移除项。
  private func applyExternalRemovedPaths(_ removedPaths: Set<String>) {
    let normalized = WorkspacePathMatcher.normalizeSet(removedPaths)
    guard !normalized.isEmpty else { return }

    pruneRemovedSoftwareItems(matching: normalized)
    pruneGlobalSpaceReport(matching: normalized)
    pruneExtensionInventory(matching: normalized)
    pruneLaunchItems(matching: normalized)
    invalidateAffectedBreakdowns(matching: normalized)
  }

  /// 从已安装软件列表中剔除外部已移除的应用程序并同步清理关联状态缓存。
  private func pruneRemovedSoftwareItems(matching normalized: Set<String>) {
    let removedIDs = Set(
      items.compactMap { item -> SoftwareItem.ID? in
        let hitInstall = WorkspacePathMatcher.matches(item.installPath, against: normalized)
        let hitResolved =
          item.resolvedPath.map { WorkspacePathMatcher.matches($0, against: normalized) } ?? false
        return (hitInstall || hitResolved) ? item.id : nil
      }
    )
    guard !removedIDs.isEmpty else { return }
    items.removeAll { removedIDs.contains($0.id) }
    for appID in removedIDs {
      breakdowns.removeValue(forKey: appID)
      launchItemsByAppID.removeValue(forKey: appID)
      tccResultsByAppID.removeValue(forKey: appID)
      upgradeItemStates.removeValue(forKey: appID)
    }
    reconcileSelection()
  }

  /// 从已缓存的单应用后台启动项列表中原地移除路径命中的 plist 条目。
  func pruneLaunchItems(matching normalized: Set<String>) {
    guard !launchItemsByAppID.isEmpty, !normalized.isEmpty else { return }
    for (appID, records) in launchItemsByAppID {
      let kept = records.filter {
        !WorkspacePathMatcher.matches($0.plistPath, against: normalized)
      }
      if kept.count != records.count {
        launchItemsByAppID[appID] = kept
      }
    }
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
  func pruneExtensionInventory(matching normalized: Set<String>) {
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
