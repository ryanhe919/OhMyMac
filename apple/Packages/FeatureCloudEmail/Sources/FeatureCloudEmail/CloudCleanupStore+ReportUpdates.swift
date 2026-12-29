// 按挂载卷 mountPath 精确归属云盘驱逐与彻底删除增量，防止同类型多账号重复扣减统计。

import Foundation
import OhMyMacCore

/// 记录单个云盘挂载卷在驱逐或删除操作中的本地物理、云端逻辑与文件计数变化量。
private struct CloudProviderDelta {
  var physicalBytes: UInt64 = 0
  var cloudLogicalBytes: UInt64 = 0
  var totalLogicalBytes: UInt64 = 0
  var localFileCount: UInt64 = 0
  var datalessFileCount: UInt64 = 0
}

extension CloudCleanupStore {
  /// 将成功驱逐本地副本的条目即时更新为云端占位态并按挂载根精确重算提供方统计。
  func applyEvictedPathsLocally(_ evictedPaths: Set<String>) {
    guard let current = report else { return }
    let normalizedEvicted = WorkspacePathMatcher.normalizeSet(evictedPaths)
    guard !normalizedEvicted.isEmpty else { return }
    var deltasByMount: [String: CloudProviderDelta] = [:]
    var evictedIDs = Set<String>()

    let updatedItems = current.items.map { item -> CloudStorageItem in
      guard WorkspacePathMatcher.matches(item.path, against: normalizedEvicted) else { return item }
      evictedIDs.insert(item.id)
      if let mountKey = owningMountPath(for: item, in: current.providers) {
        var delta = deltasByMount[mountKey] ?? CloudProviderDelta()
        delta.physicalBytes = delta.physicalBytes &+ item.physicalBytes
        delta.cloudLogicalBytes = delta.cloudLogicalBytes &+ item.logicalBytes
        delta.localFileCount = delta.localFileCount &+ 1
        deltasByMount[mountKey] = delta
      }
      return CloudStorageItem(
        id: item.id,
        provider: item.provider,
        displayName: item.displayName,
        path: item.path,
        relativePath: item.relativePath,
        logicalBytes: item.logicalBytes,
        physicalBytes: 0,
        isDataless: true,
        lastAccessedEpochSecs: item.lastAccessedEpochSecs,
        modifiedEpochSecs: item.modifiedEpochSecs,
        ageDays: item.ageDays,
        supportsSafeEviction: false
      )
    }

    let updatedProviders = current.providers.map { summary -> CloudProviderSummary in
      guard let delta = deltasByMount[summary.mountPath] else { return summary }
      return CloudProviderSummary(
        provider: summary.provider,
        displayName: summary.displayName,
        mountPath: summary.mountPath,
        downloadedFileCount: saturatingSubtract(summary.downloadedFileCount, delta.localFileCount),
        datalessFileCount: summary.datalessFileCount &+ delta.localFileCount,
        localPhysicalBytes: saturatingSubtract(summary.localPhysicalBytes, delta.physicalBytes),
        cloudOnlyLogicalBytes: summary.cloudOnlyLogicalBytes &+ delta.cloudLogicalBytes,
        totalLogicalBytes: summary.totalLogicalBytes,
        supportsSafeEviction: summary.supportsSafeEviction
      )
    }

    commitLocalReportUpdate(
      base: current,
      providers: updatedProviders,
      items: updatedItems,
      removedSelectionIDs: evictedIDs,
      prunedSafetyPaths: evictedPaths,
      clearRemovedFocus: false
    )
  }

  /// 将已移入废纸篓的条目从内存扫描报告中剪枝并按挂载根精确扣减对应提供方汇总指标。
  func applyRemovedPathsLocally(_ removedPaths: Set<String>) {
    guard let current = report else { return }
    let normalizedRemoved = WorkspacePathMatcher.normalizeSet(removedPaths)
    guard !normalizedRemoved.isEmpty else { return }
    var deltasByMount: [String: CloudProviderDelta] = [:]
    var removedIDs = Set<String>()

    let remainingItems = current.items.filter { item in
      guard WorkspacePathMatcher.matches(item.path, against: normalizedRemoved) else { return true }
      removedIDs.insert(item.id)
      if let mountKey = owningMountPath(for: item, in: current.providers) {
        var delta = deltasByMount[mountKey] ?? CloudProviderDelta()
        delta.physicalBytes = delta.physicalBytes &+ item.physicalBytes
        delta.cloudLogicalBytes =
          delta.cloudLogicalBytes &+ (item.isDataless ? item.logicalBytes : 0)
        delta.totalLogicalBytes = delta.totalLogicalBytes &+ item.logicalBytes
        delta.localFileCount = delta.localFileCount &+ (item.isDataless ? 0 : 1)
        delta.datalessFileCount = delta.datalessFileCount &+ (item.isDataless ? 1 : 0)
        deltasByMount[mountKey] = delta
      }
      return false
    }

    let updatedProviders = current.providers.map { summary -> CloudProviderSummary in
      guard let delta = deltasByMount[summary.mountPath] else { return summary }
      return CloudProviderSummary(
        provider: summary.provider,
        displayName: summary.displayName,
        mountPath: summary.mountPath,
        downloadedFileCount: saturatingSubtract(summary.downloadedFileCount, delta.localFileCount),
        datalessFileCount: saturatingSubtract(summary.datalessFileCount, delta.datalessFileCount),
        localPhysicalBytes: saturatingSubtract(summary.localPhysicalBytes, delta.physicalBytes),
        cloudOnlyLogicalBytes: saturatingSubtract(
          summary.cloudOnlyLogicalBytes, delta.cloudLogicalBytes),
        totalLogicalBytes: saturatingSubtract(summary.totalLogicalBytes, delta.totalLogicalBytes),
        supportsSafeEviction: summary.supportsSafeEviction
      )
    }

    commitLocalReportUpdate(
      base: current,
      providers: updatedProviders,
      items: remainingItems,
      removedSelectionIDs: removedIDs,
      prunedSafetyPaths: removedPaths,
      clearRemovedFocus: true
    )
  }

  /// 按最长规范化大小写不敏感挂载根路径前缀匹配条目的所属挂载卷，防止多账号云盘重复扣减。
  private func owningMountPath(
    for item: CloudStorageItem,
    in summaries: [CloudProviderSummary]
  ) -> String? {
    let lowerPath = WorkspacePathMatcher.normalize(item.path).lowercased()
    var bestMatch: String?
    var bestLength = -1

    for summary in summaries {
      let normalizedMount = WorkspacePathMatcher.normalize(summary.mountPath).lowercased()
      guard !normalizedMount.isEmpty else { continue }
      if lowerPath == normalizedMount || lowerPath.hasPrefix(normalizedMount + "/") {
        if normalizedMount.count > bestLength {
          bestLength = normalizedMount.count
          bestMatch = summary.mountPath
        }
      }
    }
    if let bestMatch {
      return bestMatch
    }
    let sameProvider = summaries.filter { $0.provider == item.provider }
    return sameProvider.count == 1 ? sameProvider[0].mountPath : nil
  }

  /// 执行无符号整型饱和减法以避免计数下溢。
  private func saturatingSubtract(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
    lhs > rhs ? lhs - rhs : 0
  }
}
