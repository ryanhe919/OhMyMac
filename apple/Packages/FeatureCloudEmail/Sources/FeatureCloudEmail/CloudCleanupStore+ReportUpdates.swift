// 提供云盘驱逐与彻底删除完成后在内存报告中即时更新条目状态与重算汇总的辅助方法。

import Foundation
import OhMyMacCore

extension CloudCleanupStore {
  /// 将成功驱逐本地副本的条目即时更新为云端占位态并重算本地物理空间汇总。
  func applyEvictedPathsLocally(_ evictedPaths: Set<String>) {
    guard let current = report else { return }
    var reclaimedByProvider: [CloudProviderKind: (bytes: UInt64, count: UInt64, logical: UInt64)] =
      [:]
    var evictedIDs = Set<String>()

    let updatedItems = current.items.map { item -> CloudStorageItem in
      guard evictedPaths.contains(item.path) else { return item }
      evictedIDs.insert(item.id)
      let prev = reclaimedByProvider[item.provider] ?? (0, 0, 0)
      reclaimedByProvider[item.provider] = (
        prev.bytes &+ item.physicalBytes,
        prev.count &+ 1,
        prev.logical &+ item.logicalBytes
      )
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
      guard let delta = reclaimedByProvider[summary.provider] else { return summary }
      return CloudProviderSummary(
        provider: summary.provider,
        displayName: summary.displayName,
        mountPath: summary.mountPath,
        downloadedFileCount: summary.downloadedFileCount > delta.count
          ? summary.downloadedFileCount - delta.count : 0,
        datalessFileCount: summary.datalessFileCount &+ delta.count,
        localPhysicalBytes: summary.localPhysicalBytes > delta.bytes
          ? summary.localPhysicalBytes - delta.bytes : 0,
        cloudOnlyLogicalBytes: summary.cloudOnlyLogicalBytes &+ delta.logical,
        totalLogicalBytes: summary.totalLogicalBytes,
        supportsSafeEviction: summary.supportsSafeEviction
      )
    }

    commitLocalReportUpdate(
      base: current,
      providers: updatedProviders,
      items: updatedItems,
      removedSelectionIDs: evictedIDs
    )
  }

  /// 将已移入废纸篓的条目从内存扫描报告中剪枝并同步扣减提供方汇总指标。
  func applyRemovedPathsLocally(_ removedPaths: Set<String>) {
    guard let current = report else { return }
    var removedByProvider:
      [CloudProviderKind: (
        physical: UInt64, cloudLogical: UInt64, totalLogical: UInt64, localCount: UInt64,
        datalessCount: UInt64
      )] = [:]
    var removedIDs = Set<String>()

    let remainingItems = current.items.filter { item in
      guard removedPaths.contains(item.path) else { return true }
      removedIDs.insert(item.id)
      let prev = removedByProvider[item.provider] ?? (0, 0, 0, 0, 0)
      removedByProvider[item.provider] = (
        prev.physical &+ item.physicalBytes,
        prev.cloudLogical &+ (item.isDataless ? item.logicalBytes : 0),
        prev.totalLogical &+ item.logicalBytes,
        prev.localCount &+ (item.isDataless ? 0 : 1),
        prev.datalessCount &+ (item.isDataless ? 1 : 0)
      )
      return false
    }

    let updatedProviders = current.providers.map { summary -> CloudProviderSummary in
      guard let delta = removedByProvider[summary.provider] else { return summary }
      return CloudProviderSummary(
        provider: summary.provider,
        displayName: summary.displayName,
        mountPath: summary.mountPath,
        downloadedFileCount: summary.downloadedFileCount > delta.localCount
          ? summary.downloadedFileCount - delta.localCount : 0,
        datalessFileCount: summary.datalessFileCount > delta.datalessCount
          ? summary.datalessFileCount - delta.datalessCount : 0,
        localPhysicalBytes: summary.localPhysicalBytes > delta.physical
          ? summary.localPhysicalBytes - delta.physical : 0,
        cloudOnlyLogicalBytes: summary.cloudOnlyLogicalBytes > delta.cloudLogical
          ? summary.cloudOnlyLogicalBytes - delta.cloudLogical : 0,
        totalLogicalBytes: summary.totalLogicalBytes > delta.totalLogical
          ? summary.totalLogicalBytes - delta.totalLogical : 0,
        supportsSafeEviction: summary.supportsSafeEviction
      )
    }

    commitLocalReportUpdate(
      base: current,
      providers: updatedProviders,
      items: remainingItems,
      removedSelectionIDs: removedIDs
    )
  }
}
