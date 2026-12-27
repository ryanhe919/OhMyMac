// 为云盘清理状态容器提供跨模块变更订阅与外部移除路径原地裁剪扩展。

import Foundation
import OhMyMacCore

extension CloudCleanupStore {
  /// 订阅全局跨模块状态变更总线以自动移除已被其他模块清理掉的云盘文件条目。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self, !self.isScanning, !self.isMutating else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .cloud, !paths.isEmpty else { return }
        self.applyExternalRemovedPaths(paths)
      default:
        break
      }
    }
  }

  /// 按规范路径匹配规则从云盘报告与勾选中移除已被外部清理的条目。
  private func applyExternalRemovedPaths(_ removedPaths: Set<String>) {
    guard let current = report else { return }
    let normalized = WorkspacePathMatcher.normalizeSet(removedPaths)
    guard !normalized.isEmpty else { return }
    let matchedPaths = Set(
      current.items
        .filter { WorkspacePathMatcher.matches($0.path, against: normalized) }
        .map(\.path)
    )
    guard !matchedPaths.isEmpty else { return }
    applyRemovedPathsLocally(matchedPaths)
  }

  /// 处理驱逐执行报告、同步已移除文件并向跨模块总线发布变更。
  func applyEvictExecutionResult(_ result: CloudEvictReport) async {
    let evictedPaths = Set(result.outcomes.filter(\.succeeded).map(\.path))
    let missingPaths = Set(
      result.outcomes.filter { !$0.succeeded && $0.blockedReason == .missingFile }.map(\.path)
    )
    if !evictedPaths.isEmpty {
      applyEvictedPathsLocally(evictedPaths)
    }
    if !missingPaths.isEmpty {
      applyRemovedPathsLocally(missingPaths)
    }
    if !evictedPaths.isEmpty || !missingPaths.isEmpty {
      await publishCloudMutation(
        evictedPaths: evictedPaths,
        removedPaths: missingPaths,
        movedToTrash: false
      )
    }
    for outcome in result.outcomes {
      if let blocked = outcome.blockedReason, blocked != .missingFile {
        updateSafetyCheck(
          path: outcome.path,
          check: CloudEvictionSafetyCheck(
            path: outcome.path,
            canEvict: false,
            blockReason: blocked,
            physicalBytes: 0
          )
        )
      }
    }
    if result.evictedCount == 0 && result.alreadyGoneCount > 0 && result.blockedCount == 0
      && result.failedCount == 0
    {
      pendingEvictConfirmation = nil
      setNotice(
        L10n.tr("sync.alreadyGone.only", Int64(result.alreadyGoneCount)),
        severity: .info
      )
      return
    }
    if result.evictedCount == 0 {
      let firstReason =
        result.outcomes.first?.blockedReason?.localizedDescription
        ?? result.outcomes.first?.error
        ?? L10n.tr("cloud.evict.sheet.failedFallback")
      setSheetError(firstReason)
      return
    }
    pendingEvictConfirmation = nil
    let alreadySuffix =
      result.alreadyGoneCount > 0
      ? L10n.tr("sync.alreadyGone.suffix", Int64(result.alreadyGoneCount)) : ""
    if result.blockedCount > 0 || result.failedCount > 0 {
      setNotice(
        L10n.tr(
          "cloud.notice.evictPartial",
          Int64(result.evictedCount),
          CloudFormatting.formatBytes(result.totalReclaimedBytes),
          Int64(result.blockedCount &+ result.failedCount)
        ) + alreadySuffix,
        severity: .warning
      )
    } else {
      setNotice(
        L10n.tr(
          "cloud.notice.evictSucceeded",
          Int64(result.evictedCount),
          CloudFormatting.formatBytes(result.totalReclaimedBytes)
        ) + alreadySuffix,
        severity: .info
      )
    }
  }

  /// 处理云盘彻底删除执行报告、同步已移除文件并向跨模块总线发布变更。
  func applyDeleteExecutionResult(_ result: CloudTrashReport) async {
    let trashedPaths = Set(result.outcomes.filter(\.succeeded).map(\.path))
    let missingPaths = Set(result.outcomes.filter(\.alreadyGone).map(\.path))
    let allRemoved = trashedPaths.union(missingPaths)
    if !allRemoved.isEmpty {
      applyRemovedPathsLocally(allRemoved)
      await publishCloudMutation(
        evictedPaths: [],
        removedPaths: allRemoved,
        movedToTrash: !trashedPaths.isEmpty
      )
    }
    if result.trashedCount > 0 || result.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .cloud))
    }
    if result.trashedCount == 0 && result.alreadyGoneCount > 0 && result.failedCount == 0 {
      pendingDeleteConfirmation = nil
      setNotice(
        L10n.tr("sync.alreadyGone.only", Int64(result.alreadyGoneCount)),
        severity: .info
      )
      return
    }
    if result.trashedCount == 0 {
      setSheetError(
        result.outcomes.first?.error ?? L10n.tr("cloud.delete.sheet.failedFallback")
      )
      return
    }
    pendingDeleteConfirmation = nil
    let alreadySuffix =
      result.alreadyGoneCount > 0
      ? L10n.tr("sync.alreadyGone.suffix", Int64(result.alreadyGoneCount)) : ""
    if result.failedCount > 0 {
      setNotice(
        L10n.tr(
          "cloud.notice.deletePartial",
          Int64(result.trashedCount),
          Int64(result.failedCount)
        ) + alreadySuffix,
        severity: .warning
      )
    } else {
      setNotice(
        L10n.tr(
          "cloud.notice.deleteSucceeded",
          Int64(result.trashedCount),
          CloudFormatting.formatBytes(result.totalReclaimedBytes)
        ) + alreadySuffix,
        severity: .info
      )
    }
  }

  /// 同步将已驱逐或已删除路径通知引擎缓存及跨模块变更总线。
  func publishCloudMutation(
    evictedPaths: Set<String>,
    removedPaths: Set<String>,
    movedToTrash: Bool
  ) async {
    if !evictedPaths.isEmpty {
      mutationBus.publish(
        .cloudFilesEvicted(paths: WorkspacePathMatcher.normalizeSet(evictedPaths))
      )
    }
    if !removedPaths.isEmpty {
      let coreEngine = engine
      let pathList = Array(removedPaths)
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: pathList,
          trashEmptied: false
        )
      }.value
      mutationBus.publish(
        .filesRemoved(
          source: .cloud,
          itemIDs: [],
          paths: WorkspacePathMatcher.normalizeSet(removedPaths),
          movedToTrash: movedToTrash
        )
      )
    }
  }
}
