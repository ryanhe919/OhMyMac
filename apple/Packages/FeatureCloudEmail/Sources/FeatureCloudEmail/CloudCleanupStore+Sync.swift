// 为云盘清理状态容器提供跨模块变更订阅与外部移除路径原地裁剪扩展。

import Foundation
import OhMyMacCore

extension CloudCleanupStore {
  /// 订阅全局跨模块状态变更总线以自动剪枝外部删除文件并在云端直连变更后刷新本地同步视图。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .cloud, !paths.isEmpty else { return }
        let normalized = WorkspacePathMatcher.normalizeSet(paths)
        guard !normalized.isEmpty else { return }
        if self.isScanning || self.isMutating || self.isProbingEviction {
          self.pendingExternalRemovedPaths.formUnion(normalized)
          return
        }
        self.applyExternalRemovedPaths(normalized)
      case .remoteCloudChanged(_, let provider, _):
        guard let current = self.report,
          current.providers.contains(where: {
            $0.provider == Self.localProviderKind(for: provider)
          })
        else {
          return
        }
        self.needsLocalSyncRefresh = true
        if self.workspaceMode == .localDrives, !self.isScanning, !self.isMutationLocked {
          self.needsLocalSyncRefresh = false
          self.startScan()
        }
      default:
        break
      }
    }
  }

  /// 将第三方云盘直连枚举映射为本地 FileProvider 云盘提供方枚举。
  private static func localProviderKind(for provider: RemoteCloudProvider) -> CloudProviderKind {
    switch provider {
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    }
  }

  /// 在切回本地云盘视图且存在待同步脏标记时触发一轮只读元数据刷新。
  public func refreshIfStale() {
    guard needsLocalSyncRefresh, !isScanning, !isMutationLocked else { return }
    needsLocalSyncRefresh = false
    startScan()
  }

  /// 在扫描或变更任务完成后补刷期间暂存的外部删除路径与远端云盘同步刷新标记。
  func applyPendingExternalMutationsIfNeeded() {
    guard !isScanning, !isMutating, !isProbingEviction else { return }
    let queuedPaths = pendingExternalRemovedPaths
    pendingExternalRemovedPaths.removeAll()
    pendingExternalRefresh = false
    if !queuedPaths.isEmpty {
      applyExternalRemovedPaths(queuedPaths)
    }
    if needsLocalSyncRefresh, workspaceMode == .localDrives, !isMutationLocked {
      needsLocalSyncRefresh = false
      startScan()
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
    if result.evictedCount > 0 || result.blockedCount > 0 || result.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .cloud))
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
      if !missingPaths.isEmpty, let existing = pendingEvictConfirmation {
        let normalizedMissing = WorkspacePathMatcher.normalizeSet(missingPaths)
        let remainingRows = existing.rows.filter { row in
          !WorkspacePathMatcher.matches(row.item.path, against: normalizedMissing)
        }
        pendingEvictConfirmation =
          remainingRows.isEmpty ? nil : CloudEvictConfirmation(id: existing.id, rows: remainingRows)
      }
      let primaryFailure =
        result.outcomes.first(where: { !$0.succeeded && $0.blockedReason != .missingFile })
        ?? result.outcomes.first
      let firstReason =
        primaryFailure?.blockedReason?.localizedDescription
        ?? primaryFailure?.error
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
      if !missingPaths.isEmpty, let existing = pendingDeleteConfirmation {
        let normalizedMissing = WorkspacePathMatcher.normalizeSet(missingPaths)
        let remainingItems = existing.items.filter { item in
          !WorkspacePathMatcher.matches(item.path, against: normalizedMissing)
        }
        pendingDeleteConfirmation =
          remainingItems.isEmpty
          ? nil : CloudDeleteConfirmation(id: existing.id, items: remainingItems)
      }
      let primaryFailure =
        result.outcomes.first(where: { !$0.succeeded && !$0.alreadyGone })
        ?? result.outcomes.first
      setSheetError(
        primaryFailure?.error ?? L10n.tr("cloud.delete.sheet.failedFallback")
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

  /// 同步将已驱逐或已删除路径先对账底层引擎缓存，再向跨模块变更总线发布语义事件。
  func publishCloudMutation(
    evictedPaths: Set<String>,
    removedPaths: Set<String>,
    movedToTrash: Bool
  ) async {
    if !evictedPaths.isEmpty {
      let coreEngine = engine
      let normalizedEvicted = WorkspacePathMatcher.normalizeSet(evictedPaths)
      let pathList = Array(evictedPaths)
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileEvictedCloudPaths(evictedPaths: pathList)
      }.value
      mutationBus.publish(
        .cloudFilesEvicted(paths: normalizedEvicted)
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
