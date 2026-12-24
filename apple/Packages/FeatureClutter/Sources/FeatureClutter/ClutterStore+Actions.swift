// 提供杂乱整理工作区的选择安全护栏、后台废纸篓移入执行、活动记录持久化与系统交互扩展。

import Foundation
import OhMyMacCore

extension ClutterStore {
  /// 判断单条下载文件记录是否允许被勾选移入废纸篓。
  public func canSelectDownload(_ item: DownloadClutterItem) -> Bool {
    !item.isProtected
  }

  /// 判断单条重复、大旧或 AI 清理条目是否允许被勾选移入废纸篓（严禁选择重复主副本与受保护项）。
  public func canSelectCleanupItem(_ item: CleanupItem) -> Bool {
    !item.isGroupPrimary && item.isSelectable && item.action == .moveToTrash
  }

  /// 切换指定下载条目的勾选状态，受保护条目将被护栏拦截并展示提示。
  public func toggleDownloadSelection(_ item: DownloadClutterItem) {
    guard canSelectDownload(item) else {
      guardNotice = L10n.tr("clutter.guard.primaryBlocked")
      return
    }
    guardNotice = nil
    if selectedIDs.contains(item.id) {
      selectedIDs.remove(item.id)
    } else {
      selectedIDs.insert(item.id)
    }
  }

  /// 切换指定重复、大旧或 AI 条目的勾选状态，主副本与受保护项将被护栏拦截。
  public func toggleCleanupItemSelection(_ item: CleanupItem) {
    guard canSelectCleanupItem(item) else {
      guardNotice = L10n.tr("clutter.guard.primaryBlocked")
      return
    }
    guardNotice = nil
    if selectedIDs.contains(item.id) {
      selectedIDs.remove(item.id)
    } else {
      selectedIDs.insert(item.id)
    }
  }

  /// 在当前激活子标签页内勾选全部符合安全边界的推荐项。
  public func selectSafeInCurrentTab() {
    guardNotice = nil
    switch activeTab {
    case .downloads:
      for item in filteredDownloads where !item.isProtected && item.itemKind == .installer {
        selectedIDs.insert(item.id)
      }
    case .duplicates:
      for group in filteredDuplicateGroups {
        for item in group.items where canSelectCleanupItem(item) {
          selectedIDs.insert(item.id)
        }
      }
    case .largeOld:
      for item in filteredLargeOldFiles where canSelectCleanupItem(item) {
        selectedIDs.insert(item.id)
      }
    case .aiClutter:
      for item in filteredAiClutter where canSelectCleanupItem(item) && item.risk == .safe {
        selectedIDs.insert(item.id)
      }
    }
  }

  /// 清空当前全部勾选条目并重置护栏提示。
  public func clearSelection() {
    selectedIDs.removeAll()
    guardNotice = nil
  }

  /// 在后台脱离主线程将全部已勾选安全条目移入系统废纸篓并持久化记录活动历史。
  public func trashSelectedItems() async -> ClutterTrashSummary {
    let targets = selectedTrashTargets
    guard !targets.isEmpty, !isTrashing else {
      return ClutterTrashSummary(movedCount: 0, failedCount: 0, freedBytes: 0)
    }

    isTrashing = true
    guardNotice = nil
    let engineRef = engine
    let customExecutor = trashExecutor

    let outcome: (succeededIDs: Set<String>, freedBytes: UInt64, failures: [TrashFailure]) =
      await Task.detached(priority: .userInitiated) {
        var succeeded = Set<String>()
        var freed: UInt64 = 0
        var failures: [TrashFailure] = []
        for target in targets {
          do {
            if let customExecutor {
              try customExecutor(target.path)
            } else {
              _ = try MacOSHostServices.moveToTrash(path: target.path, validatedBy: engineRef)
            }
            succeeded.insert(target.id)
            freed = freed &+ target.sizeBytes
          } catch {
            failures.append(TrashFailure(path: target.path, reason: error.localizedDescription))
          }
        }
        return (succeeded, freed, failures)
      }.value

    if !outcome.succeededIDs.isEmpty {
      pruneTrashedItems(ids: outcome.succeededIDs)
    }

    let summary = ClutterTrashSummary(
      movedCount: outcome.succeededIDs.count,
      failedCount: outcome.failures.count,
      freedBytes: outcome.freedBytes,
      failures: outcome.failures
    )
    recordClutterTrashActivity(summary: summary)
    lastTrashSummary = summary
    isTrashing = false
    return summary
  }

  /// 触发原生 macOS Quick Look 面板快速预览指定文件路径。
  public func quickLookFile(at path: String) {
    _ = MacOSHostServices.previewInQuickLook(path: path)
  }

  /// 在访达中定位并选中指定文件路径。
  public func revealInFinder(path: String) {
    MacOSHostServices.revealInFinder(path: path)
  }

  /// 从本地扫描报告与选择集合中移除已成功移入废纸篓的条目并重算可回收总量。
  private func pruneTrashedItems(ids: Set<String>) {
    selectedIDs.subtract(ids)
    guard let current = report else { return }
    let remainingDownloads = current.downloads.filter { !ids.contains($0.id) }
    let remainingDuplicates = pruneRemainingDuplicates(current.duplicates, removedIDs: ids)
    let remainingLarge = current.largeOldFiles.filter { !ids.contains($0.id) }
    let remainingAi = current.aiClutter.filter { !ids.contains($0.id) }

    let dlBytes =
      remainingDownloads
      .filter { !$0.isProtected }
      .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let dupBytes =
      remainingDuplicates
      .filter { !$0.isGroupPrimary && $0.isSelectable }
      .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let largeBytes =
      remainingLarge
      .filter(\.isSelectable)
      .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let aiBytes =
      remainingAi
      .filter(\.isSelectable)
      .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }

    report = ClutterScanReport(
      scannedRoots: current.scannedRoots,
      availableVolumes: current.availableVolumes,
      downloads: remainingDownloads,
      duplicates: remainingDuplicates,
      largeOldFiles: remainingLarge,
      aiClutter: remainingAi,
      totalReclaimableBytes: dlBytes &+ dupBytes &+ largeBytes &+ aiBytes,
      warnings: current.warnings,
      durationMs: current.durationMs,
      scannedAtEpochSecs: current.scannedAtEpochSecs
    )
  }

  /// 移除已清理重复项并自动收起仅剩单一主副本的已解决重复分组。
  private func pruneRemainingDuplicates(
    _ items: [CleanupItem],
    removedIDs: Set<String>
  ) -> [CleanupItem] {
    let filtered = items.filter { !removedIDs.contains($0.id) }
    var countsByGroup: [String: Int] = [:]
    for item in filtered {
      countsByGroup[item.groupID ?? item.id, default: 0] += 1
    }
    return filtered.filter { item in
      let key = item.groupID ?? item.id
      return (countsByGroup[key] ?? 0) >= 2
    }
  }

  /// 将杂乱整理废纸篓清理结果持久化写入核心引擎 SQLite 操作历史。
  private func recordClutterTrashActivity(summary: ClutterTrashSummary) {
    let status: ActivityStatus
    if summary.failedCount == 0 {
      status = .succeeded
    } else if summary.movedCount > 0 {
      status = .partial
    } else {
      status = .failed
    }
    let detail = L10n.tr("clutter.activity.detail", summary.movedCount, summary.failedCount)
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .clutter,
        action: "clutter_trash",
        title: L10n.tr("clutter.activity.title"),
        detail: detail,
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.movedCount),
        status: status
      )
    )
  }
}
