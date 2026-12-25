// 提供杂乱整理工作区的跨标签选择护栏、后台废纸篓执行、按规范路径全量剪枝与活动历史持久化扩展。

import Foundation
import OhMyMacCore

extension ClutterStore {
  /// 返回任意标签页是否正处于废纸篓清理执行中，用于跨标签页对称互斥锁定。
  public var isAnyTrashing: Bool {
    isTrashing || similarState.isTrashing
  }

  /// 返回被重复文件策略或相似图片主图评分锁定的唯一主副本规范路径集合，跨标签页禁止删除。
  public var lockedPrimaryPaths: Set<String> {
    if similarState.lockedPrimaryPaths.isEmpty {
      return cachedLockedPrimaryPaths
    }
    return cachedLockedPrimaryPaths.union(similarState.lockedPrimaryPaths)
  }

  /// 判断指定路径是否已被重复文件保留策略锁定为不可删除主副本。
  public func isLockedByDuplicatePrimary(path: String) -> Bool {
    lockedPrimaryPaths.contains(Self.canonicalPath(path))
  }

  /// 判断单条下载文件记录是否允许被勾选移入废纸篓（跨标签阻断重复/相似主图与清理态并发修改）。
  public func canSelectDownload(_ item: DownloadClutterItem) -> Bool {
    !isAnyTrashing && !item.isProtected && !isLockedByDuplicatePrimary(path: item.path)
  }

  /// 判断单条重复、大旧或 AI 清理条目是否允许被勾选移入废纸篓。
  public func canSelectCleanupItem(_ item: CleanupItem) -> Bool {
    !isAnyTrashing
      && !item.isGroupPrimary
      && item.isSelectable
      && item.action == .moveToTrash
      && !isLockedByDuplicatePrimary(path: item.targetPath)
  }

  /// 切换指定下载条目的勾选状态，受保护或已锁定主副本将被护栏拦截。
  public func toggleDownloadSelection(_ item: DownloadClutterItem) {
    guard !isAnyTrashing else { return }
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

  /// 切换指定重复、大旧或 AI 条目的勾选状态，主副本、受保护项与 CLI 专属项将被护栏拦截。
  public func toggleCleanupItemSelection(_ item: CleanupItem) {
    guard !isAnyTrashing else { return }
    guard canSelectCleanupItem(item) else {
      guardNotice =
        item.action == .ollamaModelRemove
        ? L10n.tr("clutter.ai.cliManagedTooltip")
        : L10n.tr("clutter.guard.primaryBlocked")
      return
    }
    guardNotice = nil
    if selectedIDs.contains(item.id) {
      selectedIDs.remove(item.id)
    } else {
      selectedIDs.insert(item.id)
    }
  }

  /// 在当前激活子标签页内勾选全部符合安全边界与跨标签主副本锁的推荐项。
  public func selectSafeInCurrentTab() {
    guard !isAnyTrashing else { return }
    guardNotice = nil
    switch activeTab {
    case .downloads:
      for item in filteredDownloads where canSelectDownload(item) && item.itemKind == .installer {
        selectedIDs.insert(item.id)
      }
    case .duplicates:
      for group in filteredDuplicateGroups {
        for item in group.items where canSelectCleanupItem(item) {
          selectedIDs.insert(item.id)
        }
      }
    case .similarImages:
      selectAllRedundantSimilarPhotos()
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

  /// 仅清空当前激活子标签页对应的已勾选条目，不影响其余标签页勾选状态。
  public func clearSelectionInCurrentTab() {
    guard !isAnyTrashing else { return }
    if activeTab == .similarImages {
      clearSimilarPhotoSelection()
      return
    }
    guard let report else { return }
    guardNotice = nil
    let idsToRemove: [String] =
      switch activeTab {
      case .downloads: report.downloads.map(\.id)
      case .duplicates: report.duplicates.map(\.id)
      case .similarImages: []
      case .largeOld: report.largeOldFiles.map(\.id)
      case .aiClutter: report.aiClutter.map(\.id)
      }
    selectedIDs.subtract(idsToRemove)
  }

  /// 清空全部标签页的勾选条目并重置护栏提示。
  public func clearSelection() {
    guard !isAnyTrashing else { return }
    selectedIDs.removeAll()
    similarState.selectedPhotoIDs.removeAll()
    guardNotice = nil
  }

  /// 在后台脱离主线程按去重后的规范路径移入系统废纸篓，全标签剪枝并记录 clutter 活动历史。
  public func trashSelectedItems() async -> ClutterTrashSummary {
    let targets = selectedTrashTargets
    guard !targets.isEmpty, !isAnyTrashing, !isScanning else {
      return ClutterTrashSummary(movedCount: 0, failedCount: 0, freedBytes: 0)
    }

    isTrashing = true
    guardNotice = nil
    let engineRef = engine
    let customExecutor = trashExecutor

    let outcome: (trashedPaths: Set<String>, freedBytes: UInt64, failures: [TrashFailure]) =
      await Task.detached(priority: .userInitiated) {
        var trashed = Set<String>()
        var freed: UInt64 = 0
        var failures: [TrashFailure] = []
        for target in targets {
          do {
            if let customExecutor {
              try customExecutor(target.path)
            } else {
              _ = try MacOSHostServices.moveToTrash(path: target.path, validatedBy: engineRef)
            }
            trashed.insert(target.path)
            freed = freed &+ target.sizeBytes
          } catch {
            failures.append(TrashFailure(path: target.path, reason: error.localizedDescription))
          }
        }
        return (trashed, freed, failures)
      }.value

    if !outcome.trashedPaths.isEmpty {
      pruneTrashedPaths(outcome.trashedPaths)
      pruneTrashedSimilarPhotos(outcome.trashedPaths)
    }

    let summary = ClutterTrashSummary(
      movedCount: outcome.trashedPaths.count,
      failedCount: outcome.failures.count,
      freedBytes: outcome.freedBytes,
      failures: outcome.failures
    )
    recordClutterTrashActivity(summary: summary)
    lastTrashSummary = summary
    isTrashing = false
    return summary
  }

  /// 触发原生 SwiftUI / macOS Quick Look 快速预览指定本地文件路径。
  public func quickLookFile(at path: String) {
    guard path.hasPrefix("/"), FileManager.default.fileExists(atPath: path) else { return }
    let url = URL(fileURLWithPath: path)
    previewURL = nil
    previewURL = url
    _ = MacOSHostServices.previewInQuickLook(path: path)
  }

  /// 在访达中定位并选中指定本地文件路径（非文件系统路径自动忽略）。
  public func revealInFinder(path: String) {
    guard path.hasPrefix("/") else { return }
    MacOSHostServices.revealInFinder(path: path)
  }

  /// 按已移入废纸篓的规范路径全量剪枝四个子数组与选择集合，彻底消除跨标签幽灵行与单文件重复组。
  func pruneTrashedPaths(_ trashedPaths: Set<String>) {
    guard let current = report else { return }
    let isTrashed: (String) -> Bool = { rawPath in
      let canon = Self.canonicalPath(rawPath)
      return trashedPaths.contains(canon)
        || trashedPaths.contains { trashed in canon.hasPrefix(trashed + "/") }
    }

    let remainingDownloads = current.downloads.filter { !isTrashed($0.path) }
    let remainingDuplicates = pruneRemainingDuplicates(
      current.duplicates.filter { !isTrashed($0.targetPath) }
    )
    let remainingLarge = current.largeOldFiles.filter { !isTrashed($0.targetPath) }
    let remainingAi = current.aiClutter.filter { !isTrashed($0.targetPath) }

    let validIDs = Set(
      remainingDownloads.map(\.id)
        + remainingDuplicates.map(\.id)
        + remainingLarge.map(\.id)
        + remainingAi.map(\.id)
    )
    selectedIDs.formIntersection(validIDs)

    let rebuilt = ClutterScanReport(
      scannedRoots: current.scannedRoots,
      availableVolumes: current.availableVolumes,
      downloads: remainingDownloads,
      duplicates: remainingDuplicates,
      largeOldFiles: remainingLarge,
      aiClutter: remainingAi,
      totalReclaimableBytes: 0,
      warnings: current.warnings,
      durationMs: current.durationMs,
      scannedAtEpochSecs: current.scannedAtEpochSecs
    )
    let recalculatedBytes = Self.computeReclaimableBytes(for: rebuilt)
    report = ClutterScanReport(
      scannedRoots: rebuilt.scannedRoots,
      availableVolumes: rebuilt.availableVolumes,
      downloads: rebuilt.downloads,
      duplicates: rebuilt.duplicates,
      largeOldFiles: rebuilt.largeOldFiles,
      aiClutter: rebuilt.aiClutter,
      totalReclaimableBytes: recalculatedBytes,
      warnings: rebuilt.warnings,
      durationMs: rebuilt.durationMs,
      scannedAtEpochSecs: rebuilt.scannedAtEpochSecs
    )
  }

  /// 自动收起清理后仅剩单一主副本的已解决重复分组。
  private func pruneRemainingDuplicates(_ items: [CleanupItem]) -> [CleanupItem] {
    var countsByGroup: [String: Int] = [:]
    for item in items {
      countsByGroup[item.groupID ?? item.id, default: 0] += 1
    }
    return items.filter { item in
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
