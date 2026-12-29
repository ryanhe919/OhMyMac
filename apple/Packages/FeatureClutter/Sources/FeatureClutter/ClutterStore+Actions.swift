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
    let norm = WorkspacePathMatcher.normalize(path)
    return !norm.isEmpty && lockedPrimaryPaths.contains(norm)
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

  /// 在后台脱离主线程按去重后的规范路径移入系统废纸篓，先落盘活动再对账并全标签剪枝。
  public func trashSelectedItems() async -> ClutterTrashSummary {
    let targets = selectedTrashTargets
    guard !targets.isEmpty, !isAnyTrashing, !isScanning else {
      return ClutterTrashSummary(movedCount: 0, failedCount: 0, freedBytes: 0)
    }
    return await executeSharedTrashPipeline(
      targets: targets,
      activityAction: "clutter_trash",
      activityTitle: L10n.tr("clutter.activity.title"),
      setTrashing: { self.isTrashing = $0 }
    )
  }

  /// 执行共享的后台废纸篓清理、本地剪枝、缓存与预览失效、先写活动再对账以及总线广播管线。
  func executeSharedTrashPipeline(
    targets: [ClutterTrashTarget],
    activityAction: String,
    activityTitle: String,
    setTrashing: (Bool) -> Void
  ) async -> ClutterTrashSummary {
    setTrashing(true)
    defer { setTrashing(false) }
    guardNotice = nil
    let engineRef = engine
    let outcome = await Self.performDetachedTrash(
      targets: targets,
      engine: engineRef,
      customExecutor: trashExecutor
    )
    let summary = ClutterTrashSummary(
      movedCount: outcome.trashedPaths.count,
      failedCount: outcome.failures.count,
      alreadyGoneCount: outcome.alreadyGonePaths.count,
      freedBytes: outcome.freedBytes,
      failures: outcome.failures
    )
    let allRemovedPaths = outcome.trashedPaths.union(outcome.alreadyGonePaths)
    if !allRemovedPaths.isEmpty {
      pruneTrashedPaths(allRemovedPaths)
      pruneTrashedSimilarPhotos(allRemovedPaths)
      invalidateThumbnailsAndPreview(for: allRemovedPaths)
    }
    recordTrashActivity(summary: summary, action: activityAction, title: activityTitle)
    if !allRemovedPaths.isEmpty {
      let removedList = Array(allRemovedPaths)
      await Task.detached(priority: .utility) {
        _ = try? engineRef.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: removedList,
          trashEmptied: false
        )
      }.value
      mutationBus.publish(
        .filesRemoved(
          source: .clutter,
          itemIDs: [],
          paths: WorkspacePathMatcher.normalizeSet(allRemovedPaths),
          movedToTrash: !outcome.trashedPaths.isEmpty
        )
      )
    }
    if summary.movedCount > 0 || summary.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .clutter))
    }
    lastTrashSummary = summary
    return summary
  }

  /// 脱离主线程逐项移入系统废纸篓并分类汇总已移入、已不存在与真实失败结果。
  private static func performDetachedTrash(
    targets: [ClutterTrashTarget],
    engine: any OhMyMacEngineProtocol,
    customExecutor: (@Sendable (String) throws -> Void)?
  ) async -> (
    trashedPaths: Set<String>,
    alreadyGonePaths: Set<String>,
    freedBytes: UInt64,
    failures: [TrashFailure]
  ) {
    await Task.detached(priority: .userInitiated) {
      var trashed = Set<String>()
      var alreadyGone = Set<String>()
      var freed: UInt64 = 0
      var failures: [TrashFailure] = []
      for target in targets {
        do {
          if let customExecutor {
            try customExecutor(target.path)
            trashed.insert(target.path)
            freed = freed &+ target.sizeBytes
          } else {
            switch try MacOSHostServices.moveToTrashReconcilingMissing(
              path: target.path,
              validatedBy: engine
            ) {
            case .moved:
              trashed.insert(target.path)
              freed = freed &+ target.sizeBytes
            case .alreadyGone:
              alreadyGone.insert(target.path)
            }
          }
        } catch {
          if MacOSHostServices.isFileNotFoundError(error) {
            alreadyGone.insert(target.path)
          } else {
            failures.append(TrashFailure(path: target.path, reason: error.localizedDescription))
          }
        }
      }
      return (trashed, alreadyGone, freed, failures)
    }.value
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

  /// 订阅全局跨模块状态变更总线以同步外部清理、云盘驱逐、外置卷弹出与忽略规则更新。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      self.handleWorkspaceMutation(event)
    }
  }

  /// 分发跨模块状态变更事件并按主扫描与相似图片两侧独立守护并发状态。
  private func handleWorkspaceMutation(_ event: WorkspaceMutationEvent) {
    switch event {
    case .filesRemoved(let source, let itemIDs, let paths, _):
      guard source != .clutter, !paths.isEmpty || !itemIDs.isEmpty else { return }
      invalidateThumbnailsAndPreview(for: paths)
      applyExternalPrune(paths: paths, exactIDs: itemIDs)
    case .cloudFilesEvicted(let paths):
      guard !paths.isEmpty else { return }
      invalidateThumbnailsAndPreview(for: paths)
      applyExternalPrune(paths: paths, exactIDs: [])
    case .ignoreRulesChanged(let addedTargets):
      guard !addedTargets.isEmpty else { return }
      applyExternalPrune(paths: addedTargets, exactIDs: addedTargets)
    case .ignoreRulesUpdated(_, let scope, let addedTargets, _):
      guard Self.isRelevantIgnoreScope(scope), !addedTargets.isEmpty else { return }
      applyExternalPrune(paths: addedTargets, exactIDs: addedTargets)
    case .volumeEjected(_, let mountPaths):
      handleVolumeEjected(mountPaths: mountPaths)
    default:
      break
    }
  }

  /// 判断忽略规则变更作用域是否影响杂乱整理模块。
  private static func isRelevantIgnoreScope(_ scope: IgnoreScope?) -> Bool {
    scope == nil || scope == .global || scope == .clutter || scope == .cleanup
  }

  /// 针对外部移除或忽略规则按两侧独立扫描态分别剪枝主报告与相似图片报告。
  private func applyExternalPrune(paths: Set<String>, exactIDs: Set<String>) {
    guard !isAnyTrashing else { return }
    if !isScanning {
      pruneTrashedPaths(paths, exactIDs: exactIDs)
    }
    if !similarState.isScanning {
      pruneTrashedSimilarPhotos(paths, exactIDs: exactIDs)
    }
  }

  /// 响应外置卷弹出事件刷新卷列表，并在当前扫描范围指向被弹出卷时重置回主目录并清空陈旧报告。
  private func handleVolumeEjected(mountPaths: Set<String>) {
    let normalizedMounts = WorkspacePathMatcher.normalizeSet(mountPaths)
    if !normalizedMounts.isEmpty {
      invalidateThumbnailsAndPreview(for: normalizedMounts)
      availableVolumes.removeAll {
        WorkspacePathMatcher.matches($0.path, against: normalizedMounts)
      }
      if isScopeUnderEjectedMounts(normalizedMounts) {
        scope = .home
        resetScopeStateAndCancelScans()
      } else {
        applyExternalPrune(paths: normalizedMounts, exactIDs: [])
      }
    }
    Task { @MainActor [weak self] in
      await self?.refreshVolumes()
    }
  }

  /// 判断当前选择的扫描范围是否位于任一已弹出外置卷挂载路径下。
  private func isScopeUnderEjectedMounts(_ normalizedMounts: Set<String>) -> Bool {
    switch scope {
    case .home:
      return false
    case .externalVolume(let volume):
      return WorkspacePathMatcher.matches(volume.path, against: normalizedMounts)
    case .customFolder(let path):
      return WorkspacePathMatcher.matches(path, against: normalizedMounts)
    }
  }

  /// 淘汰已删除或驱逐路径对应的相似图缩略图缓存并在预览目标受影响时清空 Quick Look 链接。
  func invalidateThumbnailsAndPreview(for paths: Set<String>) {
    guard !paths.isEmpty else { return }
    thumbnailCache.invalidate(paths: paths)
    guard let currentPreviewPath = previewURL?.path else { return }
    let normalizedRemoved = WorkspacePathMatcher.normalizeSet(paths)
    if WorkspacePathMatcher.matches(currentPreviewPath, against: normalizedRemoved) {
      previewURL = nil
    }
  }

  /// 按已移入废纸篓或新增忽略的规范路径与精确标识全量剪枝四个子数组与选择集合。
  func pruneTrashedPaths(_ trashedPaths: Set<String>, exactIDs: Set<String> = []) {
    guard let current = report else { return }
    let normalizedRemoved = WorkspacePathMatcher.normalizeSet(trashedPaths)
    guard !normalizedRemoved.isEmpty || !exactIDs.isEmpty else { return }

    let remainingDownloads = current.downloads.filter {
      !Self.matchesRemoval(
        path: $0.path,
        itemID: $0.id,
        resourceID: $0.path,
        normalizedPaths: normalizedRemoved,
        exactIDs: exactIDs
      )
    }
    let remainingDuplicates = pruneRemainingDuplicates(
      current.duplicates.filter {
        !Self.matchesRemoval(
          path: $0.targetPath,
          itemID: $0.id,
          resourceID: $0.resourceID,
          normalizedPaths: normalizedRemoved,
          exactIDs: exactIDs
        )
      }
    )
    let remainingLarge = current.largeOldFiles.filter {
      !Self.matchesRemoval(
        path: $0.targetPath,
        itemID: $0.id,
        resourceID: $0.resourceID,
        normalizedPaths: normalizedRemoved,
        exactIDs: exactIDs
      )
    }
    let remainingAi = current.aiClutter.filter {
      !Self.matchesRemoval(
        path: $0.targetPath,
        itemID: $0.id,
        resourceID: $0.resourceID,
        normalizedPaths: normalizedRemoved,
        exactIDs: exactIDs
      )
    }

    let validIDs = Set(
      remainingDownloads.map(\.id)
        + remainingDuplicates.filter { !$0.isGroupPrimary }.map(\.id)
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

  /// 判断单条杂乱文件或相似照片是否命中待剪枝的规范路径或精确条目/资源标识集合。
  static func matchesRemoval(
    path: String,
    itemID: String,
    resourceID: String,
    normalizedPaths: Set<String>,
    exactIDs: Set<String>
  ) -> Bool {
    if !exactIDs.isEmpty && (exactIDs.contains(itemID) || exactIDs.contains(resourceID)) {
      return true
    }
    return WorkspacePathMatcher.matches(path, against: normalizedPaths)
  }

  /// 自动收起仅剩单一副本的已解决重复分组，并在主副本被外部删掉时提升首个剩余副本为受保护主副本。
  private func pruneRemainingDuplicates(_ items: [CleanupItem]) -> [CleanupItem] {
    var countsByGroup: [String: Int] = [:]
    var hasPrimary = Set<String>()
    for item in items {
      let key = item.groupID ?? item.id
      countsByGroup[key, default: 0] += 1
      if item.isGroupPrimary {
        hasPrimary.insert(key)
      }
    }
    var promoted = Set<String>()
    var result: [CleanupItem] = []
    for item in items {
      let key = item.groupID ?? item.id
      guard (countsByGroup[key] ?? 0) >= 2 else { continue }
      if !hasPrimary.contains(key), promoted.insert(key).inserted {
        result.append(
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
        )
      } else {
        result.append(item)
      }
    }
    return result
  }

  /// 将杂乱文件或相似图片废纸篓清理结果持久化写入核心引擎 SQLite 操作历史；全项已不存在时不写入空流水。
  private func recordTrashActivity(
    summary: ClutterTrashSummary,
    action: String,
    title: String
  ) {
    guard summary.movedCount > 0 || summary.failedCount > 0 else { return }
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
        action: action,
        title: title,
        detail: detail,
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.movedCount),
        status: status
      )
    )
  }
}
