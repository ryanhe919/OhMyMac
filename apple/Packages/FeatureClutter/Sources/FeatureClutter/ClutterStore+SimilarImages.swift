// 管理相似图片混合检测标签页的异步扫描状态、灵敏度切换、并排对比焦点、不可绕过主图护栏与废纸篓清理扩展。

import Foundation
import Observation
import OhMyMacCore

/// 封装相似图片子标签页的独立可观察状态，避免膨胀主状态容器文件体积。
@Observable
@MainActor
public final class SimilarImagesState {
  public var report: SimilarImagesReport? {
    didSet {
      lockedPrimaryPaths = Self.buildLockedPrimaryPaths(from: report)
    }
  }
  public var sensitivity: SimilarImageSensitivity = .balanced
  public var isScanning = false
  public var isTrashing = false
  public var scanProgress: ScanProgressEvent?
  public var lastError: String?
  public var selectedPhotoIDs: Set<String> = []
  public var activeComparisonGroupID: String?
  public var activeComparisonCandidateID: String?
  public var focusedPhotoPath: String?

  var lockedPrimaryPaths: Set<String>
  var appliedSensitivity: SimilarImageSensitivity = .balanced
  var scanGeneration: UInt64 = 0
  var activeScanTask: Task<Void, Never>?
  var activeOperationID: String?

  /// 初始化相似图片子标签页的可观察状态容器。
  public init(initialReport: SimilarImagesReport? = nil) {
    self.report = initialReport
    self.lockedPrimaryPaths = Self.buildLockedPrimaryPaths(from: initialReport)
    if let firstGroup = initialReport?.groups.first {
      self.focusedPhotoPath = firstGroup.primaryPhoto?.path ?? firstGroup.photos.first?.path
    }
  }

  /// 提取相似图片报告中全部已锁定最佳主图的规范绝对路径集合供跨标签保护使用。
  static func buildLockedPrimaryPaths(from report: SimilarImagesReport?) -> Set<String> {
    guard let report else { return [] }
    var paths = Set<String>()
    for group in report.groups {
      for photo in group.photos where photo.isGroupPrimary {
        paths.insert(ClutterStore.canonicalPath(photo.path))
      }
    }
    return paths
  }
}

extension ClutterStore {
  /// 返回经关键词过滤后的相似图片分组列表。
  public var filteredSimilarGroups: [SimilarPhotoGroup] {
    guard let report = similarState.report else { return [] }
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !query.isEmpty else { return report.groups }
    return report.groups.filter { group in
      group.photos.contains { photo in
        photo.fileName.localizedCaseInsensitiveContains(query)
          || photo.path.localizedCaseInsensitiveContains(query)
          || photo.format.localizedCaseInsensitiveContains(query)
      }
    }
  }

  /// 返回当前在并排对比面板中激活的相似照片分组。
  public var activeComparisonGroup: SimilarPhotoGroup? {
    guard let groupID = similarState.activeComparisonGroupID else { return nil }
    return similarState.report?.groups.first { $0.id == groupID }
  }

  /// 返回当前在并排对比面板右侧展示的待复核候选照片。
  public var activeComparisonCandidate: SimilarPhotoItem? {
    guard let group = activeComparisonGroup else { return nil }
    if let candID = similarState.activeComparisonCandidateID,
      let matched = group.photos.first(where: { $0.id == candID && !$0.isGroupPrimary })
    {
      return matched
    }
    return group.redundantPhotos.first
  }

  /// 返回全部相似图片分组中可复核移除的冗余照片总张数。
  public var totalSimilarRedundantCount: Int {
    similarState.report?.redundantPhotoCount ?? 0
  }

  /// 返回全部相似图片分组的预计可释放空间总字节数。
  public var totalSimilarReclaimableBytes: UInt64 {
    similarState.report?.totalReclaimableBytes ?? 0
  }

  /// 返回经过不可绕过主图锁、跨标签主副本锁与每组至少留一护栏校验后的待移入废纸篓照片列表。
  var selectedSimilarTrashTargets: [ClutterTrashTarget] {
    guard let report = similarState.report else { return [] }
    let lockedDuplicates = lockedPrimaryPaths
    var targets: [ClutterTrashTarget] = []

    for group in report.groups {
      var groupCandidates: [ClutterTrashTarget] = []
      for photo in group.photos where similarState.selectedPhotoIDs.contains(photo.id) {
        let canon = Self.canonicalPath(photo.path)
        guard !photo.isGroupPrimary, !photo.isProtected, !lockedDuplicates.contains(canon) else {
          continue
        }
        groupCandidates.append(
          ClutterTrashTarget(
            id: photo.id,
            title: photo.fileName,
            path: canon,
            sizeBytes: photo.sizeBytes
          )
        )
      }
      let maxAllowed = max(0, group.photos.count - 1)
      if groupCandidates.count > maxAllowed {
        targets.append(contentsOf: groupCandidates.prefix(maxAllowed))
      } else {
        targets.append(contentsOf: groupCandidates)
      }
    }

    return Self.deduplicateTrashTargets(targets)
  }

  /// 返回当前已安全勾选待移入废纸篓的相似照片数量。
  public var selectedSimilarCount: Int {
    selectedSimilarTrashTargets.count
  }

  /// 返回当前已安全勾选待移入废纸篓的相似照片预计释放总字节数。
  public var selectedSimilarBytes: UInt64 {
    selectedSimilarTrashTargets.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 校验单张相似照片是否允许被勾选移入废纸篓（严格禁止推荐主图、受保护项、清理或扫描中及组内最后一张）。
  public func canSelectSimilarPhoto(
    _ photo: SimilarPhotoItem,
    in group: SimilarPhotoGroup
  ) -> Bool {
    guard !isAnyTrashing, !similarState.isScanning else { return false }
    guard !photo.isGroupPrimary, !photo.isProtected else { return false }
    guard !isLockedByDuplicatePrimary(path: photo.path) else { return false }
    if similarState.selectedPhotoIDs.contains(photo.id) {
      return true
    }
    let alreadySelectedInGroup = group.photos.filter {
      similarState.selectedPhotoIDs.contains($0.id) && !$0.isGroupPrimary
    }.count
    return alreadySelectedInGroup + 1 < group.photos.count
  }

  /// 切换指定相似照片的待清理勾选态，命中主图或留一护栏时弹出安全提示。
  public func toggleSimilarPhotoSelection(
    _ photo: SimilarPhotoItem,
    in group: SimilarPhotoGroup
  ) {
    guard !isAnyTrashing, !similarState.isScanning else { return }
    guard canSelectSimilarPhoto(photo, in: group) else {
      guardNotice = L10n.tr("clutter.similar.guard.primaryBlocked")
      return
    }
    guardNotice = nil
    similarState.focusedPhotoPath = photo.path
    if similarState.selectedPhotoIDs.contains(photo.id) {
      similarState.selectedPhotoIDs.remove(photo.id)
    } else {
      similarState.selectedPhotoIDs.insert(photo.id)
    }
  }

  /// 勾选当前筛选视图下全部非主图且非受保护的冗余相似照片。
  public func selectAllRedundantSimilarPhotos() {
    guard !isAnyTrashing, !similarState.isScanning else { return }
    guardNotice = nil
    for group in filteredSimilarGroups {
      for photo in group.photos where canSelectSimilarPhoto(photo, in: group) {
        similarState.selectedPhotoIDs.insert(photo.id)
      }
    }
  }

  /// 清空相似图片子标签页的全部勾选状态。
  public func clearSimilarPhotoSelection() {
    guard !isAnyTrashing, !similarState.isScanning else { return }
    guardNotice = nil
    similarState.selectedPhotoIDs.removeAll()
  }

  /// 切换相似度灵敏度并在已有扫描结果时重新执行两阶段聚类扫描。
  public func selectSimilarSensitivity(_ next: SimilarImageSensitivity) {
    guard !isAnyTrashing, similarState.sensitivity != next else { return }
    similarState.sensitivity = next
    if similarState.report != nil {
      startSimilarImagesScan()
    } else {
      similarState.appliedSensitivity = next
    }
  }

  /// 打开或更新指定相似照片分组的并排高清对比面板。
  public func openSimilarComparison(groupID: String, candidateID: String? = nil) {
    guard let group = similarState.report?.groups.first(where: { $0.id == groupID }) else {
      return
    }
    similarState.activeComparisonGroupID = group.id
    if let candidateID,
      let matched = group.photos.first(where: { $0.id == candidateID && !$0.isGroupPrimary })
    {
      similarState.activeComparisonCandidateID = matched.id
      similarState.focusedPhotoPath = matched.path
    } else if let firstCandidate = group.redundantPhotos.first {
      similarState.activeComparisonCandidateID = firstCandidate.id
      similarState.focusedPhotoPath = firstCandidate.path
    } else {
      similarState.activeComparisonCandidateID = nil
      similarState.focusedPhotoPath = group.primaryPhoto?.path
    }
  }

  /// 收起当前展开的并排高清对比面板。
  public func closeSimilarComparison() {
    similarState.activeComparisonGroupID = nil
    similarState.activeComparisonCandidateID = nil
  }

  /// 更新当前键盘焦点照片路径以供空格键 Quick Look 快速预览使用。
  public func focusSimilarPhoto(_ photo: SimilarPhotoItem) {
    similarState.focusedPhotoPath = photo.path
  }

  /// 为当前获得焦点的相似照片拉起原生 macOS Quick Look 预览面板并返回是否存在可预览目标。
  @discardableResult
  public func quickLookFocusedSimilarPhoto() -> Bool {
    let candidatePath =
      similarState.focusedPhotoPath
      ?? activeComparisonCandidate?.path
      ?? filteredSimilarGroups.first?.primaryPhoto?.path
    guard let path = candidatePath, path.hasPrefix("/"),
      FileManager.default.fileExists(atPath: path)
    else {
      return false
    }
    quickLookFile(at: path)
    return true
  }

  /// 启动新的异步两阶段相似图片混合扫描任务并自动取消上一轮未完成扫描。
  public func startSimilarImagesScan() {
    guard !isAnyTrashing else { return }
    cancelSimilarImagesScan(revertPendingSensitivity: false)
    let task = Task { [weak self] in
      guard let self else { return }
      await self.scanSimilarImagesNow()
    }
    similarState.activeScanTask = task
  }

  /// 立即执行 Rust 第一阶段预分桶与 Apple Vision 第二阶段高精度聚类扫描，支持代际防竞态与取消。
  public func scanSimilarImagesNow() async {
    guard !isAnyTrashing else { return }
    if let prevOpID = similarState.activeOperationID {
      _ = engine.cancelOperation(operationID: prevOpID)
    }
    similarState.scanGeneration &+= 1
    let currentGen = similarState.scanGeneration
    let opID = "similar-ui-\(currentGen)-\(UUID().uuidString.prefix(8))"
    let requestedSensitivity = similarState.sensitivity
    similarState.activeOperationID = opID
    similarState.isScanning = true
    similarState.lastError = nil
    guardNotice = nil
    similarState.scanProgress = ScanProgressEvent(
      stage: "init",
      message: L10n.tr("clutter.similar.status.scanning"),
      completedSteps: 0,
      totalSteps: 100,
      discoveredCount: 0
    )

    let roots = scope.scanRoots
    let engineRef = engine

    do {
      let result = try await withTaskCancellationHandler {
        try await engineRef.scanSimilarImages(
          scanRoots: roots,
          sensitivity: requestedSensitivity,
          operationID: opID
        ) { [weak self] event in
          Task { @MainActor [weak self] in
            guard let self, self.similarState.scanGeneration == currentGen else { return }
            self.similarState.scanProgress = event
          }
        }
      } onCancel: {
        _ = engineRef.cancelOperation(operationID: opID)
      }

      guard similarState.scanGeneration == currentGen, !Task.isCancelled else {
        revertSimilarSensitivityIfNeeded(generation: currentGen)
        return
      }
      similarState.report = result
      similarState.appliedSensitivity = requestedSensitivity
      similarState.selectedPhotoIDs.removeAll()
      similarState.activeComparisonGroupID = nil
      similarState.activeComparisonCandidateID = nil
      similarState.focusedPhotoPath = result.groups.first?.primaryPhoto?.path
      similarState.scanProgress = nil
      similarState.isScanning = false
      similarState.activeOperationID = nil
    } catch is CancellationError {
      finishSimilarScanAfterCancel(generation: currentGen)
    } catch {
      guard similarState.scanGeneration == currentGen else { return }
      similarState.sensitivity = similarState.appliedSensitivity
      if !Task.isCancelled {
        similarState.lastError = error.localizedDescription
      }
      similarState.scanProgress = nil
      similarState.isScanning = false
      similarState.activeOperationID = nil
    }
  }

  /// 取消正在运行中的相似图片混合扫描任务并按需恢复灵敏度显示。
  public func cancelSimilarImagesScan(revertPendingSensitivity: Bool = true) {
    similarState.scanGeneration &+= 1
    if let opID = similarState.activeOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    similarState.activeScanTask?.cancel()
    similarState.activeScanTask = nil
    similarState.activeOperationID = nil
    similarState.isScanning = false
    similarState.scanProgress = nil
    if revertPendingSensitivity {
      similarState.sensitivity = similarState.appliedSensitivity
    }
  }

  /// 脱离主线程执行已选冗余相似照片的可逆移入废纸篓操作，立即剪枝分组并持久化记录活动历史。
  public func trashSelectedSimilarPhotos() async -> ClutterTrashSummary {
    let targets = selectedSimilarTrashTargets
    guard !targets.isEmpty, !isAnyTrashing, !similarState.isScanning else {
      return ClutterTrashSummary(movedCount: 0, failedCount: 0, freedBytes: 0)
    }

    similarState.isTrashing = true
    guardNotice = nil
    let engineRef = engine
    let customExecutor = trashExecutor

    let outcome:
      (
        trashedPaths: Set<String>,
        alreadyGonePaths: Set<String>,
        freedBytes: UInt64,
        failures: [TrashFailure]
      ) =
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
                  validatedBy: engineRef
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

    let allRemovedPaths = outcome.trashedPaths.union(outcome.alreadyGonePaths)
    if !allRemovedPaths.isEmpty {
      pruneTrashedSimilarPhotos(allRemovedPaths)
      pruneTrashedPaths(allRemovedPaths)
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

    let summary = ClutterTrashSummary(
      movedCount: outcome.trashedPaths.count,
      failedCount: outcome.failures.count,
      alreadyGoneCount: outcome.alreadyGonePaths.count,
      freedBytes: outcome.freedBytes,
      failures: outcome.failures
    )
    recordSimilarImagesTrashActivity(summary: summary)
    if summary.movedCount > 0 || summary.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .clutter))
    }
    lastTrashSummary = summary
    similarState.isTrashing = false
    return summary
  }

  /// 从相似图片报告中按精确路径及祖先目录前缀剪枝已移入废纸篓照片，维持唯一主图不变量并刷新焦点。
  func pruneTrashedSimilarPhotos(_ trashedPaths: Set<String>) {
    guard let current = similarState.report else { return }
    let normalizedRemoved = WorkspacePathMatcher.normalizeSet(trashedPaths)
    guard !normalizedRemoved.isEmpty else { return }
    let isTrashed: (String) -> Bool = { rawPath in
      WorkspacePathMatcher.matches(rawPath, against: normalizedRemoved)
    }
    var remainingGroups: [SimilarPhotoGroup] = []
    var validIDs = Set<String>()

    for group in current.groups {
      var remaining = group.photos.filter { !isTrashed($0.path) }
      guard remaining.count >= 2 else { continue }
      if !remaining.contains(where: \.isGroupPrimary) {
        remaining[0] = Self.promoteAsPrimary(remaining[0])
      }
      for photo in remaining {
        validIDs.insert(photo.id)
      }
      let reclaimable =
        remaining
        .filter { !$0.isGroupPrimary && !$0.isProtected }
        .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let primaryID = remaining.first(where: \.isGroupPrimary)?.id ?? remaining[0].id
      remainingGroups.append(
        SimilarPhotoGroup(
          id: group.id,
          photos: remaining,
          primaryPhotoID: primaryID,
          reclaimableBytes: reclaimable,
          averageSimilarity: group.averageSimilarity
        )
      )
    }

    similarState.selectedPhotoIDs.formIntersection(validIDs)
    if let focused = similarState.focusedPhotoPath, isTrashed(focused) {
      similarState.focusedPhotoPath = remainingGroups.first?.primaryPhoto?.path
    }
    let totalBytes = remainingGroups.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    similarState.report = SimilarImagesReport(
      scannedRoots: current.scannedRoots,
      totalImagesScanned: current.totalImagesScanned,
      groups: remainingGroups,
      totalReclaimableBytes: totalBytes,
      warnings: current.warnings,
      durationMs: current.durationMs
    )
    syncComparisonSelectionAfterPrune(remainingGroups: remainingGroups)
  }

  /// 将剩余照片副本提升为组内唯一推荐保留主图以维持 isGroupPrimary 唯一不变量。
  private static func promoteAsPrimary(_ photo: SimilarPhotoItem) -> SimilarPhotoItem {
    SimilarPhotoItem(
      id: photo.id,
      path: photo.path,
      fileName: photo.fileName,
      sizeBytes: photo.sizeBytes,
      width: photo.width,
      height: photo.height,
      capturedEpochSecs: photo.capturedEpochSecs,
      modifiedEpochSecs: photo.modifiedEpochSecs,
      sharpnessScore: photo.sharpnessScore,
      exifScore: photo.exifScore,
      qualityScore: photo.qualityScore,
      isGroupPrimary: true,
      distanceFromPrimary: 0.0,
      format: photo.format,
      isProtected: photo.isProtected
    )
  }

  /// 在分组剪枝后同步并排对比面板焦点，防止保留已删除照片的悬空引用。
  private func syncComparisonSelectionAfterPrune(remainingGroups: [SimilarPhotoGroup]) {
    guard let groupID = similarState.activeComparisonGroupID else { return }
    guard let activeGroup = remainingGroups.first(where: { $0.id == groupID }) else {
      closeSimilarComparison()
      return
    }
    if let candID = similarState.activeComparisonCandidateID,
      !activeGroup.photos.contains(where: { $0.id == candID })
    {
      similarState.activeComparisonCandidateID = activeGroup.redundantPhotos.first?.id
    }
  }

  /// 将相似图片废纸篓清理结果持久化写入核心引擎 SQLite 操作历史记录；全项已不存在时不写入空流水。
  private func recordSimilarImagesTrashActivity(summary: ClutterTrashSummary) {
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
        action: "clean_similar_images",
        title: L10n.tr("clutter.similar.activity.title"),
        detail: detail,
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.movedCount),
        status: status
      )
    )
  }

  /// 在检测到取消中止时按代际安全复位相似图片扫描状态。
  private func finishSimilarScanAfterCancel(generation: UInt64) {
    guard similarState.scanGeneration == generation else { return }
    similarState.sensitivity = similarState.appliedSensitivity
    similarState.scanProgress = nil
    similarState.isScanning = false
    similarState.activeOperationID = nil
  }

  /// 若当前扫描代际仍生效则回滚未成功应用的灵敏度档位。
  private func revertSimilarSensitivityIfNeeded(generation: UInt64) {
    guard similarState.scanGeneration == generation else { return }
    similarState.sensitivity = similarState.appliedSensitivity
  }
}
