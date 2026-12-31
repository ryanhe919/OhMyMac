// 扩展文件粉碎机状态容器的执行结果应用、取消重同步、底层对账与跨模块总线事件订阅能力。

import Foundation
import OhMyMacCore

extension ShredderStore {
  /// 将底层粉碎执行结果同步到剩余列表、逐项错误表与语义化反馈横幅，并在取消后重扫剩余项。
  func applyExecutionResult(
    _ result: Result<ShredExecutionReport, Error>,
    wasCancelled: Bool
  ) async {
    switch result {
    case .success(let report):
      await applySuccessReport(report)
    case .failure(let error):
      if wasCancelled || error is CancellationError || Self.isRustCancellationError(error) {
        outcomeBannerSeverity = .warning
        noticeMessage = L10n.tr("shredder.outcome.cancelled")
        errorMessage = nil
        await resyncTargetsAfterCancel()
      } else {
        outcomeBannerSeverity = .error
        errorMessage = error.localizedDescription
      }
    }
  }

  /// 应用成功、已不存在同步或部分失败的粉碎报告，先完成底层对账再向跨模块总线广播已移除路径。
  func applySuccessReport(_ report: ShredExecutionReport) async {
    lastOutcome = report
    let succeededRaw = report.outcomes.filter(\.succeeded).map(\.path)
    let alreadyGoneRaw = report.outcomes
      .filter { !$0.succeeded && Self.isAlreadyGoneOutcome($0) }
      .map(\.path)
    let allRemovedRaw = succeededRaw + alreadyGoneRaw
    let removedNormSet = WorkspacePathMatcher.normalizeSet(allRemovedRaw)
    targets.removeAll { WorkspacePathMatcher.matches($0.path, against: removedNormSet) }

    var failedMap: [String: String] = [:]
    var realFailedCount = 0
    for item in report.outcomes where !item.succeeded && !Self.isAlreadyGoneOutcome(item) {
      realFailedCount += 1
      if let err = item.error, !err.isEmpty {
        let norm = WorkspacePathMatcher.normalize(item.path)
        failedMap[norm.isEmpty ? item.path : norm] = err
      }
    }
    lastItemErrorsByPath = failedMap

    if !allRemovedRaw.isEmpty {
      if !alreadyGoneRaw.isEmpty {
        await reconcileRemovedPathsInBackground(alreadyGoneRaw)
      }
      mutationBus.publish(
        .filesRemoved(
          source: .shredder,
          itemIDs: [],
          paths: removedNormSet,
          movedToTrash: false
        )
      )
    }
    if report.shreddedCount > 0 || realFailedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .shredder))
    }

    applyOutcomeBanner(
      report: report,
      alreadyGoneCount: alreadyGoneRaw.count,
      realFailedCount: realFailedCount
    )
  }

  /// 订阅全局跨模块状态变更总线，同步裁剪外部删除、云盘驱逐或卷弹出涉及的待粉碎与确认快照目标。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .shredder, !paths.isEmpty else { return }
        self.handleExternalRemovedPaths(paths)
      case .cloudFilesEvicted(let paths):
        guard !paths.isEmpty else { return }
        self.handleExternalRemovedPaths(paths)
      case .volumeEjected(_, let mountPaths):
        guard !mountPaths.isEmpty else { return }
        self.handleExternalRemovedPaths(mountPaths)
      default:
        break
      }
    }
  }

  /// 接收外部移除或驱逐路径，在粉碎进行中先暂存待补裁集合以免静默丢失事件。
  func handleExternalRemovedPaths(_ paths: Set<String>) {
    let normalized = WorkspacePathMatcher.normalizeSet(paths)
    guard !normalized.isEmpty else { return }
    if isShredding {
      pendingExternalRemovedPaths.formUnion(normalized)
      return
    }
    pruneExternalRemovedPaths(normalized)
  }

  /// 在粉碎流程结束后补裁执行期间暂存的外部移除或云盘驱逐路径。
  func drainPendingExternalRemovedPaths() {
    guard !pendingExternalRemovedPaths.isEmpty else { return }
    let deferred = pendingExternalRemovedPaths
    pendingExternalRemovedPaths.removeAll()
    pruneExternalRemovedPaths(deferred)
  }

  /// 从待粉碎目标列表、失败明细与已冻结确认快照中裁剪外部移除或驱逐的路径。
  private func pruneExternalRemovedPaths(_ normalized: Set<String>) {
    targets.removeAll { WorkspacePathMatcher.matches($0.path, against: normalized) }
    lastItemErrorsByPath = lastItemErrorsByPath.filter {
      !WorkspacePathMatcher.matches($0.key, against: normalized)
    }
    if !confirmedTargetsSnapshot.isEmpty {
      confirmedTargetsSnapshot.removeAll {
        WorkspacePathMatcher.matches($0.path, against: normalized)
      }
      if isConfirmSheetPresented && confirmedTargetsSnapshot.isEmpty {
        dismissConfirmationSheet()
      }
    }
  }

  /// 在粉碎被中途取消后重新预检列表，对已部分销毁的目标完成底层对账并广播文件移除与活动事件。
  func resyncTargetsAfterCancel() async {
    guard !targets.isEmpty else { return }
    let paths = targets.map(\.path)
    beginInspection()
    defer { endInspection() }
    guard let plan = try? await engine.inspectShredTargets(paths: paths) else { return }

    let surviving = plan.targets.filter { !Self.isMissingFileReason($0.blockReason) }
    let survivingNorm = WorkspacePathMatcher.normalizeSet(surviving.map(\.path))
    var removedRaw: [String] = []
    var seenRemovedNorm = Set<String>()
    for target in plan.targets where Self.isMissingFileReason(target.blockReason) {
      let norm = WorkspacePathMatcher.normalize(target.path)
      if norm.isEmpty || seenRemovedNorm.insert(norm).inserted {
        removedRaw.append(target.path)
      }
    }
    for originalPath in paths {
      let norm = WorkspacePathMatcher.normalize(originalPath)
      if !norm.isEmpty, !survivingNorm.contains(norm), seenRemovedNorm.insert(norm).inserted {
        removedRaw.append(originalPath)
      }
    }
    targets = surviving

    guard !removedRaw.isEmpty else { return }
    let removedNorm = WorkspacePathMatcher.normalizeSet(removedRaw)
    lastItemErrorsByPath = lastItemErrorsByPath.filter {
      !WorkspacePathMatcher.matches($0.key, against: removedNorm)
    }
    await reconcileRemovedPathsInBackground(removedRaw)
    mutationBus.publish(
      .filesRemoved(
        source: .shredder,
        itemIDs: [],
        paths: removedNorm,
        movedToTrash: false
      )
    )
    mutationBus.publish(.activityRecorded(source: .shredder))
  }

  /// 在后台工作线程完成核心引擎对账并等待返回，防止下游订阅方读取过时缓存快照。
  private func reconcileRemovedPathsInBackground(_ removedPaths: [String]) async {
    let coreEngine = engine
    await Task.detached(priority: .utility) {
      _ = try? coreEngine.reconcileRemovedPaths(
        removedIDs: [],
        removedPaths: removedPaths,
        trashEmptied: false
      )
    }.value
  }

  /// 按成功数、已不存在同步数与真实失败数更新顶部语义化结果横幅与严重级别。
  private func applyOutcomeBanner(
    report: ShredExecutionReport,
    alreadyGoneCount: Int,
    realFailedCount: Int
  ) {
    let unlockedCount = report.outcomes.filter { $0.succeeded && $0.unlockedImmutable }.count
    let alreadySuffix =
      alreadyGoneCount == 0
      ? "" : L10n.tr("sync.alreadyGone.suffix", Int64(alreadyGoneCount))
    if report.shreddedCount > 0 {
      var message = L10n.tr(
        "shredder.outcome.completed",
        Int64(report.shreddedCount),
        SpaceLensFormatting.formatBytes(report.totalShreddedBytes)
      )
      if unlockedCount > 0 {
        message += L10n.tr("shredder.outcome.unlockedSuffix", Int64(unlockedCount))
      }
      if realFailedCount > 0 {
        message += L10n.tr("shredder.outcome.partialSuffix", Int64(realFailedCount))
        outcomeBannerSeverity = .warning
      } else {
        outcomeBannerSeverity = .success
      }
      noticeMessage = message + alreadySuffix
    } else if alreadyGoneCount > 0 && realFailedCount == 0 {
      outcomeBannerSeverity = .success
      noticeMessage = L10n.tr("sync.alreadyGone.only", Int64(alreadyGoneCount))
    } else {
      let firstErr =
        report.outcomes.first(where: { $0.error != nil && !Self.isAlreadyGoneOutcome($0) })?.error
        ?? report.warnings.first
        ?? L10n.tr("shredder.error.confirmationRequired")
      outcomeBannerSeverity = .error
      errorMessage = L10n.tr("shredder.outcome.failed", firstErr)
    }
  }

  /// 判断单条粉碎失败回执是否仅由目标文件在执行前已被移除导致。
  static func isAlreadyGoneOutcome(_ item: ShredItemOutcome) -> Bool {
    isMissingFileReason(item.error)
  }

  /// 判断预检拦截或执行错误文案是否指示文件已不存在于磁盘。
  static func isMissingFileReason(_ reason: String?) -> Bool {
    guard let reason else { return false }
    return reason.localizedCaseInsensitiveContains("no such file or directory")
      || reason.contains("已不存在")
      || reason.contains("已被移除")
  }

  /// 判断底层 Rust 返回的错误文案是否代表粉碎操作主动取消。
  static func isRustCancellationError(_ error: Error) -> Bool {
    let lower = error.localizedDescription.lowercased()
    return lower.contains("shredder operation cancelled")
      || lower.contains("shredder inspection cancelled")
  }
}
