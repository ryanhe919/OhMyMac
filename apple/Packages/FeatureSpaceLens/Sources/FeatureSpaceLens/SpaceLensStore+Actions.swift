// 扩展空间透镜状态容器的选中下钻、跨层级待清理队列管理、Quick Look 预览与废纸篓执行能力。

import Foundation
import OhMyMacCore

extension SpaceLensStore {
  /// 单击气泡或树图图块时保持焦点选中以便操作底部动作条，再次点击已选中目录时下钻进入。
  public func handleCanvasSingleClick(_ node: SpaceLensNode) {
    noticeMessage = nil
    if selectedNodeID == node.id && node.kind == .directory && node.hasChildren {
      loadLevel(at: node.path)
      return
    }
    selectedNodeID = node.id
  }

  /// 双击气泡或树图图块时对目录执行下钻浏览，对可移除文件与应用包切换待清理队列状态。
  public func handleCanvasDoubleClick(_ node: SpaceLensNode) {
    selectedNodeID = node.id
    noticeMessage = nil
    if node.canDrillDown {
      loadLevel(at: node.path)
      return
    }
    if node.canQueueForTrash {
      toggleQueueItem(for: node)
    } else {
      noticeMessage = L10n.tr("spaceLens.queue.protectedRefused", node.displayTitle)
    }
  }

  /// 点击列表行时执行下钻浏览（目录）或切换待清理队列（可移除文件与应用包）。
  public func handlePrimaryNodeActivation(_ node: SpaceLensNode) {
    selectedNodeID = node.id
    noticeMessage = nil
    if node.kind == .directory && node.hasChildren {
      loadLevel(at: node.path)
      return
    }
    if node.canQueueForTrash {
      toggleQueueItem(for: node)
    } else {
      noticeMessage = L10n.tr("spaceLens.queue.protectedRefused", node.displayTitle)
    }
  }

  /// 显式下钻进入支持展开的目录或应用包节点。
  public func drillDown(into node: SpaceLensNode) {
    guard node.canDrillDown else { return }
    noticeMessage = nil
    loadLevel(at: node.path)
  }

  /// 通过面包屑直接跳转到任意祖先目录层级。
  public func navigate(to path: String) {
    noticeMessage = nil
    loadLevel(at: path)
  }

  /// 返回当前目录的上一级父目录。
  public func navigateUp() {
    guard let parent = currentLevel?.parentPath else { return }
    noticeMessage = nil
    loadLevel(at: parent)
  }

  /// 切换指定节点在右侧待清理清单中的勾选状态，严禁受保护、受限未读与聚合节点入队。
  public func toggleQueueItem(for node: SpaceLensNode) {
    mutateCleanQueue(for: node, removeIfPresent: true)
  }

  /// 将可移除节点加入跨层级待清理清单，自动去重、折叠子孙并拒绝受限或受保护目录。
  public func addToQueue(_ node: SpaceLensNode) {
    mutateCleanQueue(for: node, removeIfPresent: false)
  }

  /// 统一执行待清理队列的安全守卫、规范路径去重、祖先覆盖检测与子孙折叠入队逻辑。
  private func mutateCleanQueue(for node: SpaceLensNode, removeIfPresent: Bool) {
    guard !isMovingToTrash else { return }
    guard node.canQueueForTrash else {
      noticeMessage = L10n.tr("spaceLens.queue.protectedRefused", node.displayTitle)
      return
    }
    let target = WorkspacePathMatcher.normalize(node.path)
    guard !target.isEmpty else { return }
    if let existingIdx = cleanQueue.firstIndex(where: {
      WorkspacePathMatcher.normalize($0.path) == target
    }) {
      if removeIfPresent {
        cleanQueue.remove(at: existingIdx)
        if cleanQueue.isEmpty && isConfirmingTrash {
          isConfirmingTrash = false
        }
        noticeMessage = nil
      }
      return
    }
    if let covering = coveringQueuedAncestor(of: target) {
      noticeMessage = L10n.tr("spaceLens.queue.coveredByAncestor", covering.name)
      return
    }
    cleanQueue.removeAll { existing in
      Self.isAncestor(target, of: WorkspacePathMatcher.normalize(existing.path))
    }
    cleanQueue.append(SpaceLensQueueItem(node: node))
    cleanQueue.sort { lhs, rhs in
      lhs.sizeBytes != rhs.sizeBytes ? lhs.sizeBytes > rhs.sizeBytes : lhs.path < rhs.path
    }
    noticeMessage = nil
  }

  /// 从右侧待清理清单中移除指定路径条目。
  public func removeFromQueue(path: String) {
    guard !isMovingToTrash else { return }
    let target = WorkspacePathMatcher.normalize(path)
    guard !target.isEmpty else { return }
    cleanQueue.removeAll { WorkspacePathMatcher.normalize($0.path) == target }
    if cleanQueue.isEmpty && isConfirmingTrash {
      isConfirmingTrash = false
    }
  }

  /// 清空右侧待清理清单中所有已暂存条目。
  public func clearQueue() {
    guard !isMovingToTrash else { return }
    cleanQueue.removeAll()
    isConfirmingTrash = false
  }

  /// 为当前悬停或选中的真实磁盘节点触发原生 Quick Look 预览。
  @discardableResult
  public func previewFocusedNodeInQuickLook() -> Bool {
    guard let node = focusedNode, node.kind != .otherAggregated else {
      return false
    }
    return quickLookHandler(node.path)
  }

  /// 为指定绝对路径触发原生 Quick Look 预览面板。
  @discardableResult
  public func previewInQuickLook(path: String) -> Bool {
    quickLookHandler(path)
  }

  /// 在 macOS Finder 中定位并高亮选中目标路径。
  public func revealInFinder(path: String) {
    revealInFinderHandler(path)
  }

  /// 弹出原生目录选择器并在用户确认后立即启动该文件夹的空间透镜扫描。
  public func chooseCustomFolderAndScan() {
    guard !isMovingToTrash else { return }
    let picked = folderPickerHandler(L10n.tr("spaceLens.folder.pickerTitle"), selectedRootPath)
    guard let picked, !picked.isEmpty else { return }
    startScan(rootPath: picked)
  }

  /// 请求弹出废纸篓安全移除确认提示框。
  public func requestTrashConfirmation() {
    guard !cleanQueue.isEmpty, !isMovingToTrash else { return }
    isConfirmingTrash = true
  }

  /// 在后台线程经由引擎安全护栏校验并可逆移入废纸篓，随后剪枝目录树并记录准确活动状态。
  public func executeMoveQueueToTrash() async {
    guard !cleanQueue.isEmpty, !isMovingToTrash else { return }
    isConfirmingTrash = false
    isMovingToTrash = true
    errorMessage = nil
    noticeMessage = nil
    defer { isMovingToTrash = false }

    let capturedSessionID = summary?.sessionID
    let items = cleanQueue.filter { $0.kind != .otherAggregated }
    let coreEngine = engine
    let mover = trashMover

    let outcome = await Task.detached(priority: .userInitiated) {
      var movedPaths: [String] = []
      var alreadyGonePaths: [String] = []
      var freedBytes: UInt64 = 0
      var failures: [TrashFailure] = []
      for item in items {
        do {
          _ = try mover(item.path, coreEngine)
          movedPaths.append(item.path)
          freedBytes = freedBytes &+ item.sizeBytes
        } catch {
          if MacOSHostServices.isFileNotFoundError(error) {
            alreadyGonePaths.append(item.path)
          } else {
            failures.append(TrashFailure(path: item.path, reason: error.localizedDescription))
          }
        }
      }
      return TrashExecutionReport(
        movedCount: movedPaths.count,
        freedBytes: freedBytes,
        movedPaths: movedPaths,
        failures: failures,
        alreadyGoneCount: alreadyGonePaths.count,
        alreadyGonePaths: alreadyGonePaths
      )
    }.value

    await applyTrashOutcome(outcome, sessionID: capturedSessionID)
  }

  /// 订阅全局跨模块状态变更总线以同步外部文件移除、云盘驱逐、清空废纸篓与外置卷弹出。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      if case .volumeEjected(_, let mountPaths) = event {
        self.handleVolumeEjected(mountPaths: mountPaths)
        return
      }
      guard !self.isMovingToTrash else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard !self.isScanning, source != .spaceLens, !paths.isEmpty else { return }
        self.applyExternalRemovedPaths(paths)
      case .cloudFilesEvicted(let paths):
        guard !self.isScanning, !paths.isEmpty else { return }
        self.applyExternalRemovedPaths(paths)
      case .trashEmptied:
        guard !self.isScanning else { return }
        self.handleTrashEmptied()
      default:
        break
      }
    }
  }

  /// 当外部模块或粉碎机删除路径后，原地剔除队列失效项、刷新会话摘要并重载存活层级目录视图。
  private func applyExternalRemovedPaths(_ removedPaths: Set<String>) {
    let normalized = WorkspacePathMatcher.normalizeSet(removedPaths)
    guard !normalized.isEmpty else { return }
    cleanQueue.removeAll { WorkspacePathMatcher.matches($0.path, against: normalized) }
    if cleanQueue.isEmpty && isConfirmingTrash {
      isConfirmingTrash = false
    }
    if summary != nil, let refreshedSummary = engine.spaceLensSessionSummary() {
      self.summary = refreshedSummary
    }
    if let rootPath = summary?.rootPath {
      reloadSurvivingLevel(afterRemoving: normalized, fallbackRoot: rootPath)
    }
  }

  /// 响应清空废纸篓事件刷新最新会话摘要，并在当前浏览根目录、主目录或废纸篓时重载当前层级。
  private func handleTrashEmptied() {
    guard summary != nil else { return }
    if let refreshedSummary = engine.spaceLensSessionSummary() {
      self.summary = refreshedSummary
    }
    let currentRaw = currentLevel?.currentPath ?? summary?.rootPath ?? ""
    let currentNorm = WorkspacePathMatcher.normalize(currentRaw)
    let homeNorm = WorkspacePathMatcher.normalize(
      FileManager.default.homeDirectoryForCurrentUser.path
    )
    let rootNorm = WorkspacePathMatcher.normalize(summary?.rootPath ?? "")
    let shouldReload =
      currentNorm == "/"
      || currentNorm == homeNorm
      || (!rootNorm.isEmpty && currentNorm == rootNorm)
      || Self.isTrashDirectoryPath(currentNorm)
    if shouldReload, !currentRaw.isEmpty {
      loadLevel(at: currentRaw)
    }
  }

  /// 响应外置卷弹出事件移除失效队列项，若当前根目录或会话位于被弹出卷下则重置回主目录。
  private func handleVolumeEjected(mountPaths: Set<String>) {
    let normalizedMounts = WorkspacePathMatcher.normalizeSet(mountPaths)
    guard !normalizedMounts.isEmpty else { return }
    cleanQueue.removeAll { WorkspacePathMatcher.matches($0.path, against: normalizedMounts) }
    if cleanQueue.isEmpty && isConfirmingTrash {
      isConfirmingTrash = false
    }
    let rootEjected = WorkspacePathMatcher.matches(selectedRootPath, against: normalizedMounts)
    let summaryEjected =
      summary.map { WorkspacePathMatcher.matches($0.rootPath, against: normalizedMounts) }
      ?? false
    if rootEjected || summaryEjected {
      if isScanning {
        cancelScan()
      }
      summary = nil
      currentLevel = nil
      cleanQueue.removeAll()
      hoveredNodeID = nil
      selectedNodeID = nil
      isConfirmingTrash = false
      selectedRootPath = WorkspacePathMatcher.normalize(
        FileManager.default.homeDirectoryForCurrentUser.path
      )
    }
  }

  /// 判断规范化路径是否指向用户或外置卷废纸篓目录及其子路径。
  private static func isTrashDirectoryPath(_ normalizedPath: String) -> Bool {
    normalizedPath.hasSuffix("/.Trash")
      || normalizedPath.contains("/.Trash/")
      || normalizedPath.hasSuffix("/.Trashes")
      || normalizedPath.contains("/.Trashes/")
  }

  /// 将后台废纸篓执行报告同步到内存目录树剪枝、单次跨模块对账、当前层级视图与顶部反馈提示。
  private func applyTrashOutcome(_ report: TrashExecutionReport, sessionID: String?) async {
    let allRemovedPaths = report.movedPaths + report.alreadyGonePaths
    let removedSet = WorkspacePathMatcher.normalizeSet(allRemovedPaths)
    cleanQueue.removeAll { WorkspacePathMatcher.matches($0.path, against: removedSet) }
    if cleanQueue.isEmpty && isConfirmingTrash {
      isConfirmingTrash = false
    }

    let failedCount = UInt32(min(report.failures.count, Int(UInt32.max)))
    var didReconcile = false
    if let sessionID, !report.movedPaths.isEmpty || failedCount > 0 {
      do {
        let coreEngine = engine
        let updated = try await Task.detached(priority: .userInitiated) {
          try coreEngine.pruneSpaceLensPaths(
            sessionID: sessionID,
            removedPaths: allRemovedPaths,
            failedCount: failedCount
          )
        }.value
        summary = updated
        didReconcile = true
        if !removedSet.isEmpty {
          reloadSurvivingLevel(afterRemoving: removedSet, fallbackRoot: updated.rootPath)
        }
      } catch {
        errorMessage = error.localizedDescription
      }
    } else if !allRemovedPaths.isEmpty {
      await reconcileRemovedPathsInBackground(allRemovedPaths)
      didReconcile = true
      if summary != nil, let refreshedSummary = engine.spaceLensSessionSummary() {
        summary = refreshedSummary
      }
      if let rootPath = summary?.rootPath {
        reloadSurvivingLevel(afterRemoving: removedSet, fallbackRoot: rootPath)
      }
    }

    if !allRemovedPaths.isEmpty {
      if !didReconcile {
        await reconcileRemovedPathsInBackground(allRemovedPaths)
      }
      mutationBus.publish(
        .filesRemoved(
          source: .spaceLens,
          itemIDs: [],
          paths: removedSet,
          movedToTrash: report.movedCount > 0
        )
      )
    }
    if report.movedCount > 0 || !report.failures.isEmpty {
      mutationBus.publish(.activityRecorded(source: .spaceLens))
    }

    applyTrashFeedback(report: report)
  }

  /// 在后台工作线程调用核心引擎单次对账以同步跨模块清理、智能养护与空间透镜快照。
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

  /// 根据废纸篓执行统计刷新顶部反馈提示或错误文案。
  private func applyTrashFeedback(report: TrashExecutionReport) {
    let alreadySuffix =
      report.alreadyGoneCount > 0
      ? L10n.tr("sync.alreadyGone.suffix", Int64(report.alreadyGoneCount)) : ""
    if report.failures.isEmpty && report.movedCount > 0 {
      noticeMessage =
        L10n.tr(
          "spaceLens.trash.completed",
          Int64(report.movedCount),
          SpaceLensFormatting.formatBytes(report.freedBytes)
        ) + alreadySuffix
    } else if report.failures.isEmpty && report.alreadyGoneCount > 0 {
      noticeMessage = L10n.tr("sync.alreadyGone.only", Int64(report.alreadyGoneCount))
    } else if report.movedCount > 0 {
      let firstReason = report.failures.first?.reason ?? ""
      noticeMessage =
        L10n.tr(
          "spaceLens.trash.partial",
          Int64(report.movedCount),
          SpaceLensFormatting.formatBytes(report.freedBytes),
          Int64(report.failures.count),
          firstReason
        ) + alreadySuffix
    } else if let firstFailure = report.failures.first {
      errorMessage = L10n.tr("spaceLens.trash.failed", firstFailure.reason)
    }
  }

  /// 在路径被移入废纸篓后刷新当前目录视图，使用统一路径规范化回退至最近存活祖先。
  private func reloadSurvivingLevel(afterRemoving movedSet: Set<String>, fallbackRoot: String) {
    let breadcrumbs = currentLevel?.breadcrumbs ?? []
    let candidatePaths = breadcrumbs.reversed().map(\.path) + [fallbackRoot]
    for path in candidatePaths {
      let norm = WorkspacePathMatcher.normalize(path)
      if norm.isEmpty || !WorkspacePathMatcher.matches(norm, against: movedSet) {
        loadLevel(at: path)
        return
      }
    }
    loadLevel(at: fallbackRoot)
  }
}
