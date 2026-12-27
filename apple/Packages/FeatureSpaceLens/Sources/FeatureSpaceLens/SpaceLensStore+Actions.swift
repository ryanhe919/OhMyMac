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
    guard !isMovingToTrash else { return }
    guard node.canQueueForTrash else {
      noticeMessage = L10n.tr("spaceLens.queue.protectedRefused", node.displayTitle)
      return
    }
    let target = Self.normalizePath(node.path)
    if let existingIdx = cleanQueue.firstIndex(where: { Self.normalizePath($0.path) == target }) {
      cleanQueue.remove(at: existingIdx)
      noticeMessage = nil
      return
    }
    if let covering = coveringQueuedAncestor(of: target) {
      noticeMessage = L10n.tr("spaceLens.queue.coveredByAncestor", covering.name)
      return
    }
    addToQueue(node)
  }

  /// 将可移除节点加入跨层级待清理清单，自动去重、折叠子孙并拒绝受限或受保护目录。
  public func addToQueue(_ node: SpaceLensNode) {
    guard !isMovingToTrash else { return }
    guard node.canQueueForTrash else {
      noticeMessage = L10n.tr("spaceLens.queue.protectedRefused", node.displayTitle)
      return
    }
    let target = Self.normalizePath(node.path)
    if isDirectlyQueued(target) {
      return
    }
    if let covering = coveringQueuedAncestor(of: target) {
      noticeMessage = L10n.tr("spaceLens.queue.coveredByAncestor", covering.name)
      return
    }
    cleanQueue.removeAll { existing in
      Self.isAncestor(target, of: Self.normalizePath(existing.path))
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
    let target = Self.normalizePath(path)
    cleanQueue.removeAll { Self.normalizePath($0.path) == target }
  }

  /// 清空右侧待清理清单中所有已暂存条目。
  public func clearQueue() {
    guard !isMovingToTrash else { return }
    cleanQueue.removeAll()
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

  /// 订阅全局跨模块状态变更总线以同步移除队列死项并刷新底层已剪枝的空间透镜目录视图。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self, !self.isScanning, !self.isMovingToTrash else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .spaceLens, !paths.isEmpty else { return }
        self.applyExternalRemovedPaths(paths)
      case .cloudFilesEvicted(let paths):
        guard !paths.isEmpty else { return }
        self.applyExternalRemovedPaths(paths)
      default:
        break
      }
    }
  }

  /// 当外部模块或粉碎机删除路径后，原地剔除待清理队列失效项并刷新当前层级目录视图。
  private func applyExternalRemovedPaths(_ removedPaths: Set<String>) {
    let normalized = WorkspacePathMatcher.normalizeSet(removedPaths)
    guard !normalized.isEmpty else { return }
    cleanQueue.removeAll { WorkspacePathMatcher.matches($0.path, against: normalized) }
    if let rootPath = summary?.rootPath {
      reloadSurvivingLevel(afterRemoving: normalized, fallbackRoot: rootPath)
    }
  }

  /// 将后台废纸篓执行报告同步到内存目录树剪枝、跨模块缓存、当前层级视图与顶部反馈提示。
  private func applyTrashOutcome(_ report: TrashExecutionReport, sessionID: String?) async {
    let allRemovedPaths = report.movedPaths + report.alreadyGonePaths
    let removedSet = WorkspacePathMatcher.normalizeSet(allRemovedPaths)
    cleanQueue.removeAll { WorkspacePathMatcher.matches($0.path, against: removedSet) }

    let failedCount = UInt32(min(report.failures.count, Int(UInt32.max)))
    if let sessionID, !report.movedPaths.isEmpty || failedCount > 0 {
      do {
        let updated = try engine.pruneSpaceLensPaths(
          sessionID: sessionID,
          removedPaths: allRemovedPaths,
          failedCount: failedCount
        )
        summary = updated
        if !removedSet.isEmpty {
          reloadSurvivingLevel(afterRemoving: removedSet, fallbackRoot: updated.rootPath)
        }
      } catch {
        errorMessage = error.localizedDescription
      }
    } else if !removedSet.isEmpty {
      let coreEngine = engine
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: allRemovedPaths,
          trashEmptied: false
        )
      }.value
      if let rootPath = summary?.rootPath {
        reloadSurvivingLevel(afterRemoving: removedSet, fallbackRoot: rootPath)
      }
    }

    if !allRemovedPaths.isEmpty {
      let coreEngine = engine
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: allRemovedPaths,
          trashEmptied: false
        )
      }.value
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

  /// 在路径被移入废纸篓后刷新当前目录视图，若当前目录自身已被移除则自动回退至最近存活祖先。
  private func reloadSurvivingLevel(afterRemoving movedSet: Set<String>, fallbackRoot: String) {
    let breadcrumbs = currentLevel?.breadcrumbs ?? []
    let candidatePaths = breadcrumbs.reversed().map(\.path) + [fallbackRoot]
    for path in candidatePaths {
      let norm = Self.normalizePath(path)
      let removed = movedSet.contains { removedPath in
        removedPath == norm || Self.isAncestor(removedPath, of: norm)
      }
      if !removed {
        loadLevel(at: norm)
        return
      }
    }
    loadLevel(at: fallbackRoot)
  }
}
