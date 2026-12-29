// 安全移入废纸篓确认、运行中应用保护与全局空间选择逻辑。

import Foundation
import OhMyMacCore

/// 封装单次废纸篓迁移完成后用于跨模块广播与本地缓存失效的真实生效摘要。
private struct TrashSyncSummary {
  let removedBinaries: Bool
  let removedNormalizedPaths: Set<String>
  let removedLaunchPaths: Set<String>
}

extension SoftwareStore {
  private static let resettableCategories: Set<ArtifactCategory> = [  // 重置应用允许清理分类
    .preferences,
    .cache,
    .logs,
    .userData,
    .container,
    .groupContainer,
    .shipItUpdater,
  ]

  /// 判断指定应用是否满足一键数据重置条件（单一真源委托给 SoftwareItem.canResetAppData）。
  public static func canResetApp(_ item: SoftwareItem) -> Bool {
    item.canResetAppData
  }

  /// 发起显式一键应用重置流程：严禁移除应用本体，仅将偏好、缓存与用户数据提交废纸篓确认。
  public func requestResetApp(_ item: SoftwareItem) async {
    guard !isUpgrading, !isMovingToTrash else {
      lastError = L10n.tr("store.error.upgradeRunningBeforeTrash")
      return
    }
    guard item.canResetAppData else {
      lastError = L10n.tr("store.error.resetProtectedApp", item.name)
      return
    }

    await loadBreakdown(for: item, force: true)
    guard let breakdown = breakdowns[item.id] else {
      lastError = L10n.tr("store.error.noResettableFiles", item.name)
      return
    }

    let resetArtifacts = Self.filterResettableArtifacts(for: item, from: breakdown.artifacts)
    guard !resetArtifacts.isEmpty else {
      lastError = L10n.tr("store.error.noResettableFiles", item.name)
      return
    }

    await prepareTrashConfirmation(
      artifacts: resetArtifacts,
      title: L10n.tr("cleaner.confirm.resetTitle", item.name),
      subtitle: L10n.tr("cleaner.confirm.resetSubtitle"),
      isDestructiveUninstall: false,
      isDestructiveReset: true,
      relatedApps: [item]
    )
  }

  /// 过滤出可安全用于应用重置的精确关联数据，严格排除 .app 本体、包内路径及包含应用的父目录。
  public static func filterResettableArtifacts(
    for item: SoftwareItem,
    from artifacts: [AssociatedArtifact]
  ) -> [AssociatedArtifact] {
    guard item.canResetAppData else {
      return []
    }
    return artifacts.filter { artifact in
      guard artifact.category != .appBinary,
        Self.resettableCategories.contains(artifact.category),
        artifact.confidence == .exact,
        artifact.isSelectableForRemoval
      else {
        return false
      }
      return !Self.pathOverlapsAppBundle(artifact.path, item: item)
    }
  }

  /// 按 APFS 大小写不敏感与符号链接规范路径检测候选路径是否与应用包重合、为其子路径或为其父目录。
  public static func pathOverlapsAppBundle(_ artifactPath: String, item: SoftwareItem) -> Bool {
    let bundleVariants = [item.installPath, item.resolvedPath]
      .compactMap { $0 }
      .filter { !$0.isEmpty }
      .flatMap(Self.normalizedCaseFoldedPathVariants)
    let artifactVariants = Self.normalizedCaseFoldedPathVariants(artifactPath)
    for art in artifactVariants {
      let artPrefix = art == "/" ? "/" : art + "/"
      for bundle in bundleVariants {
        let bundlePrefix = bundle == "/" ? "/" : bundle + "/"
        if art == bundle || art.hasPrefix(bundlePrefix) || bundle.hasPrefix(artPrefix) {
          return true
        }
      }
    }
    return false
  }

  /// 生成路径的标准化与解析符号链接后的小写无尾斜杠变体集合。
  private static func normalizedCaseFoldedPathVariants(_ rawPath: String) -> [String] {
    let std = URL(fileURLWithPath: rawPath).standardizedFileURL.path
    let canon = URL(fileURLWithPath: rawPath).resolvingSymlinksInPath().standardizedFileURL.path
    let clean: (String) -> String = { path in
      var trimmed = path
      while trimmed.count > 1 && trimmed.hasSuffix("/") {
        trimmed.removeLast()
      }
      return trimmed.lowercased()
    }
    let first = clean(std)
    let second = clean(canon)
    return first == second ? [first] : [first, second]
  }

  /// 检查安全前置条件并发起文件移入废纸篓的确认弹窗请求。
  public func requestTrash(
    artifacts: [AssociatedArtifact],
    title: String,
    subtitle: String,
    isDestructiveUninstall: Bool,
    isDestructiveReset: Bool = false,
    relatedApps: [SoftwareItem]
  ) {
    guard !isUpgrading else {
      lastError = L10n.tr("store.error.upgradeRunningBeforeTrash")
      return
    }
    guard !artifacts.isEmpty else { return }

    Task { @MainActor in
      await prepareTrashConfirmation(
        artifacts: artifacts,
        title: title,
        subtitle: subtitle,
        isDestructiveUninstall: isDestructiveUninstall,
        isDestructiveReset: isDestructiveReset,
        relatedApps: relatedApps
      )
    }
  }

  /// 异步检查外部 Homebrew 冲突与运行中应用并生成待确认的废纸篓弹窗请求。
  private func prepareTrashConfirmation(
    artifacts: [AssociatedArtifact],
    title: String,
    subtitle: String,
    isDestructiveUninstall: Bool,
    isDestructiveReset: Bool,
    relatedApps: [SoftwareItem]
  ) async {
    refreshRunningApplications()
    let externalBrew = await MacOSHostServices.isHomebrewProcessRunningAsync()
    let brewActive = isUpgrading || externalBrew
    let filteredArtifacts =
      brewActive
      ? artifacts.filter { $0.category != .homebrewCache }
      : artifacts
    let skippedBrewCache = filteredArtifacts.count < artifacts.count

    if filteredArtifacts.isEmpty, skippedBrewCache {
      lastError = L10n.tr("store.error.brewCacheSkipped")
      return
    }

    let effectiveSubtitle =
      skippedBrewCache
      ? L10n.tr("store.status.skippedBrewCacheNote", subtitle)
      : subtitle
    let running = relatedApps.filter { isRunning($0) }
    let orphanLookup = orphanAILookupMap(for: filteredArtifacts)
    pendingTrashRequest = TrashConfirmationRequest(
      title: title,
      subtitle: effectiveSubtitle,
      isDestructiveUninstall: isDestructiveUninstall,
      isDestructiveReset: isDestructiveReset,
      artifacts: filteredArtifacts,
      relatedApps: relatedApps,
      runningApps: running,
      aiLookupKeyByArtifactID: orphanLookup
    )
  }

  /// 收集批量勾选应用的精确关联文件并发起批量卸载确认。
  public func requestBatchUninstallSelectedApps() async {
    let visibleIDs = Set(filteredItems.map(\.id))
    let selectedApps = items.filter {
      batchSelectedAppIDs.contains($0.id) && visibleIDs.contains($0.id) && !$0.isProtected
    }
    guard !selectedApps.isEmpty else { return }

    var allArtifacts: [AssociatedArtifact] = []
    for app in selectedApps {
      await loadBreakdown(for: app)
      if let breakdown = breakdowns[app.id] {
        let exacts = breakdown.artifacts.filter {
          $0.confidence == .exact && $0.isSelectableForRemoval
        }
        allArtifacts.append(contentsOf: exacts)
      }
    }
    guard !allArtifacts.isEmpty else {
      lastError = L10n.tr("store.error.noRemovableFiles")
      return
    }
    requestTrash(
      artifacts: allArtifacts,
      title: L10n.tr("store.status.batchUninstallTitle", selectedApps.count),
      subtitle: L10n.tr("store.status.batchUninstallSubtitle"),
      isDestructiveUninstall: true,
      relatedApps: selectedApps
    )
  }

  /// 执行文件移入废纸篓、退出关联运行中应用、刷新偏好缓存与回执更新。
  public func executeTrash(
    artifacts: [AssociatedArtifact],
    quitRunningApps: [SoftwareItem],
    isDestructiveReset: Bool = false
  ) async {
    guard !isMovingToTrash, !isUpgrading, !artifacts.isEmpty else { return }
    isMovingToTrash = true
    defer { isMovingToTrash = false }

    let activeRequest = pendingTrashRequest
    let effectiveRelatedApps = activeRequest?.relatedApps ?? quitRunningApps
    let effectiveIsAppReset = activeRequest?.isAppReset ?? isDestructiveReset

    let (refusedApps, quitFailures) = await terminateRunningAppsForTrash(quitRunningApps)
    let blockedArtifactIDs = collectBlockedArtifactIDs(for: refusedApps, in: artifacts)
    let afterQuitArtifacts = artifacts.filter { !blockedArtifactIDs.contains($0.id) }
    let (afterResetGuard, resetGuardFailures) = filterArtifactsForResetGuard(
      afterQuitArtifacts,
      relatedApps: effectiveRelatedApps,
      isAppReset: effectiveIsAppReset
    )
    let (allowedArtifacts, blockedBrewFailures) = await filterArtifactsForActiveBrew(
      afterResetGuard)

    let rawReport = await MacOSHostServices.moveArtifactsToTrash(
      allowedArtifacts, validatedBy: engine)

    await flushDefaultsCacheIfNeeded(
      artifacts: allowedArtifacts,
      movedPaths: Set(rawReport.movedPaths),
      relatedApps: effectiveRelatedApps,
      refusedApps: refusedApps
    )

    let report = TrashExecutionReport(
      movedCount: rawReport.movedCount,
      freedBytes: rawReport.freedBytes,
      movedPaths: rawReport.movedPaths,
      failures: rawReport.failures + quitFailures + resetGuardFailures + blockedBrewFailures,
      alreadyGoneCount: rawReport.alreadyGoneCount,
      alreadyGonePaths: rawReport.alreadyGonePaths
    )
    self.pendingTrashRequest = nil
    self.lastTrashReceipt = report
    self.batchSelectedAppIDs.removeAll()
    self.isBatchSelectionMode = false

    let syncSummary = await reconcileAndPublishTrashSync(
      report: report,
      allowedArtifacts: allowedArtifacts,
      relatedApps: effectiveRelatedApps,
      isAppReset: effectiveIsAppReset,
      wasUninstallRequest: activeRequest?.isDestructiveUninstall == true
    )
    await refreshAfterTrash(syncSummary: syncSummary, relatedApps: effectiveRelatedApps)
  }

  /// 严格依据实际移入废纸篓或已不存在的路径记录活动、执行引擎对账并广播跨模块变更事件。
  private func reconcileAndPublishTrashSync(
    report: TrashExecutionReport,
    allowedArtifacts: [AssociatedArtifact],
    relatedApps: [SoftwareItem],
    isAppReset: Bool,
    wasUninstallRequest: Bool
  ) async -> TrashSyncSummary {
    let allRemovedPaths = report.movedPaths + report.alreadyGonePaths
    let normalizedRemoved = WorkspacePathMatcher.normalizeSet(allRemovedPaths)
    let actuallyRemovedArtifacts = allowedArtifacts.filter {
      WorkspacePathMatcher.matches($0.path, against: normalizedRemoved)
    }
    let removedBinaries = actuallyRemovedArtifacts.contains { $0.category == .appBinary }
    let removedLaunchPaths = WorkspacePathMatcher.normalizeSet(
      actuallyRemovedArtifacts
        .filter { $0.category == .launchAgent || $0.category == .privilegedHelper }
        .map(\.path)
    )
    let actionKind: TrashActionKind =
      removedBinaries
      ? .appUninstall
      : (isAppReset ? .appReset : (wasUninstallRequest ? .appUninstall : .spaceCleanup))

    recordTrashActivity(report: report, actionKind: actionKind)

    if !allRemovedPaths.isEmpty {
      let coreEngine = engine
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: allRemovedPaths,
          trashEmptied: false
        )
      }.value
      if !normalizedRemoved.isEmpty {
        mutationBus.publish(
          .filesRemoved(
            source: .software,
            itemIDs: [],
            paths: normalizedRemoved,
            movedToTrash: report.movedCount > 0
          )
        )
        if !removedLaunchPaths.isEmpty {
          mutationBus.publish(
            .launchItemsChanged(source: .software, plistPaths: removedLaunchPaths)
          )
        }
        if removedBinaries {
          let uninstalledIDs = collectUninstalledBundleIDs(
            from: relatedApps,
            matching: normalizedRemoved
          )
          mutationBus.publish(
            .softwareChanged(
              uninstalledBundleIDs: uninstalledIDs,
              removedPaths: normalizedRemoved,
              resolvedUpdateCount: 0
            )
          )
        }
      }
    }

    if report.movedCount > 0 || !report.failures.isEmpty {
      mutationBus.publish(.activityRecorded(source: .software))
    }

    return TrashSyncSummary(
      removedBinaries: removedBinaries,
      removedNormalizedPaths: normalizedRemoved,
      removedLaunchPaths: removedLaunchPaths
    )
  }

  /// 仅提取安装路径或解析路径确实已从磁盘移除的应用包标识符集合。
  private func collectUninstalledBundleIDs(
    from relatedApps: [SoftwareItem],
    matching normalizedRemoved: Set<String>
  ) -> Set<String> {
    Set(
      relatedApps
        .filter { app in
          WorkspacePathMatcher.matches(app.installPath, against: normalizedRemoved)
            || (app.resolvedPath.map {
              WorkspacePathMatcher.matches($0, against: normalizedRemoved)
            } ?? false)
        }
        .compactMap(\.bundleID)
        .filter { !$0.isEmpty }
    )
  }

  /// 将本次软件卸载、重置或空间清理结果写入持久化活动历史；全项已不存在时不写入空流水。
  private func recordTrashActivity(
    report: TrashExecutionReport,
    actionKind: TrashActionKind
  ) {
    guard report.movedCount > 0 || !report.failures.isEmpty else { return }
    let action: String =
      switch actionKind {
      case .appUninstall: "app_uninstall"
      case .appReset: "reset_app"
      case .spaceCleanup: "space_cleanup"
      }
    let status: ActivityStatus
    if report.failures.isEmpty {
      status = .succeeded
    } else if report.movedCount > 0 {
      status = .partial
    } else {
      status = .failed
    }
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .applications,
        action: action,
        title: L10n.tr("software.title"),
        detail: L10n.tr(
          "software.receipt.moved",
          report.movedCount,
          ByteCountFormatter.string(
            fromByteCount: Int64(clamping: report.freedBytes), countStyle: .file)
        ),
        reclaimedBytes: report.freedBytes,
        itemCount: UInt32(report.movedCount),
        status: status
      )
    )
  }

  /// 清除当前展示的废纸篓执行回执横幅。
  public func dismissTrashReceipt() {
    lastTrashReceipt = nil
  }

  /// 逐一请求退出指定运行中应用并记录未能退出的应用和失败信息。
  private func terminateRunningAppsForTrash(_ apps: [SoftwareItem]) async -> (
    refused: [SoftwareItem], failures: [TrashFailure]
  ) {
    var refusedApps: [SoftwareItem] = []
    var quitFailures: [TrashFailure] = []
    for app in apps {
      let closed = await MacOSHostServices.terminateApplication(
        bundleID: app.bundleID,
        installPath: app.installPath
      )
      if !closed {
        refusedApps.append(app)
        quitFailures.append(
          TrashFailure(
            path: app.installPath,
            reason: L10n.tr("store.status.refusedQuit", app.name)
          )
        )
      }
    }
    return (refusedApps, quitFailures)
  }

  /// 收集因拒绝退出而必须跳过移除的关联文件标识集合。
  private func collectBlockedArtifactIDs(
    for refusedApps: [SoftwareItem],
    in artifacts: [AssociatedArtifact]
  ) -> Set<String> {
    var blockedArtifactIDs = Set<String>()
    for app in refusedApps {
      if let breakdown = breakdowns[app.id] {
        for art in breakdown.artifacts { blockedArtifactIDs.insert(art.id) }
      }
      if let summary = spaceReport?.appCacheSummaries.first(where: { $0.appID == app.id }) {
        for art in summary.artifacts { blockedArtifactIDs.insert(art.id) }
      }
      for art in artifacts {
        if art.path == app.installPath
          || (app.bundleID.map { art.path.localizedCaseInsensitiveContains($0) } ?? false)
        {
          blockedArtifactIDs.insert(art.id)
        }
      }
    }
    return blockedArtifactIDs
  }

  /// 在 Homebrew 运行期间过滤掉下载缓存文件并生成跳过失败说明。
  private func filterArtifactsForActiveBrew(
    _ artifacts: [AssociatedArtifact]
  ) async -> (allowed: [AssociatedArtifact], failures: [TrashFailure]) {
    let externalBrew = await MacOSHostServices.isHomebrewProcessRunningAsync()
    let brewActive = isUpgrading || externalBrew
    guard brewActive else { return (artifacts, []) }
    let allowed = artifacts.filter { $0.category != .homebrewCache }
    let failures =
      artifacts
      .filter { $0.category == .homebrewCache }
      .map {
        TrashFailure(path: $0.path, reason: L10n.tr("store.status.brewBusyCacheSkipped"))
      }
    return (allowed, failures)
  }

  /// 在重置应用执行路径上作为纵深防线拦截图谋移除应用本体、包内文件或包含应用的父目录。
  private func filterArtifactsForResetGuard(
    _ artifacts: [AssociatedArtifact],
    relatedApps: [SoftwareItem],
    isAppReset: Bool
  ) -> (allowed: [AssociatedArtifact], failures: [TrashFailure]) {
    guard isAppReset else { return (artifacts, []) }
    var allowed: [AssociatedArtifact] = []
    var failures: [TrashFailure] = []
    for artifact in artifacts {
      let overlapsApp = relatedApps.contains { Self.pathOverlapsAppBundle(artifact.path, item: $0) }
      if artifact.category == .appBinary || overlapsApp {
        failures.append(
          TrashFailure(
            path: artifact.path,
            reason: L10n.tr("store.error.resetProtectedApp", artifact.displayName)
          )
        )
      } else {
        allowed.append(artifact)
      }
    }
    return (allowed, failures)
  }

  /// 仅在应用偏好设置文件确实已移入废纸篓后才刷新对应应用的 cfprefsd 缓存。
  private func flushDefaultsCacheIfNeeded(
    artifacts: [AssociatedArtifact],
    movedPaths: Set<String>,
    relatedApps: [SoftwareItem],
    refusedApps: [SoftwareItem]
  ) async {
    let movedPrefs = artifacts.filter {
      $0.category == .preferences && movedPaths.contains($0.path)
    }
    guard !movedPrefs.isEmpty else { return }
    let refusedIDs = Set(refusedApps.map(\.id))
    for app in relatedApps where !refusedIDs.contains(app.id) {
      guard let bid = app.bundleID, !bid.isEmpty else { continue }
      let matchesMovedPref =
        relatedApps.count == 1
        || movedPrefs.contains { $0.path.localizedCaseInsensitiveContains(bid) }
      guard matchesMovedPref else { continue }
      _ = try? await engine.clearAppDefaultsCache(bundleID: bid)
    }
  }

  /// 在废纸篓操作结束后失效关联应用明细、扩展、启动项与隐私权限缓存并按需刷新列表与空间报告。
  private func refreshAfterTrash(syncSummary: TrashSyncSummary, relatedApps: [SoftwareItem]) async {
    if syncSummary.removedBinaries {
      breakdowns.removeAll()
      launchItemsByAppID.removeAll()
      tccResultsByAppID.removeAll()
      extensionInventoryGeneration &+= 1
      extensionInventory = nil
      inspectingFilesForAppID = nil
      await refresh(triggerBackgroundEnrichment: true)
      if mode == .extensions {
        await loadExtensions(force: true)
      }
      return
    }
    for app in relatedApps {
      breakdowns.removeValue(forKey: app.id)
      if !syncSummary.removedLaunchPaths.isEmpty {
        launchItemsByAppID.removeValue(forKey: app.id)
      }
    }
    if !syncSummary.removedNormalizedPaths.isEmpty {
      pruneExtensionInventory(matching: syncSummary.removedNormalizedPaths)
      pruneLaunchItems(matching: syncSummary.removedNormalizedPaths)
    }
    if let focused = inspectingFilesItem ?? selectedItem {
      await loadBreakdown(for: focused, force: true)
    }
    await loadGlobalSpace(force: true)
  }
}
