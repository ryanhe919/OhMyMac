// 承载后台守护协调器的系统通知交互路由、废纸篓应用残留校验移入废纸篓与无响应应用快捷强退动作。

import Darwin
import Foundation

extension BackgroundDaemonCoordinator {
  /// 订阅实时恶意软件告警变化及宿主机处置完成广播，保障新威胁及时升级且已处置待办立即消解。
  func subscribeToRealtimeMalwareNotifications() {
    let detectToken = notificationCenter.addObserver(
      forName: RealtimeProtectionCoordinator.didDetectAutoNotifyAlertsNotification,
      object: nil,
      queue: .main
    ) { [weak self] notification in
      let pushed =
        (notification.userInfo?["alerts"] as? [RealtimeMalwareAlert])?.count
        ?? (notification.object as? [RealtimeMalwareAlert])?.count
        ?? 0
      MainActor.assumeIsolated {
        guard let self else { return }
        let liveCount = self.realtimeCoordinator?.activeAlerts.filter(\.isActive).count ?? 0
        let count = UInt32(max(pushed, liveCount, 1))
        Task { @MainActor [weak self] in
          _ = await self?.evaluateNow(activeMalwareAlertCount: count, runScheduledTasks: false)
        }
      }
    }
    let updateToken = notificationCenter.addObserver(
      forName: RealtimeProtectionCoordinator.didUpdateActiveAlertsNotification,
      object: nil,
      queue: .main
    ) { [weak self] notification in
      let nextCount = notification.userInfo?["activeCount"] as? Int
      MainActor.assumeIsolated {
        guard let self else { return }
        let resolved = UInt32(
          max(0, nextCount ?? self.realtimeCoordinator?.activeAlerts.filter(\.isActive).count ?? 0)
        )
        Task { @MainActor [weak self] in
          _ = await self?.evaluateNow(activeMalwareAlertCount: resolved, runScheduledTasks: false)
        }
      }
    }
    let remediationToken = notificationCenter.addObserver(
      forName: Self.didCompleteHostRemediationNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      MainActor.assumeIsolated {
        guard let self else { return }
        Task { @MainActor [weak self] in
          await self?.reconcileAlertsNow()
        }
      }
    }
    malwareObserverBox.store(
      tokens: [detectToken, updateToken, remediationToken],
      in: notificationCenter
    )
    subscribeToWorkspaceMutations()
  }

  /// 订阅全局跨模块状态变更总线以同步刷新废纸篓提议、软件变更、恶意状态变更与废纸篓溢出告警。
  func subscribeToWorkspaceMutations() {
    unsubscribeFromWorkspaceMutations()
    workspaceMutationToken = mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(let source, _, _, _) where source != .daemon:
        Task { @MainActor [weak self] in
          await self?.refreshState()
        }
      case .trashEmptied(let source, _) where source != .daemon:
        Task { @MainActor [weak self] in
          guard let self else { return }
          let latest: SystemMetricsSnapshot?
          if let metrics = self.metricsCoordinator, metrics.isRunning {
            latest = await metrics.refreshIfStale(within: .seconds(1))
          } else {
            latest = nil
          }
          await self.reconcileAlertsNow(metricsSnapshot: latest)
        }
      case .malwareStateChanged(let source, _) where source != .daemon:
        Task { @MainActor [weak self] in
          await self?.reconcileAlertsNow()
        }
      case .softwareChanged:
        Task { @MainActor [weak self] in
          await self?.refreshState()
        }
      default:
        break
      }
    }
  }

  /// 注销当前持有的跨模块变更总线订阅令牌以防止重复注册。
  func unsubscribeFromWorkspaceMutations() {
    if let token = workspaceMutationToken {
      mutationBus.unsubscribe(token)
      workspaceMutationToken = nil
    }
  }

  /// 仅基于最新系统指标、存活无响应应用与实时恶意威胁对账活跃告警与废纸篓提议，不触发只读定时任务。
  public func reconcileAlertsNow(metricsSnapshot: SystemMetricsSnapshot? = nil) async {
    _ = await evaluateNow(metricsSnapshot: metricsSnapshot, runScheduledTasks: false)
  }

  /// 确认并忽略指定后台健康告警及其同类别同主题重复项并同步刷新内存活跃列表。
  public func acknowledgeHealthAlert(id: String) async {
    let matched = activeHealthAlerts.first { $0.id == id }
    let engineRef = engine
    do {
      _ = try await Task.detached(priority: .userInitiated) {
        try engineRef.acknowledgeHealthAlert(alertID: id)
      }.value
      activeHealthAlerts.removeAll { alert in
        alert.id == id
          || (matched != nil && alert.kind == matched?.kind
            && alert.subjectKey == matched?.subjectKey)
      }
      setHealthAlertsError(nil)
    } catch {
      setHealthAlertsError(error.localizedDescription)
    }
  }

  /// 统一路由来自系统通知中心交互按钮或默认点击的动作请求（纯可测入口，绝不静默删文件）。
  @discardableResult
  public func handleNotificationResponse(
    actionIdentifier: String,
    userInfo: [String: String]
  ) async -> Bool {
    switch actionIdentifier {
    case SystemUserNotificationPoster.cleanLeftoversActionID:
      return await routeOpenLeftoverOffer(offerID: userInfo["offerID"])
    case SystemUserNotificationPoster.forceQuitActionID:
      return await routeForceQuitHungApp(userInfo: userInfo)
    case SystemUserNotificationPoster.openWorkspaceActionID,
      SystemUserNotificationPoster.defaultTapActionID:
      if let offerID = userInfo["offerID"], !offerID.isEmpty {
        return await routeOpenLeftoverOffer(offerID: offerID)
      }
      let target = userInfo["targetSection"].flatMap { AppNavigationTarget(rawTarget: $0) }
      onOpenWorkspaceTarget?(target)
      return true
    case SystemUserNotificationPoster.dismissActionID:
      if let offerID = userInfo["offerID"], !offerID.isEmpty {
        await dismissTrashAppLeftoverOffer(id: offerID)
        return true
      }
      if let alertID = userInfo["alertID"], !alertID.isEmpty {
        await acknowledgeHealthAlert(id: alertID)
        return true
      }
      return false
    default:
      return false
    }
  }

  /// 逐项通过安全守卫、非符号链接与非本体路径校验后将选定废纸篓应用残留可逆移入废纸篓并记录活动审计。
  @discardableResult
  public func cleanTrashAppLeftovers(
    offer: TrashAppLeftoverOffer,
    selectedArtifactIDs: Set<String>? = nil
  ) async -> TrashLeftoverCleanupResult {
    cleaningOfferID = offer.id
    defer { cleaningOfferID = nil }

    let targets = offer.leftoverPaths.filter { artifact in
      let chosen = selectedArtifactIDs?.contains(artifact.id) ?? (artifact.confidence == .exact)
      return chosen && artifact.isSelectableForLeftoverRemoval
    }
    guard !targets.isEmpty else {
      lastFeedbackMessage = L10n.tr("daemon.trashCleanup.noneSelected")
      return TrashLeftoverCleanupResult(
        offerID: offer.id,
        appName: offer.appName,
        removedCount: 0,
        reclaimedBytes: 0,
        skippedOrFailedCount: 0
      )
    }

    let engineRef = engine
    let trashHandler = trashItemHandler
    let outcome = await Task.detached(priority: .userInitiated) {
      Self.executeValidatedLeftoverTrashing(
        offer: offer,
        targets: targets,
        engine: engineRef,
        trashHandler: trashHandler
      )
    }.value

    let feedbackText = formatLeftoverCleanupFeedback(offer: offer, outcome: outcome)
    lastFeedbackMessage = feedbackText
    if outcome.removedCount > 0 {
      await recordLeftoverCleanupActivity(
        offer: offer,
        outcome: outcome,
        feedbackText: feedbackText
      )
    }
    let reconciledPaths = outcome.removedPaths + outcome.alreadyMissingPaths
    if !reconciledPaths.isEmpty {
      let coreEngine = engine
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: reconciledPaths,
          trashEmptied: false
        )
      }.value
      mutationBus.publish(
        .filesRemoved(
          source: .daemon,
          itemIDs: [],
          paths: WorkspacePathMatcher.normalizeSet(reconciledPaths),
          movedToTrash: outcome.removedCount > 0
        )
      )
    }
    if outcome.removedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .daemon))
      await dismissTrashAppLeftoverOffer(id: offer.id)
    } else if outcome.alreadyMissingCount > 0 && outcome.skippedOrFailedCount == 0 {
      let chosenIDs = Set(targets.map(\.id))
      let hasRemainingOnDisk = offer.leftoverPaths.contains { artifact in
        !chosenIDs.contains(artifact.id)
          && artifact.isSelectableForLeftoverRemoval
          && FileManager.default.fileExists(atPath: artifact.path)
      }
      if hasRemainingOnDisk {
        await refreshState()
      } else {
        await dismissTrashAppLeftoverOffer(id: offer.id)
      }
    }
    return outcome
  }

  /// 忽略并移除指定的废纸篓应用卸载残留提议，同时同步移除本地配对的 `.trashAppLeftovers` 告警。
  public func dismissTrashAppLeftoverOffer(id: String) async {
    let matchedPath = trashLeftoverOffers.first(where: { $0.id == id })?.trashedAppPath
    let engineRef = engine
    do {
      _ = try await Task.detached(priority: .userInitiated) {
        try engineRef.dismissTrashAppLeftoverOffer(offerID: id)
      }.value
      trashLeftoverOffers.removeAll { $0.id == id }
      if let matchedPath {
        let subject = "trash_app:\(matchedPath)"
        activeHealthAlerts.removeAll {
          $0.kind == .trashAppLeftovers && $0.subjectKey == subject
        }
      }
      setHealthAlertsError(nil)
    } catch {
      setHealthAlertsError(error.localizedDescription)
    }
  }

  /// 对无响应应用告警指向的目标进程执行经安全护栏校验的快捷强制退出；若进程已退出或 PID 已复用则自动清除过期告警。
  @discardableResult
  public func forceQuitHungApp(alert: HealthAlertEvent) async -> Bool {
    guard let target = alert.parsedHungAppTarget else { return false }
    let resolvedIdentity = MacOSHostServices.resolveLiveGuiAppTerminationIdentity(
      pid: target.pid,
      expectedLocalizedName: target.name
    )
    do {
      let result = try await engine.terminateProcess(
        pid: target.pid,
        signal: .forceKill,
        expectedName: resolvedIdentity?.expectedName ?? target.name,
        expectedExecutablePath: resolvedIdentity?.expectedExecutablePath
      )
      if result.succeeded {
        lastFeedbackMessage = L10n.tr(
          "daemon.hungApp.forceQuitSucceeded",
          target.name,
          String(target.pid)
        )
        await acknowledgeHealthAlert(id: alert.id)
        return true
      }
      lastFeedbackMessage = L10n.tr("daemon.hungApp.forceQuitFailed", target.name, result.message)
      return false
    } catch {
      if Self.isProcessAlreadyGoneError(error) {
        lastFeedbackMessage = L10n.tr(
          "daemon.hungApp.alreadyExited",
          target.name,
          String(target.pid)
        )
        await acknowledgeHealthAlert(id: alert.id)
        return true
      }
      lastFeedbackMessage = L10n.tr(
        "daemon.hungApp.forceQuitFailed",
        target.name,
        error.localizedDescription
      )
      return false
    }
  }

  /// 判断进程终止错误是否表明目标进程已不存在、已提前退出或对应 PID 已被其他进程复用。
  private nonisolated static func isProcessAlreadyGoneError(_ error: any Error) -> Bool {
    guard case OhMyMacEngineError.invalidArgument(let reason) = error else {
      return false
    }
    return reason.contains("不存在或已退出")
      || reason.contains("身份已变化")
      || reason.contains("可执行路径已变化")
      || reason.localizedCaseInsensitiveContains("already exited")
      || reason.localizedCaseInsensitiveContains("does not exist")
  }

  /// 按提议编号查找活跃废纸篓残留提议并回调上层打开二次确认清理弹窗。
  private func routeOpenLeftoverOffer(offerID: String?) async -> Bool {
    guard let offerID, !offerID.isEmpty else { return false }
    if let existing = trashLeftoverOffers.first(where: { $0.id == offerID }) {
      onOpenLeftoverOffer?(existing)
      return true
    }
    await refreshState()
    if let loaded = trashLeftoverOffers.first(where: { $0.id == offerID }) {
      onOpenLeftoverOffer?(loaded)
      return true
    }
    return false
  }

  /// 从通知载荷解析无响应应用告警目标并触发安全强制退出。
  private func routeForceQuitHungApp(userInfo: [String: String]) async -> Bool {
    let alertID = userInfo["alertID"] ?? ""
    if let existing = activeHealthAlerts.first(where: { $0.id == alertID }) {
      return await forceQuitHungApp(alert: existing)
    }
    guard let subjectKey = userInfo["subjectKey"], !subjectKey.isEmpty else { return false }
    let synthetic = HealthAlertEvent(
      id: alertID,
      kind: .hungApplication,
      severity: .warning,
      title: "",
      detail: "",
      subjectKey: subjectKey,
      actionLabel: "",
      targetSection: AppNavigationTarget.performance.rawValue,
      createdAtEpochSecs: 0
    )
    return await forceQuitHungApp(alert: synthetic)
  }

  /// 构造废纸篓残留清理的成功、部分成功或全部失败本地化反馈文案。
  private func formatLeftoverCleanupFeedback(
    offer: TrashAppLeftoverOffer,
    outcome: TrashLeftoverCleanupResult
  ) -> String {
    let sizeText = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: outcome.reclaimedBytes),
      countStyle: .file
    )
    if outcome.removedCount == 0 && outcome.alreadyMissingCount > 0
      && outcome.skippedOrFailedCount == 0
    {
      return L10n.tr("daemon.trashCleanup.alreadyGone", offer.appName)
    }
    if outcome.skippedOrFailedCount == 0 {
      return L10n.tr(
        "daemon.trashCleanup.succeeded",
        offer.appName,
        Int64(outcome.removedCount),
        sizeText
      )
    }
    if outcome.removedCount == 0 {
      return L10n.tr(
        "daemon.trashCleanup.allFailed",
        offer.appName,
        Int64(outcome.skippedOrFailedCount)
      )
    }
    return L10n.tr(
      "daemon.trashCleanup.partial",
      offer.appName,
      Int64(outcome.removedCount),
      Int64(outcome.skippedOrFailedCount)
    )
  }

  /// 在后台线程写入废纸篓残留清理对应的持久化操作历史审计记录。
  private func recordLeftoverCleanupActivity(
    offer: TrashAppLeftoverOffer,
    outcome: TrashLeftoverCleanupResult,
    feedbackText: String
  ) async {
    let engineRef = engine
    let title = L10n.tr("daemon.trashCleanup.activityTitle", offer.appName)
    let status: ActivityStatus = outcome.skippedOrFailedCount == 0 ? .succeeded : .partial
    _ = try? await Task.detached(priority: .utility) {
      try engineRef.recordActivity(
        NewActivityEvent(
          module: .applications,
          action: "clean_trashed_app_leftovers",
          title: title,
          detail: feedbackText,
          reclaimedBytes: outcome.reclaimedBytes,
          itemCount: UInt32(outcome.removedCount),
          status: status
        )
      )
    }.value
  }

  /// 在后台线程对每条残留路径执行非本体、非符号链接、安全守卫复验及可逆移入废纸篓操作。
  nonisolated static func executeValidatedLeftoverTrashing(
    offer: TrashAppLeftoverOffer,
    targets: [AssociatedArtifact],
    engine: any OhMyMacEngineProtocol,
    trashHandler: @Sendable (URL) throws -> URL?
  ) -> TrashLeftoverCleanupResult {
    let normalizedTrashedApp = URL(fileURLWithPath: offer.trashedAppPath).standardizedFileURL.path
    var removedCount = 0
    var reclaimedBytes: UInt64 = 0
    var skippedOrFailed = 0
    var alreadyMissingCount = 0
    var failures: [String] = []
    var removedPaths: [String] = []
    var alreadyMissingPaths: [String] = []

    for artifact in targets {
      guard artifact.isSelectableForLeftoverRemoval else {
        skippedOrFailed += 1
        failures.append("Rejected protected or app-binary artifact: \(artifact.path)")
        continue
      }
      if isEqualOrInside(
        path: artifact.path, parentPath: normalizedTrashedApp, rawParent: offer.trashedAppPath)
      {
        skippedOrFailed += 1
        failures.append("Rejected path inside trashed app bundle: \(artifact.path)")
        continue
      }
      do {
        let allowed = try engine.validateRemovablePath(artifact.path)
        guard allowed else {
          skippedOrFailed += 1
          failures.append("Safety guard rejected: \(artifact.path)")
          continue
        }
      } catch {
        skippedOrFailed += 1
        failures.append(error.localizedDescription)
        continue
      }
      var statBuf = stat()
      errno = 0
      if Darwin.lstat(artifact.path, &statBuf) != 0 {
        if errno == ENOENT {
          alreadyMissingCount += 1
          alreadyMissingPaths.append(artifact.path)
        } else {
          skippedOrFailed += 1
          failures.append("Unable to inspect artifact path: \(artifact.path)")
        }
        continue
      }
      guard (statBuf.st_mode & S_IFMT) != S_IFLNK else {
        skippedOrFailed += 1
        failures.append("Rejected symlink path: \(artifact.path)")
        continue
      }
      do {
        _ = try trashHandler(URL(fileURLWithPath: artifact.path))
        removedCount += 1
        removedPaths.append(artifact.path)
        let (nextBytes, overflow) = reclaimedBytes.addingReportingOverflow(artifact.sizeBytes ?? 0)
        reclaimedBytes = overflow ? UInt64.max : nextBytes
      } catch {
        if MacOSHostServices.isFileNotFoundError(error) {
          alreadyMissingCount += 1
          alreadyMissingPaths.append(artifact.path)
        } else {
          skippedOrFailed += 1
          failures.append(error.localizedDescription)
        }
      }
    }

    return TrashLeftoverCleanupResult(
      offerID: offer.id,
      appName: offer.appName,
      removedCount: removedCount,
      reclaimedBytes: reclaimedBytes,
      skippedOrFailedCount: skippedOrFailed,
      alreadyMissingCount: alreadyMissingCount,
      failureMessages: failures,
      removedPaths: removedPaths,
      alreadyMissingPaths: alreadyMissingPaths
    )
  }

  /// 判断候选残留路径是否等于或位于已移入废纸篓的 `.app` 应用包目录内部。
  private nonisolated static func isEqualOrInside(
    path: String,
    parentPath: String,
    rawParent: String
  ) -> Bool {
    let normalizedCandidate = URL(fileURLWithPath: path).standardizedFileURL.path
    if normalizedCandidate == parentPath || normalizedCandidate.hasPrefix(parentPath + "/") {
      return true
    }
    return path == rawParent || path.hasPrefix(rawParent + "/")
  }
}
