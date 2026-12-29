// 应用内统一软件升级队列调度、中断控制与实时日志阶段推断逻辑。

import Foundation
import OhMyMacCore

/// 待串行执行的单项软件升级任务描述。
private struct UpgradeJob {
  let item: SoftwareItem
  let plan: UpdateExecutionPlan
  let latestVersion: String
  let brewToken: String?
}

/// 单项升级任务执行所需的标识前缀、命令预览与提权策略。
private struct UpgradeJobMetadata {
  let operationPrefix: String
  let commandPreview: String?
  let allowsTerminalFallback: Bool
  let allowsSessionRemember: Bool
  let routeBanner: String
}

/// 传递给单项升级分发器的回调与任务上下文。
private struct UpgradeDispatchContext {
  let operationID: String
  let job: UpgradeJob
  let logHandler: @Sendable (OperationLogEvent) -> Void
  let sudoHandler: @Sendable (SudoPromptRequest) -> String?
}

extension SoftwareStore {
  /// 串行执行一组软件的升级队列并在完成后刷新状态与可选清理缓存。
  public func upgradeItems(_ targets: [SoftwareItem]) async {
    guard !isUpgrading, !isMovingToTrash else { return }
    let queue = buildUpgradeQueue(from: targets)
    guard !queue.isEmpty else { return }

    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = queue.count
    upgradeCompletedCount = 0
    operationProgress = 0.02
    activeUpgradeItemID = nil
    activeUpgradeStatusText = L10n.tr("store.status.preparingQueue", queue.count)
    upgradeTokensInProgress = Set(queue.compactMap(\.brewToken))
    upgradeItemStates = Dictionary(
      uniqueKeysWithValues: queue.enumerated().map { idx, entry in
        (entry.item.id, .queued(position: idx + 1, total: queue.count))
      }
    )

    var succeededBrewTokens: [String] = []
    var succeededAppIDs: [SoftwareItem.ID] = []

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeItemID = nil
      activeUpgradeStatusText = nil
      upgradeTokensInProgress = []
      isUpgradeCancellationRequested = false
      activeUpgradeTask = nil
    }

    for (index, entry) in queue.enumerated() {
      if isUpgradeCancellationRequested || Task.isCancelled {
        markRemainingCancelled(queue: queue, fromIndex: index)
        break
      }

      let (opID, succeeded) = await executeSingleUpgradeJob(
        entry, index: index, totalCount: queue.count)

      if let token = entry.brewToken {
        upgradeTokensInProgress.remove(token)
      }

      if isUpgradeCancellationRequested || Task.isCancelled {
        markRemainingCancelled(queue: queue, fromIndex: index)
        break
      }

      recordUpgradeJobOutcome(
        entry: entry,
        operationID: opID,
        succeeded: succeeded,
        succeededBrewTokens: &succeededBrewTokens,
        succeededAppIDs: &succeededAppIDs
      )
      operationProgress = Double(index + 1) / Double(max(queue.count, 1))
    }

    await finalizeUpgradeQueue(
      succeededBrewTokens: succeededBrewTokens,
      succeededAppIDs: succeededAppIDs
    )
  }

  /// 立即请求取消当前正在进行的升级或恢复任务。
  public func cancelActiveUpgrade() {
    isUpgradeCancellationRequested = true
    activeUpgradeStatusText = L10n.tr("store.status.cancelling")
    clearSudoSessionCache()
    cancelSudoPrompt(openInTerminal: false)
    activeUpgradeTask?.cancel()
    guard let opID = activeOperationID else { return }
    sparkleUpdater.cancel(operationID: opID)
    _ = engine.cancelOperation(operationID: opID)
  }

  /// 向实时终端日志缓冲区追加一条非进度心跳日志并限制最大条数。
  func appendTerminalLog(_ event: OperationLogEvent) {
    guard event.stream != "progress" else { return }
    operationLogs.append(event)
    if operationLogs.count > 500 {
      operationLogs.removeFirst(operationLogs.count - 500)
    }
  }

  /// 处理单条升级日志事件并更新当前软件阶段和总体进度。
  func handleOperationLog(
    _ event: OperationLogEvent,
    itemID: SoftwareItem.ID,
    itemIndex: Int,
    totalCount: Int
  ) {
    appendTerminalLog(event)

    guard activeOperationID == event.operationID,
      activeUpgradeItemID == itemID,
      !event.isFinished
    else {
      return
    }

    if event.stream == "progress" {
      activeUpgradeStatusText = event.line
    }

    let currentStage: String
    let currentItemProgress: Double
    if case .running(let s, let p) = upgradeItemStates[itemID] {
      currentStage = s
      currentItemProgress = p
    } else {
      currentStage = L10n.tr("store.stage.upgrading")
      currentItemProgress = 0.05
    }

    let nextStage = Self.inferUpgradeStage(from: event, current: currentStage)
    let nextItemProgress: Double
    if let p = event.progress {
      nextItemProgress = max(currentItemProgress, p)
    } else {
      nextItemProgress = currentItemProgress
    }

    upgradeItemStates[itemID] = .running(stage: nextStage, progress: nextItemProgress)
    let overall = (Double(itemIndex) + nextItemProgress) / Double(max(totalCount, 1))
    operationProgress = max(operationProgress, min(overall, 0.99))
  }

  /// 根据日志输出内容推断软件升级当前所处的中文阶段名称。
  static func inferUpgradeStage(from event: OperationLogEvent, current: String) -> String {
    let lower = event.line.lowercased()
    if event.stream == "progress" {
      if event.line.contains("解压") || lower.contains("extract") {
        return L10n.tr("store.stage.installing")
      }
      if event.line.contains("下载") || lower.contains("download") {
        return L10n.tr("store.stage.downloading")
      }
      return current == L10n.tr("store.stage.preparing")
        ? L10n.tr("store.stage.preparing") : current
    }
    if lower.contains("优雅关闭") || lower.contains("正在关闭") || lower.contains("closing running") {
      return L10n.tr("store.stage.closing")
    }
    if lower.contains("extracting") { return L10n.tr("store.stage.extracting") }
    if lower.contains("pouring") || lower.contains("installing") || lower.contains("moving app")
      || lower.contains("linking")
    {
      return L10n.tr("store.stage.installing")
    }
    if lower.contains("verifying") || lower.contains("checksum") || lower.contains("attestation")
      || lower.contains("ed25519") || lower.contains("签名") || lower.contains("signature")
    {
      return L10n.tr("store.stage.verifying")
    }
    if lower.contains("fetching") || lower.contains("downloading")
      || event.line.trimmingCharacters(in: .whitespaces).hasPrefix("✔")
    {
      return L10n.tr("store.stage.downloading")
    }
    if event.line.trimmingCharacters(in: .whitespaces).hasPrefix("🍺") || lower.contains("caveats")
      || lower.contains("successfully upgraded") || lower.contains("successfully installed")
    {
      return L10n.tr("store.stage.finishing")
    }
    return current
  }

  /// 从目标软件列表中去重并解析可执行的升级任务队列。
  private func buildUpgradeQueue(from targets: [SoftwareItem]) -> [UpgradeJob] {
    var seenIDs = Set<SoftwareItem.ID>()
    return targets.compactMap { item in
      guard seenIDs.insert(item.id).inserted else { return nil }
      let status = updateStatus(for: item)
      if case .updateAvailable(let latest, _, _, _, _, let plan) = status, plan.supportsInAppUpgrade
      {
        let token: String? =
          switch plan {
          case .brewUpgrade(let t, _): t
          case .brewCaskAdopt(let t, _, _): t
          case .masUpgrade, .sparkleDirect, .openExternal: nil
          }
        return UpgradeJob(item: item, plan: plan, latestVersion: latest, brewToken: token)
      }
      guard let token = item.brewToken, !token.isEmpty else { return nil }
      switch item.source {
      case .homebrewCask:
        return UpgradeJob(
          item: item, plan: .brewUpgrade(token: token, isCask: true), latestVersion: "",
          brewToken: token)
      case .homebrewFormula:
        return UpgradeJob(
          item: item, plan: .brewUpgrade(token: token, isCask: false), latestVersion: "",
          brewToken: token)
      default:
        return nil
      }
    }
  }

  /// 生成单项升级任务的日志横幅、命令预览与提权策略元数据。
  private func upgradeJobMetadata(for job: UpgradeJob) -> UpgradeJobMetadata {
    switch job.plan {
    case .brewUpgrade(let token, let isCask):
      return UpgradeJobMetadata(
        operationPrefix: isCask ? "brew-cask" : "brew-formula",
        commandPreview: isCask ? "brew upgrade --cask \(token)" : "brew upgrade \(token)",
        allowsTerminalFallback: true,
        allowsSessionRemember: true,
        routeBanner: L10n.tr("store.log.upgrading", job.item.name, token)
      )
    case .brewCaskAdopt(let token, _, let forceOverwrite):
      return UpgradeJobMetadata(
        operationPrefix: "brew-adopt",
        commandPreview: "brew install --cask \(forceOverwrite ? "--force" : "--adopt") \(token)",
        allowsTerminalFallback: true,
        allowsSessionRemember: !forceOverwrite,
        routeBanner: L10n.tr(
          forceOverwrite ? "store.log.adoptOverwrite" : "store.log.adoptSeamless",
          job.item.name, token)
      )
    case .masUpgrade(let appID):
      return UpgradeJobMetadata(
        operationPrefix: "mas-upgrade",
        commandPreview: "mas upgrade \(appID)",
        allowsTerminalFallback: false,
        allowsSessionRemember: false,
        routeBanner: L10n.tr("store.log.masUpgrade", job.item.name, Int64(appID))
      )
    case .sparkleDirect:
      return UpgradeJobMetadata(
        operationPrefix: "sparkle",
        commandPreview: "sudo -A /usr/sbin/installer -pkg <Sparkle>.pkg -target /",
        allowsTerminalFallback: false,
        allowsSessionRemember: false,
        routeBanner: L10n.tr("store.log.sparkleUpdate", job.item.name)
      )
    case .openExternal:
      return UpgradeJobMetadata(
        operationPrefix: "external",
        commandPreview: nil,
        allowsTerminalFallback: false,
        allowsSessionRemember: false,
        routeBanner: L10n.tr("store.log.skipping", job.item.name)
      )
    }
  }

  /// 准备单项升级运行态并分发至对应升级渠道执行。
  private func executeSingleUpgradeJob(
    _ entry: UpgradeJob, index: Int, totalCount: Int
  ) async -> (operationID: String, succeeded: Bool) {
    let meta = upgradeJobMetadata(for: entry)
    let opID = "\(meta.operationPrefix)-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    activeUpgradeItemID = entry.item.id
    if focusedUpdateAppID == nil {
      focusedUpdateAppID = entry.item.id
    }
    upgradeItemStates[entry.item.id] = .running(
      stage: L10n.tr("store.stage.preparing"), progress: 0.05)
    activeUpgradeStatusText = L10n.tr(
      "store.status.preparingItem", index + 1, totalCount, entry.item.name)

    if totalCount > 1 {
      appendTerminalLog(
        OperationLogEvent(
          operationID: opID,
          stream: "status",
          line: "── [\(index + 1)/\(totalCount)] \(meta.routeBanner) ──"
        )
      )
    }

    let context = UpgradeDispatchContext(
      operationID: opID,
      job: entry,
      logHandler: { [weak self] event in
        Task { @MainActor in
          self?.handleOperationLog(
            event, itemID: entry.item.id, itemIndex: index, totalCount: totalCount)
        }
      },
      sudoHandler: { [weak self] request in
        self?.requestSudoPasswordBlocking(
          request,
          for: entry.item,
          commandPreview: meta.commandPreview,
          allowsTerminalFallback: meta.allowsTerminalFallback,
          allowsSessionRemember: meta.allowsSessionRemember
        )
      }
    )

    let succeeded = await dispatchUpgradePlan(context)
    return (opID, succeeded)
  }

  /// 按执行计划类型调用底层升级引擎或 Sparkle 直装服务。
  private func dispatchUpgradePlan(_ context: UpgradeDispatchContext) async -> Bool {
    switch context.job.plan {
    case .brewUpgrade(let token, let isCask):
      do {
        return try await engine.runBrewUpgrade(
          operationID: context.operationID,
          tokens: [token],
          isCask: isCask,
          onLog: context.logHandler,
          onSudoPrompt: context.sudoHandler
        )
      } catch {
        appendUpgradeFailureLog(
          operationID: context.operationID,
          message: L10n.tr("store.log.execFailed", error.localizedDescription))
        return false
      }

    case .brewCaskAdopt(let token, _, let forceOverwrite):
      return await executeBrewCaskAdopt(
        context: context, token: token, forceOverwrite: forceOverwrite)

    case .masUpgrade(let appID):
      do {
        return try await engine.runMasUpgrade(
          operationID: context.operationID, appIDs: [appID], onLog: context.logHandler)
      } catch {
        appendUpgradeFailureLog(
          operationID: context.operationID,
          message: L10n.tr("store.log.masFailed", error.localizedDescription))
        return false
      }

    case .sparkleDirect(let downloadURL, let edSignature, let expectedLength, let minOS, _):
      return await sparkleUpdater.updateApp(
        SparkleUpdateRequest(
          operationID: context.operationID,
          item: context.job.item,
          latestVersion: context.job.latestVersion,
          downloadURL: downloadURL,
          edSignature: edSignature,
          expectedLength: expectedLength,
          minimumSystemVersion: minOS
        ),
        engine: engine,
        onLog: context.logHandler,
        onSudoPrompt: context.sudoHandler
      )

    case .openExternal:
      return false
    }
  }

  /// 执行独立应用向 Homebrew Cask 纳管或覆写升级并在需要时先关闭运行中应用。
  private func executeBrewCaskAdopt(
    context: UpgradeDispatchContext, token: String, forceOverwrite: Bool
  ) async -> Bool {
    let item = context.job.item
    if forceOverwrite,
      MacOSHostServices.isApplicationRunning(
        bundleID: item.bundleID, installPath: item.installPath)
    {
      appendTerminalLog(
        OperationLogEvent(
          operationID: context.operationID,
          stream: "status",
          line: L10n.tr("store.log.closingApp", item.name),
          progress: 0.06
        )
      )
      let closed = await MacOSHostServices.terminateApplication(
        bundleID: item.bundleID, installPath: item.installPath)
      if !closed {
        appendUpgradeFailureLog(
          operationID: context.operationID,
          message: L10n.tr("store.log.appStillRunning", item.name))
        return false
      }
    }

    let parentDir = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
    let customAppdir = parentDir == "/Applications" ? nil : parentDir
    do {
      return try await engine.runBrewAdoptCask(
        operationID: context.operationID,
        token: token,
        appdir: customAppdir,
        forceOverwrite: forceOverwrite,
        onLog: context.logHandler,
        onSudoPrompt: context.sudoHandler
      )
    } catch {
      appendUpgradeFailureLog(
        operationID: context.operationID,
        message: L10n.tr("store.log.execFailed", error.localizedDescription))
      return false
    }
  }

  /// 将异常终止的升级错误消息写入终端日志。
  private func appendUpgradeFailureLog(operationID: String, message: String) {
    appendTerminalLog(
      OperationLogEvent(
        operationID: operationID,
        stream: "stderr",
        line: message,
        isFinished: true,
        succeeded: false
      )
    )
  }

  /// 将队列中指定索引及之后的未完成升级项统一标记为已取消。
  private func markRemainingCancelled(queue: [UpgradeJob], fromIndex: Int) {
    for remaining in queue[fromIndex...] {
      upgradeItemStates[remaining.item.id] = .cancelled
    }
  }

  /// 记录单项升级任务的成功或失败状态并累计已成功的 Homebrew 标识与应用标识。
  private func recordUpgradeJobOutcome(
    entry: UpgradeJob,
    operationID: String,
    succeeded: Bool,
    succeededBrewTokens: inout [String],
    succeededAppIDs: inout [SoftwareItem.ID]
  ) {
    if succeeded {
      upgradeItemStates[entry.item.id] = .succeeded
      upgradeCompletedCount += 1
      selectedUpdateAppIDs.remove(entry.item.id)
      succeededAppIDs.append(entry.item.id)
      if let token = entry.brewToken {
        succeededBrewTokens.append(token)
      }
      return
    }
    let errLine =
      operationLogs
      .last(where: {
        $0.operationID == operationID && $0.stream == "stderr"
          && !$0.line.trimmingCharacters(in: .whitespaces).isEmpty
      })?
      .line
    upgradeItemStates[entry.item.id] = .failed(
      message: errLine ?? L10n.tr("store.status.upgradeFailed"))
  }

  /// 完成升级队列后的可选缓存自动清理、内部缓存失效、全量刷新与跨模块同步广播。
  private func finalizeUpgradeQueue(
    succeededBrewTokens: [String],
    succeededAppIDs: [SoftwareItem.ID]
  ) async {
    var cleanedBrewCachePaths: Set<String> = []
    if autoCleanBrewCacheAfterUpgrade, !succeededBrewTokens.isEmpty, !isUpgradeCancellationRequested
    {
      let cleanupOpID = "brew-cleanup-\(UUID().uuidString.prefix(8))"
      activeOperationID = cleanupOpID
      activeUpgradeStatusText = L10n.tr("store.status.cleaningBrewCache")
      let cleaned =
        (try? await engine.runBrewCleanupTokens(
          operationID: cleanupOpID,
          tokens: succeededBrewTokens
        ) { [weak self] evt in
          Task { @MainActor in self?.appendTerminalLog(evt) }
        }) ?? false
      if cleaned {
        cleanedBrewCachePaths = collectCleanedBrewCachePaths()
        if !cleanedBrewCachePaths.isEmpty {
          let coreEngine = engine
          let pathList = Array(cleanedBrewCachePaths)
          await Task.detached(priority: .utility) {
            _ = try? coreEngine.reconcileRemovedPaths(
              removedIDs: [],
              removedPaths: pathList,
              trashEmptied: false
            )
          }.value
        }
      }
    }

    invalidateUpgradedAppCaches(for: succeededAppIDs)

    activeOperationID = nil
    activeUpgradeItemID = nil
    activeUpgradeStatusText = L10n.tr("store.status.refreshingVersions")

    await refresh(triggerBackgroundEnrichment: false)
    if !succeededAppIDs.isEmpty {
      startBackgroundSecurityEnrichment(appIDs: succeededAppIDs)
    }
    await checkUpdates()
    await loadGlobalSpace(force: true)
    if !cleanedBrewCachePaths.isEmpty {
      mutationBus.publish(
        .filesRemoved(
          source: .software,
          itemIDs: [],
          paths: cleanedBrewCachePaths,
          movedToTrash: false
        )
      )
    }
    if upgradeCompletedCount > 0 {
      mutationBus.publish(
        .softwareChanged(
          uninstalledBundleIDs: [],
          removedPaths: [],
          resolvedUpdateCount: upgradeCompletedCount
        )
      )
    }

    for (id, state) in upgradeItemStates {
      if case .succeeded = state {
        upgradeItemStates.removeValue(forKey: id)
      } else if case .cancelled = state {
        upgradeItemStates.removeValue(forKey: id)
      }
    }
  }

  /// 收集刚经由 Homebrew 清理生效的下载缓存路径集合以通知清理与智能养护模块刷新。
  private func collectCleanedBrewCachePaths() -> Set<String> {
    var rawPaths =
      spaceReport?.quickCleanItems
      .filter { $0.category == .homebrewCache }
      .map(\.path) ?? []
    let defaultCache = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Caches/Homebrew")
      .path
    rawPaths.append(defaultCache)
    return WorkspacePathMatcher.normalizeSet(rawPaths)
  }

  /// 失效已升级应用对应的存储明细、扩展清单、后台启动项与隐私授权缓存。
  private func invalidateUpgradedAppCaches(for appIDs: [SoftwareItem.ID]) {
    guard !appIDs.isEmpty else { return }
    for appID in appIDs {
      breakdowns.removeValue(forKey: appID)
      launchItemsByAppID.removeValue(forKey: appID)
      tccResultsByAppID.removeValue(forKey: appID)
    }
    extensionInventoryGeneration &+= 1
    extensionInventory = nil
  }
}
