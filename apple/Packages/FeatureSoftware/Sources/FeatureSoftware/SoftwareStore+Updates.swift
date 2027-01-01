// 软件扫描刷新、更新检测、版本固定忽略规则与环境快照加载逻辑。

import Foundation
import OhMyMacCore
import Synchronization

extension SoftwareStore {
  /// 执行完整软件清单扫描并按需触发空间与更新后台刷新。
  public func refresh(triggerBackgroundEnrichment: Bool = true) async {
    guard !isScanning else { return }
    cancelSecurityEnrichment()
    isScanning = true
    lastError = nil
    refreshRunningApplications()
    progress = ScanProgressEvent(
      stage: "starting",
      message: L10n.tr("software.progress.scanning"),
      completedSteps: 0,
      totalSteps: 2,
      discoveredCount: UInt32(items.count)
    )

    do {
      let scanned = try await engine.scanSoftware { [weak self] event in
        Task { @MainActor in
          self?.progress = event
        }
      }
      self.items = scanned
      self.refreshCount += 1
      reconcileSelection()

      if let selected = selectedItem {
        Task { await loadBreakdown(for: selected, force: true) }
        Task { await loadGovernance(for: selected, force: true) }
      }

      if triggerBackgroundEnrichment {
        startBackgroundSecurityEnrichment()
        Task { await loadGlobalSpace(force: true) }
        Task { await checkUpdates() }
      }
    } catch {
      self.lastError = error.localizedDescription
    }
    isScanning = false
  }

  /// 在后台非阻塞异步采集应用静态代码签名与公证状态，重新扫描或释放时自动取消。
  public func startBackgroundSecurityEnrichment(appIDs: [String]? = nil) {
    let hasPendingApps = items.contains { item in
      guard item.isAppBundleCandidate else { return false }
      if let appIDs { return appIDs.contains(item.id) }
      return item.codeSignStatus == .unknown || item.notarizationStatus == .unknown
    }
    guard hasPendingApps else { return }

    cancelSecurityEnrichment()
    let opID = "software_security:\(UUID().uuidString)"
    let task = Task<Void, Never> { @MainActor [weak self] in
      guard let self else { return }
      await self.runSecurityEnrichment(appIDs: appIDs, operationID: opID)
    }
    securityEnrichmentState.withLock { state in
      state = SecurityEnrichmentSlot(task: task, opID: opID)
    }
  }

  /// 异步等待完成应用静态代码签名与公证状态采集并回填当前列表。
  public func enrichSecurityMetadata(appIDs: [String]? = nil) async {
    cancelSecurityEnrichment()
    let opID = "software_security:\(UUID().uuidString)"
    securityEnrichmentState.withLock { state in
      state = SecurityEnrichmentSlot(task: nil, opID: opID)
    }
    await runSecurityEnrichment(appIDs: appIDs, operationID: opID)
  }

  /// 取消当前正在运行的后台应用安全元数据采集任务与底层引擎操作。
  public func cancelSecurityEnrichment() {
    let previous = securityEnrichmentState.withLock { state -> SecurityEnrichmentSlot in
      let current = state
      state = SecurityEnrichmentSlot()
      return current
    }
    previous.task?.cancel()
    if let previousOpID = previous.opID {
      _ = engine.cancelOperation(operationID: previousOpID)
    }
    isEnrichingSecurityMetadata = false
  }

  /// 执行底层安全元数据采集并将结果无闪烁合并进当前软件列表。
  private func runSecurityEnrichment(appIDs: [String]?, operationID: String) async {
    guard !Task.isCancelled,
      securityEnrichmentState.withLock({ $0.opID == operationID })
    else {
      return
    }
    isEnrichingSecurityMetadata = true
    defer {
      let stillActive = securityEnrichmentState.withLock { state -> Bool in
        guard state.opID == operationID else { return false }
        state = SecurityEnrichmentSlot()
        return true
      }
      if stillActive {
        isEnrichingSecurityMetadata = false
      }
    }

    guard
      let enriched = try? await engine.enrichSoftwareSecurityMetadata(
        appIDs: appIDs,
        operationID: operationID
      ),
      !Task.isCancelled
    else {
      return
    }

    let isCurrent = securityEnrichmentState.withLock { state -> Bool in
      state.opID == operationID
    }
    guard isCurrent else { return }

    let metadataByID = Dictionary(
      enriched.map { ($0.id, $0) },
      uniquingKeysWith: { _, latest in latest }
    )
    items = items.map { existing in
      guard let updated = metadataByID[existing.id] else { return existing }
      return existing.withSecurityMetadata(
        codeSignStatus: updated.codeSignStatus,
        signingTeamID: updated.signingTeamID,
        notarizationStatus: updated.notarizationStatus
      )
    }
    reconcileSelection()
  }

  /// 加载指定软件的存储占用与关联文件明细。
  public func loadBreakdown(for item: SoftwareItem, force: Bool = false) async {
    if !force, breakdowns[item.id] != nil { return }
    guard !loadingBreakdownIDs.contains(item.id) else { return }
    loadingBreakdownIDs.insert(item.id)
    defer { loadingBreakdownIDs.remove(item.id) }

    if let breakdown = try? await engine.inspectAppStorage(appID: item.id) {
      breakdowns[item.id] = breakdown
    }
  }

  /// 加载指定应用的后台启动项与系统隐私授权信息。
  public func loadGovernance(for item: SoftwareItem, force: Bool = false) async {
    if force || launchItemsByAppID[item.id] == nil {
      if !loadingLaunchItemsIDs.contains(item.id) {
        loadingLaunchItemsIDs.insert(item.id)
        defer { loadingLaunchItemsIDs.remove(item.id) }
        if let records = try? await engine.inspectAppLaunchItems(appID: item.id) {
          launchItemsByAppID[item.id] = records
        }
      }
    }

    if let bid = item.bundleID, !bid.isEmpty, force || tccResultsByAppID[item.id] == nil {
      if !loadingTccIDs.contains(item.id) {
        loadingTccIDs.insert(item.id)
        defer { loadingTccIDs.remove(item.id) }
        let tcc = await TccPermissionInspector.inspect(bundleID: bid)
        tccResultsByAppID[item.id] = tcc
      }
    }
  }

  /// 扫描全局应用缓存、快捷清理项与孤立残留报告。
  public func loadGlobalSpace(force: Bool = false) async {
    if !force, spaceReport != nil { return }
    if isScanningSpace {
      if force { needsFollowUpSpaceScan = true }
      return
    }
    isScanningSpace = true
    defer { isScanningSpace = false }

    repeat {
      needsFollowUpSpaceScan = false
      if let report = try? await engine.scanGlobalSpace() {
        self.spaceReport = report
        self.selectedSpaceArtifactIDs = Self.defaultSafeSpaceSelection(
          from: report,
          includeSystem: includeSystemAppCaches
        )
      }
    } while needsFollowUpSpaceScan
  }

  /// 检查全部已安装软件的可用更新并刷新默认批量勾选集合。
  public func checkUpdates() async {
    guard !items.isEmpty else { return }
    if isCheckingUpdates {
      needsFollowUpUpdateCheck = true
      return
    }
    isCheckingUpdates = true
    defer { isCheckingUpdates = false }

    repeat {
      needsFollowUpUpdateCheck = false
      let rawStatuses = await updateChecker.checkUpdates(
        for: items,
        engine: engine,
        greedyBrew: greedyBrewCheck,
        rulesStore: updateRulesStore
      )
      let statuses = applySQLiteApplicationIgnoreRules(to: rawStatuses)
      self.updateStatuses = statuses
      self.lastUpdateCheckDate = Date()

      for (id, state) in upgradeItemStates {
        if case .failed = state, let st = statuses[id], !st.isUpdateAvailable {
          upgradeItemStates.removeValue(forKey: id)
        }
      }

      let defaultSafeUpgradable = outdatedItems.filter { item in
        switch updateStatus(for: item).executionPlan {
        case .brewUpgrade, .masUpgrade: return true
        case .brewCaskAdopt, .sparkleDirect, .openExternal: return false
        }
      }
      self.selectedUpdateAppIDs = Set(defaultSafeUpgradable.map(\.id))
      let installedIDs = Set(items.map(\.id))
      if let focused = focusedUpdateAppID, !installedIDs.contains(focused) {
        self.focusedUpdateAppID = outdatedItems.first?.id
      } else if focusedUpdateAppID == nil {
        self.focusedUpdateAppID = outdatedItems.first?.id
      }

      if !needsFollowUpUpdateCheck {
        await syncAuthoritativeUpdatesToEngine()
      }
    } while needsFollowUpUpdateCheck
  }

  /// 将多渠道检测产出的权威软件总数与待更新标识先对账写入核心引擎，再通过总线广播通知关联模块。
  private func syncAuthoritativeUpdatesToEngine() async {
    let installedCount = visibleUniverse.count
    let outdatedIDs = outdatedItems.map(\.id)
    _ = try? await engine.syncSmartCareSoftwareUpdates(
      installedCount: UInt32(clamping: installedCount),
      outdatedIDs: outdatedIDs
    )
    mutationBus.publish(
      .softwareUpdatesSynced(
        installedCount: installedCount,
        outdatedCount: outdatedIDs.count
      )
    )
  }

  /// 切换指定 Homebrew 软件的版本固定状态并重新检测更新。
  public func toggleBrewPin(for item: SoftwareItem) async {
    guard let token = item.brewToken, !token.isEmpty else { return }
    let isCask = item.source == .homebrewCask
    let targetPin = !item.isPinned
    let wasOutdated = updateStatus(for: item).isUpdateAvailable
    do {
      let ok = try await engine.runBrewPin(token: token, isCask: isCask, pin: targetPin)
      if ok {
        await refresh(triggerBackgroundEnrichment: false)
        await checkUpdates()
        let resolvedCount = (targetPin && wasOutdated) ? 1 : 0
        mutationBus.publish(
          .softwareChanged(
            uninstalledBundleIDs: [],
            removedPaths: [],
            resolvedUpdateCount: resolvedCount
          )
        )
      } else {
        let actionWord =
          targetPin ? L10n.tr("updates.menu.pin") : L10n.tr("updates.action.unpin")
        lastError = L10n.tr("store.error.pinFailed", actionWord, item.name, token)
      }
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 忽略指定软件当前检测到的最新版本号更新提醒。
  public func ignoreCurrentUpdateVersion(for item: SoftwareItem) async {
    guard let latest = updateStatus(for: item).latestVersion, !latest.isEmpty else { return }
    let resolvedCount = updateStatus(for: item).isUpdateAvailable ? 1 : 0
    updateRulesStore.setRule(
      UserUpdateRule(
        targetKey: item.stableRuleKey, appName: item.name, kind: .ignoreVersion(latest))
    )
    selectedUpdateAppIDs.remove(item.id)
    await checkUpdates()
    mutationBus.publish(
      .softwareChanged(
        uninstalledBundleIDs: [],
        removedPaths: [],
        resolvedUpdateCount: resolvedCount
      )
    )
  }

  /// 忽略指定软件的所有后续更新提醒并镜像同步至持久化 SQLite 应用忽略清单。
  public func ignoreAllUpdates(for item: SoftwareItem) async {
    let resolvedCount = updateStatus(for: item).isUpdateAvailable ? 1 : 0
    updateRulesStore.setRule(
      UserUpdateRule(targetKey: item.stableRuleKey, appName: item.name, kind: .ignoreAll)
    )
    let canonicalTarget = mirrorIgnoreAllRuleToSQLite(for: item)
    selectedUpdateAppIDs.remove(item.id)
    await checkUpdates()
    mutationBus.publish(
      .softwareChanged(
        uninstalledBundleIDs: [],
        removedPaths: [],
        resolvedUpdateCount: resolvedCount
      )
    )
    mutationBus.publish(
      .ignoreRulesUpdated(
        source: .software,
        scope: .applications,
        addedTargets: [canonicalTarget],
        removedTargets: []
      )
    )
  }

  /// 移除指定软件的更新忽略规则及 SQLite 镜像规则并恢复检测。
  public func restoreIgnoredRule(for item: SoftwareItem) async {
    updateRulesStore.removeRule(for: item.stableRuleKey)
    let removedTargets = removeMirroredIgnoreRulesFromSQLite(for: item)
    let fallbackTarget = Self.canonicalApplicationIgnoreTarget(for: item)
    await checkUpdates()
    mutationBus.publish(
      .softwareChanged(
        uninstalledBundleIDs: [],
        removedPaths: [],
        resolvedUpdateCount: 0
      )
    )
    mutationBus.publish(
      .ignoreRulesUpdated(
        source: .software,
        scope: .applications,
        addedTargets: [],
        removedTargets: removedTargets.isEmpty ? [fallbackTarget] : removedTargets
      )
    )
  }

  /// 打开软件环境快照清单弹窗并定位到指定标签页。
  public func openManifestSheet(tab: ManifestSheet.Tab = .export) {
    manifestInitialTab = tab
    isManifestSheetPresented = true
  }

  /// 根据当前软件清单、更新状态与规则生成环境快照对象。
  public func buildCurrentManifest() -> OhMyMacManifest {
    ManifestService.exportManifest(
      from: items,
      updateStatuses: updateStatuses,
      updateRules: Array(updateRulesStore.allRules().values)
    )
  }

  /// 解析导入的环境快照数据并生成差异恢复计划。
  public func loadManifestForRestore(from data: Data) throws {
    let manifest = try ManifestService.decodeJSON(data)
    self.importedManifestPlan = ManifestService.planRestore(
      manifest: manifest,
      installedItems: items,
      hasHomebrew: isHomebrewInstalled,
      hasMas: isMasInstalled
    )
  }
}
