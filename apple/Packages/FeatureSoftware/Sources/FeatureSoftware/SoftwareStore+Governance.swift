// 独立应用无损纳管、工具安装、环境快照恢复与系统治理动作执行逻辑。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  /// 执行最新版独立应用向 Homebrew Cask 的无损纳管流程。
  func executeAdoptUpToDateCask(item: SoftwareItem, token: String) async {
    guard !isUpgrading, !isMovingToTrash else { return }
    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = 1
    upgradeCompletedCount = 0
    operationProgress = 0.08
    activeUpgradeItemID = item.id
    activeUpgradeStatusText = L10n.tr("store.status.adoptingItem", item.name, token)
    let opID = "brew-adopt-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    upgradeItemStates[item.id] = .running(
      stage: L10n.tr("store.stage.adopting"), progress: 0.1)

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeItemID = nil
      activeUpgradeStatusText = nil
      activeUpgradeTask = nil
    }

    let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
    let appdir = parent == "/Applications" ? nil : parent
    let cmdPreview = MacOSHostServices.formatBrewCommandPreview(
      token: token, isCask: true, isAdoptCask: true, forceOverwrite: false, appdir: appdir
    )

    let ok: Bool
    do {
      ok = try await engine.runBrewAdoptCask(
        operationID: opID,
        token: token,
        appdir: appdir,
        forceOverwrite: false,
        onLog: { [weak self] evt in
          Task { @MainActor in
            self?.handleOperationLog(evt, itemID: item.id, itemIndex: 0, totalCount: 1)
          }
        },
        onSudoPrompt: { [weak self] req in
          self?.requestSudoPasswordBlocking(
            req, for: item, commandPreview: cmdPreview, allowsTerminalFallback: true,
            allowsSessionRemember: false)
        }
      )
    } catch {
      appendTerminalLog(
        OperationLogEvent(
          operationID: opID, stream: "stderr",
          line: L10n.tr("store.log.adoptFailed", error.localizedDescription),
          isFinished: true, succeeded: false))
      ok = false
    }

    if ok {
      upgradeCompletedCount = 1
      upgradeItemStates.removeValue(forKey: item.id)
      breakdowns.removeValue(forKey: item.id)
      launchItemsByAppID.removeValue(forKey: item.id)
      tccResultsByAppID.removeValue(forKey: item.id)
      await refresh(triggerBackgroundEnrichment: false)
      await checkUpdates()
      mutationBus.publish(
        .softwareChanged(
          uninstalledBundleIDs: [],
          removedPaths: [],
          resolvedUpdateCount: 0
        )
      )
    } else {
      upgradeItemStates[item.id] = .failed(message: L10n.tr("store.status.adoptFailed"))
    }
  }

  /// 通过 Homebrew 安装 mas 命令行工具并刷新本地软件状态。
  func executeInstallMasCLI() async {
    guard !isUpgrading, !isMovingToTrash else { return }
    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = 1
    upgradeCompletedCount = 0
    operationProgress = 0.05
    let opID = "brew-install-mas-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    activeUpgradeStatusText = L10n.tr("store.status.installingMas")

    defer {
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeStatusText = nil
      activeUpgradeTask = nil
    }

    let ok =
      (try? await engine.runBrewInstall(
        operationID: opID,
        token: "mas",
        isCask: false,
        appdir: nil,
        onLog: { [weak self] evt in
          Task { @MainActor in self?.appendTerminalLog(evt) }
        },
        onSudoPrompt: nil
      )) ?? false

    if ok {
      upgradeCompletedCount = 1
      operationProgress = 1.0
      await refresh(triggerBackgroundEnrichment: false)
      await checkUpdates()
      mutationBus.publish(
        .softwareChanged(
          uninstalledBundleIDs: [],
          removedPaths: [],
          resolvedUpdateCount: 0
        )
      )
    } else {
      lastError = L10n.tr("store.error.masInstallFailed")
    }
  }

  /// 按选中的快照恢复条目串行安装缺失软件并重算恢复计划。
  func executeManifestRestore(items restoreItems: [ManifestRestoreItem]) async {
    guard !isUpgrading, !isMovingToTrash, !restoreItems.isEmpty else { return }
    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = restoreItems.count
    upgradeCompletedCount = 0
    operationProgress = 0.02
    activeUpgradeStatusText = L10n.tr("store.status.restoringBatch", restoreItems.count)

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeStatusText = nil
      activeUpgradeTask = nil
    }

    for (idx, item) in restoreItems.enumerated() {
      if isUpgradeCancellationRequested || Task.isCancelled { break }
      let ok = await executeSingleRestoreItem(item, index: idx, totalCount: restoreItems.count)
      if ok { upgradeCompletedCount += 1 }
      operationProgress = Double(idx + 1) / Double(max(restoreItems.count, 1))
    }

    await refresh(triggerBackgroundEnrichment: false)
    await checkUpdates()
    if upgradeCompletedCount > 0 {
      mutationBus.publish(
        .softwareChanged(
          uninstalledBundleIDs: [],
          removedPaths: [],
          resolvedUpdateCount: 0
        )
      )
    }
    if let manifest = importedManifestPlan?.manifest {
      importedManifestPlan = ManifestService.planRestore(
        manifest: manifest,
        installedItems: items,
        hasHomebrew: isHomebrewInstalled,
        hasMas: isMasInstalled
      )
    }
  }

  /// 执行单个环境快照缺失条目的安装动作。
  private func executeSingleRestoreItem(
    _ item: ManifestRestoreItem, index: Int, totalCount: Int
  ) async -> Bool {
    let opID = "restore-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    activeUpgradeStatusText = L10n.tr(
      "store.status.restoringItem", index + 1, totalCount, item.name)
    appendTerminalLog(
      OperationLogEvent(
        operationID: opID, stream: "status",
        line: L10n.tr("store.log.restoreBanner", index + 1, totalCount, item.name)))

    let placeholder = SoftwareItem(
      id: item.id, name: item.name, source: .homebrewCask,
      installPath: "/Applications/\(item.name).app")
    let logCb: @Sendable (OperationLogEvent) -> Void = { [weak self] evt in
      Task { @MainActor in self?.appendTerminalLog(evt) }
    }
    let sudoCb: @Sendable (SudoPromptRequest) -> String? = { [weak self] req in
      self?.requestSudoPasswordBlocking(
        req, for: placeholder, commandPreview: item.detail, allowsTerminalFallback: false,
        allowsSessionRemember: true)
    }

    do {
      switch item.action {
      case .installFormula(let token):
        return try await engine.runBrewInstall(
          operationID: opID, token: token, isCask: false, appdir: nil, onLog: logCb,
          onSudoPrompt: sudoCb)
      case .installCask(let token, let appdir):
        return try await engine.runBrewInstall(
          operationID: opID, token: token, isCask: true, appdir: appdir, onLog: logCb,
          onSudoPrompt: sudoCb)
      case .installMas(let appID):
        return try await engine.runMasInstall(operationID: opID, appID: appID, onLog: logCb)
      case .manualLink:
        return false
      }
    } catch {
      appendTerminalLog(
        OperationLogEvent(
          operationID: opID, stream: "stderr",
          line: L10n.tr("store.log.restoreFailed", error.localizedDescription),
          isFinished: true, succeeded: false))
      return false
    }
  }

  /// 执行后台启动项启用或禁用操作并刷新治理状态。
  func executeToggleLaunchItem(app: SoftwareItem, record: LaunchItemRecord, enabled: Bool) async {
    guard !isExecutingGovernanceAction else { return }
    isExecutingGovernanceAction = true
    let opID = "launchctl-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      activeOperationID = nil
      isExecutingGovernanceAction = false
    }

    do {
      let ok = try await engine.setLaunchItemEnabled(
        LaunchItemToggleRequest(
          operationID: opID,
          label: record.label,
          plistPath: record.plistPath,
          scope: record.scope,
          enabled: enabled
        ),
        onLog: { [weak self] evt in
          Task { @MainActor in self?.appendTerminalLog(evt) }
        },
        onSudoPrompt: { [weak self] req in
          self?.requestSudoPasswordBlocking(
            req,
            for: app,
            commandPreview:
              "sudo launchctl \(enabled ? "enable/bootstrap" : "bootout/disable") \(record.label)",
            allowsTerminalFallback: false,
            allowsSessionRemember: false
          )
        }
      )
      if !ok {
        let actionWord =
          enabled ? L10n.tr("inspector.launch.enable") : L10n.tr("inspector.launch.disable")
        lastError = L10n.tr("store.error.launchToggleFailed", actionWord, record.label)
      } else {
        mutationBus.publish(
          .launchItemsChanged(
            source: .software,
            plistPaths: WorkspacePathMatcher.normalizeSet([record.plistPath])
          )
        )
      }
      mutationBus.publish(.activityRecorded(source: .software))
    } catch {
      if MacOSHostServices.isFileNotFoundError(error) {
        mutationBus.publish(
          .launchItemsChanged(
            source: .software,
            plistPaths: WorkspacePathMatcher.normalizeSet([record.plistPath])
          )
        )
      } else {
        lastError = error.localizedDescription
      }
    }
    await loadGovernance(for: app, force: true)
  }

  /// 执行指定应用隐私授权记录重置、记录持久化活动历史并刷新治理信息。
  func executeResetTccPermission(app: SoftwareItem, permission: TccPermissionRecord) async {
    guard !isExecutingGovernanceAction,
      let bid = app.bundleID, !bid.isEmpty,
      let tccName = permission.tccutilServiceName
    else { return }
    isExecutingGovernanceAction = true
    defer { isExecutingGovernanceAction = false }

    let activityTitle = L10n.tr("protection.activity.revokeSingleTitle", app.name)
    do {
      let ok = try await engine.resetAppTccPermission(service: tccName, bundleID: bid)
      if !ok {
        let reason = L10n.tr("store.error.tccResetFailed", app.name, permission.displayName)
        lastError = reason
        recordTccResetActivity(
          title: activityTitle,
          detail: "\(permission.displayName) (\(bid)) · \(reason)",
          status: .failed
        )
        mutationBus.publish(.activityRecorded(source: .software))
      } else {
        recordTccResetActivity(
          title: activityTitle,
          detail: "\(permission.displayName) (\(bid))",
          status: .succeeded
        )
        mutationBus.publish(.tccPermissionsChanged(source: .software, bundleID: bid))
        mutationBus.publish(.activityRecorded(source: .software))
      }
    } catch {
      lastError = error.localizedDescription
      recordTccResetActivity(
        title: activityTitle,
        detail: "\(permission.displayName) (\(bid)) · \(error.localizedDescription)",
        status: .failed
      )
      mutationBus.publish(.activityRecorded(source: .software))
    }
    await loadGovernance(for: app, force: true)
  }

  /// 将单次应用隐私权限重置结果写入持久化活动历史（与防护模块保持一致口径）。
  private func recordTccResetActivity(
    title: String,
    detail: String,
    status: ActivityStatus
  ) {
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .protection,
        action: "revoke_tcc_permission",
        title: title,
        detail: detail,
        reclaimedBytes: 0,
        itemCount: 1,
        status: status
      )
    )
  }
}
