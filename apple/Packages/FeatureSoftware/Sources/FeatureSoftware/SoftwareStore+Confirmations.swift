// 高危操作二次确认门控构建与确认结果调度逻辑。

import Darwin
import Foundation
import OhMyMacCore

/// 记录升级确认汇总过程中的各类风险标记。
private struct UpgradeConfirmationFlags {
  var hasForceAdopt = false
  var hasSparkle = false
  var hasAdmin = false
  var hasRunning = false
}

extension SoftwareStore {
  /// 为单项或批量软件升级构建二次确认请求并打开确认弹窗。
  public func requestUpgradeConfirmation(for targets: [SoftwareItem]) {
    guard !isUpgrading, !isMovingToTrash else {
      lastError = L10n.tr("store.error.busy")
      return
    }
    refreshRunningApplications()
    let runnable = targets.filter {
      let st = updateStatus(for: $0)
      return st.isUpdateAvailable && st.supportsInAppUpgrade
    }
    guard !runnable.isEmpty else { return }

    var flags = UpgradeConfirmationFlags()
    let summaries = runnable.map { buildUpgradeTargetSummary(for: $0, flags: &flags) }
    let warnings = buildUpgradeWarnings(from: flags)
    let isElevatedDestructive = flags.hasForceAdopt || flags.hasSparkle

    pendingHighRiskAction = PendingHighRiskAction(
      title: runnable.count == 1
        ? L10n.tr("store.confirm.upgrade.singleTitle", runnable[0].name)
        : L10n.tr("store.confirm.upgrade.batchTitle", runnable.count),
      subtitle: L10n.tr("store.confirm.upgrade.subtitle"),
      riskLevel: isElevatedDestructive ? .destructive : .elevated,
      confirmButtonTitle: runnable.count == 1
        ? L10n.tr("store.confirm.upgrade.singleButton")
        : L10n.tr("store.confirm.upgrade.batchButton", runnable.count),
      warnings: warnings,
      targets: summaries,
      copyableCommand: summaries.count == 1 ? summaries[0].commandPreview : nil,
      kind: .upgradeItems(runnable)
    )
  }

  /// 构建单个待升级软件的目标摘要并累计风险标记。
  private func buildUpgradeTargetSummary(
    for item: SoftwareItem,
    flags: inout UpgradeConfirmationFlags
  ) -> PendingHighRiskAction.TargetSummary {
    let status = updateStatus(for: item)
    let running = isRunning(item)
    if running { flags.hasRunning = true }
    let requiresAdmin = item.requiresAdminUpgrade || status.requiresAdminExecution
    if requiresAdmin { flags.hasAdmin = true }

    let latest = status.latestVersion ?? "—"
    let current = item.version ?? "—"
    let badge: String
    let detail: String
    let cmd: String?

    switch status.executionPlan {
    case .brewUpgrade(let token, let isCask):
      badge = isCask ? "Brew Cask" : "Formula"
      detail = L10n.tr("store.confirm.upgrade.detailBrew", current, latest)
      cmd = isCask ? "brew upgrade --cask \(token)" : "brew upgrade \(token)"
    case .brewCaskAdopt(let token, _, let force):
      if force { flags.hasForceAdopt = true }
      badge =
        force
        ? L10n.tr("store.confirm.upgrade.badgeAdoptForce")
        : L10n.tr("store.confirm.upgrade.badgeAdoptClean")
      detail = L10n.tr("store.confirm.upgrade.detailAdopt", current, latest, token)
      let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
      cmd = MacOSHostServices.formatBrewCommandPreview(
        token: token,
        isCask: true,
        isAdoptCask: true,
        forceOverwrite: force,
        appdir: parent == "/Applications" ? nil : parent
      )
    case .masUpgrade(let appID):
      badge = "App Store"
      detail = L10n.tr("store.confirm.upgrade.detailMas", current, latest)
      cmd = "mas upgrade \(appID)"
    case .sparkleDirect(let url, _, _, _, _):
      flags.hasSparkle = true
      badge = L10n.tr("store.confirm.upgrade.badgeSparkle")
      detail = L10n.tr("store.confirm.upgrade.detailSparkle", current, latest)
      cmd = url.absoluteString
    case .openExternal:
      badge = L10n.tr("store.confirm.upgrade.badgeExternal")
      detail = L10n.tr("store.confirm.upgrade.detailExternal")
      cmd = nil
    }

    return PendingHighRiskAction.TargetSummary(
      id: item.id,
      name: item.name,
      badge: badge,
      detail: detail,
      commandPreview: cmd,
      requiresAdmin: requiresAdmin,
      isRunning: running
    )
  }

  /// 根据累计的风险标记生成升级确认弹窗提示列表。
  private func buildUpgradeWarnings(from flags: UpgradeConfirmationFlags) -> [String] {
    var warnings: [String] = []
    if flags.hasForceAdopt {
      warnings.append(L10n.tr("store.confirm.upgrade.warnAdopt"))
    }
    if flags.hasSparkle {
      warnings.append(L10n.tr("store.confirm.upgrade.warnSparkle"))
    }
    if flags.hasRunning {
      warnings.append(L10n.tr("store.confirm.upgrade.warnRunning"))
    }
    if flags.hasAdmin {
      warnings.append(L10n.tr("store.confirm.upgrade.warnAdmin"))
    }
    if warnings.isEmpty {
      warnings.append(L10n.tr("store.confirm.upgrade.warnDefault"))
    }
    return warnings
  }

  /// 为已为最新版的独立应用发起无损纳管至 Homebrew Cask 的二次确认。
  public func requestAdoptUpToDateCask(for item: SoftwareItem, token: String) {
    guard !isUpgrading, !isMovingToTrash else {
      lastError = L10n.tr("store.error.busy")
      return
    }
    let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
    let appdir = parent == "/Applications" ? nil : parent
    let preview = MacOSHostServices.formatBrewCommandPreview(
      token: token,
      isCask: true,
      isAdoptCask: true,
      forceOverwrite: false,
      appdir: appdir
    )
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.adopt.title", item.name),
      subtitle: L10n.tr("store.confirm.adopt.subtitle"),
      riskLevel: .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.adopt.button"),
      warnings: [
        L10n.tr("store.confirm.adopt.warn1"),
        L10n.tr("store.confirm.adopt.warn2"),
      ],
      targets: [
        .init(
          id: item.id,
          name: item.name,
          badge: L10n.tr("store.confirm.adopt.badge"),
          detail: L10n.tr("store.confirm.adopt.detail", token, item.version ?? "—"),
          commandPreview: preview,
          requiresAdmin: item.requiresAdminUpgrade,
          isRunning: isRunning(item)
        )
      ],
      copyableCommand: preview,
      kind: .adoptUpToDateCask(item: item, token: token)
    )
  }

  /// 为在系统终端中执行升级命令构建命令预览与二次确认请求。
  public func requestOpenUpgradeInTerminal(for item: SoftwareItem) {
    let token: String
    let isCask: Bool
    let isAdopt: Bool
    let forceOverwrite: Bool
    let appdir: String?

    if case .brewCaskAdopt(let t, _, let force) = updateStatus(for: item).executionPlan {
      token = t
      isCask = true
      isAdopt = true
      forceOverwrite = force
      let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
      appdir = parent == "/Applications" ? nil : parent
    } else if let t = item.brewToken, !t.isEmpty {
      token = t
      isCask = item.source == .homebrewCask
      isAdopt = false
      forceOverwrite = false
      appdir = nil
    } else {
      return
    }

    let preview = MacOSHostServices.formatBrewCommandPreview(
      token: token,
      isCask: isCask,
      isAdoptCask: isAdopt,
      forceOverwrite: forceOverwrite,
      appdir: appdir
    )

    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.terminal.title"),
      subtitle: L10n.tr("store.confirm.terminal.subtitle"),
      riskLevel: .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.terminal.button"),
      warnings: [
        L10n.tr("store.confirm.terminal.warn1"),
        L10n.tr("store.confirm.terminal.warn2"),
      ],
      targets: [
        .init(
          id: item.id,
          name: item.name,
          badge: isAdopt
            ? L10n.tr("store.confirm.terminal.badgeAdopt")
            : (isCask
              ? L10n.tr("store.confirm.terminal.badgeCask")
              : L10n.tr("store.confirm.terminal.badgeFormula")),
          detail: item.installPath,
          commandPreview: preview,
          requiresAdmin: item.requiresAdminUpgrade,
          isRunning: isRunning(item)
        )
      ],
      copyableCommand: preview,
      kind: .openTerminalUpgrade(
        item: item,
        token: token,
        isCask: isCask,
        isAdoptCask: isAdopt,
        forceOverwrite: forceOverwrite,
        appdir: appdir,
        commandPreview: preview
      )
    )
  }

  /// 为启停应用后台启动项发起二次确认请求。
  public func requestToggleLaunchItem(app: SoftwareItem, record: LaunchItemRecord, enabled: Bool) {
    guard !isExecutingGovernanceAction else { return }
    let uid = getuid()
    let domain = record.scope == .globalDaemon ? "system" : "gui/\(uid)"
    let actionWord =
      enabled ? L10n.tr("inspector.launch.enable") : L10n.tr("inspector.launch.disable")
    let cmdPreview =
      enabled
      ? "\(record.requiresAdmin ? "sudo " : "")launchctl enable \(domain)/\(record.label) && launchctl bootstrap \(domain) \(record.plistPath)"
      : "\(record.requiresAdmin ? "sudo " : "")launchctl bootout \(domain) \(record.plistPath) && launchctl disable \(domain)/\(record.label)"

    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.launch.title", actionWord),
      subtitle: "\(app.name) · \(record.scope.displayName)",
      riskLevel: record.scope == .globalDaemon || !enabled ? .destructive : .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.launch.button", actionWord),
      warnings: [
        enabled
          ? L10n.tr("store.confirm.launch.warnEnable")
          : L10n.tr("store.confirm.launch.warnDisable"),
        record.requiresAdmin
          ? L10n.tr("store.confirm.launch.warnAdmin")
          : L10n.tr("store.confirm.launch.warnUser"),
      ],
      targets: [
        .init(
          id: record.id,
          name: record.label,
          badge: record.scope.displayName,
          detail: record.shortPlistPath,
          commandPreview: record.program,
          requiresAdmin: record.requiresAdmin,
          isRunning: record.isLoaded
        )
      ],
      copyableCommand: cmdPreview,
      kind: .toggleLaunchItem(app: app, record: record, targetEnabled: enabled)
    )
  }

  /// 为重置应用指定系统隐私权限发起二次确认请求。
  public func requestResetTccPermission(app: SoftwareItem, permission: TccPermissionRecord) {
    guard let bid = app.bundleID, !bid.isEmpty,
      let tccName = permission.tccutilServiceName
    else { return }
    let cmdPreview = "/usr/bin/tccutil reset \(tccName) \(bid)"
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.tcc.title", permission.displayName),
      subtitle: "\(app.name) (\(bid))",
      riskLevel: .destructive,
      confirmButtonTitle: L10n.tr("store.confirm.tcc.button"),
      warnings: [
        L10n.tr("store.confirm.tcc.warn1"),
        L10n.tr("store.confirm.tcc.warn2"),
      ],
      targets: [
        .init(
          id: permission.id,
          name: permission.displayName,
          badge: permission.scope.displayName,
          detail: "Bundle ID: \(bid)",
          commandPreview: cmdPreview,
          requiresAdmin: false,
          isRunning: isRunning(app)
        )
      ],
      copyableCommand: cmdPreview,
      kind: .resetTccPermission(app: app, permission: permission)
    )
  }

  /// 为通过 Homebrew 安装 mas 命令行工具发起二次确认请求。
  public func requestInstallMasCLI() {
    guard isHomebrewInstalled, !isUpgrading, !isMovingToTrash else { return }
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.mas.title"),
      subtitle: L10n.tr("store.confirm.mas.subtitle"),
      riskLevel: .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.mas.button"),
      warnings: [
        L10n.tr("store.confirm.mas.warn1"),
        L10n.tr("store.confirm.mas.warn2"),
      ],
      targets: [
        .init(
          id: "brew:formula:mas",
          name: "mas",
          badge: "Homebrew Formula",
          detail: "Mac App Store CLI",
          commandPreview: "brew install mas"
        )
      ],
      copyableCommand: "brew install mas",
      kind: .installMasCLI
    )
  }

  /// 为按导入快照批量恢复软件发起二次确认请求。
  public func requestManifestRestore(items restoreItems: [ManifestRestoreItem]) {
    guard !restoreItems.isEmpty, !isUpgrading, !isMovingToTrash else { return }
    let targets: [PendingHighRiskAction.TargetSummary] = restoreItems.map { item in
      let badge: String
      switch item.action {
      case .installFormula: badge = "Brew Formula"
      case .installCask: badge = "Brew Cask"
      case .installMas: badge = "App Store"
      case .manualLink: badge = L10n.tr("store.confirm.restore.badgeManual")
      }
      return .init(
        id: item.id,
        name: item.name,
        badge: badge,
        detail: item.detail,
        commandPreview: item.detail
      )
    }

    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.restore.title", restoreItems.count),
      subtitle: L10n.tr("store.confirm.restore.subtitle"),
      riskLevel: .destructive,
      confirmButtonTitle: L10n.tr("store.confirm.restore.button", restoreItems.count),
      warnings: [
        L10n.tr("store.confirm.restore.warn1"),
        L10n.tr("store.confirm.restore.warn2"),
      ],
      targets: targets,
      kind: .manifestRestore(restoreItems)
    )
  }

  /// 根据当前升级所处阶段决定直接取消或弹出高危中断确认。
  public func requestCancelActiveUpgrade() {
    guard isUpgrading else { return }
    let activeItem = activeUpgradeItemID.flatMap { id in items.first(where: { $0.id == id }) }
    let stage: String
    if let id = activeUpgradeItemID, case .running(let s, _) = upgradeItemStates[id] {
      stage = s
    } else {
      stage = L10n.tr("store.stage.running")
    }
    let riskyStages: Set<String> = [
      L10n.tr("store.stage.installing"),
      L10n.tr("store.stage.extracting"),
      L10n.tr("store.stage.closing"),
      L10n.tr("store.stage.finishing"),
    ]
    if !riskyStages.contains(stage) {
      cancelActiveUpgrade()
      return
    }
    let mayNeedManualFinish = activeItem?.requiresAdminUpgrade ?? false
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.cancel.title"),
      subtitle: L10n.tr("store.confirm.cancel.subtitle", activeItem?.name ?? "—", stage),
      riskLevel: .destructive,
      confirmButtonTitle: L10n.tr("store.confirm.cancel.button"),
      warnings: [
        L10n.tr("store.confirm.cancel.warn1"),
        mayNeedManualFinish
          ? L10n.tr("store.confirm.cancel.warnAdmin")
          : L10n.tr("store.confirm.cancel.warnNormal"),
      ],
      targets: activeItem.map {
        [
          .init(
            id: $0.id, name: $0.name, badge: stage, detail: $0.installPath,
            requiresAdmin: $0.requiresAdminUpgrade)
        ]
      } ?? [],
      kind: .cancelActiveUpgrade(
        itemName: activeItem?.name ?? "—", stage: stage, mayNeedManualFinish: mayNeedManualFinish
      )
    )
  }

  /// 在用户确认高危弹窗后分发执行对应的业务操作。
  public func confirmPendingHighRiskAction() {
    guard let action = pendingHighRiskAction else { return }
    pendingHighRiskAction = nil

    switch action.kind {
    case .upgradeItems(let targets):
      mode = .updates
      activeUpgradeTask = Task { @MainActor in
        await upgradeItems(targets)
      }

    case .adoptUpToDateCask(let item, let token):
      mode = .updates
      focusedUpdateAppID = item.id
      activeUpgradeTask = Task { @MainActor in
        await executeAdoptUpToDateCask(item: item, token: token)
      }

    case .openTerminalUpgrade(
      _, let token, let isCask, let isAdoptCask, let forceOverwrite, let appdir, _):
      let ok = MacOSHostServices.openBrewUpgradeInTerminal(
        token: token,
        isCask: isCask,
        isAdoptCask: isAdoptCask,
        forceOverwrite: forceOverwrite,
        appdir: appdir
      )
      if !ok {
        lastError = L10n.tr("store.error.terminalFailed")
      }

    case .toggleLaunchItem(let app, let record, let targetEnabled):
      Task { @MainActor in
        await executeToggleLaunchItem(app: app, record: record, enabled: targetEnabled)
      }

    case .resetTccPermission(let app, let permission):
      Task { @MainActor in
        await executeResetTccPermission(app: app, permission: permission)
      }

    case .installMasCLI:
      mode = .updates
      activeUpgradeTask = Task { @MainActor in
        await executeInstallMasCLI()
      }

    case .manifestRestore(let restoreItems):
      mode = .updates
      activeUpgradeTask = Task { @MainActor in
        await executeManifestRestore(items: restoreItems)
      }

    case .cancelActiveUpgrade:
      cancelActiveUpgrade()
    }
  }

  /// 取消并关闭当前待确认的高危操作弹窗。
  public func cancelPendingHighRiskAction() {
    pendingHighRiskAction = nil
  }
}
