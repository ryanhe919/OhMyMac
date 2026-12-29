// 扩展性能状态容器，提供全局登录与后台项筛选、串行启停、后台废纸篓移除与无死锁提权桥接。

import Foundation
import OhMyMacCore
import Synchronization

/// 为全局启动项领域模型提供免提权直接移入废纸篓资格的单一真源判定扩展。
extension GlobalStartupItem {
  /// 指示该启动项是否允许在无需管理员提权的前提下直接移入废纸篓。
  public var canTrashDirectly: Bool {
    !isAppleSystem && canRemoveToTrash && !requiresAdmin && plistPath != nil
  }
}

extension PerformanceStore {
  /// 返回全机已扫描的登录项与后台启动项总数量。
  public var startupTotalCount: Int {
    startupInventory.loginItems.count + startupInventory.backgroundItems.count
  }

  /// 返回全机已检测到的孤立残留启动项总数。
  public var startupOrphanCount: Int {
    Int(startupInventory.orphanedCount)
  }

  /// 返回当前实时运行中的启动项总数。
  public var startupRunningCount: Int {
    Int(startupInventory.runningCount)
  }

  /// 返回按当前筛选芯片与搜索词过滤后的登录与后台启动项列表。
  public var filteredStartupItems: [GlobalStartupItem] {
    let base: [GlobalStartupItem]
    switch startupFilter {
    case .all:
      base = startupInventory.allItems
    case .loginItems:
      base = startupInventory.loginItems
    case .backgroundItems:
      base = startupInventory.backgroundItems
    case .orphaned:
      base = startupInventory.allItems.filter(\.isOrphaned)
    case .running:
      base = startupInventory.allItems.filter(\.isRunning)
    }

    let query = startupSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !query.isEmpty else { return base }
    return base.filter { item in
      item.displayName.lowercased().contains(query)
        || item.label.lowercased().contains(query)
        || (item.hostAppName?.lowercased().contains(query) ?? false)
        || (item.plistPath?.lowercased().contains(query) ?? false)
        || (item.programPath?.lowercased().contains(query) ?? false)
    }
  }

  /// 首次切换至登录与后台项面板时异步加载全机清单。
  public func loadStartupItemsIfNeeded() async {
    guard !hasLoadedStartupItems, !isLoadingStartupItems else { return }
    await refreshStartupItems()
  }

  /// 异步重新扫描全机登录项、后台代理、守护进程与单次实时进程关联状态并清除旧错误与过期标记。
  public func refreshStartupItems() async {
    guard !isLoadingStartupItems else { return }
    isLoadingStartupItems = true
    needsStartupRefresh = false
    defer { isLoadingStartupItems = false }

    let latest = await engine.scanGlobalStartupItems()
    startupInventory = latest
    hasLoadedStartupItems = true
    startupError = nil
  }

  /// 串行切换可直控非 Apple 后台启动项的启用或停用状态，优先路由特权 XPC 助手并安全回退密码授权。
  public func toggleStartupItem(_ item: GlobalStartupItem, enabled: Bool) async {
    guard !item.isAppleSystem,
      item.canToggleDirectly,
      let plistPath = item.plistPath,
      let scope = item.kind.launchItemScope
    else {
      startupError = L10n.tr("perf.startup.error.protectedReadOnly", item.label)
      return
    }
    guard activeLaunchToggleOperationID == nil, !togglingStartupItemIDs.contains(item.id) else {
      return
    }
    togglingStartupItemIDs.insert(item.id)
    startupError = nil
    startupNotice = nil

    let opID = "perf-launch-\(UUID().uuidString.prefix(8))"
    activeLaunchToggleOperationID = opID
    defer {
      togglingStartupItemIDs.remove(item.id)
      if activeLaunchToggleOperationID == opID {
        cancelSudoPrompt(forOperationID: opID)
        activeLaunchToggleOperationID = nil
      }
    }

    do {
      let ok = try await executeStartupItemToggle(
        item: item,
        plistPath: plistPath,
        scope: scope,
        enabled: enabled,
        operationID: opID
      )
      if ok {
        applyLocalStartupToggle(itemID: item.id, enabled: enabled)
        mutationBus.publish(
          .launchItemsChanged(
            source: .performance,
            plistPaths: WorkspacePathMatcher.normalizeSet([plistPath])
          )
        )
        mutationBus.publish(.activityRecorded(source: .performance))
        startupNotice =
          enabled
          ? L10n.tr("perf.startup.notice.toggledOn", item.displayName)
          : L10n.tr("perf.startup.notice.toggledOff", item.displayName)
      } else {
        mutationBus.publish(.activityRecorded(source: .performance))
        startupError = L10n.tr("perf.startup.error.toggleFailed", item.label)
      }
    } catch {
      if MacOSHostServices.isFileNotFoundError(error) {
        removeLocalStartupItem(itemID: item.id)
        startupNotice = L10n.tr("sync.alreadyGone.only", Int64(1))
        mutationBus.publish(
          .launchItemsChanged(
            source: .performance,
            plistPaths: WorkspacePathMatcher.normalizeSet([plistPath])
          )
        )
      } else {
        startupError = error.localizedDescription
      }
    }
  }

  /// 按启动项权限级别与特权助手可用性执行启停：系统守护进程优先走 XPC 助手并在不可用时回退 Askpass。
  private func executeStartupItemToggle(
    item: GlobalStartupItem,
    plistPath: String,
    scope: LaunchItemScope,
    enabled: Bool,
    operationID: String
  ) async throws -> Bool {
    let request = LaunchItemToggleRequest(
      operationID: operationID,
      label: item.label,
      plistPath: plistPath,
      scope: scope,
      enabled: enabled
    )
    let sudoHandler: @Sendable (SudoPromptRequest) -> String? = { [weak self] sudoReq in
      self?.requestSudoPasswordBlocking(sudoReq, label: item.label, enabled: enabled)
    }

    guard item.requiresAdmin, scope == .globalDaemon, let router = resolveActivePrivilegedRouter()
    else {
      return try await engine.setLaunchItemEnabled(
        request,
        onLog: nil,
        onSudoPrompt: sudoHandler
      )
    }

    let action: PrivilegedLaunchctlAction = enabled ? .enable : .disable
    let command = PrivilegedWhitelistedCommand.launchctlDaemon(
      action: action,
      label: item.label,
      plistPath: plistPath
    )
    let fallbackErrorBox = Mutex<Error?>(nil)
    do {
      let outcome = try await router.execute(command) { _ in
        do {
          let ok = try await self.engine.setLaunchItemEnabled(
            request,
            onLog: nil,
            onSudoPrompt: sudoHandler
          )
          return PrivilegedHelperCommandOutput(
            succeeded: ok, exitCode: ok ? 0 : 1, detail: item.label)
        } catch {
          fallbackErrorBox.withLock { $0 = error }
          throw error
        }
      }
      if outcome.routeUsed == .xpcHelper {
        recordXPCLaunchToggleActivity(
          label: item.label,
          enabled: enabled,
          succeeded: outcome.output.succeeded,
          detail: outcome.output.detail
        )
      }
      return outcome.output.succeeded
    } catch {
      if let originalFallbackError = fallbackErrorBox.withLock({ $0 }) {
        throw originalFallbackError
      }
      if case PrivilegedRouterError.helperRejected(let detail) = error {
        recordXPCLaunchToggleActivity(
          label: item.label,
          enabled: enabled,
          succeeded: false,
          detail: detail
        )
        mutationBus.publish(.activityRecorded(source: .performance))
        throw OhMyMacEngineError.operationFailed(detail)
      }
      throw error
    }
  }

  /// 将经由特权 XPC 助手完成的系统守护进程启停记录至持久化活动历史。
  private func recordXPCLaunchToggleActivity(
    label: String,
    enabled: Bool,
    succeeded: Bool,
    detail: String
  ) {
    let verb = enabled ? "启用" : "禁用"
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .performance,
        action: "toggle_launch_item",
        title: "\(verb)后台启动项 \(label)",
        detail: detail.isEmpty ? label : detail,
        reclaimedBytes: 0,
        itemCount: 1,
        status: succeeded ? .succeeded : .failed
      )
    )
  }

  /// 校验目标启动项是否允许移入废纸篓，通过后弹出二次确认对话框。
  public func requestTrashStartupItem(_ item: GlobalStartupItem) {
    guard item.canTrashDirectly else {
      startupError = L10n.tr("perf.startup.error.trashNotAllowed", item.label)
      return
    }
    startupError = nil
    pendingTrashStartupItem = item
  }

  /// 取消当前待确认的启动项移入废纸篓弹窗。
  public func cancelTrashStartupItem() {
    pendingTrashStartupItem = nil
  }

  /// 在后台工作线程执行安全校验、废纸篓移动与活动落盘，支持显式捕获目标以免疫 SwiftUI 先 dismiss 时序。
  public func confirmTrashStartupItem(_ explicitItem: GlobalStartupItem? = nil) async {
    guard let item = explicitItem ?? pendingTrashStartupItem else { return }
    pendingTrashStartupItem = nil
    guard item.canTrashDirectly, let plistPath = item.plistPath else {
      startupError = L10n.tr("perf.startup.error.trashNotAllowed", item.label)
      return
    }

    let coreEngine = engine
    let activityTitle = L10n.tr("perf.startup.activity.removeTitle", item.label)
    do {
      let outcome = try await Task.detached(priority: .userInitiated) {
        let moveResult = try MacOSHostServices.moveToTrashReconcilingMissing(
          path: plistPath,
          validatedBy: coreEngine
        )
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: [plistPath],
          trashEmptied: false
        )
        if case .moved = moveResult {
          _ = try? coreEngine.recordActivity(
            NewActivityEvent(
              module: .performance,
              action: "remove_startup_item",
              title: activityTitle,
              detail: plistPath,
              reclaimedBytes: 0,
              itemCount: 1,
              status: .succeeded
            )
          )
        }
        return moveResult
      }.value
      removeLocalStartupItem(itemID: item.id)
      let normalized = WorkspacePathMatcher.normalizeSet([plistPath])
      let moved = outcome != .alreadyGone
      mutationBus.publish(
        .filesRemoved(
          source: .performance,
          itemIDs: [],
          paths: normalized,
          movedToTrash: moved
        )
      )
      mutationBus.publish(.launchItemsChanged(source: .performance, plistPaths: normalized))
      if moved {
        mutationBus.publish(.activityRecorded(source: .performance))
        startupNotice = L10n.tr("perf.startup.notice.trashed", item.displayName)
      } else {
        startupNotice = L10n.tr("sync.alreadyGone.only", Int64(1))
      }
      startupError = nil
    } catch {
      startupError = error.localizedDescription
    }
  }

  /// 打开系统设置的登录项与后台扩展页面以便管理受 BTM 保护项。
  public func openLoginItemsSystemSettings() {
    _ = MacOSHostServices.openLoginItemsSettings()
  }

  /// 在访达中定位指定启动项的属性列表或程序文件。
  public func revealStartupItemInFinder(_ item: GlobalStartupItem) {
    guard let targetPath = item.plistPath ?? item.programPath else { return }
    MacOSHostServices.revealInFinder(path: targetPath)
  }

  /// 校验用户输入的管理员密码并恢复阻塞等待的维护或后台服务提权回调。
  public func submitSudoPassword(
    _ password: String
  ) async -> MacOSHostServices.AdminPasswordValidationResult {
    guard let currentPrompt = pendingSudoPrompt else {
      return .failed(L10n.tr("perf.sudo.expired"))
    }
    let result = await sudoPasswordValidator(password)
    guard result == .valid else {
      return result
    }
    let isMatchingActiveOperation =
      activeOperationID == currentPrompt.operationID
      || activeLaunchToggleOperationID == currentPrompt.operationID
    guard pendingSudoPrompt?.id == currentPrompt.id, isMatchingActiveOperation else {
      return .failed(L10n.tr("perf.sudo.expired"))
    }
    if activeOperationID == currentPrompt.operationID {
      clearMaintenanceSudoPasswordBytes()
      maintenanceSudoPasswordBytes = Array(password.utf8)
    }
    let continuation = pendingSudoContinuation
    pendingSudoContinuation = nil
    pendingSudoPrompt = nil
    continuation?(password)
    return .valid
  }

  /// 取消当前管理员密码弹窗并向阻塞中的提权线程返回空密码以中止提权。
  public func cancelSudoPrompt() {
    let prompt = pendingSudoPrompt
    let continuation = pendingSudoContinuation
    pendingSudoContinuation = nil
    pendingSudoPrompt = nil
    if let prompt, prompt.operationID == activeOperationID {
      cancelledMaintenanceSudoOperationIDs.insert(prompt.operationID)
    }
    continuation?(nil)
  }

  /// 仅当挂起密码弹窗属于指定操作编号时执行取消以防误关并行操作的授权窗口。
  internal func cancelSudoPrompt(forOperationID operationID: String) {
    guard pendingSudoPrompt?.operationID == operationID else { return }
    cancelSudoPrompt()
  }

  /// 关闭登录与后台项区域的顶部状态提示横幅。
  public func dismissStartupNotice() {
    startupNotice = nil
  }

  /// 关闭登录与后台项区域的顶部错误提示横幅。
  public func dismissStartupError() {
    startupError = nil
  }

  /// 在后台线程阻塞等待主线程弹窗完成管理员密码授权，并在覆盖前释放任何旧等待回调。
  nonisolated func requestSudoPasswordBlocking(
    _ request: SudoPromptRequest,
    label: String,
    enabled: Bool
  ) -> String? {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Mutex<String?>(nil)
    let verb = enabled ? "enable/bootstrap" : "disable/bootout"
    let preview = "sudo /bin/launchctl \(verb) \(label)"

    Task { @MainActor [weak self] in
      guard let self, self.activeLaunchToggleOperationID == request.operationID else {
        semaphore.signal()
        return
      }
      let previous = self.pendingSudoContinuation
      self.pendingSudoContinuation = nil
      previous?(nil)

      self.pendingSudoContinuation = { password in
        box.withLock { $0 = password }
        semaphore.signal()
      }
      self.pendingSudoPrompt = PerformancePendingSudoPrompt(
        operationID: request.operationID,
        label: label,
        commandPreview: preview,
        prompt: request.prompt,
        attempt: request.attempt
      )
    }

    semaphore.wait()
    return box.withLock { $0 }
  }

  /// 在本地内存清单中立即反映单项后台服务的最新启停状态。
  private func applyLocalStartupToggle(itemID: String, enabled: Bool) {
    let updatedLogins = startupInventory.loginItems.map {
      $0.id == itemID ? $0.withEnabled(enabled) : $0
    }
    let updatedBackground = startupInventory.backgroundItems.map {
      $0.id == itemID ? $0.withEnabled(enabled) : $0
    }
    rebuildStartupInventory(logins: updatedLogins, background: updatedBackground)
  }

  /// 在进程终止后标记启动项待刷新，并立即清除已加载清单中匹配该 PID 的运行态指标。
  func markStartupItemStopped(forTerminatedPID pid: UInt32) {
    needsStartupRefresh = true
    guard hasLoadedStartupItems else { return }
    let clearIfMatched: (GlobalStartupItem) -> GlobalStartupItem = { item in
      guard item.runningPID == pid else { return item }
      return GlobalStartupItem(
        id: item.id,
        label: item.label,
        displayName: item.displayName,
        kind: item.kind,
        plistPath: item.plistPath,
        programPath: item.programPath,
        hostAppName: item.hostAppName,
        hostBundleID: item.hostBundleID,
        isEnabled: item.isEnabled,
        isRunning: false,
        runningPID: nil,
        cpuPercentTenths: 0,
        memoryBytes: 0,
        isOrphaned: item.isOrphaned,
        isAppleSystem: item.isAppleSystem,
        requiresAdmin: item.requiresAdmin,
        canToggleDirectly: item.canToggleDirectly,
        canRemoveToTrash: item.canRemoveToTrash,
        statusNote: item.statusNote
      )
    }
    let updatedLogins = startupInventory.loginItems.map(clearIfMatched)
    let updatedBackground = startupInventory.backgroundItems.map(clearIfMatched)
    if updatedLogins != startupInventory.loginItems
      || updatedBackground != startupInventory.backgroundItems
    {
      rebuildStartupInventory(logins: updatedLogins, background: updatedBackground)
    }
  }

  /// 在本地内存清单中移除已移入废纸篓的启动项并重算汇总计数。
  func removeLocalStartupItem(itemID: String) {
    let remainingLogins = startupInventory.loginItems.filter { $0.id != itemID }
    let remainingBackground = startupInventory.backgroundItems.filter { $0.id != itemID }
    rebuildStartupInventory(logins: remainingLogins, background: remainingBackground)
  }

  /// 根据更新后的登录与后台列表重算孤立数与运行数。
  private func rebuildStartupInventory(
    logins: [GlobalStartupItem],
    background: [GlobalStartupItem]
  ) {
    let combined = logins + background
    startupInventory = GlobalStartupInventory(
      loginItems: logins,
      backgroundItems: background,
      orphanedCount: UInt32(combined.filter(\.isOrphaned).count),
      runningCount: UInt32(combined.filter(\.isRunning).count),
      scannedAtEpochSecs: startupInventory.scannedAtEpochSecs
    )
  }
}
