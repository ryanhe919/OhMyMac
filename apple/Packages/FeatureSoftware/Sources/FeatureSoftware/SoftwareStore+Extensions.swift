// 扩展与插件盘点加载、分类搜索筛选、PlugInKit 启停切换及安全移入废纸篓逻辑。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  /// 按需或强制刷新本机全部八类系统扩展、传统插件、音频插件与浏览器扩展清单。
  public func loadExtensions(force: Bool = false) async {
    guard !isScanningExtensions else { return }
    if extensionInventory != nil && !force { return }
    let startGeneration = extensionInventoryGeneration
    isScanningExtensions = true
    defer { isScanningExtensions = false }

    do {
      let scanned = try await engine.scanExtensions()
      guard extensionInventoryGeneration == startGeneration else { return }
      extensionInventoryGeneration &+= 1
      extensionInventory = scanned
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 返回按当前分类、Apple 内置开关及搜索关键字过滤后的扩展条目列表。
  public var filteredExtensions: [ExtensionItem] {
    guard let inventory = extensionInventory else { return [] }
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    return inventory.items.filter { item in
      if hideAppleBuiltInExtensions && item.scope == .appleBuiltIn {
        return false
      }
      if !selectedExtensionFilter.matches(item.category) {
        return false
      }
      return Self.matchesExtensionQuery(item, query: query)
    }
  }

  /// 统计指定筛选分组在当前搜索和内置开关条件下的条目数量。
  public func extensionCount(for group: ExtensionFilterGroup) -> Int {
    guard let inventory = extensionInventory else { return 0 }
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    return inventory.items.reduce(into: 0) { count, item in
      if hideAppleBuiltInExtensions && item.scope == .appleBuiltIn { return }
      if !group.matches(item.category) { return }
      if Self.matchesExtensionQuery(item, query: query) {
        count += 1
      }
    }
  }

  /// 通过 PlugInKit 切换单个第三方非受保护应用扩展的启用或停用状态。
  public func toggleExtension(_ item: ExtensionItem, enabled: Bool) async {
    guard !item.isProtected, item.scope != .appleBuiltIn else {
      lastError = L10n.tr("ext.error.protectedReadOnly", item.name)
      return
    }
    guard item.canToggle, let identifier = item.identifier, !identifier.isEmpty else {
      lastError = L10n.tr("ext.error.toggleUnavailable", item.name)
      return
    }
    guard !togglingExtensionIDs.contains(item.id) else { return }

    togglingExtensionIDs.insert(item.id)
    defer { togglingExtensionIDs.remove(item.id) }

    do {
      let result = try await engine.toggleExtension(
        extensionID: item.id,
        identifier: identifier,
        enabled: enabled
      )
      mutationBus.publish(.activityRecorded(source: .software))
      guard result.succeeded else {
        lastError = result.message
        return
      }
      applyExtensionToggleResult(extensionID: item.id, enabled: enabled)
      extensionStatusMessage =
        enabled
        ? L10n.tr("ext.status.toggledOn", item.name)
        : L10n.tr("ext.status.toggledOff", item.name)
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 校验扩展安全移除边界并在通过后打开可逆移入废纸篓确认弹窗。
  public func requestRemoveExtension(_ item: ExtensionItem) {
    guard !isUpgrading, !isMovingToTrash, !isRemovingExtension else {
      lastError = L10n.tr("ext.error.busy")
      return
    }
    guard !item.isProtected, item.scope != .appleBuiltIn else {
      lastError = L10n.tr("ext.error.protectedReadOnly", item.name)
      return
    }
    guard item.canRemove, item.scope == .user else {
      lastError = L10n.tr("ext.error.removeUnavailable", item.name)
      return
    }
    do {
      _ = try engine.validateRemovableExtension(item)
      pendingExtensionRemoval = ExtensionRemovalRequest(item: item)
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 取消当前待确认的插件移入废纸篓弹窗。
  public func cancelRemovePendingExtension() {
    pendingExtensionRemoval = nil
  }

  /// 清除当前展示的扩展状态提示条。
  public func dismissExtensionStatusMessage() {
    extensionStatusMessage = nil
  }

  /// 执行待确认用户级插件的安全移入废纸篓并记录应用管理持久化活动历史。
  public func confirmRemovePendingExtension() async {
    guard let request = pendingExtensionRemoval else { return }
    let item = request.item
    guard !isUpgrading, !isMovingToTrash, !isRemovingExtension else {
      lastError = L10n.tr("ext.error.busy")
      return
    }
    guard !item.isProtected, item.canRemove, item.scope == .user else {
      pendingExtensionRemoval = nil
      lastError = L10n.tr("ext.error.protectedReadOnly", item.name)
      return
    }

    isRemovingExtension = true
    defer {
      isRemovingExtension = false
      pendingExtensionRemoval = nil
    }

    do {
      let mover = extensionTrashMover
      let currentEngine = engine
      _ = try await Task.detached(priority: .userInitiated) {
        _ = try currentEngine.validateRemovableExtension(item)
        return try mover(item.path, currentEngine)
      }.value

      removeExtensionFromInventory(extensionID: item.id)
      lastTrashReceipt = TrashExecutionReport(
        movedCount: 1,
        freedBytes: item.sizeBytes,
        movedPaths: [item.path],
        failures: []
      )
      extensionStatusMessage = L10n.tr("ext.status.removed", item.name)
      recordExtensionRemovalActivity(item: item, succeeded: true, failureReason: nil)
      await Task.detached(priority: .utility) {
        _ = try? currentEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: [item.path],
          trashEmptied: false
        )
      }.value
      mutationBus.publish(
        .filesRemoved(
          source: .software,
          itemIDs: [],
          paths: WorkspacePathMatcher.normalizeSet([item.path]),
          movedToTrash: true
        )
      )
      mutationBus.publish(.activityRecorded(source: .software))
    } catch {
      if MacOSHostServices.isFileNotFoundError(error) {
        removeExtensionFromInventory(extensionID: item.id)
        extensionStatusMessage = L10n.tr("sync.alreadyGone.only", Int64(1))
        let currentEngine = engine
        await Task.detached(priority: .utility) {
          _ = try? currentEngine.reconcileRemovedPaths(
            removedIDs: [],
            removedPaths: [item.path],
            trashEmptied: false
          )
        }.value
        mutationBus.publish(
          .filesRemoved(
            source: .software,
            itemIDs: [],
            paths: WorkspacePathMatcher.normalizeSet([item.path]),
            movedToTrash: false
          )
        )
      } else {
        lastError = error.localizedDescription
        recordExtensionRemovalActivity(
          item: item,
          succeeded: false,
          failureReason: error.localizedDescription
        )
        mutationBus.publish(.activityRecorded(source: .software))
      }
    }
  }

  /// 在本地内存清单中同步指定扩展的启用状态并递增代数以防止过期扫描回写。
  private func applyExtensionToggleResult(extensionID: String, enabled: Bool) {
    extensionInventoryGeneration &+= 1
    guard let inventory = extensionInventory else { return }
    let updated = inventory.items.map { item in
      item.id == extensionID ? item.withEnabled(enabled) : item
    }
    extensionInventory = ExtensionInventory.rebuilt(
      items: updated,
      warnings: inventory.warnings,
      scannedAtEpochSecs: inventory.scannedAtEpochSecs
    )
  }

  /// 从本地内存清单中移除已移入废纸篓的插件条目并递增代数以防止过期扫描回写。
  private func removeExtensionFromInventory(extensionID: String) {
    extensionInventoryGeneration &+= 1
    guard let inventory = extensionInventory else { return }
    let remaining = inventory.items.filter { $0.id != extensionID }
    extensionInventory = ExtensionInventory.rebuilt(
      items: remaining,
      warnings: inventory.warnings,
      scannedAtEpochSecs: inventory.scannedAtEpochSecs
    )
  }

  /// 将单条插件安全移入废纸篓的操作结果持久化写入活动历史数据库。
  private func recordExtensionRemovalActivity(
    item: ExtensionItem,
    succeeded: Bool,
    failureReason: String?
  ) {
    let detail = failureReason ?? item.path
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .applications,
        action: "remove_extension",
        title: L10n.tr("ext.activity.removeTitle", item.name),
        detail: detail,
        reclaimedBytes: succeeded ? item.sizeBytes : 0,
        itemCount: succeeded ? 1 : 0,
        status: succeeded ? .succeeded : .failed
      )
    )
  }

  /// 判断单条扩展的展示名、包标识、宿主应用、浏览器、扩展点或路径是否匹配搜索词。
  private static func matchesExtensionQuery(_ item: ExtensionItem, query: String) -> Bool {
    guard !query.isEmpty else { return true }
    if item.name.localizedCaseInsensitiveContains(query)
      || item.path.localizedCaseInsensitiveContains(query)
      || item.category.displayName.localizedCaseInsensitiveContains(query)
    {
      return true
    }
    let optionals = [item.identifier, item.hostAppName, item.browserName, item.extensionPoint]
    return optionals.contains { value in
      value?.localizedCaseInsensitiveContains(query) ?? false
    }
  }
}
