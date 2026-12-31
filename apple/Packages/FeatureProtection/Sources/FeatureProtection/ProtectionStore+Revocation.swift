// 封装安全与隐私工作区的单条与按应用批量 TCC 权限撤销、独立安全校验、冻结快照执行与活动日志记录。

import Foundation
import OhMyMacCore

/// 表示单条权限条目撤销前独立安全校验的结果。
private enum RevocationValidationOutcome {
  case allowed(String)
  case rejected(String)
}

extension ProtectionStore {
  /// 在互斥锁与独立安全白名单校验保护下撤销单条应用隐私权限并刷新审计报告。
  @discardableResult
  public func revokePermission(entry: TccAuditEntry) async -> Bool {
    guard !isRevoking else { return false }
    lastError = nil
    lastNotice = nil

    let tccService: String
    switch validateEntryForRevocation(entry) {
    case .allowed(let service):
      tccService = service
    case .rejected(let message):
      lastError = message
      return false
    }

    cancelInFlightScanForMutation()
    isRevoking = true
    revokingEntryIDs.insert(entry.id)
    defer {
      revokingEntryIDs.remove(entry.id)
      isRevoking = false
    }

    do {
      let succeeded = try await engine.resetAppTccPermission(
        service: tccService,
        bundleID: entry.clientBundleID
      )
      guard succeeded else {
        let reason = L10n.tr("protection.error.tccutilReturnedFalse")
        lastError = L10n.tr(
          "protection.error.revokeFailed",
          entry.clientDisplayName,
          entry.serviceDisplayName,
          reason
        )
        recordRevocationActivity(
          title: L10n.tr("protection.activity.revokeSingleTitle", entry.clientDisplayName),
          detail: "\(entry.serviceDisplayName) (\(entry.clientBundleID)) · \(reason)",
          count: 1,
          status: .failed
        )
        mutationBus.publish(.activityRecorded(source: .protection))
        return false
      }
      recordRevocationActivity(
        title: L10n.tr("protection.activity.revokeSingleTitle", entry.clientDisplayName),
        detail: "\(entry.serviceDisplayName) (\(entry.clientBundleID))",
        count: 1,
        status: .succeeded
      )
      lastNotice = L10n.tr(
        "protection.notice.revokedSingle",
        entry.clientDisplayName,
        entry.serviceDisplayName
      )
      await refreshReportDirect()
      mutationBus.publish(
        .tccPermissionsChanged(source: .protection, bundleID: entry.clientBundleID)
      )
      mutationBus.publish(.activityRecorded(source: .protection))
      return true
    } catch {
      let reason = error.localizedDescription
      lastError = L10n.tr(
        "protection.error.revokeFailed",
        entry.clientDisplayName,
        entry.serviceDisplayName,
        reason
      )
      recordRevocationActivity(
        title: L10n.tr("protection.activity.revokeSingleTitle", entry.clientDisplayName),
        detail: "\(entry.serviceDisplayName) (\(entry.clientBundleID)) · \(reason)",
        count: 1,
        status: .failed
      )
      mutationBus.publish(.activityRecorded(source: .protection))
      return false
    }
  }

  /// 为指定应用弹出批量撤销二次确认表单，冻结去重后的可撤销条目快照。
  public func requestBatchRevoke(for app: TccAppPermissionSummary) {
    guard !isRevoking else { return }
    lastError = nil
    if app.isAppleSystemApp || TccPermissionInspector.isAppleSystemBundleID(app.clientBundleID) {
      lastError = L10n.tr("tcc.error.appleSystemBlocked", app.clientBundleID)
      return
    }
    let request = PermissionBatchRevokeRequest(
      app: app,
      revokableEntries: app.revokableEntries,
      settingsOnlyEntries: app.systemSettingsOnlyEntries
    )
    guard !request.revokableEntries.isEmpty else {
      lastError = L10n.tr("tcc.error.systemSettingsOnly")
      return
    }
    pendingBatchRevoke = request
  }

  /// 在非撤销执行期间关闭并取消当前的批量撤销权限确认表单。
  public func cancelBatchRevoke() {
    guard !isRevoking else { return }
    pendingBatchRevoke = nil
  }

  /// 保持确认弹窗开启执行冻结快照对应的批量权限撤销并在完成后关闭弹窗。
  public func confirmBatchRevoke(request explicitRequest: PermissionBatchRevokeRequest? = nil) async
  {
    guard !isRevoking, let request = explicitRequest ?? pendingBatchRevoke else { return }
    _ = await executeBatchRevocation(
      app: request.app,
      frozenTargets: request.revokableEntries,
      settingsOnlyCount: request.settingsOnlyEntries.count
    )
    pendingBatchRevoke = nil
  }

  /// 对指定应用的所有去重可撤销生效权限逐项执行安全校验和撤销并刷新全局审计状态。
  @discardableResult
  public func revokeAllPermissions(for app: TccAppPermissionSummary) async -> Int {
    guard !isRevoking else { return 0 }
    if app.isAppleSystemApp || TccPermissionInspector.isAppleSystemBundleID(app.clientBundleID) {
      lastError = L10n.tr("tcc.error.appleSystemBlocked", app.clientBundleID)
      return 0
    }
    let request = PermissionBatchRevokeRequest(
      app: app,
      revokableEntries: app.revokableEntries,
      settingsOnlyEntries: app.systemSettingsOnlyEntries
    )
    return await executeBatchRevocation(
      app: app,
      frozenTargets: request.revokableEntries,
      settingsOnlyCount: request.settingsOnlyEntries.count
    )
  }

  /// 独立校验目标条目是否允许经由 tccutil 撤销而不盲信调用方标记。
  private func validateEntryForRevocation(_ entry: TccAuditEntry) -> RevocationValidationOutcome {
    if entry.isAppleSystemApp
      || TccPermissionInspector.isAppleSystemBundleID(entry.clientBundleID)
    {
      return .rejected(L10n.tr("tcc.error.appleSystemBlocked", entry.clientBundleID))
    }
    if entry.clientType != .bundleID
      || TccPermissionInspector.systemSettingsOnlyServices.contains(entry.service)
      || !entry.canRevokeViaTccutil
    {
      return .rejected(L10n.tr("tcc.error.systemSettingsOnly"))
    }
    guard let tccService = entry.tccutilServiceName else {
      return .rejected(L10n.tr("tcc.error.systemSettingsOnly"))
    }
    do {
      try TccPermissionInspector.validateRevocation(
        service: tccService,
        bundleID: entry.clientBundleID
      )
      return .allowed(tccService)
    } catch {
      return .rejected(error.localizedDescription)
    }
  }

  /// 按冻结目标快照依次校验并撤销应用多项隐私权限后同步最新报告。
  private func executeBatchRevocation(
    app: TccAppPermissionSummary,
    frozenTargets: [TccAuditEntry],
    settingsOnlyCount: Int
  ) async -> Int {
    lastError = nil
    lastNotice = nil
    guard !frozenTargets.isEmpty else {
      lastError = L10n.tr("tcc.error.systemSettingsOnly")
      return 0
    }

    cancelInFlightScanForMutation()
    isRevoking = true
    defer {
      revokingEntryIDs.removeAll()
      isRevoking = false
    }

    var succeededCount = 0
    var failedCount = 0
    var errorReasons: [String] = []
    for entry in frozenTargets {
      revokingEntryIDs.insert(entry.id)
      switch validateEntryForRevocation(entry) {
      case .rejected(let message):
        failedCount += 1
        errorReasons.append("\(entry.serviceDisplayName): \(message)")
      case .allowed(let tccService):
        do {
          let ok = try await engine.resetAppTccPermission(
            service: tccService,
            bundleID: entry.clientBundleID
          )
          if ok {
            succeededCount += 1
          } else {
            failedCount += 1
            errorReasons.append(
              "\(entry.serviceDisplayName): \(L10n.tr("protection.error.tccutilReturnedFalse"))"
            )
          }
        } catch {
          failedCount += 1
          errorReasons.append("\(entry.serviceDisplayName): \(error.localizedDescription)")
        }
      }
      revokingEntryIDs.remove(entry.id)
    }

    await refreshReportDirect()
    finalizeBatchRevoke(
      app: app,
      succeeded: succeededCount,
      failed: failedCount,
      settingsOnlyCount: settingsOnlyCount,
      errorReasons: errorReasons
    )
    return succeededCount
  }

  /// 在启动写操作前中止在途扫描任务并清除扫描态，避免代际错位导致界面卡死。
  private func cancelInFlightScanForMutation() {
    activeScanTask?.cancel()
    activeScanTask = nil
    isScanning = false
    scanGeneration &+= 1
  }

  /// 在权限撤销完成后取消任何遗留扫描并重新审计更新当前报告快照。
  private func refreshReportDirect() async {
    cancelInFlightScanForMutation()
    let generation = scanGeneration
    let latest = await auditProvider()
    if scanGeneration == generation {
      report = latest
      needsTccRefresh = false
    }
  }

  /// 汇总批量撤销执行结果、写入持久化活动记录并生成包含真实失败原因与系统设置提示的反馈横幅。
  private func finalizeBatchRevoke(
    app: TccAppPermissionSummary,
    succeeded: Int,
    failed: Int,
    settingsOnlyCount: Int,
    errorReasons: [String]
  ) {
    let status: ActivityStatus =
      failed == 0 ? .succeeded : (succeeded > 0 ? .partial : .failed)
    let summaryReason = errorReasons.joined(separator: "; ")
    let activityDetail =
      summaryReason.isEmpty
      ? "\(app.clientBundleID) · \(succeeded)/\(succeeded + failed)"
      : "\(app.clientBundleID) · \(succeeded)/\(succeeded + failed) · \(summaryReason)"
    recordRevocationActivity(
      title: L10n.tr("protection.activity.revokeBatchTitle", app.displayName),
      detail: activityDetail,
      count: UInt32(succeeded > 0 ? succeeded : failed),
      status: status
    )

    let settingsSuffix =
      settingsOnlyCount > 0
      ? L10n.tr("protection.notice.settingsOnlySuffix", settingsOnlyCount)
      : ""
    if failed == 0 {
      lastNotice =
        L10n.tr("protection.notice.revokedBatch", app.displayName, succeeded) + settingsSuffix
    } else if succeeded > 0 {
      lastNotice =
        L10n.tr("protection.notice.revokedPartial", app.displayName, succeeded, failed)
        + settingsSuffix
      if !summaryReason.isEmpty {
        lastError = summaryReason
      }
    } else {
      let reasonText =
        summaryReason.isEmpty ? L10n.tr("protection.error.tccutilReturnedFalse") : summaryReason
      lastError = L10n.tr(
        "protection.error.batchRevokeFailed",
        app.displayName,
        failed,
        reasonText
      )
    }
    if succeeded > 0 {
      mutationBus.publish(
        .tccPermissionsChanged(source: .protection, bundleID: app.clientBundleID)
      )
    }
    mutationBus.publish(.activityRecorded(source: .protection))
  }

  /// 将权限撤销事件记录到核心引擎的持久化活动历史日志。
  private func recordRevocationActivity(
    title: String,
    detail: String,
    count: UInt32,
    status: ActivityStatus
  ) {
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .protection,
        action: "revoke_tcc_permission",
        title: title,
        detail: detail,
        reclaimedBytes: 0,
        itemCount: count,
        status: status
      )
    )
  }
}
