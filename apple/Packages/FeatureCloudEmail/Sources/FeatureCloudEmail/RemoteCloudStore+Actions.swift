// 第三方云盘直连状态容器的异步动作扩展：账号加载、BYO 配置、PKCE 授权、分代扫描与可逆回收站清理。

import Foundation
import OhMyMacCore

extension RemoteCloudStore {
  /// 首次进入云端直连工作区时按需拉取账号连接状态快照并同步已有内存报告。
  public func loadIfNeeded() {
    guard autoLoadOnAppear, !hasLoadedInitialAccounts else { return }
    hasLoadedInitialAccounts = true
    Task { await refreshAccounts() }
  }

  /// 刷新三大第三方云盘的实时账号连接状态与缓存报告。
  public func refreshAccounts() async {
    isLoadingAccounts = true
    let snapshots = await service.accountSnapshots()
    accounts = snapshots
    for snapshot in snapshots {
      if snapshot.isConnected, let cached = service.cachedReport(for: snapshot.provider) {
        reportsByProvider[snapshot.provider] = cached
      } else if !snapshot.isConnected {
        reportsByProvider.removeValue(forKey: snapshot.provider)
      }
    }
    isLoadingAccounts = false
  }

  /// 打开指定云盘提供方的 OAuth 2.0 BYO / 官方凭证配置弹窗。
  public func openOAuthSetup(for provider: RemoteCloudProvider) {
    guard !isMutationLocked else { return }
    sheetErrorMessage = nil
    setupSheetProvider = provider
  }

  /// 关闭 OAuth 配置弹窗并清理弹窗内联错误信息。
  public func closeOAuthSetup() {
    guard connectingProvider == nil else { return }
    setupSheetProvider = nil
    sheetErrorMessage = nil
  }

  /// 校验并持久化保存指定提供方的公开 BYO Client ID。
  @discardableResult
  public func saveBYOClientID(_ rawClientID: String, for provider: RemoteCloudProvider) -> Bool {
    sheetErrorMessage = nil
    do {
      _ = try service.saveBYOClientID(rawClientID, for: provider)
      Task { await refreshAccounts() }
      setNotice(
        L10n.tr("cloud.direct.notice.byoSaved", provider.displayName),
        severity: .info
      )
      return true
    } catch {
      sheetErrorMessage = CloudTokenRedactor.redactedError(error)
      return false
    }
  }

  /// 清除指定提供方已保存的用户自备 BYO Client ID。
  public func clearBYOClientID(for provider: RemoteCloudProvider) {
    sheetErrorMessage = nil
    _ = service.clearBYOClientID(for: provider)
    Task { await refreshAccounts() }
    setNotice(
      L10n.tr("cloud.direct.notice.byoCleared", provider.displayName),
      severity: .info
    )
  }

  /// 发起指定提供方的 OAuth 2.0 PKCE 授权连接并在成功后刷新快照与自动触发扫描。
  public func connect(provider: RemoteCloudProvider) async {
    guard connectingProvider == nil, !isMutating else { return }
    connectingProvider = provider
    sheetErrorMessage = nil
    lastError = nil
    do {
      _ = try await service.connect(provider: provider)
      connectingProvider = nil
      setupSheetProvider = nil
      await refreshAccounts()
      setNotice(
        L10n.tr("cloud.direct.notice.connected", provider.displayName),
        severity: .info
      )
      await scanProvider(provider)
    } catch {
      connectingProvider = nil
      let redacted = CloudTokenRedactor.redactedError(error)
      if setupSheetProvider != nil {
        sheetErrorMessage = redacted
      } else {
        lastError = redacted
      }
    }
  }

  /// 打开断开授权与令牌吊销确认弹窗。
  public func requestDisconnect(provider: RemoteCloudProvider) {
    guard !isMutationLocked else { return }
    sheetErrorMessage = nil
    pendingDisconnectProvider = provider
  }

  /// 关闭断开授权确认弹窗。
  public func cancelDisconnect() {
    guard !isMutating else { return }
    pendingDisconnectProvider = nil
    sheetErrorMessage = nil
  }

  /// 立即取消在途扫描、提交吊销请求、抹除 Keychain 凭证并清空全部本地内存报告与勾选。
  public func confirmDisconnectAndRevoke() async {
    guard !isMutating, let provider = pendingDisconnectProvider else { return }
    cancelScan(for: provider)
    isMutating = true
    sheetErrorMessage = nil
    defer {
      reportsByProvider.removeValue(forKey: provider)
      pruneSelections(for: provider)
      isMutating = false
    }
    do {
      _ = try await service.disconnectAndRevoke(provider: provider)
      pendingDisconnectProvider = nil
      await refreshAccounts()
      setNotice(
        L10n.tr("cloud.direct.notice.disconnected", provider.displayName),
        severity: .info
      )
    } catch {
      pendingDisconnectProvider = nil
      await refreshAccounts()
      lastError = CloudTokenRedactor.redactedError(error)
    }
  }

  /// 启动单个已连接云盘的异步代际受控元数据扫描任务。
  public func startScan(for provider: RemoteCloudProvider) {
    guard !isMutationLocked else { return }
    cancelScan(for: provider)
    let generation = nextScanGeneration(for: provider)
    scanningProviders.insert(provider)
    lastError = nil
    activeScanTasks[provider] = Task { [weak self] in
      guard let self else { return }
      await self.performProviderScan(provider: provider, generation: generation)
    }
  }

  /// 同步等待单个已连接云盘完成元数据扫描分析，便于界面刷新与确定性单元测试。
  public func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig = RemoteCloudScanConfig()
  ) async {
    guard !isMutationLocked else { return }
    cancelScan(for: provider)
    let generation = nextScanGeneration(for: provider)
    scanningProviders.insert(provider)
    lastError = nil
    await performProviderScan(provider: provider, generation: generation, config: config)
  }

  /// 依次或并行扫描全部已连接第三方云盘账号的元数据与重复文件。
  public func scanAllConnectedProviders() async {
    guard !isMutationLocked else { return }
    let targets = connectedAccounts.map(\.provider)
    for provider in targets {
      await scanProvider(provider)
    }
  }

  /// 取消指定云盘提供方正在进行的元数据扫描任务并递增其代际号以丢弃过期响应。
  public func cancelScan(for provider: RemoteCloudProvider) {
    _ = nextScanGeneration(for: provider)
    activeScanTasks[provider]?.cancel()
    activeScanTasks.removeValue(forKey: provider)
    scanningProviders.remove(provider)
  }

  /// 取消全部第三方云盘正在进行的元数据扫描任务。
  public func cancelAllScans() {
    for provider in RemoteCloudProvider.allCases {
      cancelScan(for: provider)
    }
  }

  /// 冻结待移入云端回收站的活跃文件清单并打开可逆确认弹窗。
  public func requestMoveToCloudTrash(for explicitItems: [RemoteCloudFile]? = nil) {
    guard !isMutationLocked else { return }
    let targets = (explicitItems ?? selectedActiveFiles).filter { !$0.isTrashed }
    guard !targets.isEmpty else { return }
    sheetErrorMessage = nil
    pendingTrashConfirmation = RemoteCloudTrashConfirmation(items: targets)
  }

  /// 关闭移入云端回收站确认弹窗。
  public func cancelMoveToCloudTrash() {
    guard !isMutating else { return }
    pendingTrashConfirmation = nil
    sheetErrorMessage = nil
  }

  /// 按云盘提供方分组执行冻结快照的可逆移入云端回收站操作并即时刷新本地报告状态。
  public func executeConfirmedMoveToCloudTrash() async {
    guard !isMutating, let confirmation = pendingTrashConfirmation else { return }
    cancelAllScans()
    isMutating = true
    sheetErrorMessage = nil

    let grouped = Dictionary(grouping: confirmation.items, by: \.provider)
    var totalTrashed: UInt32 = 0
    var totalFailed: UInt32 = 0
    var totalBytes: UInt64 = 0
    var firstError: String?

    for provider in RemoteCloudProvider.allCases {
      guard let batch = grouped[provider], !batch.isEmpty else { continue }
      do {
        let result = try await service.trashItems(batch, provider: provider)
        totalTrashed &+= result.trashedCount
        totalFailed &+= result.failedCount
        totalBytes = totalBytes &+ result.totalReclaimedBytes
        let succeededRemoteIDs = Set(result.outcomes.filter(\.succeeded).map(\.remoteID))
        if !succeededRemoteIDs.isEmpty {
          applyTrashedItemsLocally(provider: provider, trashedRemoteIDs: succeededRemoteIDs)
        }
        if firstError == nil {
          firstError = result.outcomes.first(where: { !$0.succeeded })?.error
        }
      } catch {
        totalFailed &+= UInt32(batch.count)
        if firstError == nil {
          firstError = CloudTokenRedactor.redactedError(error)
        }
      }
    }

    isMutating = false
    if totalTrashed == 0 {
      sheetErrorMessage = firstError ?? L10n.tr("cloud.direct.confirmTrash.failedFallback")
      return
    }

    pendingTrashConfirmation = nil
    await refreshAccounts()
    if totalFailed > 0 {
      setNotice(
        L10n.tr(
          "cloud.direct.notice.trashPartial",
          Int64(totalTrashed),
          CloudFormatting.formatBytes(totalBytes),
          Int64(totalFailed)
        ),
        severity: .warning
      )
    } else {
      setNotice(
        L10n.tr(
          "cloud.direct.notice.trashSucceeded",
          Int64(totalTrashed),
          CloudFormatting.formatBytes(totalBytes)
        ),
        severity: .info
      )
    }
  }

  /// 执行单个提供方的底层扫描并在代际一致且未取消时提交分析报告。
  private func performProviderScan(
    provider: RemoteCloudProvider,
    generation: UInt64,
    config: RemoteCloudScanConfig = RemoteCloudScanConfig()
  ) async {
    do {
      let report = try await service.scanProvider(provider, config: config)
      guard scanGenerations[provider] == generation, !Task.isCancelled else { return }
      reportsByProvider[provider] = report
      scanningProviders.remove(provider)
      activeScanTasks.removeValue(forKey: provider)
      accounts = await service.accountSnapshots()
    } catch is CancellationError {
      guard scanGenerations[provider] == generation else { return }
      scanningProviders.remove(provider)
      activeScanTasks.removeValue(forKey: provider)
    } catch {
      guard scanGenerations[provider] == generation, !Task.isCancelled else { return }
      scanningProviders.remove(provider)
      activeScanTasks.removeValue(forKey: provider)
      lastError = CloudTokenRedactor.redactedError(error)
    }
  }

  /// 递增指定提供方的扫描代际号以作废在途陈旧任务。
  private func nextScanGeneration(for provider: RemoteCloudProvider) -> UInt64 {
    let next = (scanGenerations[provider] ?? 0) &+ 1
    scanGenerations[provider] = next
    return next
  }

  /// 移除归属于指定提供方的全部已勾选文件标识。
  private func pruneSelections(for provider: RemoteCloudProvider) {
    let prefix = "\(provider.rawValue):"
    selectedFileIDs = selectedFileIDs.filter { !$0.hasPrefix(prefix) }
  }

  /// 将成功移入云端回收站的条目从本地内存报告中迁移至回收站列表并清除勾选。
  private func applyTrashedItemsLocally(
    provider: RemoteCloudProvider,
    trashedRemoteIDs: Set<String>
  ) {
    for remoteID in trashedRemoteIDs {
      selectedFileIDs.remove("\(provider.rawValue):\(remoteID)")
    }
    if let serviceCached = service.cachedReport(for: provider) {
      reportsByProvider[provider] = serviceCached
      return
    }
    guard let current = reportsByProvider[provider] else { return }
    let nextLarge = current.largeFiles.filter { !trashedRemoteIDs.contains($0.remoteID) }
    let nextStale = current.staleFiles.filter { !trashedRemoteIDs.contains($0.remoteID) }
    let nextGroups: [RemoteCloudDuplicateGroup] = current.duplicateGroups.compactMap { group in
      let remaining = group.files.filter { !trashedRemoteIDs.contains($0.remoteID) }
      guard remaining.count >= 2 else { return nil }
      return RemoteCloudDuplicateGroup(
        groupID: group.groupID,
        provider: group.provider,
        matchKind: group.matchKind,
        matchKey: group.matchKey,
        sizeBytes: group.sizeBytes,
        reclaimableBytes: group.sizeBytes &* UInt64(remaining.count - 1),
        files: remaining
      )
    }
    reportsByProvider[provider] = RemoteCloudAnalysisReport(
      provider: current.provider,
      quota: current.quota,
      totalScannedFiles: current.totalScannedFiles,
      totalScannedBytes: current.totalScannedBytes,
      largeFiles: nextLarge,
      staleFiles: nextStale,
      duplicateGroups: nextGroups,
      trashedFiles: current.trashedFiles,
      reclaimableLargeBytes: nextLarge.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      reclaimableStaleBytes: nextStale.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      reclaimableDuplicateBytes: nextGroups.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes },
      trashBytes: current.trashBytes,
      truncated: current.truncated,
      warnings: current.warnings,
      durationMs: current.durationMs
    )
  }

  /// 更新顶部通知横幅文案与视觉严重度。
  private func setNotice(_ message: String, severity: CloudNoticeSeverity) {
    lastNotice = message
    noticeSeverity = severity
  }
}
