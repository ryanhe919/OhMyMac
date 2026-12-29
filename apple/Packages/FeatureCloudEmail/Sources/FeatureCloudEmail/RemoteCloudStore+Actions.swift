// 第三方云盘直连状态容器的异步动作扩展：账号加载、BYO 响应式配置、PKCE 授权、分代扫描与回收站清理。

import Foundation
import OhMyMacCore

extension RemoteCloudStore {
  /// 首次进入云端直连工作区时按需拉取账号连接状态快照并同步已有内存报告。
  public func loadIfNeeded() {
    guard autoLoadOnAppear, !hasLoadedInitialAccounts else { return }
    hasLoadedInitialAccounts = true
    Task { await refreshAccounts() }
  }

  /// 刷新三大第三方云盘的实时账号连接状态、响应式配置字典与缓存报告。
  public func refreshAccounts() async {
    isLoadingAccounts = true
    let snapshots = await service.accountSnapshots()
    accounts = snapshots
    var nextStatuses: [RemoteCloudProvider: RemoteCloudClientConfigStatus] = [:]
    for snapshot in snapshots {
      nextStatuses[snapshot.provider] = snapshot.clientConfig
      if snapshot.isConnected, let cached = service.cachedReport(for: snapshot.provider) {
        reportsByProvider[snapshot.provider] = cached
      } else if !snapshot.isConnected {
        reportsByProvider.removeValue(forKey: snapshot.provider)
      }
    }
    clientConfigStatuses = nextStatuses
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

  /// 校验并持久化保存指定提供方的公开 BYO Client ID，同时同步刷新可观察配置与账号快照。
  @discardableResult
  public func saveBYOClientID(_ rawClientID: String, for provider: RemoteCloudProvider) -> Bool {
    sheetErrorMessage = nil
    do {
      let updated = try service.saveBYOClientID(rawClientID, for: provider)
      syncLocalClientConfig(updated)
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

  /// 清除指定提供方已保存的用户自备 BYO Client ID 并同步刷新可观察配置与账号快照。
  public func clearBYOClientID(for provider: RemoteCloudProvider) {
    sheetErrorMessage = nil
    let updated = service.clearBYOClientID(for: provider)
    syncLocalClientConfig(updated)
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

  /// 立即取消在途扫描、提交吊销请求、抹除 Keychain 凭证并清空全部本地内存报告、勾选与关联 AI 结论。
  public func confirmDisconnectAndRevoke() async {
    guard !isMutating, let provider = pendingDisconnectProvider else { return }
    cancelScan(for: provider)
    isMutating = true
    sheetErrorMessage = nil
    do {
      _ = try await service.disconnectAndRevoke(provider: provider)
      pendingDisconnectProvider = nil
      reportsByProvider.removeValue(forKey: provider)
      pruneSelections(for: provider)
      await refreshAccounts()
      setNotice(
        L10n.tr("cloud.direct.notice.disconnected", provider.displayName),
        severity: .info
      )
    } catch {
      pendingDisconnectProvider = nil
      reportsByProvider.removeValue(forKey: provider)
      pruneSelections(for: provider)
      await refreshAccounts()
      lastError = CloudTokenRedactor.redactedError(error)
    }
    isMutating = false
    mutationBus.publish(
      .remoteCloudChanged(source: .cloud, provider: provider, trashedCount: 0)
    )
    onAccountWiped?()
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
      _ = await self.performProviderScan(
        provider: provider,
        generation: generation,
        publishError: true
      )
    }
  }

  /// 同步等待单个已连接云盘完成元数据扫描分析并注册至可取消任务表，确保 cancelScan 可中断。
  public func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig = RemoteCloudScanConfig()
  ) async {
    guard !isMutationLocked else { return }
    cancelScan(for: provider)
    let generation = nextScanGeneration(for: provider)
    scanningProviders.insert(provider)
    lastError = nil
    let task = Task { [weak self] in
      guard let self else { return }
      _ = await self.performProviderScan(
        provider: provider,
        generation: generation,
        config: config,
        publishError: true
      )
    }
    activeScanTasks[provider] = task
    await task.value
  }

  /// 依次扫描全部已连接第三方云盘账号并汇总保留全部提供方的扫描错误（互不覆盖）。
  public func scanAllConnectedProviders() async {
    guard !isMutationLocked else { return }
    lastError = nil
    let targets = connectedAccounts.map(\.provider)
    var aggregatedErrors: [String] = []
    for provider in targets {
      guard !isMutationLocked else { break }
      cancelScan(for: provider)
      let generation = nextScanGeneration(for: provider)
      scanningProviders.insert(provider)
      var providerError: String?
      let task = Task { [weak self] in
        guard let self else { return }
        providerError = await self.performProviderScan(
          provider: provider,
          generation: generation,
          publishError: false
        )
      }
      activeScanTasks[provider] = task
      await task.value
      if let providerError {
        aggregatedErrors.append("\(provider.displayName): \(providerError)")
      }
    }
    if !aggregatedErrors.isEmpty {
      lastError = aggregatedErrors.joined(separator: " · ")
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
    var trashedByProvider: [(provider: RemoteCloudProvider, count: Int)] = []
    var didRecordActivity = false
    var firstError: String?

    for provider in RemoteCloudProvider.allCases {
      guard let batch = grouped[provider], !batch.isEmpty else { continue }
      do {
        let result = try await service.trashItems(batch, provider: provider)
        if result.trashedCount > 0 || result.failedCount > 0 {
          didRecordActivity = true
        }
        if result.trashedCount > 0 {
          trashedByProvider.append((provider: provider, count: Int(result.trashedCount)))
        }
        totalTrashed = RemoteCloudMath.saturatingAdd(totalTrashed, result.trashedCount)
        totalFailed = RemoteCloudMath.saturatingAdd(totalFailed, result.failedCount)
        totalBytes = RemoteCloudMath.saturatingAdd(totalBytes, result.totalReclaimedBytes)
        let succeededRemoteIDs = Set(result.outcomes.filter(\.succeeded).map(\.remoteID))
        if !succeededRemoteIDs.isEmpty {
          applyTrashedItemsLocally(provider: provider, trashedRemoteIDs: succeededRemoteIDs)
        }
        if firstError == nil {
          firstError = result.outcomes.first(where: { !$0.succeeded })?.error
        }
      } catch {
        totalFailed = RemoteCloudMath.saturatingAdd(totalFailed, UInt32(clamping: batch.count))
        if firstError == nil {
          firstError = CloudTokenRedactor.redactedError(error)
        }
      }
    }

    isMutating = false
    if didRecordActivity {
      mutationBus.publish(.activityRecorded(source: .cloud))
    }
    for entry in trashedByProvider where entry.count > 0 {
      mutationBus.publish(
        .remoteCloudChanged(
          source: .cloud,
          provider: entry.provider,
          trashedCount: entry.count
        )
      )
    }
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

  /// 同步将单个提供方更新后的 OAuth Client ID 配置写入可观察字典与对应账号卡片快照。
  private func syncLocalClientConfig(_ status: RemoteCloudClientConfigStatus) {
    clientConfigStatuses[status.provider] = status
    accounts = accounts.map { snapshot in
      guard snapshot.provider == status.provider else { return snapshot }
      return RemoteCloudAccountSnapshot(
        provider: snapshot.provider,
        isConnected: snapshot.isConnected,
        authMode: snapshot.isConnected ? snapshot.authMode : status.effectiveMode,
        accountEmail: snapshot.accountEmail,
        accountDisplayName: snapshot.accountDisplayName,
        quota: snapshot.quota,
        clientConfig: status,
        lastScannedEpochSecs: snapshot.lastScannedEpochSecs
      )
    }
  }

  /// 执行单个提供方的底层扫描并在代际一致且未取消时提交分析报告，失败时返回脱敏错误文本。
  private func performProviderScan(
    provider: RemoteCloudProvider,
    generation: UInt64,
    config: RemoteCloudScanConfig = RemoteCloudScanConfig(),
    publishError: Bool
  ) async -> String? {
    do {
      let report = try await service.scanProvider(provider, config: config)
      guard scanGenerations[provider] == generation, !Task.isCancelled else { return nil }
      reportsByProvider[provider] = report
      scanningProviders.remove(provider)
      activeScanTasks.removeValue(forKey: provider)
      let snapshots = await service.accountSnapshots()
      accounts = snapshots
      for snapshot in snapshots {
        clientConfigStatuses[snapshot.provider] = snapshot.clientConfig
      }
      return nil
    } catch is CancellationError {
      guard scanGenerations[provider] == generation else { return nil }
      scanningProviders.remove(provider)
      activeScanTasks.removeValue(forKey: provider)
      return nil
    } catch {
      guard scanGenerations[provider] == generation, !Task.isCancelled else { return nil }
      scanningProviders.remove(provider)
      activeScanTasks.removeValue(forKey: provider)
      let redacted = CloudTokenRedactor.redactedError(error)
      if publishError {
        lastError = redacted
      }
      return redacted
    }
  }

  /// 递增指定提供方的扫描代际号以作废在途陈旧任务。
  private func nextScanGeneration(for provider: RemoteCloudProvider) -> UInt64 {
    let next = RemoteCloudMath.saturatingAdd(scanGenerations[provider] ?? 0, 1)
    scanGenerations[provider] = next
    return next
  }

  /// 移除归属于指定提供方的全部已勾选文件标识。
  private func pruneSelections(for provider: RemoteCloudProvider) {
    let prefix = "\(provider.rawValue):"
    selectedFileIDs = selectedFileIDs.filter { !$0.hasPrefix(prefix) }
  }

  /// 复用共享纯函数将成功移入云端回收站的条目投影至本地内存报告并清除勾选。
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
    reportsByProvider[provider] = current.applyingTrashedRemoteIDs(trashedRemoteIDs)
  }

  /// 更新顶部通知横幅文案与视觉严重度。
  private func setNotice(_ message: String, severity: CloudNoticeSeverity) {
    lastNotice = message
    noticeSeverity = severity
  }
}
