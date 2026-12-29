// 承载应用更新管理器的下载解包流水线、就绪提醒、自动关闭替换重启及重启后结果对账逻辑。

import AppKit
import Foundation

extension AppUpdateManager {
  /// 下载当前可用版本安装包、完成摘要与签名预检并在就绪后向用户发送提醒。
  public func downloadAvailableUpdate() async {
    guard let release = availableRelease else { return }
    guard !isDownloadingOrVerifying, !isInstalling else { return }

    let expectedTotal = release.dmgAsset?.sizeBytes ?? 0
    status = .downloading(
      release: release,
      progress: 0,
      receivedBytes: 0,
      totalBytes: expectedTotal
    )

    let task = makeDownloadTask(release: release, expectedTotal: expectedTotal)
    downloadTask = task
    await task.value
    downloadTask = nil
  }

  /// 启动独立替换进程并触发应用平滑退出，在替换完成后自动重新启动新版本。
  @discardableResult
  public func installPreparedUpdateAndRestart() async -> Bool {
    guard case .readyToInstall(let release, let prepared) = status else { return false }
    guard prepared.canAutoInstall else {
      let reason =
        prepared.autoInstallUnavailableReason
        ?? L10n.tr("updater.unavailable.notAppBundle")
      status = .failed(
        message: AppUpdateError.installUnsupportedLocation(reason).localizedDescription)
      return false
    }

    if let unavailableReason = installer.validateTargetEligibility(
      targetAppURL: prepared.targetAppURL)
    {
      status = .failed(
        message: AppUpdateError.installUnsupportedLocation(unavailableReason).localizedDescription
      )
      return false
    }

    status = .installing(release: release)
    let errorLogURL = downloadsDirectory.appendingPathComponent(
      "install-error-\(UUID().uuidString).log"
    )
    let pending = PendingAppUpdateInstall(
      targetVersion: release.version.description,
      fromVersion: currentVersion.description,
      targetAppPath: prepared.targetAppURL.path,
      stagingDirectoryPath: prepared.stagingDirectoryURL.path,
      localDMGPath: prepared.localDMGURL.path,
      errorLogPath: errorLogURL.path,
      initiatedAt: now()
    )
    persistPendingInstall(pending)

    let installRequest = AppUpdateInstallRequest(
      release: release,
      prepared: prepared,
      currentPID: currentPIDProvider(),
      errorLogURL: errorLogURL,
      scriptDirectoryURL: downloadsDirectory,
      relaunchAfterInstall: relaunchAfterInstall
    )

    do {
      try installer.launchDetachedInstall(installRequest)
    } catch {
      clearPendingInstall()
      status = .failed(message: error.localizedDescription)
      return false
    }

    if terminationYieldDuration > .zero {
      try? await Task.sleep(for: terminationYieldDuration)
    }
    if let customTerminate = terminateApplication {
      NotificationCenter.default.post(name: Self.willTerminateForUpdateNotification, object: nil)
      Self.dismissBlockingModalsAndSheets()
      customTerminate()
    } else {
      Self.terminateCurrentApplicationForUpdate(
        onAborted: { [weak self] in
          self?.recoverFromAbortedTermination()
        }
      )
    }
    return true
  }

  /// 结束当前应用所有活跃模态会话与窗口挂载表单，确保系统退出流程不会被模态表单拦截。
  @MainActor
  public static func dismissBlockingModalsAndSheets(in app: NSApplication? = nil) {
    guard let app = app ?? NSApp else { return }
    if app.modalWindow != nil {
      app.abortModal()
    }
    for _ in 0..<8 {
      var dismissedAny = false
      for window in app.windows where dismissAttachedSheets(for: window) {
        dismissedAny = true
      }
      if !dismissedAny {
        break
      }
    }
  }

  /// 仅发一次退出前通知并关闭阻塞模态表单后请求应用退出，若被异步转场暂时阻断则按需补关表单并有界重试。
  @MainActor
  static func terminateCurrentApplicationForUpdate(
    in app: NSApplication? = nil,
    retryCount: Int = 8,
    retryInterval: Duration = .milliseconds(100),
    terminateAction: (@MainActor (NSApplication) -> Void)? = nil,
    onAborted: (@MainActor @Sendable () -> Void)? = nil
  ) {
    guard let app = app ?? NSApp else {
      onAborted?()
      return
    }
    NotificationCenter.default.post(name: willTerminateForUpdateNotification, object: nil)
    dismissBlockingModalsAndSheets(in: app)
    let triggerTerminate = terminateAction ?? { $0.terminate(nil) }
    triggerTerminate(app)
    Task { @MainActor in
      for _ in 0..<retryCount {
        try? await Task.sleep(for: retryInterval)
        if hasBlockingModalsOrSheets(in: app) {
          dismissBlockingModalsAndSheets(in: app)
        }
        triggerTerminate(app)
      }
      onAborted?()
    }
  }

  /// 检查当前应用是否存在尚未关闭的活跃模态窗口或窗口挂载表单。
  @MainActor
  private static func hasBlockingModalsOrSheets(in app: NSApplication) -> Bool {
    if app.modalWindow != nil {
      return true
    }
    return app.windows.contains { !$0.sheets.isEmpty || $0.attachedSheet != nil }
  }

  /// 当应用退出被系统意外中断且有界重试均未生效时，退出安装锁定态并提示用户重试或手动安装。
  @MainActor
  func recoverFromAbortedTermination() {
    guard isInstalling else { return }
    clearPendingInstall()
    status = .failed(message: L10n.tr("updater.error.terminateBlocked"))
    isUpdateBannerVisible = true
  }

  /// 结束单个窗口上挂载的全部表单并返回本次是否实际关闭了任一表单。
  @MainActor
  private static func dismissAttachedSheets(for window: NSWindow) -> Bool {
    var dismissedAny = false
    for sheet in window.sheets.reversed() {
      window.endSheet(sheet, returnCode: .cancel)
      sheet.orderOut(nil)
      dismissedAny = true
    }
    if let sheet = window.attachedSheet {
      window.endSheet(sheet, returnCode: .cancel)
      sheet.orderOut(nil)
      dismissedAny = true
    }
    return dismissedAny
  }

  /// 在应用启动后核对上次重启更新记录，清理残留缓存并派发升级成功或回滚失败反馈。
  public func reconcilePendingInstallOnLaunch() async {
    guard let pending = loadPendingInstall() else { return }
    clearPendingInstall()

    cleanupResiduePathIfExists(pending.stagingDirectoryPath)
    cleanupResiduePathIfExists(pending.localDMGPath)

    let errorDetail = readAndRemoveErrorLog(atPath: pending.errorLogPath)
    if let expectedVersion = SemanticVersion(pending.targetVersion),
      currentVersion >= expectedVersion
    {
      recentlyInstalledVersion = currentVersion.description
      await notificationPoster.postUpdateInstalled(version: currentVersion)
      return
    }

    let fallbackDetail =
      errorDetail.isEmpty ? L10n.tr("updater.error.installRollbackGeneric") : errorDetail
    status = .failed(message: L10n.tr("updater.error.installRollback", fallbackDetail))
    isUpdateBannerVisible = true
  }

  /// 构建依次执行下载、摘要校验、静默解包验证与就绪通知派发的异步任务。
  private func makeDownloadTask(
    release: UpdateReleaseInfo,
    expectedTotal: Int64
  ) -> Task<Void, Never> {
    let client = self.client
    let installer = self.installer
    let directory = self.downloadsDirectory
    let currentVersion = self.currentVersion
    let expectedBundleID = self.bundleIdentifier
    let targetAppURL = self.targetAppURL

    return Task { [weak self] in
      let manager = self
      do {
        let (localURL, verified) = try await client.downloadInstaller(
          for: release,
          to: directory,
          onProgress: { [weak manager] received, total in
            Task { @MainActor in
              manager?.updateDownloadProgress(
                release: release,
                received: received,
                total: total,
                expectedTotal: expectedTotal
              )
            }
          },
          onStageVerifying: { [weak manager] in
            Task { @MainActor in
              manager?.status = .verifying(release: release)
            }
          }
        )

        try Task.checkCancellation()
        await MainActor.run { [weak manager] in
          manager?.status = .preparingInstall(release: release)
        }

        let prepareRequest = AppUpdatePrepareRequest(
          release: release,
          localDMGURL: localURL,
          sha256Verified: verified,
          currentVersion: currentVersion,
          expectedBundleID: expectedBundleID,
          targetAppURL: targetAppURL,
          stagingRootURL: directory
        )
        let prepared = try await installer.prepareUpdate(prepareRequest)
        if Task.isCancelled {
          try? FileManager.default.removeItem(at: prepared.stagingDirectoryURL)
          throw CancellationError()
        }
        await manager?.finishPreparation(release: release, prepared: prepared)
      } catch is CancellationError {
        await MainActor.run { [weak manager] in
          manager?.status = .updateAvailable(release)
        }
      } catch {
        await MainActor.run { [weak manager] in
          manager?.status = .failed(message: error.localizedDescription)
        }
      }
    }
  }

  /// 完成解包就绪状态切换、清理旧暂存目录并向用户触发应用内与系统通知提醒。
  private func finishPreparation(
    release: UpdateReleaseInfo,
    prepared: PreparedAppUpdate
  ) async {
    if let previousStaging = activeStagingDirectoryURL,
      previousStaging.path != prepared.stagingDirectoryURL.path
    {
      try? FileManager.default.removeItem(at: previousStaging)
    }
    activeStagingDirectoryURL = prepared.stagingDirectoryURL
    availableRelease = release
    isUpdateBannerVisible = true
    status = .readyToInstall(release: release, prepared: prepared)
    requestUserAttention()
    await notificationPoster.postUpdateReady(
      release: release,
      canAutoInstall: prepared.canAutoInstall
    )
  }

  /// 刷新下载阶段的字节统计与进度比例。
  private func updateDownloadProgress(
    release: UpdateReleaseInfo,
    received: Int64,
    total: Int64,
    expectedTotal: Int64
  ) {
    let denominator = total > 0 ? total : expectedTotal
    let fraction =
      denominator > 0
      ? min(max(Double(received) / Double(denominator), 0), 1)
      : 0
    status = .downloading(
      release: release,
      progress: fraction,
      receivedBytes: received,
      totalBytes: denominator
    )
  }

  /// 将跨重启待核验安装记录持久化写入用户默认配置。
  private func persistPendingInstall(_ pending: PendingAppUpdateInstall) {
    if let data = try? JSONEncoder().encode(pending) {
      userDefaults.set(data, forKey: DefaultsKey.pendingInstall)
    }
  }

  /// 从用户默认配置读取此前记录的跨重启待核验安装上下文。
  private func loadPendingInstall() -> PendingAppUpdateInstall? {
    guard let data = userDefaults.data(forKey: DefaultsKey.pendingInstall) else { return nil }
    return try? JSONDecoder().decode(PendingAppUpdateInstall.self, from: data)
  }

  /// 清除已消费或已取消的跨重启待核验安装记录。
  private func clearPendingInstall() {
    userDefaults.removeObject(forKey: DefaultsKey.pendingInstall)
  }

  /// 读取安装错误日志内容并在读取后删除临时日志文件。
  private func readAndRemoveErrorLog(atPath path: String) -> String {
    defer { cleanupResiduePathIfExists(path) }
    guard !path.isEmpty,
      let text = try? String(contentsOfFile: path, encoding: .utf8)
    else {
      return ""
    }
    return text.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  /// 安全移除更新缓存目录下的单个残留临时文件或目录。
  private func cleanupResiduePathIfExists(_ path: String) {
    guard !path.isEmpty, path != "/" else { return }
    let normalizedRoot = downloadsDirectory.standardizedFileURL.path
    let normalizedTarget = URL(fileURLWithPath: path).standardizedFileURL.path
    guard normalizedTarget.hasPrefix(normalizedRoot + "/") else { return }
    if FileManager.default.fileExists(atPath: normalizedTarget) {
      try? FileManager.default.removeItem(atPath: normalizedTarget)
    }
  }
}

/// 供离线预览环境使用的空响应模拟传输实现。
struct PreviewUpdateTransport: AppUpdateTransport {
  /// 返回空发布列表响应以避免预览触发真实网络请求。
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let response = try makeOKResponse(for: request, fallbackURL: "https://api.github.com")
    return (Data("[]".utf8), response)
  }

  /// 返回成功状态响应以模拟离线下载完成。
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    try makeOKResponse(for: request, fallbackURL: "https://github.com")
  }

  /// 为模拟请求构造成功状态的网络响应对象。
  private func makeOKResponse(
    for request: URLRequest,
    fallbackURL: String
  ) throws -> HTTPURLResponse {
    guard
      let targetURL = request.url ?? URL(string: fallbackURL),
      let response = HTTPURLResponse(
        url: targetURL,
        statusCode: 200,
        httpVersion: nil,
        headerFields: nil
      )
    else {
      throw AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse"))
    }
    return response
  }
}

/// 供离线预览环境使用的零副作用模拟安装器实现。
struct PreviewAppUpdateInstaller: AppUpdateInstalling {
  /// 直接返回模拟待安装载荷而不触碰宿主机磁盘映像。
  func prepareUpdate(_ request: AppUpdatePrepareRequest) async throws -> PreparedAppUpdate {
    PreparedAppUpdate(
      localDMGURL: request.localDMGURL,
      stagedAppURL: request.stagingRootURL.appendingPathComponent("OhMyMac.app", isDirectory: true),
      stagingDirectoryURL: request.stagingRootURL,
      targetAppURL: request.targetAppURL,
      sha256Verified: request.sha256Verified,
      canAutoInstall: true,
      autoInstallUnavailableReason: nil
    )
  }

  /// 离线预览场景默认认为目标路径可自动替换。
  func validateTargetEligibility(targetAppURL: URL) -> String? {
    nil
  }

  /// 离线预览场景空实现，不派生真实系统进程。
  func launchDetachedInstall(_ request: AppUpdateInstallRequest) throws {}
}
