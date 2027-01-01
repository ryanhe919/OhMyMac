// 覆盖 AppUpdateManager 状态机、调度、安装回滚与 MacOSAppUpdateInstaller 边界校验测试。

import AppKit
import Foundation
import Testing

@testable import OhMyMacCore

extension CoreCovAppUpdateTests {
  /// 验证 AppUpdateManager 工厂方法、预览双体与全部状态派生计算属性。
  @MainActor
  @Test("AppUpdateManager covers factories, preview doubles, and status computed flags")
  func appUpdateManagerFactoriesAndPreviewDoubles() async throws {
    let defaultMgr = AppUpdateManager.makeDefault()
    #expect(!defaultMgr.repository.isEmpty)
    let previewMgr = AppUpdateManager.makePreview(
      status: .readyToInstall(
        release: AppUpdateManager.sampleAvailableRelease,
        prepared: AppUpdateManager.samplePreparedUpdate
      ),
      availableRelease: AppUpdateManager.sampleAvailableRelease,
      showBanner: true
    )
    #expect(previewMgr.isReadyToInstall)
    #expect(previewMgr.canAutoInstallReadyUpdate)
    #expect(previewMgr.downloadedDMGURL != nil)
    #expect(!previewMgr.isBusy)

    let previewTransport = PreviewUpdateTransport()
    let previewReq = URLRequest(url: try #require(URL(string: "https://api.github.com/releases")))
    let (pData, pResp) = try await previewTransport.data(for: previewReq)
    #expect(pResp.statusCode == 200 && pData == Data("[]".utf8))
    let pDl = try await previewTransport.download(
      for: previewReq, to: URL(fileURLWithPath: "/tmp/p.dmg"), onProgress: { _, _ in }
    )
    #expect(pDl.statusCode == 200)
    let previewInstaller = PreviewAppUpdateInstaller()
    let pPrep = try await previewInstaller.prepareUpdate(
      AppUpdatePrepareRequest(
        release: AppUpdateManager.sampleAvailableRelease,
        localDMGURL: URL(fileURLWithPath: "/tmp/p.dmg"),
        sha256Verified: true,
        currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
        expectedBundleID: "dev.ohmymac.app",
        targetAppURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
        stagingRootURL: URL(fileURLWithPath: "/tmp")
      )
    )
    #expect(pPrep.canAutoInstall)
    #expect(previewInstaller.validateTargetEligibility(targetAppURL: pPrep.targetAppURL) == nil)
    try previewInstaller.launchDetachedInstall(
      AppUpdateInstallRequest(
        release: AppUpdateManager.sampleAvailableRelease,
        prepared: pPrep,
        currentPID: 100,
        errorLogURL: URL(fileURLWithPath: "/tmp/e.log"),
        scriptDirectoryURL: URL(fileURLWithPath: "/tmp")
      )
    )
  }

  /// 验证 AppUpdateManager 自动检查调度、后台静默错误处理、手动错误状态及退出重试回调。
  @MainActor
  @Test("AppUpdateManager covers scheduler, check errors, and terminate retry callback")
  func appUpdateManagerSchedulingAndTerminationRetry() async throws {
    let suite = "dev.ohmymac.cov.mgr.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-mgr-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let failClient = GitHubReleaseClient(
      transport: CovControllableTransport(onData: { _ in
        throw AppUpdateError.networkFailure("offline")
      })
    )
    let mgr = AppUpdateManager(
      currentVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
      client: failClient,
      installer: CovFailingAppUpdateInstaller(
        prepareError: AppUpdateError.installPreparationFailed("bad dmg")),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: tmpDir,
      targetAppURL: tmpDir.appendingPathComponent("OhMyMac.app"),
      terminateApplication: {},
      requestUserAttention: {},
      relaunchAfterInstall: false,
      terminationYieldDuration: .zero,
      launchCheckDelay: .zero
    )

    mgr.automaticallyChecksForUpdates = false
    #expect(!mgr.isScheduledCheckDue(at: Date()))
    #expect(mgr.nextScheduledCheckDelay(from: Date()) == nil)
    mgr.automaticallyChecksForUpdates = true
    mgr.checkInterval = .onLaunchOnly
    #expect(mgr.isScheduledCheckDue(at: Date()))
    #expect(mgr.nextScheduledCheckDelay(from: Date()) == nil)
    mgr.checkInterval = .weekly
    mgr.startAutomaticChecks()
    try await Task.sleep(for: .milliseconds(30))
    mgr.stopAutomaticChecks()
    let settleDeadline = ContinuousClock.now + .seconds(2)
    while mgr.status == .checking && ContinuousClock.now < settleDeadline {
      try await Task.sleep(for: .milliseconds(15))
    }

    await mgr.checkForUpdates(userInitiated: false)
    #expect(mgr.status == .idle)
    await mgr.checkForUpdates(userInitiated: true)
    if case .failed = mgr.status {
      #expect(Bool(true))
    } else {
      Issue.record("Expected .failed status on user-initiated error")
    }

    mgr.dismissRecentlyInstalledNotice()
    mgr.clearSkippedVersion()
    mgr.dismissUpdateBanner()
    mgr.cancelDownload()
    #expect(!mgr.openDownloadedInstaller())

    var termCalls = 0
    var aborted = false
    AppUpdateManager.terminateCurrentApplicationForUpdate(
      in: NSApplication.shared,
      retryCount: 1,
      retryInterval: .milliseconds(10),
      terminateAction: { _ in termCalls += 1 },
      onAborted: { aborted = true }
    )
    let abortDeadline = ContinuousClock.now + .seconds(2)
    while (!aborted || termCalls < 2) && ContinuousClock.now < abortDeadline {
      try await Task.sleep(for: .milliseconds(15))
    }
    #expect(termCalls >= 2)
    #expect(aborted)
  }

  /// 验证 AppUpdateManager 下载取消、安装资格拒绝、启动失败回滚及通用回滚日志对账路径。
  @MainActor
  @Test("AppUpdateManager+Install handles download cancel/fail, blocked install, and launch error")
  func appUpdateManagerInstallErrorAndCancellationPaths() async throws {
    let suite = "dev.ohmymac.cov.mgrinst.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-mgrinst-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let release = AppUpdateManager.sampleAvailableRelease
    let cancelTransport = CovControllableTransport(
      onData: { req in
        let url = try #require(req.url)
        let resp = try #require(
          HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
        return (Data("[]".utf8), resp)
      },
      onDownload: { _, _, _ in throw CancellationError() }
    )
    let cancelMgr = AppUpdateManager(
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      client: GitHubReleaseClient(transport: cancelTransport),
      installer: CovFailingAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: tmpDir,
      initialStatus: .updateAvailable(release),
      initialAvailableRelease: release
    )
    await cancelMgr.downloadAvailableUpdate()
    #expect(cancelMgr.status == .updateAvailable(release))

    let nonAutoPrepared = PreparedAppUpdate(
      localDMGURL: tmpDir.appendingPathComponent("a.dmg"),
      stagedAppURL: tmpDir.appendingPathComponent("OhMyMac.app"),
      stagingDirectoryURL: tmpDir,
      targetAppURL: tmpDir.appendingPathComponent("OhMyMac.app"),
      sha256Verified: true,
      canAutoInstall: false,
      autoInstallUnavailableReason: "Not writable"
    )
    let nonAutoMgr = AppUpdateManager(
      userDefaults: defaults,
      downloadsDirectory: tmpDir,
      initialStatus: .readyToInstall(release: release, prepared: nonAutoPrepared),
      initialAvailableRelease: release
    )
    #expect(await !nonAutoMgr.installPreparedUpdateAndRestart())
    if case .failed(let msg) = nonAutoMgr.status {
      #expect(msg.contains("Not writable"))
    } else {
      Issue.record("Expected failed status for non-auto-installable target")
    }

    let ineligibleMgr = AppUpdateManager(
      installer: CovFailingAppUpdateInstaller(eligibilityReason: "Volume locked"),
      userDefaults: defaults,
      downloadsDirectory: tmpDir,
      initialStatus: .readyToInstall(
        release: release, prepared: AppUpdateManager.samplePreparedUpdate),
      initialAvailableRelease: release
    )
    #expect(await !ineligibleMgr.installPreparedUpdateAndRestart())

    let launchFailMgr = AppUpdateManager(
      installer: CovFailingAppUpdateInstaller(
        launchError: AppUpdateError.installLaunchFailed("spawn")),
      userDefaults: defaults,
      downloadsDirectory: tmpDir,
      initialStatus: .readyToInstall(
        release: release, prepared: AppUpdateManager.samplePreparedUpdate),
      initialAvailableRelease: release
    )
    #expect(await !launchFailMgr.installPreparedUpdateAndRestart())
    #expect(defaults.data(forKey: AppUpdateManager.DefaultsKey.pendingInstall) == nil)

    let pendingNoLog = PendingAppUpdateInstall(
      targetVersion: "9.0.0",
      fromVersion: "0.1.0",
      targetAppPath: tmpDir.appendingPathComponent("OhMyMac.app").path,
      stagingDirectoryPath: tmpDir.appendingPathComponent("missing-stage").path,
      localDMGPath: tmpDir.appendingPathComponent("missing.dmg").path,
      errorLogPath: tmpDir.appendingPathComponent("missing-err.log").path,
      initiatedAt: Date()
    )
    defaults.set(
      try JSONEncoder().encode(pendingNoLog), forKey: AppUpdateManager.DefaultsKey.pendingInstall)
    await launchFailMgr.reconcilePendingInstallOnLaunch()
    if case .failed = launchFailMgr.status {
      #expect(launchFailMgr.isUpdateBannerVisible)
    } else {
      Issue.record("Expected generic rollback failure status")
    }
  }

  /// 验证 MacOSAppUpdateInstaller 的非法 PID、转位路径、空/损坏 DMG、缺失可执行文件与配额守卫。
  @Test("MacOSAppUpdateInstaller guards invalid PID, corrupt DMG, missing executable, and quotas")
  func macOSAppUpdateInstallerValidationEdgeCases() async throws {
    let installer = MacOSAppUpdateInstaller()
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-inst-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    #expect(
      installer.validateTargetEligibility(
        targetAppURL: sandbox.appendingPathComponent("NonExistent.app")
      ) != nil
    )

    let translocatedApp = sandbox.appendingPathComponent(
      "AppTranslocation/ABC/d/OhMyMac.app", isDirectory: true
    )
    try FileManager.default.createDirectory(at: translocatedApp, withIntermediateDirectories: true)
    #expect(installer.validateTargetEligibility(targetAppURL: translocatedApp) != nil)

    let release = AppUpdateManager.sampleAvailableRelease
    #expect(throws: AppUpdateError.self) {
      try installer.launchDetachedInstall(
        AppUpdateInstallRequest(
          release: release,
          prepared: AppUpdateManager.samplePreparedUpdate,
          currentPID: 0,
          errorLogURL: sandbox.appendingPathComponent("e.log"),
          scriptDirectoryURL: sandbox
        )
      )
    }

    let corruptDMG = sandbox.appendingPathComponent("corrupt.dmg")
    try Data("not-a-dmg".utf8).write(to: corruptDMG)
    await #expect(throws: AppUpdateError.self) {
      _ = try await installer.prepareUpdate(
        AppUpdatePrepareRequest(
          release: release,
          localDMGURL: corruptDMG,
          sha256Verified: true,
          currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
          expectedBundleID: "dev.ohmymac.app",
          targetAppURL: sandbox.appendingPathComponent("OhMyMac.app"),
          stagingRootURL: sandbox
        )
      )
    }

    let missingExecApp = sandbox.appendingPathComponent("NoExec.app/Contents", isDirectory: true)
    try FileManager.default.createDirectory(at: missingExecApp, withIntermediateDirectories: true)
    let plist = try PropertyListSerialization.data(
      fromPropertyList: [
        "CFBundleIdentifier": "dev.ohmymac.app",
        "CFBundleShortVersionString": "0.2.0",
      ],
      format: .xml,
      options: 0
    )
    try plist.write(to: missingExecApp.appendingPathComponent("Info.plist"))
    let badAppRoot = missingExecApp.deletingLastPathComponent()
    #expect(throws: AppUpdateError.self) {
      try installer.validateStagedAppBundle(
        badAppRoot,
        request: AppUpdatePrepareRequest(
          release: release,
          localDMGURL: corruptDMG,
          sha256Verified: true,
          currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
          expectedBundleID: "dev.ohmymac.app",
          targetAppURL: badAppRoot,
          stagingRootURL: sandbox
        )
      )
    }

    let missingBinRes = MacOSAppUpdateInstaller.runCommand("/nonexistent/omm-bin", arguments: [])
    #expect(missingBinRes.exitCode == -1)
    let missingQuotaRes = MacOSAppUpdateInstaller.runCommandWithSizeQuota(
      "/nonexistent/omm-bin", arguments: [], watchDirectory: sandbox, maxBytes: 1_024
    )
    #expect(missingQuotaRes.exitCode == -1)
    #expect(MacOSAppUpdateInstaller.parseDMGMountPoints(from: "not-xml").isEmpty)
    #expect(MacOSAppUpdateInstaller.directoryAllocatedBytes(at: sandbox, stopThreshold: 1) > 0)
  }
}
