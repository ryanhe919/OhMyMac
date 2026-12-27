// 验证应用自更新退出前的嵌套模态表单清理、退出前通知顺序及退出中止后的安全恢复能力。

import AppKit
import Foundation
import Testing

@testable import OhMyMacCore

extension AppUpdateTests {
  /// 验证自更新退出准备会按顺序广播退出前通知并逐层关闭主窗口与嵌套模态表单。
  @MainActor
  @Test("dismissBlockingModalsAndSheets unwinds nested sheets and posts pre-termination notice")
  func dismissBlockingModalsUnwindsNestedSheetsAndNotifiesBeforeTerminate() async throws {
    let app = NSApplication.shared
    let (sandbox, release, prepared) = try Self.makePreparedSheetTestFixture(prefix: "nested")
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let parentWindow = Self.makeSheetTestWindow(width: 320, height: 220, closable: true)
    let firstSheet = Self.makeSheetTestWindow(width: 240, height: 150, closable: false)
    let nestedSheet = Self.makeSheetTestWindow(width: 180, height: 100, closable: false)
    defer {
      AppUpdateManager.dismissBlockingModalsAndSheets(in: app)
      nestedSheet.orderOut(nil)
      firstSheet.orderOut(nil)
      parentWindow.orderOut(nil)
    }

    parentWindow.orderBack(nil)
    parentWindow.beginSheet(firstSheet, completionHandler: nil)
    firstSheet.beginSheet(nestedSheet, completionHandler: nil)
    #expect(parentWindow.attachedSheet != nil)
    #expect(firstSheet.attachedSheet != nil)

    var events: [String] = []
    let token = NotificationCenter.default.addObserver(
      forName: AppUpdateManager.willTerminateForUpdateNotification,
      object: nil,
      queue: .main
    ) { _ in
      MainActor.assumeIsolated {
        events.append("notified")
      }
    }
    defer { NotificationCenter.default.removeObserver(token) }

    let suiteName = "dev.ohmymac.tests.nested-sheet.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let manager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 1, minor: 1, patch: 0),
      buildNumber: "42",
      installer: MockAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: sandbox.appendingPathComponent("Updates", isDirectory: true),
      targetAppURL: prepared.targetAppURL,
      currentPIDProvider: { 9999 },
      terminateApplication: {
        events.append("terminated")
        #expect(parentWindow.attachedSheet == nil && parentWindow.sheets.isEmpty)
        #expect(firstSheet.attachedSheet == nil && firstSheet.sheets.isEmpty)
      },
      requestUserAttention: {},
      relaunchAfterInstall: false,
      terminationYieldDuration: .zero,
      launchCheckDelay: .seconds(3600),
      initialStatus: .readyToInstall(release: release, prepared: prepared),
      initialAvailableRelease: release
    )

    let started = await manager.installPreparedUpdateAndRestart()
    #expect(started)
    #expect(events == ["notified", "terminated"])
  }

  /// 验证当应用退出意外中止时，恢复逻辑会解除安装锁定态、清除待对账记录并展示可读错误提示。
  @MainActor
  @Test("recoverFromAbortedTermination unlocks installing state and clears pending install")
  func recoverFromAbortedTerminationUnlocksUIState() throws {
    let suiteName = "dev.ohmymac.tests.recover-terminate.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let release = try Self.makeSyntheticRelease(version: "1.1.1")
    let pending = PendingAppUpdateInstall(
      targetVersion: "1.1.1",
      fromVersion: "1.1.0",
      targetAppPath: "/Applications/OhMyMac.app",
      stagingDirectoryPath: "/tmp/staging",
      localDMGPath: "/tmp/OhMyMac-1.1.1-arm64.dmg",
      errorLogPath: "/tmp/err.log",
      initiatedAt: Date()
    )
    defaults.set(
      try JSONEncoder().encode(pending),
      forKey: AppUpdateManager.DefaultsKey.pendingInstall
    )

    let manager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 1, minor: 1, patch: 0),
      buildNumber: "42",
      installer: MockAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      terminateApplication: {},
      requestUserAttention: {},
      initialStatus: .installing(release: release),
      initialAvailableRelease: release
    )

    manager.recoverFromAbortedTermination()
    #expect(!manager.isInstalling)
    #expect(manager.isUpdateBannerVisible)
    #expect(defaults.data(forKey: AppUpdateManager.DefaultsKey.pendingInstall) == nil)
    if case .failed(let message) = manager.status {
      #expect(!message.isEmpty)
    } else {
      Issue.record("Expected failed status after aborted termination, got \(manager.status)")
    }
  }

  /// 创建用于自更新模态表单退出测试的隔离沙盒、已签名目标包与待安装更新载荷。
  private static func makePreparedSheetTestFixture(
    prefix: String
  ) throws -> (sandbox: URL, release: UpdateReleaseInfo, prepared: PreparedAppUpdate) {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-selfupdate-\(prefix)-\(UUID().uuidString)", isDirectory: true)
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    let stagingDir = updatesDir.appendingPathComponent("staging-\(prefix)", isDirectory: true)
    try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)

    let targetApp = sandbox.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try createSignedTestApp(
      at: targetApp,
      bundleID: "dev.ohmymac.app",
      version: "1.1.0",
      marker: "v110"
    )
    let stagedApp = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try createSignedTestApp(
      at: stagedApp,
      bundleID: "dev.ohmymac.app",
      version: "1.1.1",
      marker: "v111"
    )
    let release = try makeSyntheticRelease(version: "1.1.1")
    let prepared = PreparedAppUpdate(
      localDMGURL: updatesDir.appendingPathComponent("OhMyMac-1.1.1-arm64.dmg"),
      stagedAppURL: stagedApp,
      stagingDirectoryURL: stagingDir,
      targetAppURL: targetApp,
      sha256Verified: true,
      canAutoInstall: true
    )
    return (sandbox, release, prepared)
  }

  /// 构造用于测试窗口表单挂载与退出的轻量原生 AppKit 窗口实例。
  @MainActor
  private static func makeSheetTestWindow(
    width: CGFloat,
    height: CGFloat,
    closable: Bool
  ) -> NSWindow {
    NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: width, height: height),
      styleMask: closable ? [.titled, .closable] : [.titled],
      backing: .buffered,
      defer: false
    )
  }
}
