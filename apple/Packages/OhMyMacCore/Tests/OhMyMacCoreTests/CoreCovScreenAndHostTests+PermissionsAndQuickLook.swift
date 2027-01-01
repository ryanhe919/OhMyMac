// 覆盖 MacOSHostServices 权限探测、应用重启、窗口停靠定位、进程叠加表与 Quick Look 预览测试。

import AppKit
import Darwin
import Foundation
@preconcurrency import QuickLookUI
import Synchronization
import Testing

@testable import OhMyMacCore

/// 用于单元测试替代系统 QLPreviewPanel 的内存受控预览面板替身。
@MainActor
private final class FakeQuickLookPanel: QuickLookPanelControlling {
  var panelDataSource: (any QLPreviewPanelDataSource)?
  var panelDelegate: AnyObject?
  var isPanelVisible: Bool = true
  private(set) var showFrontCalls = 0
  private(set) var reloadCalls = 0

  /// 记录数据源与代理绑定并递增刷新计数。
  func bind(dataSource: any QLPreviewPanelDataSource, delegate: AnyObject) {
    panelDataSource = dataSource
    panelDelegate = delegate
    reloadCalls += 1
  }

  /// 解绑匹配的数据源与代理引用。
  func unbind(dataSource: any QLPreviewPanelDataSource, delegate: AnyObject) {
    if panelDataSource === dataSource { panelDataSource = nil }
    if panelDelegate === delegate { panelDelegate = nil }
  }

  /// 记录置前调用次数并标记面板可见。
  func showPanelFront() {
    showFrontCalls += 1
    isPanelVisible = true
  }
}

extension CoreCovHostServicesTests {
  /// 验证 FDA 权限探测各分支、系统设置深链跳转与应用重启流程。
  @Test("MacOSHostServices+Permissions covers FDA probes, settings deep links, and relaunch")
  @MainActor
  func hostPermissionsFDAAndRelaunch() async {
    let statusModel = FullDiskAccessStatus(
      isGranted: true, checkedProbePath: "/mock/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"), isInApplicationsFolder: true
    )
    #expect(
      statusModel.appDisplayName == "OhMyMac" && statusModel.appPath == "/Applications/OhMyMac.app")
    let rootStatus = FullDiskAccessStatus(
      isGranted: false, checkedProbePath: "/x",
      appBundleURL: URL(fileURLWithPath: ""), isInApplicationsFolder: false
    )
    #expect(!rootStatus.appDisplayName.isEmpty)

    let allowModern = Mutex(true)
    let allowLegacy = Mutex(true)
    let terminatedSelf = Mutex(0)
    let relaunchError = Mutex<(any Error)?>(nil)

    var hooks = MacOSHostHooks()
    hooks.currentAppBundleURL = { URL(fileURLWithPath: "/Applications/OhMyMac.app") }
    hooks.systemTCCPath = "/mock/TCC.db"
    hooks.fallbackTCCDirs = ["/mock/Safari", "/mock/Mail"]
    hooks.fileExists = { $0 == "/mock/TCC.db" }
    hooks.canReadTCCFile = { _ in true }
    hooks.canReadTCCDirectory = { _ in true }
    hooks.fdaRetryDelayMs = 1
    hooks.forceManualFDADrillDown = false
    hooks.openURL = { url in
      url.absoluteString.contains("extension")
        ? allowModern.withLock { $0 }
        : allowLegacy.withLock { $0 }
    }
    hooks.openApplication = { _, completion in completion(relaunchError.withLock { $0 }) }
    hooks.terminateCurrentApp = { terminatedSelf.withLock { $0 += 1 } }

    await MacOSHostServices.withTestHooks(hooks) {
      #expect(MacOSHostServices.hasFullDiskAccess())
      #expect(MacOSHostServices.fullDiskAccessStatus().isInApplicationsFolder)
      _ = MacOSHostServices.requiresManualFullDiskAccessDrillDown

      MacOSHostServices.openFullDiskAccessSettings()
      try? await Task.sleep(for: .milliseconds(20))
      #expect(MacOSHostServices.openLoginItemsSettings())

      allowModern.withLock { $0 = false }
      MacOSHostServices.openFullDiskAccessSettings()
      #expect(MacOSHostServices.openLoginItemsSettings())

      allowLegacy.withLock { $0 = false }
      #expect(!MacOSHostServices.openLoginItemsSettings())

      MacOSHostServices.relaunchCurrentApp()
      try? await Task.sleep(for: .milliseconds(20))
      #expect(terminatedSelf.withLock { $0 } == 1)

      relaunchError.withLock { $0 = FakeHostOpError(message: "launch blocked") }
      MacOSHostServices.relaunchCurrentApp()
      try? await Task.sleep(for: .milliseconds(20))
      #expect(terminatedSelf.withLock { $0 } == 1)
    }

    var fallbackHooks = hooks
    fallbackHooks.fileExists = { $0 == "/mock/Safari" }
    fallbackHooks.canReadTCCDirectory = { _ in false }
    await MacOSHostServices.withTestHooks(fallbackHooks) {
      let s = MacOSHostServices.fullDiskAccessStatus()
      #expect(!s.isGranted && s.checkedProbePath == "/mock/Safari")
    }

    var missingHooks = hooks
    missingHooks.fileExists = { _ in false }
    missingHooks.fallbackTCCDirs = nil
    missingHooks.currentAppBundleURL = { URL(fileURLWithPath: "/tmp/cli-tool") }
    await MacOSHostServices.withTestHooks(missingHooks) {
      let s = MacOSHostServices.fullDiskAccessStatus()
      #expect(!s.isGranted && !s.isInApplicationsFolder)
      MacOSHostServices.relaunchCurrentApp()
    }
  }

  /// 验证真实只读 POSIX 文件与目录权限探测辅助函数在可读与无权限（0o000）场景下的准确判定。
  @Test("MacOSHostServices+Permissions probes real readable and chmod-000 TCC fixtures")
  @MainActor
  func hostPermissionsRealPOSIXFileAndDirProbes() async {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-fda-probe-\(UUID().uuidString)", isDirectory: true)
    let readableFile = tmpDir.appendingPathComponent("readable.db")
    let lockedFile = tmpDir.appendingPathComponent("locked.db")
    let lockedDir = tmpDir.appendingPathComponent("lockedDir", isDirectory: true)
    try? FileManager.default.createDirectory(at: lockedDir, withIntermediateDirectories: true)
    try? Data("ok".utf8).write(to: readableFile)
    try? Data("no".utf8).write(to: lockedFile)
    try? FileManager.default.setAttributes(
      [.posixPermissions: 0o000], ofItemAtPath: lockedFile.path)
    try? FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: lockedDir.path)
    defer {
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o644], ofItemAtPath: lockedFile.path)
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o755], ofItemAtPath: lockedDir.path)
      try? FileManager.default.removeItem(at: tmpDir)
    }

    var realProbeHooks = MacOSHostHooks()
    realProbeHooks.systemTCCPath = readableFile.path
    await MacOSHostServices.withTestHooks(realProbeHooks) {
      #expect(MacOSHostServices.hasFullDiskAccess())
    }
    realProbeHooks.systemTCCPath = lockedFile.path
    await MacOSHostServices.withTestHooks(realProbeHooks) {
      #expect(!MacOSHostServices.hasFullDiskAccess())
    }
    realProbeHooks.systemTCCPath = tmpDir.appendingPathComponent("absent.db").path
    realProbeHooks.fallbackTCCDirs = [tmpDir.path]
    await MacOSHostServices.withTestHooks(realProbeHooks) {
      #expect(MacOSHostServices.hasFullDiskAccess())
    }
    realProbeHooks.fallbackTCCDirs = [lockedDir.path]
    await MacOSHostServices.withTestHooks(realProbeHooks) {
      #expect(!MacOSHostServices.hasFullDiskAccess())
    }
  }

  /// 验证引导浮窗停靠位置计算在左右空间充足、不足与上下边缘钳位下的全部分支。
  @Test("computeCoachDockPlacement handles trailing, leading, tight-screen fallback, and Y clamp")
  func hostCoachDockPlacementAllBranches() {
    let screen = CGRect(x: 0, y: 0, width: 1440, height: 900)
    let panel = CGSize(width: 300, height: 220)
    let rightDock = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: CGRect(x: 200, y: 300, width: 500, height: 400),
      panelSize: panel, visibleScreenFrame: screen
    )
    #expect(rightDock.edge == .trailingOfTarget)

    let leftDock = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: CGRect(x: 850, y: 300, width: 550, height: 400),
      panelSize: panel, visibleScreenFrame: screen
    )
    #expect(leftDock.edge == .leadingOfTarget)

    let tightRight = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: CGRect(x: 100, y: 20, width: 1100, height: 100),
      panelSize: panel, visibleScreenFrame: screen
    )
    #expect(tightRight.edge == .trailingOfTarget && tightRight.frame.minY >= 12)

    let tightLeft = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: CGRect(x: 240, y: 800, width: 1150, height: 200),
      panelSize: panel, visibleScreenFrame: screen
    )
    #expect(tightLeft.edge == .leadingOfTarget && tightLeft.frame.maxY <= screen.maxY - 12)
  }

  /// 验证运行应用进程叠加表、GUI 退出身份解析、优雅退出等待与系统设置窗口几何提取。
  @Test("MacOSHostServices covers process overlays, graceful exit, and System Settings window info")
  @MainActor
  func hostProcessOverlaysGracefulExitAndWindowInfo() async throws {
    let now = Date(timeIntervalSince1970: 2_000)
    let liveMap = Mutex<[pid_t: Bool]>([701: true, 702: true])
    let execPath = "/System/Applications/System Settings.app/Contents/MacOS/System Settings"
    var hooks = MacOSHostHooks()
    hooks.pollIntervalMs = 1
    hooks.liveKernelProcessChecker = { pid, _ in liveMap.withLock { $0[pid] ?? false } }
    hooks.runningAppsProvider = {
      [
        MacOSRunningAppHandle(
          pid: 701, bundleIdentifier: "com.apple.systempreferences",
          bundleURL: URL(fileURLWithPath: "/System/Applications/System Settings.app"),
          executableURL: URL(fileURLWithPath: execPath), localizedName: "系统设置",
          isRegularActivation: true, isFinishedLaunching: false,
          launchDate: Date(timeIntervalSince1970: 1_900),
          terminateAction: {
            liveMap.withLock { $0[701] = false }
            return true
          }
        ),
        MacOSRunningAppHandle(
          pid: 702, bundleIdentifier: "com.demo.Agent",
          bundleURL: URL(fileURLWithPath: "/Applications/Agent.app"),
          executableURL: URL(fileURLWithPath: "/Applications/Agent.app/Contents/MacOS/Agent"),
          localizedName: "Agent", isRegularActivation: false, isFinishedLaunching: true
        ),
      ]
    }
    hooks.runningAppByPID = { pid in hooks.runningAppsProvider?().first { $0.pid == pid } }
    hooks.frontmostBundleID = { "com.apple.systempreferences" }
    hooks.windowListProvider = {
      (
        entries: [
          MacOSWindowEntry(
            ownerPID: 701, layer: 1, bounds: CGRect(x: 0, y: 0, width: 900, height: 700)),
          MacOSWindowEntry(
            ownerPID: 701, layer: 0, bounds: CGRect(x: 0, y: 0, width: 100, height: 100)),
          MacOSWindowEntry(
            ownerPID: 701, layer: 0, bounds: CGRect(x: 120, y: 80, width: 720, height: 540)),
        ],
        screenHeight: 1000
      )
    }

    try await MacOSHostServices.withTestHooks(hooks) {
      let overlays = MacOSHostServices.runningApplicationProcessOverlays(referenceDate: now)
      #expect(overlays[701]?.isUnresponsive == true)
      #expect(overlays[702]?.isRegularGuiApp == false)

      #expect(
        MacOSHostServices.resolveLiveGuiAppTerminationIdentity(
          pid: 701, expectedLocalizedName: "系统设置")?
          .expectedName == "System Settings"
      )
      #expect(
        MacOSHostServices.resolveLiveGuiAppTerminationIdentity(
          pid: 701, expectedLocalizedName: "System Settings"
        ) != nil
      )
      #expect(
        MacOSHostServices.resolveLiveGuiAppTerminationIdentity(
          pid: 701, expectedLocalizedName: "Wrong"
        ) == nil
      )
      #expect(
        MacOSHostServices.resolveLiveGuiAppTerminationIdentity(
          pid: 1, expectedLocalizedName: "launchd")
          == nil
      )

      let winInfo = try #require(MacOSHostServices.systemSettingsWindowInfo())
      #expect(winInfo.isFrontmost)
      #expect(winInfo.frame == CGRect(x: 120, y: 380, width: 720, height: 540))

      #expect(
        !(await MacOSHostServices.waitForGracefulExitIfLive(
          pid: 1, expectedExecutablePath: nil, isGuiApp: true
        ))
      )
      #expect(
        await MacOSHostServices.waitForGracefulExitIfLive(
          pid: 701, expectedExecutablePath: execPath, isGuiApp: true
        )
      )
      #expect(
        !(await MacOSHostServices.waitForGracefulExitIfLive(
          pid: 702, expectedExecutablePath: "/Applications/Agent.app/Contents/MacOS/Agent",
          isGuiApp: false
        ))
      )
    }

    var nilWinHooks = hooks
    nilWinHooks.windowListProvider = { nil }
    await MacOSHostServices.withTestHooks(nilWinHooks) {
      #expect(MacOSHostServices.systemSettingsWindowInfo() == nil)
    }
  }

  /// 验证真实只读窗口列表查询、无预期可执行路径内核存活检查及默认句柄退出闭包。
  @Test("MacOSHostServices+Permissions exercises real CGWindowList query and kernel PID check")
  @MainActor
  func hostRealWindowListAndKernelLivenessCheck() async {
    var realWinHooks = MacOSHostHooks()
    realWinHooks.runningAppsProvider = {
      [
        MacOSRunningAppHandle(
          pid: getpid(), bundleIdentifier: "com.apple.systempreferences",
          bundleURL: URL(fileURLWithPath: "/System/Applications/System Settings.app")
        )
      ]
    }
    await MacOSHostServices.withTestHooks(realWinHooks) {
      _ = MacOSHostServices.systemSettingsWindowInfo()
    }
    _ = MacOSHostServices.systemSettingsWindowInfo()
    #expect(MacOSHostServices.isLiveKernelProcess(pid: getpid(), expectedExecutableURL: nil))
    let defaultHandle = MacOSRunningAppHandle(pid: 99, bundleIdentifier: nil, bundleURL: nil)
    #expect(defaultHandle.terminateAction())
  }

  /// 验证 Quick Look 预览面板控制生命周期、数据源索引边界及文件夹/多文件选择面板配置。
  @Test("MacOSHostServices+QuickLook covers preview coordinator lifecycle and open panels")
  @MainActor
  func hostQuickLookCoordinatorAndOpenPanels() async {
    let fakePanel = FakeQuickLookPanel()
    let panelOK = Mutex(true)
    var hooks = MacOSHostHooks()
    hooks.quickLookPanelProvider = { fakePanel }
    hooks.fileExists = { $0 == "/tmp/existing-preview.png" }
    hooks.openPanelRunner = { panel in
      let urls =
        panel.allowsMultipleSelection
        ? [URL(fileURLWithPath: "/tmp/a.txt"), URL(fileURLWithPath: "/tmp/b.txt")]
        : [URL(fileURLWithPath: "/tmp/chosen-dir/")]
      return (panelOK.withLock { $0 } ? .OK : .cancel, urls)
    }

    await MacOSHostServices.withTestHooks(hooks) {
      #expect(!MacOSHostServices.previewInQuickLook(path: ""))
      #expect(!MacOSHostServices.previewInQuickLook(path: "/tmp/missing.png"))
      #expect(MacOSHostServices.previewInQuickLook(path: "/tmp/existing-preview.png"))
      try? await Task.sleep(for: .milliseconds(20))
      #expect(fakePanel.showFrontCalls == 1 && fakePanel.reloadCalls >= 2)

      let coord = QuickLookPreviewCoordinator.shared
      #expect(coord.acceptsPreviewPanelControl(nil))
      coord.beginPreviewPanelControl(nil)
      coord.endPreviewPanelControl(nil)
      #expect(coord.numberOfPreviewItems(in: nil) == 1)
      #expect(coord.previewPanel(nil, previewItemAt: 0) != nil)
      #expect(coord.previewPanel(nil, previewItemAt: 1) == nil)
      coord.beginControl(fakePanel)
      coord.endControl(fakePanel)
      #expect(fakePanel.panelDataSource == nil && fakePanel.panelDelegate == nil)
      fakePanel.isPanelVisible = false
      #expect(MacOSHostServices.previewInQuickLook(path: "/tmp/existing-preview.png"))
      fakePanel.isPanelVisible = false
      try? await Task.sleep(for: .milliseconds(20))
      coord.clearCurrentURL()
      #expect(coord.numberOfPreviewItems(in: nil) == 0)

      #expect(
        MacOSHostServices.chooseFolderPanel(title: "Pick", initialDirectory: "/tmp")
          == "/tmp/chosen-dir"
      )
      #expect(
        MacOSHostServices.chooseFilesAndFoldersPanel(title: "PickMany", initialDirectory: "/tmp")
          == ["/tmp/a.txt", "/tmp/b.txt"]
      )
      panelOK.withLock { $0 = false }
      #expect(MacOSHostServices.chooseFolderPanel(title: "Cancel") == nil)
      #expect(MacOSHostServices.chooseFilesAndFoldersPanel(title: "Cancel").isEmpty)
    }

    var nilPanelHooks = hooks
    nilPanelHooks.quickLookPanelProvider = { nil }
    await MacOSHostServices.withTestHooks(nilPanelHooks) {
      #expect(!MacOSHostServices.previewInQuickLook(path: "/tmp/existing-preview.png"))
    }
    #expect(
      !MacOSHostServices.previewInQuickLook(path: "/tmp/definitely-missing-\(UUID().uuidString)"))
  }
}
