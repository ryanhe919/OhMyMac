// 验证原生应用自更新安装器的真实 DMG 静默提取、签名校验、等待退出原子替换及特殊路径免疫能力。

import AppKit
import Darwin
import Foundation
import Testing

@testable import OhMyMacCore

/// 为更新管理器生命周期测试提供可记录调用的隔离安装器测试双体。
final class MockAppUpdateInstaller: AppUpdateInstalling, @unchecked Sendable {
  private let lock = NSLock()
  private var prepareRequests: [AppUpdatePrepareRequest] = []
  private var installRequests: [AppUpdateInstallRequest] = []
  private let unavailableReason: String?

  /// 初始化模拟安装器并支持指定目标路径不可自动替换原因。
  init(unavailableReason: String? = nil) {
    self.unavailableReason = unavailableReason
  }

  /// 返回按顺序记录的全部预检解包请求。
  var recordedPrepareRequests: [AppUpdatePrepareRequest] {
    lock.withLock { prepareRequests }
  }

  /// 返回按顺序记录的全部独立替换重启请求。
  var recordedInstallRequests: [AppUpdateInstallRequest] {
    lock.withLock { installRequests }
  }

  /// 模拟创建暂存应用目录并返回可验证的待安装更新载荷。
  func prepareUpdate(_ request: AppUpdatePrepareRequest) async throws -> PreparedAppUpdate {
    lock.withLock { prepareRequests.append(request) }
    let stagingDir = request.stagingRootURL.appendingPathComponent(
      "mock-staging-\(UUID().uuidString)",
      isDirectory: true
    )
    let stagedApp = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try FileManager.default.createDirectory(at: stagedApp, withIntermediateDirectories: true)
    return PreparedAppUpdate(
      localDMGURL: request.localDMGURL,
      stagedAppURL: stagedApp,
      stagingDirectoryURL: stagingDir,
      targetAppURL: request.targetAppURL,
      sha256Verified: request.sha256Verified,
      canAutoInstall: unavailableReason == nil,
      autoInstallUnavailableReason: unavailableReason
    )
  }

  /// 返回预设的目标路径资格检测结果。
  func validateTargetEligibility(targetAppURL: URL) -> String? {
    unavailableReason
  }

  /// 记录独立替换重启请求而不触碰真实进程。
  func launchDetachedInstall(_ request: AppUpdateInstallRequest) throws {
    lock.withLock { installRequests.append(request) }
  }
}

extension AppUpdateTests {
  /// 端到端验证真实 DMG 挂载解包、代码签名核验、等待进程退出后原子替换与残留清理。
  @Test(
    "MacOSAppUpdateInstaller extracts real DMG, waits for exit, atomically swaps bundle, and cleans up"
  )
  func realDMGExtractAndDetachedAtomicSwap() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-selfupdate-e2e-\(UUID().uuidString)", isDirectory: true)
    let appsDir = sandbox.appendingPathComponent("Apps", isDirectory: true)
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    let dmgSourceDir = sandbox.appendingPathComponent("DmgSrc", isDirectory: true)
    try FileManager.default.createDirectory(at: appsDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: updatesDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: dmgSourceDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let targetApp = appsDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: targetApp,
      bundleID: "dev.ohmymac.app",
      version: "1.0.0",
      marker: "old-v1"
    )

    let newAppInDmg = dmgSourceDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: newAppInDmg,
      bundleID: "dev.ohmymac.app",
      version: "1.1.0",
      marker: "new-v1.1"
    )

    let dmgURL = updatesDir.appendingPathComponent("OhMyMac-1.1.0-arm64.dmg")
    try Self.createRealDMG(from: dmgSourceDir, to: dmgURL, volumeName: "OhMyMac 1.1.0")

    let installer = MacOSAppUpdateInstaller()
    let release = try Self.makeSyntheticRelease(version: "1.1.0")
    let prepared = try await installer.prepareUpdate(
      AppUpdatePrepareRequest(
        release: release,
        localDMGURL: dmgURL,
        sha256Verified: true,
        currentVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
        expectedBundleID: "dev.ohmymac.app",
        targetAppURL: targetApp,
        stagingRootURL: updatesDir
      )
    )

    #expect(prepared.canAutoInstall)
    #expect(prepared.autoInstallUnavailableReason == nil)
    #expect(
      MacOSAppUpdateInstaller.readInfoPlistString(
        at: prepared.stagedAppURL,
        key: "CFBundleShortVersionString"
      ) == "1.1.0"
    )

    let dummyOldProcess = Process()
    dummyOldProcess.executableURL = URL(fileURLWithPath: "/bin/sleep")
    dummyOldProcess.arguments = ["0.25"]
    try dummyOldProcess.run()

    let errorLog = updatesDir.appendingPathComponent("swap-error.log")
    try installer.launchDetachedInstall(
      AppUpdateInstallRequest(
        release: release,
        prepared: prepared,
        currentPID: dummyOldProcess.processIdentifier,
        errorLogURL: errorLog,
        scriptDirectoryURL: updatesDir,
        relaunchAfterInstall: false
      )
    )

    let swapped = try await Self.waitForBundleVersion(at: targetApp, expectedVersion: "1.1.0")
    #expect(swapped)
    let cleanedUp = try await Self.waitForCondition {
      !FileManager.default.fileExists(atPath: prepared.stagingDirectoryURL.path)
        && !FileManager.default.fileExists(atPath: dmgURL.path)
        && (try? FileManager.default.contentsOfDirectory(atPath: appsDir.path)) == ["OhMyMac.app"]
    }
    #expect(cleanedUp)
    let markerPath = targetApp.appendingPathComponent("Contents/Resources/marker.txt")
    #expect(try String(contentsOf: markerPath, encoding: .utf8) == "new-v1.1")
    #expect(!FileManager.default.fileExists(atPath: prepared.stagingDirectoryURL.path))
    #expect(!FileManager.default.fileExists(atPath: dmgURL.path))
    #expect(!FileManager.default.fileExists(atPath: errorLog.path))
    #expect(try FileManager.default.contentsOfDirectory(atPath: appsDir.path) == ["OhMyMac.app"])
  }

  /// 验证含空格、单引号与命令替换元字符的目标路径仍能安全完成原子替换且绝不执行注入命令。
  @Test("Detached updater safely swaps target paths containing quotes and shell metacharacters")
  func detachedUpdaterImmuneToShellMetacharacters() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-selfupdate-meta-\(UUID().uuidString)", isDirectory: true)
    let injectionProbe = sandbox.appendingPathComponent("pwned.txt")
    let trickyParent = sandbox.appendingPathComponent(
      "O'Brien Apps $(touch \(injectionProbe.path))",
      isDirectory: true
    )
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    let stagingDir = updatesDir.appendingPathComponent("staging-meta", isDirectory: true)
    try FileManager.default.createDirectory(at: trickyParent, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let targetApp = trickyParent.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: targetApp,
      bundleID: "dev.ohmymac.app",
      version: "1.0.0",
      marker: "before"
    )
    let stagedApp = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: stagedApp,
      bundleID: "dev.ohmymac.app",
      version: "1.2.0",
      marker: "after"
    )
    let dmgURL = updatesDir.appendingPathComponent("OhMyMac-1.2.0-arm64.dmg")
    try Data("dmg".utf8).write(to: dmgURL)

    let dummyOldProcess = Process()
    dummyOldProcess.executableURL = URL(fileURLWithPath: "/bin/sleep")
    dummyOldProcess.arguments = ["0.1"]
    try dummyOldProcess.run()

    let prepared = PreparedAppUpdate(
      localDMGURL: dmgURL,
      stagedAppURL: stagedApp,
      stagingDirectoryURL: stagingDir,
      targetAppURL: targetApp,
      sha256Verified: true,
      canAutoInstall: true
    )
    let installer = MacOSAppUpdateInstaller()
    try installer.launchDetachedInstall(
      AppUpdateInstallRequest(
        release: try Self.makeSyntheticRelease(version: "1.2.0"),
        prepared: prepared,
        currentPID: dummyOldProcess.processIdentifier,
        errorLogURL: updatesDir.appendingPathComponent("meta-error.log"),
        scriptDirectoryURL: updatesDir,
        relaunchAfterInstall: false
      )
    )

    let swapped = try await Self.waitForBundleVersion(at: targetApp, expectedVersion: "1.2.0")
    #expect(swapped)
    #expect(!FileManager.default.fileExists(atPath: injectionProbe.path))
  }

  /// 验证在暂存应用失效导致替换无法执行时，独立脚本保留原应用完好并写出诊断错误日志。
  @Test("Detached updater preserves original app and writes error log if staged bundle vanishes")
  func detachedUpdaterWritesErrorLogOnFailure() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-selfupdate-fail-\(UUID().uuidString)", isDirectory: true)
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    let stagingDir = updatesDir.appendingPathComponent("staging-fail", isDirectory: true)
    try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let targetApp = sandbox.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: targetApp,
      bundleID: "dev.ohmymac.app",
      version: "1.0.0",
      marker: "original-safe"
    )
    let stagedApp = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: stagedApp,
      bundleID: "dev.ohmymac.app",
      version: "1.3.0",
      marker: "will-vanish"
    )

    let dummyOldProcess = Process()
    dummyOldProcess.executableURL = URL(fileURLWithPath: "/bin/sleep")
    dummyOldProcess.arguments = ["0.35"]
    try dummyOldProcess.run()

    let errorLog = updatesDir.appendingPathComponent("failure.log")
    let prepared = PreparedAppUpdate(
      localDMGURL: updatesDir.appendingPathComponent("none.dmg"),
      stagedAppURL: stagedApp,
      stagingDirectoryURL: stagingDir,
      targetAppURL: targetApp,
      sha256Verified: true,
      canAutoInstall: true
    )
    try MacOSAppUpdateInstaller().launchDetachedInstall(
      AppUpdateInstallRequest(
        release: try Self.makeSyntheticRelease(version: "1.3.0"),
        prepared: prepared,
        currentPID: dummyOldProcess.processIdentifier,
        errorLogURL: errorLog,
        scriptDirectoryURL: updatesDir,
        relaunchAfterInstall: false
      )
    )

    try FileManager.default.removeItem(at: stagedApp)

    var logFound = false
    for _ in 0..<80 {
      if FileManager.default.fileExists(atPath: errorLog.path) {
        logFound = true
        break
      }
      try await Task.sleep(for: .milliseconds(100))
    }
    #expect(logFound)
    #expect(
      MacOSAppUpdateInstaller.readInfoPlistString(at: targetApp, key: "CFBundleShortVersionString")
        == "1.0.0"
    )
    let errorContent = try String(contentsOf: errorLog, encoding: .utf8)
    #expect(errorContent.contains("Staged application bundle is missing"))
  }

  /// 回归验证触发自动更新重启前会关闭所有阻塞 AppKit 退出的模态表单（含嵌套表单）。
  @MainActor
  @Test("installPreparedUpdateAndRestart dismisses attached modal sheets before terminating app")
  func installPreparedUpdateDismissesBlockingModalSheetsBeforeTerminate() async throws {
    let app = NSApplication.shared
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-selfupdate-sheet-\(UUID().uuidString)", isDirectory: true)
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    let stagingDir = updatesDir.appendingPathComponent("staging-sheet", isDirectory: true)
    try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let targetApp = sandbox.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: targetApp,
      bundleID: "dev.ohmymac.app",
      version: "1.1.0",
      marker: "old"
    )
    let stagedApp = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: stagedApp,
      bundleID: "dev.ohmymac.app",
      version: "1.1.1",
      marker: "new"
    )
    let release = try Self.makeSyntheticRelease(version: "1.1.1")
    let prepared = PreparedAppUpdate(
      localDMGURL: updatesDir.appendingPathComponent("OhMyMac-1.1.1-arm64.dmg"),
      stagedAppURL: stagedApp,
      stagingDirectoryURL: stagingDir,
      targetAppURL: targetApp,
      sha256Verified: true,
      canAutoInstall: true
    )

    let parentWindow = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 320, height: 220),
      styleMask: [.titled, .closable],
      backing: .buffered,
      defer: false
    )
    let sheetWindow = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 240, height: 140),
      styleMask: [.titled],
      backing: .buffered,
      defer: false
    )
    defer {
      if let remaining = parentWindow.attachedSheet {
        parentWindow.endSheet(remaining)
      }
      sheetWindow.orderOut(nil)
      parentWindow.orderOut(nil)
    }

    parentWindow.orderBack(nil)
    parentWindow.beginSheet(sheetWindow, completionHandler: nil)
    #expect(parentWindow.attachedSheet != nil || !parentWindow.sheets.isEmpty)

    let suiteName = "dev.ohmymac.tests.sheet-terminate.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    var sheetStillAttachedAtTerminate = true
    var terminateCalls = 0
    let manager = AppUpdateManager(
      repository: "ryanhe919/OhMyMac",
      currentVersion: SemanticVersion(major: 1, minor: 1, patch: 0),
      buildNumber: "42",
      installer: MockAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: updatesDir,
      targetAppURL: targetApp,
      currentPIDProvider: { 9999 },
      terminateApplication: {
        terminateCalls += 1
        sheetStillAttachedAtTerminate = app.windows.contains {
          $0.attachedSheet != nil || !$0.sheets.isEmpty
        }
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
    #expect(terminateCalls == 1)
    #expect(!sheetStillAttachedAtTerminate)
  }

  /// 回归验证独立更新脚本在脱离主进程独立会话中运行，且旧进程仍存活超时时绝不拉起重复实例。
  @Test(
    "Detached updater spawns in isolated POSIX session and skips duplicate relaunch while old PID lives"
  )
  func detachedUpdaterSessionIsolationAndNoDuplicateRelaunchOnTimeout() async throws {
    #expect(
      MacOSAppUpdateInstaller.detachedUpdaterScript.contains("! /bin/kill -0 \"$OLD_PID\"")
    )

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-selfupdate-sid-\(UUID().uuidString)", isDirectory: true)
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    let stagingDir = updatesDir.appendingPathComponent("staging-sid", isDirectory: true)
    try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let targetApp = sandbox.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: targetApp,
      bundleID: "dev.ohmymac.app",
      version: "1.1.0",
      marker: "v110"
    )
    let stagedApp = stagingDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try Self.createSignedTestApp(
      at: stagedApp,
      bundleID: "dev.ohmymac.app",
      version: "1.1.1",
      marker: "v111"
    )

    let sleeper = Process()
    sleeper.executableURL = URL(fileURLWithPath: "/bin/sleep")
    sleeper.arguments = ["2"]
    try sleeper.run()
    defer {
      if sleeper.isRunning {
        sleeper.terminate()
      }
    }

    let prepared = PreparedAppUpdate(
      localDMGURL: updatesDir.appendingPathComponent("none.dmg"),
      stagedAppURL: stagedApp,
      stagingDirectoryURL: stagingDir,
      targetAppURL: targetApp,
      sha256Verified: true,
      canAutoInstall: true
    )
    try MacOSAppUpdateInstaller().launchDetachedInstall(
      AppUpdateInstallRequest(
        release: try Self.makeSyntheticRelease(version: "1.1.1"),
        prepared: prepared,
        currentPID: sleeper.processIdentifier,
        errorLogURL: updatesDir.appendingPathComponent("sid-error.log"),
        scriptDirectoryURL: updatesDir,
        relaunchAfterInstall: false
      )
    )

    let parentSID = Darwin.getsid(0)
    var helperPID: pid_t = 0
    for _ in 0..<40 {
      let probe = MacOSAppUpdateInstaller.runCommand(
        "/usr/bin/pgrep",
        arguments: ["-f", updatesDir.path]
      )
      let firstLine = probe.stdout.split(whereSeparator: \.isNewline).first
      if let firstLine, let parsed = pid_t(firstLine.trimmingCharacters(in: .whitespaces)) {
        helperPID = parsed
        break
      }
      try await Task.sleep(for: .milliseconds(25))
    }

    #expect(helperPID > 0)
    let helperSID = Darwin.getsid(helperPID)
    #expect(helperSID == helperPID)
    #expect(helperSID != parentSID)

    sleeper.terminate()
    let swapped = try await Self.waitForBundleVersion(at: targetApp, expectedVersion: "1.1.1")
    #expect(swapped)
  }

  /// 创建带合法 Info.plist、可执行文件与 Ad-hoc 代码签名的隔离测试应用包。
  static func createSignedTestApp(
    at appURL: URL,
    bundleID: String,
    version: String,
    marker: String,
    signAdHoc: Bool = true
  ) throws {
    let fm = FileManager.default
    let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
    let resourcesDir = appURL.appendingPathComponent("Contents/Resources", isDirectory: true)
    try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
    try fm.createDirectory(at: resourcesDir, withIntermediateDirectories: true)

    let plist: [String: Any] = [
      "CFBundleName": "OhMyMac",
      "CFBundleExecutable": "OhMyMac",
      "CFBundleIdentifier": bundleID,
      "CFBundleShortVersionString": version,
      "CFBundleVersion": "10",
      "CFBundlePackageType": "APPL",
    ]
    let plistData = try PropertyListSerialization.data(
      fromPropertyList: plist,
      format: .xml,
      options: 0
    )
    try plistData.write(to: appURL.appendingPathComponent("Contents/Info.plist"))

    let execURL = macOSDir.appendingPathComponent("OhMyMac")
    try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: execURL)
    try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: execURL.path)
    try Data(marker.utf8).write(to: resourcesDir.appendingPathComponent("marker.txt"))

    if signAdHoc {
      let sign = MacOSAppUpdateInstaller.runCommand(
        "/usr/bin/codesign",
        arguments: ["--force", "--sign", "-", appURL.path]
      )
      guard sign.exitCode == 0 else {
        throw NSError(
          domain: "OhMyMac.Tests",
          code: Int(sign.exitCode),
          userInfo: [NSLocalizedDescriptionKey: "Ad-hoc codesign failed: \(sign.stderr)"]
        )
      }
    }
  }

  /// 使用系统工具将源目录打包为真实只读压缩磁盘映像文件。
  static func createRealDMG(from sourceDir: URL, to dmgURL: URL, volumeName: String) throws {
    let res = MacOSAppUpdateInstaller.runCommand(
      "/usr/bin/hdiutil",
      arguments: [
        "create", "-volname", volumeName, "-srcfolder", sourceDir.path,
        "-ov", "-format", "UDZO", dmgURL.path,
      ]
    )
    guard res.exitCode == 0 else {
      throw NSError(
        domain: "OhMyMac.Tests",
        code: Int(res.exitCode),
        userInfo: [NSLocalizedDescriptionKey: "hdiutil create failed: \(res.stderr)"]
      )
    }
  }

  /// 构造用于自更新安装器测试的合成发布版本描述对象。
  static func makeSyntheticRelease(version: String) throws -> UpdateReleaseInfo {
    let parsed = try #require(SemanticVersion(version))
    let url = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac/releases/v\(version)"))
    return UpdateReleaseInfo(
      tagName: "v\(version)",
      version: parsed,
      title: "OhMyMac v\(version)",
      releaseNotes: "Synthetic release",
      publishedAt: Date(),
      htmlURL: url,
      isPrerelease: false,
      dmgAsset: UpdateReleaseAsset(
        id: 1,
        name: "OhMyMac-\(version)-arm64.dmg",
        downloadURL: url,
        sizeBytes: 1024,
        contentType: "application/x-apple-diskimage"
      ),
      sha256Asset: nil
    )
  }

  /// 轮询目标应用包版本号直至达到预期版本或超过有界等待上限。
  private static func waitForBundleVersion(
    at targetApp: URL,
    expectedVersion: String
  ) async throws -> Bool {
    try await waitForCondition {
      MacOSAppUpdateInstaller.readInfoPlistString(
        at: targetApp,
        key: "CFBundleShortVersionString"
      ) == expectedVersion
    }
  }

  /// 按固定间隔轮询异步副作用条件直至满足或达到有界超时上限。
  private static func waitForCondition(
    maxAttempts: Int = 150,
    condition: () -> Bool
  ) async throws -> Bool {
    for _ in 0..<maxAttempts {
      if condition() {
        return true
      }
      try await Task.sleep(for: .milliseconds(100))
    }
    return condition()
  }
}
