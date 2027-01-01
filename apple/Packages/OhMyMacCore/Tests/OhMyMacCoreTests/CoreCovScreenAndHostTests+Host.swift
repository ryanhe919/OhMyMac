// 覆盖 MacOSHostServices 访达/剪贴板、废纸篓迁移、运行应用退出、sudo 校验与终端升级脚本测试。

import AppKit
import Darwin
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 模拟子进程或废纸篓底层操作失败的测试错误。
struct FakeHostOpError: LocalizedError {
  let message: String
  var errorDescription: String? { message }
}

/// 覆盖 MacOSHostServices 核心宿主方法、权限检测与 Quick Look 的串行测试套件。
@Suite("CoreCov: MacOSHostServices, Permissions & QuickLook", .serialized)
struct CoreCovHostServicesTests {
  /// 验证访达选中、剪贴板复制、外部链接协议白名单、图标缓存与错误递归匹配。
  @Test("MacOSHostServices covers Finder/pasteboard, URL allowlist, error matching, and icon cache")
  @MainActor
  func hostServicesFinderPasteboardURLAndErrors() async throws {
    let selectedURLs = Mutex<[[URL]]>([])
    let copiedStrings = Mutex<[String]>([])
    let openedURLs = Mutex<[URL]>([])

    var hooks = MacOSHostHooks()
    hooks.currentAppBundleURL = { URL(fileURLWithPath: "/Applications/OhMyMac.app") }
    hooks.activateFileViewerSelecting = { urls in selectedURLs.withLock { $0.append(urls) } }
    hooks.copyStringToPasteboard = { str in copiedStrings.withLock { $0.append(str) } }
    hooks.openURL = { url in
      openedURLs.withLock { $0.append(url) }
      return true
    }

    try await MacOSHostServices.withTestHooks(hooks) {
      MacOSHostServices.revealInFinder(path: "/tmp/file.txt")
      MacOSHostServices.revealCurrentAppInFinder()
      MacOSHostServices.copyCurrentAppPathToClipboard()
      MacOSHostServices.openTrashInFinder()

      #expect(selectedURLs.withLock { $0 }.count == 2)
      #expect(copiedStrings.withLock { $0 } == ["/Applications/OhMyMac.app"])

      let httpsURL = try #require(URL(string: "https://ohmymac.dev"))
      let masURL = try #require(URL(string: "macappstore://itunes.apple.com/app/id1"))
      let sysURL = try #require(
        URL(string: "x-apple.systempreferences:com.apple.preference.security")
      )
      let httpURL = try #require(URL(string: "http://example.com"))
      #expect(MacOSHostServices.openExternalURL(httpsURL))
      #expect(MacOSHostServices.openExternalURL(masURL))
      #expect(MacOSHostServices.openExternalURL(sysURL))
      #expect(!MacOSHostServices.openExternalURL(httpURL))
      #expect(!MacOSHostServices.openExternalURL(URL(fileURLWithPath: "/etc/passwd")))
      #expect(openedURLs.withLock { $0 }.count == 4)

      let underlyingENOENT = NSError(
        domain: "Wrapper", code: 1,
        userInfo: [NSUnderlyingErrorKey: NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))]
      )
      let multiENOENT = NSError(
        domain: "Multi", code: 2,
        userInfo: [
          NSMultipleUnderlyingErrorsKey: [
            NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
          ]
        ]
      )
      #expect(MacOSHostServices.isFileNotFoundError(underlyingENOENT))
      #expect(MacOSHostServices.isFileNotFoundError(multiENOENT))
      #expect(
        MacOSHostServices.isFileNotFoundError(OhMyMacEngineError.invalidArgument("not found")))
    }

    let missingAppIcon = AppIconCache.shared.icon(
      forPath: "/tmp/nonexistent-test-\(UUID().uuidString).app"
    )
    #expect(missingAppIcon.size.width > 0)
    let tmpDir = FileManager.default.temporaryDirectory
    let icon1 = AppIconCache.shared.icon(forPath: tmpDir.path)
    let icon2 = AppIconCache.shared.icon(forPath: tmpDir.path)
    #expect(icon1 === icon2)
  }

  /// 验证单项与批量废纸篓迁移对成功、竞态消失与权限拒绝的准确分类。
  @Test("MacOSHostServices trash moves distinguish moved, alreadyGone, and failures")
  @MainActor
  func hostServicesTrashReconciliationAndBatchReport() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-host-trash-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let existingFile = tmpDir.appendingPathComponent("sample.log")
    let raceGoneFile = tmpDir.appendingPathComponent("race.log")
    let permFailFile = tmpDir.appendingPathComponent("locked.log")
    let batchFile = tmpDir.appendingPathComponent("batch.log")
    for f in [existingFile, raceGoneFile, permFailFile, batchFile] {
      try Data("x".utf8).write(to: f)
    }

    var hooks = MacOSHostHooks()
    hooks.trashItem = { url in
      if url.path == raceGoneFile.path {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
      }
      if url.path == permFailFile.path { throw FakeHostOpError(message: "permission denied") }
      try FileManager.default.removeItem(at: url)
      return URL(fileURLWithPath: "/Users/demo/.Trash/\(url.lastPathComponent)")
    }

    try await MacOSHostServices.withTestHooks(hooks) {
      let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
      let directTrash = try MacOSHostServices.moveToTrash(
        path: existingFile.path, validatedBy: engine)
      #expect(directTrash.path.contains(".Trash/sample.log"))

      let raceOutcome = try MacOSHostServices.moveToTrashReconcilingMissing(
        path: raceGoneFile.path, validatedBy: engine
      )
      #expect(raceOutcome == .alreadyGone)

      #expect(throws: FakeHostOpError.self) {
        _ = try MacOSHostServices.moveToTrashReconcilingMissing(
          path: permFailFile.path, validatedBy: engine
        )
      }

      let artifacts = [
        AssociatedArtifact(
          id: "1", path: batchFile.path, displayName: "batch.log", sizeBytes: 128,
          confidence: .exact, category: .logs, reason: "test"
        ),
        AssociatedArtifact(
          id: "2", path: tmpDir.appendingPathComponent("absent.log").path,
          displayName: "absent.log",
          sizeBytes: 64, confidence: .exact, category: .logs, reason: "test"
        ),
        AssociatedArtifact(
          id: "3", path: permFailFile.path, displayName: "locked.log", sizeBytes: 32,
          confidence: .exact, category: .logs, reason: "test"
        ),
      ]
      let report = await MacOSHostServices.moveArtifactsToTrash(artifacts, validatedBy: engine)
      #expect(report.movedCount == 1 && report.freedBytes == 128)
      #expect(report.alreadyGoneCount == 1 && report.failures.count == 1)
    }
  }

  /// 验证运行应用检测与平滑退出（无匹配、成功退出与超时失败）。
  @Test("MacOSHostServices inspects running apps and handles graceful termination timeout")
  @MainActor
  func hostServicesRunningAppsAndTermination() async {
    let terminated = Mutex(false)
    var hooks = MacOSHostHooks()
    hooks.pollIntervalMs = 1
    hooks.runningAppsProvider = {
      [
        MacOSRunningAppHandle(
          pid: 500, bundleIdentifier: "com.demo.Terminable",
          bundleURL: URL(fileURLWithPath: "/Applications/Terminable.app"),
          isTerminatedCheck: { terminated.withLock { $0 } },
          terminateAction: {
            terminated.withLock { $0 = true }
            return true
          }
        ),
        MacOSRunningAppHandle(
          pid: 501, bundleIdentifier: "com.demo.Stubborn",
          bundleURL: URL(fileURLWithPath: "/Applications/Stubborn.app"),
          isTerminatedCheck: { false }, terminateAction: { false }
        ),
      ]
    }

    await MacOSHostServices.withTestHooks(hooks) {
      #expect(
        MacOSHostServices.isApplicationRunning(
          bundleID: "COM.DEMO.TERMINABLE", installPath: "/Other.app"
        )
      )
      #expect(
        MacOSHostServices.isApplicationRunning(
          bundleID: nil, installPath: "/Applications/Stubborn.app"
        )
      )
      #expect(
        !MacOSHostServices.isApplicationRunning(
          bundleID: "com.none", installPath: "/Applications/None.app"
        )
      )
      #expect(
        await MacOSHostServices.terminateApplication(
          bundleID: "com.none", installPath: "/Applications/None.app"
        )
      )
      #expect(
        await MacOSHostServices.terminateApplication(
          bundleID: "com.demo.Terminable", installPath: "/Applications/Terminable.app"
        )
      )
      #expect(
        !(await MacOSHostServices.terminateApplication(
          bundleID: "com.demo.Stubborn", installPath: "/Applications/Stubborn.app"
        ))
      )
    }
  }

  /// 验证 mas/brew 探测、sudo 管理员密码全部结果分类及终端自清理升级脚本生成。
  @Test("MacOSHostServices covers mas/brew probes, sudo validation results, and terminal scripts")
  @MainActor
  func hostServicesSudoValidationAndBrewTerminalScript() async throws {
    let openedScripts = Mutex<[URL]>([])
    let sudoMode = Mutex<String>("valid")

    var hooks = MacOSHostHooks()
    hooks.isExecutableFile = { path in path == "/usr/local/bin/mas" }
    hooks.openURL = { url in
      openedScripts.withLock { $0.append(url) }
      return true
    }
    hooks.runProcess = { exe, args, _ in
      if exe == "/usr/bin/pgrep" {
        return sudoMode.withLock { $0 == "brewRunning" ? (0, Data()) : (1, Data()) }
      }
      if args == ["-k"] { return (0, Data()) }
      switch sudoMode.withLock({ $0 }) {
      case "valid": return (0, Data())
      case "notAdmin": return (1, Data("demo is not in the sudoers file".utf8))
      case "wrongPass": return (1, Data("Sorry, try again. incorrect password".utf8))
      case "launchFail": throw FakeHostOpError(message: "spawn failed")
      default: return (42, Data("unknown failure".utf8))
      }
    }

    try await MacOSHostServices.withTestHooks(hooks) {
      #expect(MacOSHostServices.isMasCLIInstalled())
      sudoMode.withLock { $0 = "brewRunning" }
      #expect(await MacOSHostServices.isHomebrewProcessRunningAsync())
      sudoMode.withLock { $0 = "valid" }
      #expect(!(await MacOSHostServices.isHomebrewProcessRunningAsync()))

      #expect(await MacOSHostServices.validateAdminPassword("") == .incorrectPassword)
      #expect(await MacOSHostServices.validateAdminPassword("secret") == .valid)
      sudoMode.withLock { $0 = "notAdmin" }
      #expect(await MacOSHostServices.validateAdminPassword("secret") == .notAdminAccount)
      sudoMode.withLock { $0 = "wrongPass" }
      #expect(await MacOSHostServices.validateAdminPassword("secret") == .incorrectPassword)
      sudoMode.withLock { $0 = "unknown" }
      if case .failed = await MacOSHostServices.validateAdminPassword("secret") {
      } else {
        Issue.record("Expected .failed for unknown sudo exit code")
      }
      sudoMode.withLock { $0 = "launchFail" }
      if case .failed = await MacOSHostServices.validateAdminPassword("secret") {
      } else {
        Issue.record("Expected .failed when sudo process throws")
      }

      #expect(
        MacOSHostServices.formatBrewCommandPreview(token: "jq", isCask: false)
          .contains("/usr/local/bin/brew upgrade jq")
      )
      #expect(!MacOSHostServices.openBrewUpgradeInTerminal(token: ";bad", isCask: false))
      #expect(
        !MacOSHostServices.openBrewUpgradeInTerminal(
          token: "iterm2", isCask: true, isAdoptCask: true, appdir: "/tmp/evil"
        )
      )
      let homeApps = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Applications").path
      #expect(
        MacOSHostServices.openBrewUpgradeInTerminal(
          token: "homebrew/cask/iterm2", isCask: true, isAdoptCask: true,
          forceOverwrite: true, appdir: homeApps
        )
      )
      let scriptURL = try #require(openedScripts.withLock { $0.first })
      defer { try? FileManager.default.removeItem(at: scriptURL.deletingLastPathComponent()) }
      let content = try String(contentsOf: scriptURL, encoding: .utf8)
      #expect(content.contains("install --cask --force"))
    }
    _ = MacOSHostServices.isMasCLIInstalled()
    _ = MacOSHostServices.isHomebrewProcessRunning()
  }
}
