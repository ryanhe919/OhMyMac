// 验证 Swift 经由 UniFFI 调用真实 Rust 浏览器管家核心引擎的端到端隔离目录闭环与安全拦截契约。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  private static let e2eValidExtensionID =  // 端到端测试使用的合法扩展 ID
    "abcdefghijklmnopabcdefghijklmnop"

  /// 验证真实 RustOhMyMacEngine 在隔离目录中完成清单注册、非法 ID 拒绝、状态回读、离线动作与卸载全闭环。
  @Test(
    "UniFFI Browser Care E2E register, inspect, reject wildcard, offline action, and unregister")
  func uniffiBrowserCareIsolatedRoundTrip() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-bc-e2e-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let bridgeDir = tempRoot.appendingPathComponent("bridge", isDirectory: true)
    let appSupportDir = tempRoot.appendingPathComponent("app-support", isDirectory: true)
    let dummyHost = tempRoot.appendingPathComponent("omm-host-test")
    try Data("#!/bin/sh\nexit 0\n".utf8).write(to: dummyHost)
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o755],
      ofItemAtPath: dummyHost.path
    )

    let engine = try RustOhMyMacEngine(
      browserCareBridgeDir: bridgeDir.path,
      browserCareAppSupportDir: appSupportDir.path
    )

    let initial = engine.browserCareOverview()
    #expect(initial.connectedBrowserCount == 0)
    #expect(initial.hostInstallations.count == 4)
    #expect(initial.hostInstallations.allSatisfy { !$0.installed })

    var wildcardRejected = false
    do {
      _ = try engine.registerBrowserCareHost(
        BrowserCareRegisterRequest(
          extensionID: "*",
          browsers: [.chrome],
          hostExecutablePath: dummyHost.path
        )
      )
    } catch {
      wildcardRejected = true
    }
    #expect(wildcardRejected)

    let registered = try engine.registerBrowserCareHost(
      BrowserCareRegisterRequest(
        extensionID: Self.e2eValidExtensionID,
        browsers: [.chrome, .arc],
        hostExecutablePath: dummyHost.path
      )
    )
    #expect(registered.count == 4)
    #expect(registered.first(where: { $0.browser == .chrome })?.installed == true)
    #expect(registered.first(where: { $0.browser == .arc })?.installed == true)
    #expect(registered.first(where: { $0.browser == .edge })?.installed == false)

    let afterInstall = engine.browserCareOverview()
    #expect(afterInstall.hostInstallations.filter(\.installed).count == 2)

    let offlineResult = try await engine.executeBrowserCareAction(
      BrowserCareActionRequest(action: .closeDuplicates, browser: .chrome, minIdleMinutes: 30)
    )
    #expect(!offlineResult.succeeded)
    #expect(offlineResult.affectedTabs == 0)
    #expect(offlineResult.error != nil)

    let unregistered = try engine.unregisterBrowserCareHost(browsers: [.chrome, .arc])
    #expect(unregistered.allSatisfy { !$0.installed })
  }
}
