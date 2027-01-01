// 验证真实 Rust 跨语言进程采样、本地化应用名称叠加与优雅退出/强制终止完整端到端闭环。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证经 AppKit 本地化名称覆写后的真实子进程仍能通过 Rust 身份核验完成优雅退出与强制终止。
  @Test(
    "RustOhMyMacEngine terminates overlaid localized real child processes via SIGTERM and SIGKILL")
  func rustEngineTerminatesOverlaidRealProcesses() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let gracefulChild = try spawnSleepProcess()
    defer { cleanupProcess(gracefulChild) }
    let gracefulPID = UInt32(gracefulChild.processIdentifier)

    let snapshot1 = try await engine.sampleRunningProcesses()
    let rawGraceful = try #require(
      snapshot1.processes.first { $0.pid == gracefulPID }
    )
    let overlaidGraceful = rawGraceful.withRunningAppOverlay(
      RunningAppProcessOverlay(
        pid: gracefulPID,
        localizedName: "演示应用（本地化名称）",
        bundleID: "com.example.demo.graceful",
        isRegularGuiApp: true,
        isUnresponsive: false
      )
    )
    #expect(overlaidGraceful.name == "演示应用（本地化名称）")
    #expect(overlaidGraceful.expectedIdentityName == rawGraceful.name)

    let gracefulResult = try await engine.terminateProcess(
      pid: overlaidGraceful.pid,
      signal: .gracefulTerminate,
      expectedName: overlaidGraceful.expectedIdentityName,
      expectedExecutablePath: overlaidGraceful.executablePath
    )
    #expect(gracefulResult.succeeded)
    let gracefulExited = await MacOSHostServices.waitForGracefulExitIfLive(
      pid: overlaidGraceful.pid,
      expectedExecutablePath: overlaidGraceful.executablePath,
      isGuiApp: false
    )
    gracefulChild.waitUntilExit()
    #expect(gracefulExited || !gracefulChild.isRunning)
    #expect(!gracefulChild.isRunning)

    let forceChild = try spawnSleepProcess()
    defer { cleanupProcess(forceChild) }
    let forcePID = UInt32(forceChild.processIdentifier)

    let snapshot2 = try await engine.sampleRunningProcesses()
    let rawForce = try #require(
      snapshot2.processes.first { $0.pid == forcePID }
    )
    let overlaidForce = rawForce.withRunningAppOverlay(
      RunningAppProcessOverlay(
        pid: forcePID,
        localizedName: "无响应应用（本地化名称）",
        bundleID: "com.example.demo.force",
        isRegularGuiApp: true,
        isUnresponsive: true
      )
    )
    #expect(overlaidForce.name == "无响应应用（本地化名称）")
    #expect(overlaidForce.expectedIdentityName == rawForce.name)
    let forceResult = try await engine.terminateProcess(
      pid: overlaidForce.pid,
      signal: .forceKill,
      expectedName: overlaidForce.expectedIdentityName,
      expectedExecutablePath: overlaidForce.executablePath
    )
    #expect(forceResult.succeeded)
    forceChild.waitUntilExit()
    #expect(!forceChild.isRunning)
  }

  /// 启动短生命周期隔离 sleep 子进程供真实跨语言终止验证使用。
  private func spawnSleepProcess() throws -> Process {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/bin/sleep")
    proc.arguments = ["30"]
    proc.standardInput = FileHandle.nullDevice
    proc.standardOutput = FileHandle.nullDevice
    proc.standardError = FileHandle.nullDevice
    try proc.run()
    return proc
  }

  /// 确保测试结束时回收尚未退出的合成子进程避免僵尸残留。
  private func cleanupProcess(_ process: Process) {
    if process.isRunning {
      process.terminate()
    }
  }
}
