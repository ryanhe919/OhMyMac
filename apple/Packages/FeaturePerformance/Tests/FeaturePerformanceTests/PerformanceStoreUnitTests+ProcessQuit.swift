// 验证资源大户进程退出与强制退出弹窗确认时序、本地化应用名称叠加身份校验及真实引擎终止闭环。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

extension PerformanceStoreUnitTests {
  /// 验证图形应用经 AppKit 本地化名称覆写后仍可通过身份防复用校验完成优雅退出与强制退出。
  @Test("Overlaid localized GUI app names pass identity check for both graceful and force quit")
  func overlaidLocalizedAppNamesPassIdentityCheckOnQuit() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine,
      initialMode: .processes,
      mutationBus: WorkspaceMutationBus(),
      runningAppOverlayProvider: {
        [
          9204: RunningAppProcessOverlay(
            pid: 9204,
            localizedName: "Google Chrome Renderer",
            bundleID: "com.google.Chrome.helper",
            isRegularGuiApp: true,
            isUnresponsive: false
          ),
          9308: RunningAppProcessOverlay(
            pid: 9308,
            localizedName: "Photoshop 渲染器",
            bundleID: "com.adobe.Photoshop",
            isRegularGuiApp: true,
            isUnresponsive: true
          ),
        ]
      }
    )

    await store.loadProcessesIfNeeded()

    let chromeRenderer = try #require(
      store.processSnapshot.processes.first { $0.pid == 9204 }
    )
    #expect(chromeRenderer.name == "Google Chrome Renderer")
    #expect(chromeRenderer.expectedIdentityName != chromeRenderer.name)
    store.requestTerminateProcess(chromeRenderer, signal: .gracefulTerminate)
    await store.confirmTerminateProcess()
    #expect(store.processError == nil)
    #expect(store.processNotice != nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == 9204 })

    let photoshopWorker = try #require(
      store.processSnapshot.processes.first { $0.pid == 9308 }
    )
    #expect(photoshopWorker.name == "Photoshop 渲染器")
    #expect(photoshopWorker.expectedIdentityName != photoshopWorker.name)
    store.requestTerminateProcess(photoshopWorker, signal: .forceKill)
    await store.confirmTerminateProcess()
    #expect(store.processError == nil)
    #expect(store.processNotice != nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == 9308 })
  }

  /// 验证模拟 SwiftUI 弹窗先执行 cancelTerminateProcess 再异步执行 confirmTerminateProcess 时仍能完成退出与强退。
  @Test(
    "Explicit confirmTerminateProcess succeeds even after SwiftUI alert dismiss clears pending state"
  )
  func swiftUIDismissBeforeConfirmTaskStillTerminatesProcess() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine,
      initialMode: .processes,
      mutationBus: WorkspaceMutationBus(), runningAppOverlayProvider: { [:] }
    )
    await store.loadProcessesIfNeeded()

    let gracefulTarget = try #require(
      store.processSnapshot.processes.first { $0.pid == 9102 }
    )
    store.requestTerminateProcess(gracefulTarget, signal: .gracefulTerminate)
    let capturedGraceful = try #require(store.pendingQuitRequest)
    store.cancelTerminateProcess()
    #expect(store.pendingQuitRequest == nil)

    await store.confirmTerminateProcess(capturedGraceful)
    #expect(store.processError == nil)
    #expect(store.processNotice != nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == 9102 })

    let forceTarget = try #require(
      store.processSnapshot.processes.first { $0.pid == 9308 }
    )
    store.requestTerminateProcess(forceTarget, signal: .forceKill)
    let capturedForce = try #require(store.pendingQuitRequest)
    store.cancelTerminateProcess()
    #expect(store.pendingQuitRequest == nil)

    await store.confirmTerminateProcess(capturedForce)
    #expect(store.processError == nil)
    #expect(store.processNotice != nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == 9308 })
  }

  /// 验证经本地化叠加与 SwiftUI 弹窗先关闭时序后，真实 Rust 引擎可实际结束宿主机隔离测试子进程。
  @Test(
    "Confirmed quit and force quit terminate real overlaid child processes via RustOhMyMacEngine")
  func confirmTerminateProcessTerminatesRealHostProcessesViaRustEngine() async throws {
    let gracefulChild = try spawnSleepChild()
    let forceChild = try spawnSleepChild()
    defer {
      terminateIfRunning(gracefulChild)
      terminateIfRunning(forceChild)
    }

    let gracefulPID = UInt32(gracefulChild.processIdentifier)
    let forcePID = UInt32(forceChild.processIdentifier)
    let engine = try RustOhMyMacEngine(inMemory: true)
    let store = PerformanceStore(
      engine: engine,
      initialMode: .processes,
      mutationBus: WorkspaceMutationBus(),
      runningAppOverlayProvider: {
        [
          gracefulPID: RunningAppProcessOverlay(
            pid: gracefulPID,
            localizedName: "测试图形应用",
            bundleID: "com.example.test.graceful",
            isRegularGuiApp: true,
            isUnresponsive: false
          ),
          forcePID: RunningAppProcessOverlay(
            pid: forcePID,
            localizedName: "测试无响应应用",
            bundleID: "com.example.test.force",
            isRegularGuiApp: true,
            isUnresponsive: true
          ),
        ]
      }
    )
    await store.loadProcessesIfNeeded()

    let gracefulSample = try #require(
      store.processSnapshot.processes.first { $0.pid == gracefulPID }
    )
    #expect(gracefulSample.name == "测试图形应用")
    store.requestTerminateProcess(gracefulSample, signal: .gracefulTerminate)
    let capturedGraceful = try #require(store.pendingQuitRequest)
    store.cancelTerminateProcess()
    await store.confirmTerminateProcess(capturedGraceful)
    gracefulChild.waitUntilExit()
    #expect(!gracefulChild.isRunning)
    #expect(store.processError == nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == gracefulPID })

    let forceSample = try #require(
      store.processSnapshot.processes.first { $0.pid == forcePID }
    )
    #expect(forceSample.name == "测试无响应应用")
    store.requestTerminateProcess(forceSample, signal: .forceKill)
    let capturedForce = try #require(store.pendingQuitRequest)
    store.cancelTerminateProcess()
    await store.confirmTerminateProcess(capturedForce)
    forceChild.waitUntilExit()
    #expect(!forceChild.isRunning)
    #expect(store.processError == nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == forcePID })
    let recordedActivities = try engine.listActivities(limit: 10, module: .performance)
    #expect(recordedActivities.count == 2)
    #expect(recordedActivities.allSatisfy { $0.action == "terminate_process" })
  }

  /// 启动隔离的 sleep 子进程供真实引擎退出与强退验证使用。
  private func spawnSleepChild() throws -> Process {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/sleep")
    process.arguments = ["30"]
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    return process
  }

  /// 在测试结束时清理仍存活的隔离测试子进程。
  private func terminateIfRunning(_ process: Process) {
    if process.isRunning {
      process.terminate()
    }
  }
}
