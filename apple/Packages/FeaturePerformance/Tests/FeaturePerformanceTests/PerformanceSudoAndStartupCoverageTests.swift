// 覆盖性能维护 Sudo 重试、特权 XPC 助手回退/失败/取消与启动项异常边界的单元测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeaturePerformance

/// 覆盖性能维护 Sudo 凭据淘汰、特权 XPC 异常与回退以及启动项错误边界的单元测试套件。
@MainActor
@Suite("Coverage: FeaturePerformance Sudo, XPC & Startup Guards")
struct PerformanceSudoAndStartupCoverageTests {
  /// 验证维护批次收到 stderr 认证错误后自动淘汰缓存密码并重新弹出授权框，同时覆盖薄快照命令预览。
  @Test("Sudo stderr auth error invalidates cached password and reprompts on retry")
  func sudoAuthErrorInvalidatesCachedPasswordAndReprompts() async throws {
    let engine = ProgrammablePerformanceEngine(maintenanceBehavior: .sudoRetrySequence)
    let adminSnapshotOverview = MaintenanceOverview(
      tasks: [
        MaintenanceTaskDescriptor(
          id: .freeUpPurgeableSpace,
          title: "Free Up Purgeable Space",
          summary: "Thin local snapshots",
          risk: .requiresAdmin,
          requiresAdmin: true,
          supportsVolumeSelection: false,
          recommendedSelected: false
        )
      ]
    )
    let store = PerformanceStore(
      engine: engine,
      initialOverview: adminSnapshotOverview,
      mutationBus: WorkspaceMutationBus(),
      sudoPasswordValidator: { _ in .valid }
    )
    store.clearSelection()
    store.toggleTaskSelection(.freeUpPurgeableSpace)

    let runTask = Task { await store.runSelectedTasks() }
    for _ in 0..<80 where store.pendingSudoPrompt == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let firstPrompt = try #require(store.pendingSudoPrompt)
    #expect(firstPrompt.commandPreview.contains("tmutil thinlocalsnapshots"))
    let firstSubmit = await store.submitSudoPassword("stale-pass")
    #expect(firstSubmit == .valid)

    for _ in 0..<80 where store.pendingSudoPrompt == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let retryPrompt = try #require(store.pendingSudoPrompt)
    #expect(retryPrompt.attempt == 2)
    let secondSubmit = await store.submitSudoPassword("fresh-pass")
    #expect(secondSubmit == .valid)

    await runTask.value
    #expect(engine.sudoPasswords() == ["stale-pass", "fresh-pass"])
    #expect(store.lastReport?.succeededCount == 1)
    #expect(store.maintenanceSudoPasswordBytes == nil)
  }

  /// 验证 XPC 助手执行 thinSnapshots 成功、三类任务失败输出、取消异常与远程拒收均生成准确回执与日志。
  @Test("XPC maintenance covers thinSnapshots, failure outputs, cancellation, and remote rejection")
  func xpcMaintenanceSuccessFailureCancelAndRejection() async throws {
    let engine = ProgrammablePerformanceEngine()
    let transport = ProgrammableMaintenanceXPCTransport(responses: [
      .output(PrivilegedHelperCommandOutput(succeeded: false, exitCode: 1, detail: "")),
      .output(PrivilegedHelperCommandOutput(succeeded: false, exitCode: 2, detail: "")),
      .output(PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "thinned 4 GB")),
    ])
    let store = PerformanceStore(
      engine: engine,
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: transport
      )
    )
    await store.loadOverviewIfNeeded()
    store.clearSelection()
    store.toggleTaskSelection(.freeUpRam)
    store.toggleTaskSelection(.flushDnsCache)
    store.toggleTaskSelection(.freeUpPurgeableSpace)
    await store.runSelectedTasks()

    let report = try #require(store.lastReport)
    #expect(report.succeededCount == 1)
    #expect(report.failedCount == 2)
    #expect(store.taskResultsByID[.freeUpPurgeableSpace]?.status == .succeeded)
    #expect(store.taskResultsByID[.freeUpRam]?.status == .failed)
    #expect(store.taskResultsByID[.flushDnsCache]?.status == .failed)
    #expect(transport.commands().count == 3)

    let errorStore = PerformanceStore(
      engine: engine,
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: ProgrammableMaintenanceXPCTransport(responses: [
          .cancelled,
          .remoteRejected("policy denied"),
          .output(PrivilegedHelperCommandOutput(succeeded: false, exitCode: 1, detail: "snap err")),
        ])
      )
    )
    await errorStore.loadOverviewIfNeeded()
    errorStore.clearSelection()
    errorStore.toggleTaskSelection(.freeUpRam)
    errorStore.toggleTaskSelection(.flushDnsCache)
    errorStore.toggleTaskSelection(.freeUpPurgeableSpace)
    await errorStore.runSelectedTasks()

    #expect(errorStore.taskResultsByID[.freeUpRam]?.status == .cancelled)
    #expect(errorStore.taskResultsByID[.flushDnsCache]?.status == .failed)
    #expect(errorStore.taskResultsByID[.freeUpPurgeableSpace]?.status == .failed)
    #expect(errorStore.lastReportCancelledCount == 1)
  }

  /// 验证 XPC 不可达时回退引擎处理阻断、空回执与抛错以及批次中途取消的完整语义。
  @Test("XPC askpass fallback handles blocked, empty, error, and mid-batch cancellation cleanly")
  func xpcAskpassFallbackAndMidBatchCancellation() async throws {
    let blockedStore = PerformanceStore(
      engine: ProgrammablePerformanceEngine(maintenanceBehavior: .blockedSingle),
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: ProgrammableMaintenanceXPCTransport(responses: [.connectionUnavailable])
      )
    )
    await blockedStore.loadOverviewIfNeeded()
    blockedStore.clearSelection()
    blockedStore.toggleTaskSelection(.freeUpRam)
    await blockedStore.runSelectedTasks()
    #expect(blockedStore.lastReport?.blockedCount == 1)
    #expect(blockedStore.taskResultsByID[.freeUpRam]?.status == .blocked)

    let emptyStore = PerformanceStore(
      engine: ProgrammablePerformanceEngine(maintenanceBehavior: .emptyResults),
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: ProgrammableMaintenanceXPCTransport(responses: [.connectionUnavailable])
      )
    )
    await emptyStore.loadOverviewIfNeeded()
    emptyStore.clearSelection()
    emptyStore.toggleTaskSelection(.flushDnsCache)
    await emptyStore.runSelectedTasks()
    #expect(emptyStore.taskResultsByID[.flushDnsCache]?.status == .cancelled)

    let failingStore = PerformanceStore(
      engine: ProgrammablePerformanceEngine(maintenanceBehavior: .throwError("fallback boom")),
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: ProgrammableMaintenanceXPCTransport(responses: [.connectionUnavailable])
      )
    )
    await failingStore.loadOverviewIfNeeded()
    failingStore.clearSelection()
    failingStore.toggleTaskSelection(.freeUpRam)
    await failingStore.runSelectedTasks()
    #expect(failingStore.taskResultsByID[.freeUpRam]?.status == .failed)
    #expect(!(failingStore.taskResultsByID[.freeUpRam]?.detail.isEmpty ?? true))
    #expect(failingStore.lastReport?.failedCount == 1)
  }

  /// 验证 XPC 批量任务首项执行期间收到取消信号时，后续任务即时转为已取消状态且不继续派发。
  @Test("Mid-batch cancel during XPC maintenance marks remaining tasks cancelled")
  func midBatchCancelMarksRemainingXPCTasksCancelled() async throws {
    let transport = ProgrammableMaintenanceXPCTransport(
      responses: [
        .output(PrivilegedHelperCommandOutput(succeeded: true, exitCode: 0, detail: "ok"))
      ]
    )
    let store = PerformanceStore(
      engine: ProgrammablePerformanceEngine(),
      mutationBus: WorkspaceMutationBus(),
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: transport
      )
    )
    transport.setOnExecute { _ in
      await MainActor.run { store.cancelRunningTasks() }
    }
    await store.loadOverviewIfNeeded()
    store.clearSelection()
    store.toggleTaskSelection(.freeUpRam)
    store.toggleTaskSelection(.flushDnsCache)
    await store.runSelectedTasks()

    #expect(store.taskResultsByID[.freeUpRam]?.status == .succeeded)
    #expect(store.taskResultsByID[.flushDnsCache]?.status == .cancelled)
    #expect(store.lastReportCancelledCount == 1)
    #expect(transport.commands().count == 1)
  }

  /// 验证通过 PrivilegedHelperManager 动态解析特权路由器的激活与降级分支，以及过期密码提交处理。
  @Test("PrivilegedHelperManager active/inactive router resolution and expired sudo submission")
  func privilegedHelperManagerResolutionAndExpiredSudo() async throws {
    let signedSnapshot = AppCodeSigningSnapshot(
      isSignedWithDeveloperID: true,
      isAdHocSigned: false,
      teamID: "ABCD123456",
      bundleIdentifier: "com.example.ohmymac",
      hasEmbeddedDaemonPlist: true,
      hasEmbeddedHelperBinary: true
    )
    let activeManager = PrivilegedHelperManager(
      codeSigningProbe: StaticSigningProbe(snapshot: signedSnapshot),
      daemonController: StaticDaemonController(status: .enabled),
      observeAppActivation: false
    )
    let inactiveManager = PrivilegedHelperManager(
      codeSigningProbe: StaticSigningProbe(snapshot: signedSnapshot),
      daemonController: StaticDaemonController(status: .notRegistered),
      observeAppActivation: false
    )
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let activeStore = PerformanceStore(
      engine: engine, mutationBus: WorkspaceMutationBus(), privilegedHelperManager: activeManager
    )
    let inactiveStore = PerformanceStore(
      engine: engine, mutationBus: WorkspaceMutationBus(), privilegedHelperManager: inactiveManager
    )
    #expect(activeStore.resolveActivePrivilegedRouter() != nil)
    #expect(inactiveStore.resolveActivePrivilegedRouter() == nil)

    let expiredNoPrompt = await inactiveStore.submitSudoPassword("secret")
    #expect(expiredNoPrompt == .failed(L10n.tr("perf.sudo.expired")))

    let stalePromptStore = PerformanceStore(
      engine: engine,
      mutationBus: WorkspaceMutationBus(),
      sudoPasswordValidator: { _ in .valid }
    )
    stalePromptStore.pendingSudoPrompt = PerformancePendingSudoPrompt(
      operationID: "stale-op",
      label: "com.example.daemon",
      commandPreview: "sudo launchctl",
      prompt: "Password:",
      attempt: 1
    )
    let expiredMismatched = await stalePromptStore.submitSudoPassword("secret")
    #expect(expiredMismatched == .failed(L10n.tr("perf.sudo.expired")))

    let staleBlocking = await Task.detached {
      stalePromptStore.requestSudoPasswordBlocking(
        SudoPromptRequest(operationID: "wrong-op", prompt: "Password:", attempt: 1),
        label: "com.example.daemon",
        enabled: true
      )
    }.value
    #expect(staleBlocking == nil)
  }

  /// 验证启动项启停重入保护、返回失败、文件已消失剪枝与 XPC 守护进程拒收和回退抛错。
  @Test("Startup toggle guards: reentrancy, failure, alreadyGone, XPC reject, and fallback error")
  func startupToggleNegativeAndXPCErrorPaths() async throws {
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let agent = GlobalStartupItem(
      id: "user_launch_agent:/tmp/cov-agent.plist",
      label: "com.example.cov.agent",
      displayName: "Cov Agent",
      kind: .userLaunchAgent,
      plistPath: "/tmp/cov-agent.plist",
      isEnabled: true,
      canToggleDirectly: true,
      canRemoveToTrash: true
    )
    let daemon = GlobalStartupItem(
      id: "global_launch_daemon:/Library/LaunchDaemons/com.example.cov.daemon.plist",
      label: "com.example.cov.daemon",
      displayName: "Cov Daemon",
      kind: .globalLaunchDaemon,
      plistPath: "/Library/LaunchDaemons/com.example.cov.daemon.plist",
      isEnabled: true,
      requiresAdmin: true,
      canToggleDirectly: true,
      canRemoveToTrash: false
    )

    let engine = ProgrammablePerformanceEngine(launchToggleBehavior: .returnFalse)
    engine.base.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [agent, daemon])
    )
    let store = PerformanceStore(engine: engine, mutationBus: bus)
    await store.loadStartupItemsIfNeeded()

    store.togglingStartupItemIDs.insert(agent.id)
    await store.toggleStartupItem(agent, enabled: false)
    #expect(store.startupError == nil)
    store.togglingStartupItemIDs.remove(agent.id)

    await store.toggleStartupItem(agent, enabled: false)
    #expect(store.startupError != nil)
    #expect(events.contains(.activityRecorded(source: .performance)))

    engine.setLaunchToggleBehavior(.throwFileNotFound)
    await store.toggleStartupItem(agent, enabled: false)
    #expect(!store.startupInventory.backgroundItems.contains { $0.id == agent.id })
    #expect(store.startupNotice == L10n.tr("sync.alreadyGone.only", Int64(1)))
    store.dismissStartupNotice()
    #expect(store.startupNotice == nil)

    let rejectStore = PerformanceStore(
      engine: engine,
      mutationBus: bus,
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: ProgrammableMaintenanceXPCTransport(responses: [.remoteRejected("xpc denied")]
        )
      )
    )
    engine.base.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [daemon])
    )
    await rejectStore.loadStartupItemsIfNeeded()
    events.removeAll()
    await rejectStore.toggleStartupItem(daemon, enabled: false)
    #expect(rejectStore.startupError == "xpc denied")
    #expect(events.contains(.activityRecorded(source: .performance)))

    let fallbackFailEngine = ProgrammablePerformanceEngine(
      launchToggleBehavior: .throwError("askpass failed")
    )
    fallbackFailEngine.base.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [daemon])
    )
    let fallbackFailStore = PerformanceStore(
      engine: fallbackFailEngine,
      mutationBus: bus,
      privilegedRouter: PrivilegedExecutionRouter(
        availability: StaticPrivilegedHelperAvailability(mode: .privilegedXPCHelper),
        xpcTransport: ProgrammableMaintenanceXPCTransport(responses: [.connectionUnavailable])
      )
    )
    await fallbackFailStore.loadStartupItemsIfNeeded()
    await fallbackFailStore.toggleStartupItem(daemon, enabled: false)
    #expect(fallbackFailStore.startupError == "askpass failed")
  }

  /// 验证启动项移入废纸篓拒绝特权项、同步已不存在文件并透传安全护栏拒绝错误。
  @Test("Startup trash refuses privileged items, reconciles alreadyGone, and surfaces guard errors")
  func startupTrashBoundaryAndGuardPaths() async {
    let bus = WorkspaceMutationBus()
    let daemon = GlobalStartupItem(
      id: "global_launch_daemon:/Library/LaunchDaemons/com.example.priv.plist",
      label: "com.example.priv",
      displayName: "Priv Daemon",
      kind: .globalLaunchDaemon,
      plistPath: "/Library/LaunchDaemons/com.example.priv.plist",
      isEnabled: true,
      requiresAdmin: true,
      canToggleDirectly: true,
      canRemoveToTrash: false
    )
    let missingPlist = "/tmp/omm-nonexistent-startup-\(UUID().uuidString).plist"
    let missingAgent = GlobalStartupItem(
      id: "user_launch_agent:\(missingPlist)",
      label: "com.example.missing",
      displayName: "Missing Agent",
      kind: .userLaunchAgent,
      plistPath: missingPlist,
      isEnabled: true,
      canToggleDirectly: true,
      canRemoveToTrash: true
    )

    let engine = ProgrammablePerformanceEngine()
    engine.base.setMockStartupInventory(
      GlobalStartupInventory(loginItems: [], backgroundItems: [missingAgent])
    )
    let store = PerformanceStore(engine: engine, mutationBus: bus)
    await store.loadStartupItemsIfNeeded()

    await store.confirmTrashStartupItem(daemon)
    #expect(store.startupError != nil)

    await store.confirmTrashStartupItem(missingAgent)
    #expect(store.startupInventory.backgroundItems.isEmpty)
    #expect(store.startupNotice == L10n.tr("sync.alreadyGone.only", Int64(1)))

    let blockedEngine = ProgrammablePerformanceEngine(
      validatePathError: OhMyMacEngineError.operationFailed("symlink blocked")
    )
    let blockedStore = PerformanceStore(engine: blockedEngine, mutationBus: bus)
    await blockedStore.confirmTrashStartupItem(missingAgent)
    #expect(blockedStore.startupError == "symlink blocked")
  }
}
