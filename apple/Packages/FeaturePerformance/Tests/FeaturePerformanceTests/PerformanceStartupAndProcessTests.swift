// 验证全局登录与后台项治理、提权弹窗防死锁、无响应进程排序、去重高负载计数、跨标签错误隔离与高容量压测。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

extension PerformanceStoreUnitTests {
  /// 验证全局登录与后台项筛选芯片、搜索、孤立徽章计数、Apple 只读拒绝以及跨标签错误隔离。
  @Test("Startup items filtering, orphan badge, inline toggle, and read-only trash/Apple guards")
  func startupItemsFilteringToggleAndSafetyGuards() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(engine: engine, mutationBus: WorkspaceMutationBus())

    #expect(!store.hasLoadedStartupItems)
    await store.loadStartupItemsIfNeeded()
    #expect(store.hasLoadedStartupItems)
    #expect(store.startupTotalCount == 6)
    #expect(store.startupOrphanCount == 1)
    #expect(store.startupRunningCount == 5)

    store.startupFilter = .loginItems
    #expect(store.filteredStartupItems.count == 1)
    #expect(store.filteredStartupItems.first?.label == "com.raycast.macos")

    store.startupFilter = .orphaned
    #expect(store.filteredStartupItems.count == 1)
    let orphan = try #require(store.filteredStartupItems.first)
    #expect(orphan.isOrphaned)
    #expect(orphan.canRemoveToTrash)

    store.startupFilter = .running
    #expect(store.filteredStartupItems.count == 5)

    store.startupFilter = .backgroundItems
    store.startupSearchText = "syncthing"
    #expect(store.filteredStartupItems.count == 1)
    let syncthing = try #require(store.filteredStartupItems.first)
    #expect(syncthing.isEnabled)

    await store.toggleStartupItem(syncthing, enabled: false)
    let updatedSyncthing = try #require(
      store.startupInventory.backgroundItems.first { $0.id == syncthing.id }
    )
    #expect(!updatedSyncthing.isEnabled)
    #expect(store.startupNotice != nil)

    let appleItem = try #require(
      store.startupInventory.backgroundItems.first { $0.isAppleSystem }
    )
    await store.toggleStartupItem(appleItem, enabled: false)
    #expect(store.startupError != nil)
    #expect(store.lastError == nil)
    #expect(store.processError == nil)

    store.dismissStartupError()
    #expect(store.startupError == nil)

    store.requestTrashStartupItem(appleItem)
    #expect(store.pendingTrashStartupItem == nil)
    #expect(store.startupError != nil)

    await store.refreshStartupItems()
    #expect(store.startupError == nil)

    let daemonItem = try #require(
      store.startupInventory.backgroundItems.first {
        $0.kind == .globalLaunchDaemon && !$0.isAppleSystem
      }
    )
    store.requestTrashStartupItem(daemonItem)
    #expect(store.pendingTrashStartupItem == nil)
    #expect(store.startupError != nil)
  }

  /// 验证全局后台守护进程提权弹窗的提交校验、取消释放防死锁与错误密码重输流程。
  @Test("Sudo askpass sheet submit/cancel resolves blocking continuation cleanly without deadlock")
  func startupSudoPromptSubmitAndCancelFlow() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine,
      mutationBus: WorkspaceMutationBus(),
      sudoPasswordValidator: { password in
        if password == "valid-secret" { return .valid }
        if password == "non-admin" { return .notAdminAccount }
        return .incorrectPassword
      }
    )
    await store.loadStartupItemsIfNeeded()

    let daemon = try #require(
      store.startupInventory.backgroundItems.first {
        $0.kind == .globalLaunchDaemon && !$0.isAppleSystem
      }
    )

    let toggleTask = Task {
      await store.toggleStartupItem(daemon, enabled: false)
    }
    for _ in 0..<50 where store.pendingSudoPrompt == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let prompt = try #require(store.pendingSudoPrompt)
    #expect(prompt.label == daemon.label)

    let wrongRes = await store.submitSudoPassword("wrong")
    #expect(wrongRes == .incorrectPassword)
    #expect(store.pendingSudoPrompt != nil)

    let nonAdminRes = await store.submitSudoPassword("non-admin")
    #expect(nonAdminRes == .notAdminAccount)
    #expect(store.pendingSudoPrompt != nil)

    let validRes = await store.submitSudoPassword("valid-secret")
    #expect(validRes == .valid)
    #expect(store.pendingSudoPrompt == nil)

    await toggleTask.value
    let updatedDaemon = try #require(
      store.startupInventory.backgroundItems.first { $0.id == daemon.id }
    )
    #expect(!updatedDaemon.isEnabled)

    let cancelToggleTask = Task {
      await store.toggleStartupItem(updatedDaemon, enabled: true)
    }
    for _ in 0..<50 where store.pendingSudoPrompt == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(store.pendingSudoPrompt != nil)
    store.cancelSudoPrompt()
    #expect(store.pendingSudoPrompt == nil)
    await cancelToggleTask.value
    #expect(store.startupError != nil)
  }

  /// 验证用户可写孤立启动项 plist 可在后台线程通过 MacOsSafetyGuard 与 FileManager.trashItem 安全移入废纸篓。
  @Test("User-writable orphaned launch agent plist moves safely to Trash off MainActor")
  func userWritableOrphanedPlistMovesToTrashSafely() async throws {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-perf-trash-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let plistURL = tempDir.appendingPathComponent("com.removed.unit-orphan.plist")
    try Data("<plist/>".utf8).write(to: plistURL)

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let orphanItem = GlobalStartupItem(
      id: "user_launch_agent:\(plistURL.path)",
      label: "com.removed.unit-orphan",
      displayName: "RemovedApp (orphan)",
      kind: .userLaunchAgent,
      plistPath: plistURL.path,
      programPath: "/Applications/RemovedApp.app/Contents/MacOS/RemovedApp",
      hostAppName: "RemovedApp",
      hostBundleID: "com.removed.app",
      isEnabled: true,
      isRunning: false,
      isOrphaned: true,
      isAppleSystem: false,
      requiresAdmin: false,
      canToggleDirectly: true,
      canRemoveToTrash: true
    )
    engine.setMockStartupInventory(
      GlobalStartupInventory(
        loginItems: [],
        backgroundItems: [orphanItem],
        orphanedCount: 1,
        runningCount: 0,
        scannedAtEpochSecs: 1_766_550_000
      )
    )

    let store = PerformanceStore(engine: engine, mutationBus: WorkspaceMutationBus())
    await store.loadStartupItemsIfNeeded()
    store.requestTrashStartupItem(orphanItem)
    #expect(store.pendingTrashStartupItem?.id == orphanItem.id)

    await store.confirmTrashStartupItem()
    #expect(store.pendingTrashStartupItem == nil)
    #expect(!FileManager.default.fileExists(atPath: plistURL.path))
    #expect(store.startupInventory.backgroundItems.isEmpty)
    #expect(store.startupOrphanCount == 0)
    #expect(store.startupNotice != nil)
  }

  /// 验证实时进程排序、去重高负载计数、无响应叠加高亮、受保护与自身 PID 拒绝及优雅退出重采样。
  @Test("Process sorting, distinct heavy count, hung overlay, and protected/self quit guards work")
  func processSortingHungOverlayAndProtectedQuitRefusal() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine,
      mutationBus: WorkspaceMutationBus(),
      runningAppOverlayProvider: {
        [
          9204: RunningAppProcessOverlay(
            pid: 9204,
            localizedName: "Google Chrome Renderer",
            bundleID: "com.google.Chrome.helper",
            isRegularGuiApp: true,
            isUnresponsive: true
          )
        ]
      }
    )

    await store.loadProcessesIfNeeded()
    #expect(store.hasLoadedProcesses)
    #expect(store.processSnapshot.totalProcessCount == 6)
    #expect(store.hungProcessCount == 2)
    #expect(store.heavyCPUProcessCount == 2)
    #expect(store.heavyMemoryProcessCount == 3)
    #expect(store.heavyDistinctProcessCount == 3)

    store.processSortOrder = .cpu
    #expect(store.filteredProcesses.first?.pid == 9102)

    store.processSortOrder = .memory
    #expect(store.filteredProcesses.first?.pid == 9204)

    store.processSortOrder = .hungFirst
    #expect(store.filteredProcesses.first?.isHung == true)

    let windowServer = try #require(
      store.processSnapshot.processes.first { $0.name == "WindowServer" }
    )
    store.requestTerminateProcess(windowServer, signal: .forceKill)
    #expect(store.pendingQuitRequest == nil)
    #expect(store.processError != nil)
    #expect(store.lastError == nil)

    let currentHostPID = UInt32(ProcessInfo.processInfo.processIdentifier)
    let disguisedSelf = ProcessSample(
      pid: currentHostPID,
      ppid: 1,
      name: "DisguisedSelf",
      userName: "demo",
      cpuPercentTenths: 50,
      memoryBytes: 64_000_000,
      cpuTimeSecs: 5,
      isSystemProtected: false,
      isSelfProcess: false
    )
    store.dismissProcessError()
    store.requestTerminateProcess(disguisedSelf, signal: .gracefulTerminate)
    #expect(store.pendingQuitRequest == nil)
    #expect(store.processError != nil)

    let hungApp = try #require(
      store.processSnapshot.processes.first { $0.pid == 9308 }
    )
    store.requestTerminateProcess(hungApp, signal: .forceKill)
    #expect(store.pendingQuitRequest?.process.pid == 9308)
    await store.confirmTerminateProcess()
    #expect(store.pendingQuitRequest == nil)
    #expect(!store.processSnapshot.processes.contains { $0.pid == 9308 })
    #expect(store.processNotice != nil)

    let xcodeWorker = try #require(
      store.processSnapshot.processes.first { $0.pid == 9102 }
    )
    store.requestTerminateProcess(xcodeWorker, signal: .gracefulTerminate)
    await store.confirmTerminateProcess()
    #expect(!store.processSnapshot.processes.contains { $0.pid == 9102 })

    store.showProtectedProcesses = false
    #expect(store.filteredProcesses.allSatisfy { !$0.isSystemProtected && !$0.isSelfProcess })
  }

  /// 验证新增性能模式、启动项分类与资源负载格式化辅助工具均返回有效文案与强调色。
  @Test("Performance mode, startup kinds, and telemetry formatters cover all variants")
  func startupAndProcessFormattersCoverAllVariants() {
    for mode in PerformanceMode.allCases {
      #expect(!mode.displayName.isEmpty)
    }
    for filter in StartupItemFilter.allCases {
      #expect(!filter.displayName.isEmpty)
    }
    for order in ProcessSortOrder.allCases {
      #expect(!order.displayName.isEmpty)
    }
    for kind in BackgroundItemKind.allCases {
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.systemImage.isEmpty)
      _ = PerformanceFormatting.startupKindTint(kind)
    }
    #expect(PerformanceFormatting.formatCPUTenths(1486) == "148.6%")
    #expect(PerformanceFormatting.formatCPUTenths(5) == "0.5%")
    #expect(PerformanceFormatting.formatCPUTime(125) == "2m 05s")
    #expect(PerformanceFormatting.formatCPUTime(3_720) == "1h 02m")
    _ = PerformanceFormatting.cpuLoadTint(300)
    _ = PerformanceFormatting.cpuLoadTint(120)
    _ = PerformanceFormatting.cpuLoadTint(10)
    _ = PerformanceFormatting.memoryLoadTint(2_000_000_000)
    _ = PerformanceFormatting.memoryLoadTint(600_000_000)
    _ = PerformanceFormatting.memoryLoadTint(10_000_000)
  }
}

extension PerformanceStoreStressTests {
  private static let stressProcessCount = 600  // 高容量进程表排序过滤压测合成进程数量
  private static let stressStartupItemCount = 400  // 高容量启动项筛选压测合成条目数量

  /// 验证 600 条高容量进程采样在多维排序、搜索与保护过滤及 400 条启动项筛选下保持低延迟。
  @Test("High-volume 600 process table and 400 startup item filtering stay fast and responsive")
  func highVolumeProcessAndStartupFilteringStaysFast() async {
    let processes: [ProcessSample] = (0..<Self.stressProcessCount).map { idx in
      ProcessSample(
        pid: UInt32(10_000 + idx),
        ppid: 1,
        uid: idx.isMultiple(of: 7) ? 0 : 501,
        name: "StressWorker-\(idx)",
        executablePath: "/Applications/StressSuite.app/Contents/MacOS/Worker\(idx)",
        bundleID: "com.stress.worker.\(idx)",
        userName: idx.isMultiple(of: 7) ? "root" : "demo",
        cpuPercentTenths: UInt32((idx * 37) % 1_600),
        memoryBytes: UInt64(16_000_000 + (idx % 90) * 24_000_000),
        cpuTimeSecs: UInt64(idx * 15),
        isSystemProtected: idx.isMultiple(of: 7),
        isSelfProcess: false,
        isGuiApp: idx.isMultiple(of: 5),
        protectionReason: idx.isMultiple(of: 7) ? "root protected" : nil,
        isHung: idx.isMultiple(of: 53)
      )
    }
    let startupItems: [GlobalStartupItem] = (0..<Self.stressStartupItemCount).map { idx in
      GlobalStartupItem(
        id: "stress-startup-\(idx)",
        label: "com.stress.agent.\(idx)",
        displayName: "StressAgent \(idx)",
        kind: idx.isMultiple(of: 4) ? .loginItem : .userLaunchAgent,
        plistPath: "/Users/demo/Library/LaunchAgents/com.stress.agent.\(idx).plist",
        programPath: "/Applications/App\(idx).app/Contents/MacOS/Agent",
        hostAppName: "App\(idx)",
        hostBundleID: "com.stress.app.\(idx)",
        isEnabled: !idx.isMultiple(of: 3),
        isRunning: idx.isMultiple(of: 2),
        runningPID: idx.isMultiple(of: 2) ? UInt32(20_000 + idx) : nil,
        cpuPercentTenths: UInt32(idx % 200),
        memoryBytes: UInt64(idx * 1_000_000),
        isOrphaned: idx.isMultiple(of: 5),
        isAppleSystem: false,
        requiresAdmin: false,
        canToggleDirectly: !idx.isMultiple(of: 4),
        canRemoveToTrash: !idx.isMultiple(of: 4)
      )
    }

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    engine.setMockProcessSnapshot(
      ProcessSnapshot(
        processes: processes,
        heavyCPUCount: UInt32(processes.filter { $0.cpuPercentTenths >= 250 }.count),
        heavyMemoryCount: UInt32(processes.filter { $0.memoryBytes >= 512 * 1024 * 1024 }.count),
        totalProcessCount: UInt32(processes.count),
        sampledAtEpochSecs: 1_766_550_000
      )
    )
    engine.setMockStartupInventory(
      GlobalStartupInventory(
        loginItems: startupItems.filter { $0.kind == .loginItem },
        backgroundItems: startupItems.filter { $0.kind != .loginItem },
        orphanedCount: UInt32(startupItems.filter(\.isOrphaned).count),
        runningCount: UInt32(startupItems.filter(\.isRunning).count),
        scannedAtEpochSecs: 1_766_550_000
      )
    )

    let store = PerformanceStore(
      engine: engine, mutationBus: WorkspaceMutationBus(), runningAppOverlayProvider: { [:] })
    let start = ContinuousClock.now
    await store.loadProcessesIfNeeded()
    await store.loadStartupItemsIfNeeded()

    for order in ProcessSortOrder.allCases {
      store.processSortOrder = order
      #expect(store.filteredProcesses.count == Self.stressProcessCount)
    }
    store.showProtectedProcesses = false
    #expect(store.filteredProcesses.count < Self.stressProcessCount)
    store.processSearchText = "StressWorker-42"
    #expect(!store.filteredProcesses.isEmpty)

    for filter in StartupItemFilter.allCases {
      store.startupFilter = filter
      _ = store.filteredStartupItems.count
    }
    store.startupFilter = .orphaned
    #expect(store.filteredStartupItems.count == Self.stressStartupItemCount / 5)

    let elapsed = ContinuousClock.now - start
    let elapsedSeconds =
      Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
    #expect(elapsedSeconds < 2.0)
  }
}
