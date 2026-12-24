// 为模拟引擎提供全局登录项、孤立后台项、高负载与无响应进程样本及安全终止护栏行为。

import Foundation

extension MockOhMyMacEngine {
  public static let emptyStartupInventory = GlobalStartupInventory(  // 空场景的全局启动项清单样本
    loginItems: [],
    backgroundItems: [],
    orphanedCount: 0,
    runningCount: 0,
    scannedAtEpochSecs: 1_766_550_000
  )

  public static let emptyProcessSnapshot = ProcessSnapshot(  // 空场景的实时进程采样快照样本
    processes: [],
    heavyCPUCount: 0,
    heavyMemoryCount: 0,
    totalProcessCount: 0,
    sampledAtEpochSecs: 1_766_550_000
  )

  public static let sampleStartupInventory = GlobalStartupInventory(  // 预置的登录项与后台项治理样本
    loginItems: [
      GlobalStartupItem(
        id: "btm:login_item:com.raycast.macos",
        label: "com.raycast.macos",
        displayName: "Raycast",
        kind: .loginItem,
        plistPath: "/Applications/Raycast.app",
        programPath: "/Applications/Raycast.app/Contents/MacOS/Raycast",
        hostAppName: "Raycast",
        hostBundleID: "com.raycast.macos",
        isEnabled: true,
        isRunning: true,
        runningPID: 4102,
        cpuPercentTenths: 12,
        memoryBytes: 148_000_000,
        isOrphaned: false,
        isAppleSystem: false,
        requiresAdmin: false,
        canToggleDirectly: false,
        canRemoveToTrash: false,
        statusNote: "由 macOS 后台任务管理 (BTM) 保护，请在「系统设置 › 通用 › 登录项与扩展」中调整"
      )
    ],
    backgroundItems: [
      GlobalStartupItem(
        id: "user_launch_agent:~/Library/LaunchAgents/com.deleted.oldtool.updater.plist",
        label: "com.deleted.oldtool.updater",
        displayName: "OldTool (updater)",
        kind: .userLaunchAgent,
        plistPath: "/Users/demo/Library/LaunchAgents/com.deleted.oldtool.updater.plist",
        programPath: "/Applications/OldTool.app/Contents/MacOS/Updater",
        hostAppName: "OldTool",
        hostBundleID: "com.deleted.oldtool",
        isEnabled: true,
        isRunning: false,
        runningPID: nil,
        cpuPercentTenths: 0,
        memoryBytes: 0,
        isOrphaned: true,
        isAppleSystem: false,
        requiresAdmin: false,
        canToggleDirectly: true,
        canRemoveToTrash: true,
        statusNote: "关联宿主应用已卸载或不存在：/Applications/OldTool.app"
      ),
      GlobalStartupItem(
        id: "user_launch_agent:~/Library/LaunchAgents/com.syncthing.agent.plist",
        label: "com.syncthing.agent",
        displayName: "Syncthing (agent)",
        kind: .userLaunchAgent,
        plistPath: "/Users/demo/Library/LaunchAgents/com.syncthing.agent.plist",
        programPath: "/opt/homebrew/bin/syncthing",
        hostAppName: "Syncthing",
        hostBundleID: "com.syncthing.app",
        isEnabled: true,
        isRunning: true,
        runningPID: 4210,
        cpuPercentTenths: 18,
        memoryBytes: 68_400_000,
        isOrphaned: false,
        isAppleSystem: false,
        requiresAdmin: false,
        canToggleDirectly: true,
        canRemoveToTrash: true,
        statusNote: nil
      ),
      GlobalStartupItem(
        id: "global_launch_daemon:/Library/LaunchDaemons/com.docker.vmnetd.plist",
        label: "com.docker.vmnetd",
        displayName: "Docker Desktop (vmnetd)",
        kind: .globalLaunchDaemon,
        plistPath: "/Library/LaunchDaemons/com.docker.vmnetd.plist",
        programPath: "/Library/PrivilegedHelperTools/com.docker.vmnetd",
        hostAppName: "Docker Desktop",
        hostBundleID: "com.docker.docker",
        isEnabled: true,
        isRunning: true,
        runningPID: 912,
        cpuPercentTenths: 4,
        memoryBytes: 24_500_000,
        isOrphaned: false,
        isAppleSystem: false,
        requiresAdmin: true,
        canToggleDirectly: true,
        canRemoveToTrash: false,
        statusNote: "全机共享后台项，切换启停需管理员授权"
      ),
      GlobalStartupItem(
        id:
          "embedded_helper:/Applications/1Password.app/Contents/Library/LaunchAgents/com.1password.helper.plist",
        label: "com.1password.helper",
        displayName: "1Password (helper)",
        kind: .embeddedHelper,
        plistPath:
          "/Applications/1Password.app/Contents/Library/LaunchAgents/com.1password.helper.plist",
        programPath: "/Applications/1Password.app/Contents/MacOS/1Password-Helper",
        hostAppName: "1Password",
        hostBundleID: "com.1password.1password",
        isEnabled: true,
        isRunning: true,
        runningPID: 4330,
        cpuPercentTenths: 6,
        memoryBytes: 52_000_000,
        isOrphaned: false,
        isAppleSystem: false,
        requiresAdmin: false,
        canToggleDirectly: false,
        canRemoveToTrash: false,
        statusNote: "应用包内置后台组件，受 macOS BTM 托管"
      ),
      GlobalStartupItem(
        id: "global_launch_daemon:/System/Library/LaunchDaemons/com.apple.Spotlight.plist",
        label: "com.apple.Spotlight",
        displayName: "Spotlight",
        kind: .globalLaunchDaemon,
        plistPath: "/System/Library/LaunchDaemons/com.apple.Spotlight.plist",
        programPath: "/System/Library/CoreServices/Spotlight.app/Contents/MacOS/Spotlight",
        hostAppName: "macOS",
        hostBundleID: "com.apple.Spotlight",
        isEnabled: true,
        isRunning: true,
        runningPID: 588,
        cpuPercentTenths: 14,
        memoryBytes: 88_000_000,
        isOrphaned: false,
        isAppleSystem: true,
        requiresAdmin: true,
        canToggleDirectly: false,
        canRemoveToTrash: false,
        statusNote: "macOS 系统内置或受保护服务，仅支持只读查看"
      ),
    ],
    orphanedCount: 1,
    runningCount: 5,
    scannedAtEpochSecs: 1_766_550_000
  )

  public static let sampleProcessSnapshot = ProcessSnapshot(  // 预置的高负载、无响应与系统保护进程样本
    processes: [
      ProcessSample(
        pid: 9102,
        ppid: 1,
        name: "Xcode Build Helper",
        executablePath: "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild",
        bundleID: "com.apple.dt.Xcode",
        userName: "demo",
        cpuPercentTenths: 1486,
        memoryBytes: 1_420_000_000,
        cpuTimeSecs: 642,
        isSystemProtected: false,
        isSelfProcess: false,
        isGuiApp: false,
        protectionReason: nil,
        isHung: false
      ),
      ProcessSample(
        pid: 9308,
        ppid: 1,
        name: "Legacy Design Studio",
        executablePath: "/Applications/Legacy Design Studio.app/Contents/MacOS/LegacyDesign",
        bundleID: "com.example.legacydesign",
        userName: "demo",
        cpuPercentTenths: 984,
        memoryBytes: 910_000_000,
        cpuTimeSecs: 1_240,
        isSystemProtected: false,
        isSelfProcess: false,
        isGuiApp: true,
        protectionReason: nil,
        isHung: true
      ),
      ProcessSample(
        pid: 9204,
        ppid: 9200,
        name: "Google Chrome Helper (Renderer)",
        executablePath:
          "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
        bundleID: "com.google.Chrome.helper",
        userName: "demo",
        cpuPercentTenths: 142,
        memoryBytes: 2_380_000_000,
        cpuTimeSecs: 880,
        isSystemProtected: false,
        isSelfProcess: false,
        isGuiApp: false,
        protectionReason: nil,
        isHung: false
      ),
      ProcessSample(
        pid: 168,
        ppid: 1,
        name: "WindowServer",
        executablePath:
          "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer",
        bundleID: nil,
        userName: "_windowserver",
        cpuPercentTenths: 124,
        memoryBytes: 420_000_000,
        cpuTimeSecs: 9_400,
        isSystemProtected: true,
        isSelfProcess: false,
        isGuiApp: false,
        protectionReason: "核心系统进程 windowserver 受安全保护，禁止终止",
        isHung: false
      ),
      ProcessSample(
        pid: 5001,
        ppid: 1,
        name: "OhMyMac",
        executablePath: "/Applications/OhMyMac.app/Contents/MacOS/OhMyMac",
        bundleID: "com.ohmymac.OhMyMac",
        userName: "demo",
        cpuPercentTenths: 16,
        memoryBytes: 112_000_000,
        cpuTimeSecs: 38,
        isSystemProtected: true,
        isSelfProcess: true,
        isGuiApp: true,
        protectionReason: "OhMyMac 自身及应用包内进程不可终止",
        isHung: false
      ),
      ProcessSample(
        pid: 1,
        ppid: 0,
        name: "launchd",
        executablePath: "/sbin/launchd",
        bundleID: nil,
        userName: "root",
        cpuPercentTenths: 2,
        memoryBytes: 18_000_000,
        cpuTimeSecs: 3_600,
        isSystemProtected: true,
        isSelfProcess: false,
        isGuiApp: false,
        protectionReason: "系统核心初始化进程 launchd (PID 1) 不可终止",
        isHung: false
      ),
    ],
    heavyCPUCount: 2,
    heavyMemoryCount: 3,
    totalProcessCount: 6,
    sampledAtEpochSecs: 1_766_550_000
  )

  /// 覆盖模拟引擎的全局登录项与后台项样本数据。
  public func setMockStartupInventory(_ inventory: GlobalStartupInventory) {
    stateLock.withLock {
      mockStartupInventory = inventory
    }
  }

  /// 覆盖模拟引擎的实时进程快照样本数据。
  public func setMockProcessSnapshot(_ snapshot: ProcessSnapshot) {
    stateLock.withLock {
      mockProcessSnapshot = snapshot
    }
  }

  /// 返回内存模拟引擎当前维护的全局登录项与后台启动项清单。
  public func scanGlobalStartupItems() async -> GlobalStartupInventory {
    if smartCareSimulatedDelayMs > 0 {
      try? await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 40)))
    }
    return stateLock.withLock { mockStartupInventory }
  }

  /// 模拟启用或停用非 Apple 系统后台启动项并同步更新模拟清单状态。
  public func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    if request.label.lowercased().hasPrefix("com.apple.")
      || request.plistPath.hasPrefix("/System/")
    {
      throw OhMyMacEngineError.protectedPath("Apple 系统内置服务禁止修改：\(request.label)")
    }
    if request.scope.requiresAdmin, let askpass = onSudoPrompt {
      let sudoReq = SudoPromptRequest(
        operationID: request.operationID,
        prompt: "需要管理员密码以切换系统级后台服务 \(request.label)",
        attempt: 1
      )
      let pwd: String? = await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
          continuation.resume(returning: askpass(sudoReq))
        }
      }
      if pwd == nil {
        return false
      }
    }
    stateLock.withLock {
      let updatedBackground = mockStartupInventory.backgroundItems.map {
        item -> GlobalStartupItem in
        guard item.label == request.label else { return item }
        return item.withEnabled(request.enabled)
      }
      let runningCount = UInt32(
        (mockStartupInventory.loginItems + updatedBackground).filter(\.isRunning).count
      )
      mockStartupInventory = GlobalStartupInventory(
        loginItems: mockStartupInventory.loginItems,
        backgroundItems: updatedBackground,
        orphanedCount: mockStartupInventory.orphanedCount,
        runningCount: runningCount,
        scannedAtEpochSecs: mockStartupInventory.scannedAtEpochSecs
      )
    }
    onLog?(
      OperationLogEvent(
        operationID: request.operationID,
        stream: "status",
        line: request.enabled ? "已启用后台服务 \(request.label)" : "已禁用后台服务 \(request.label)",
        progress: 1.0,
        isFinished: true,
        succeeded: true
      )
    )
    return true
  }

  /// 返回内存模拟引擎当前维护的实时进程采样快照。
  public func sampleRunningProcesses() async throws -> ProcessSnapshot {
    if smartCareSimulatedDelayMs > 0 {
      try? await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 40)))
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return stateLock.withLock { mockProcessSnapshot }
  }

  /// 模拟经保护护栏与预期身份防复用复验后终止普通进程，并无条件拒绝系统保护与自身进程。
  public func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult {
    let selfPID = UInt32(ProcessInfo.processInfo.processIdentifier)
    if pid == 0 || pid == 1 || pid == selfPID || pid > UInt32(Int32.max) {
      throw OhMyMacEngineError.protectedPath("系统核心或自身进程 (PID \(pid)) 受安全保护，禁止终止")
    }
    return try stateLock.withLock {
      guard let target = mockProcessSnapshot.processes.first(where: { $0.pid == pid }) else {
        throw OhMyMacEngineError.invalidArgument("进程 PID \(pid) 不存在或已退出")
      }
      if target.isSystemProtected || target.isSelfProcess {
        throw OhMyMacEngineError.protectedPath(
          target.protectionReason ?? "受保护的系统或自身进程不可终止：\(target.name)"
        )
      }
      if let expName = expectedName, !expName.isEmpty,
        target.name.caseInsensitiveCompare(expName) != .orderedSame
      {
        throw OhMyMacEngineError.invalidArgument("目标进程 PID \(pid) 身份已变化（疑似 PID 复用），已安全中止")
      }
      if let expPath = expectedExecutablePath, !expPath.isEmpty,
        target.executablePath?.caseInsensitiveCompare(expPath) != .orderedSame
      {
        throw OhMyMacEngineError.invalidArgument("目标进程 PID \(pid) 可执行路径已变化（疑似 PID 复用），已安全中止")
      }
      let remaining = mockProcessSnapshot.processes.filter { $0.pid != pid }
      let heavyCPU = UInt32(remaining.filter { $0.cpuPercentTenths >= 250 }.count)
      let heavyMem = UInt32(remaining.filter { $0.memoryBytes >= 512 * 1024 * 1024 }.count)
      mockProcessSnapshot = ProcessSnapshot(
        processes: remaining,
        heavyCPUCount: heavyCPU,
        heavyMemoryCount: heavyMem,
        totalProcessCount: UInt32(remaining.count),
        sampledAtEpochSecs: mockProcessSnapshot.sampledAtEpochSecs
      )
      let verb = signal == .forceKill ? "已强制终止" : "已发送优雅退出信号至"
      return ProcessActionResult(
        pid: pid,
        processName: target.name,
        succeeded: true,
        message: "\(verb) \(target.name) (PID \(pid))"
      )
    }
  }
}
