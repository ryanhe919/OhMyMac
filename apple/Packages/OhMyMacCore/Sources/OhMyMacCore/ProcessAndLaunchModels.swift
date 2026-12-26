// 定义全局登录项、后台启动项、实时进程采样与进程信号控制的 Swift 原生领域模型。

import Foundation

/// 标识全局登录项或后台启动项的来源与托管类型。
public enum BackgroundItemKind: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case loginItem = "login_item"
  case userLaunchAgent = "user_launch_agent"
  case globalLaunchAgent = "global_launch_agent"
  case globalLaunchDaemon = "global_launch_daemon"
  case embeddedHelper = "embedded_helper"
  case btmBackgroundTask = "btm_background_task"

  public var id: String { rawValue }

  /// 返回启动项来源分类面向界面展示的本地化短标题。
  public var displayName: String {
    switch self {
    case .loginItem: return L10n.tr("perf.startup.kind.loginItem")
    case .userLaunchAgent: return L10n.tr("perf.startup.kind.userAgent")
    case .globalLaunchAgent: return L10n.tr("perf.startup.kind.globalAgent")
    case .globalLaunchDaemon: return L10n.tr("perf.startup.kind.globalDaemon")
    case .embeddedHelper: return L10n.tr("perf.startup.kind.embeddedHelper")
    case .btmBackgroundTask: return L10n.tr("perf.startup.kind.btmTask")
    }
  }

  /// 返回启动项来源分类对应的系统图标符号名称。
  public var systemImage: String {
    switch self {
    case .loginItem: return "person.crop.circle.badge.checkmark"
    case .userLaunchAgent: return "bolt.circle"
    case .globalLaunchAgent: return "globe"
    case .globalLaunchDaemon: return "server.rack"
    case .embeddedHelper: return "puzzlepiece.extension"
    case .btmBackgroundTask: return "gearshape.2"
    }
  }

  /// 返回可直接传给 launchctl 启停接口对应的作用域枚举（受 BTM 托管项返回 nil）。
  public var launchItemScope: LaunchItemScope? {
    switch self {
    case .userLaunchAgent: return .userAgent
    case .globalLaunchAgent: return .globalAgent
    case .globalLaunchDaemon: return .globalDaemon
    case .loginItem, .embeddedHelper, .btmBackgroundTask: return nil
    }
  }
}

/// 描述全机扫描聚合的单条登录项或后台启动项及其实时运行态指标。
public struct GlobalStartupItem: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let label: String
  public let displayName: String
  public let kind: BackgroundItemKind
  public let plistPath: String?
  public let programPath: String?
  public let hostAppName: String?
  public let hostBundleID: String?
  public let isEnabled: Bool
  public let isRunning: Bool
  public let runningPID: UInt32?
  public let cpuPercentTenths: UInt32
  public let memoryBytes: UInt64
  public let isOrphaned: Bool
  public let isAppleSystem: Bool
  public let requiresAdmin: Bool
  public let canToggleDirectly: Bool
  public let canRemoveToTrash: Bool
  public let statusNote: String?

  /// 初始化单条全局登录项或后台启动项模型。
  public init(
    id: String,
    label: String,
    displayName: String,
    kind: BackgroundItemKind,
    plistPath: String? = nil,
    programPath: String? = nil,
    hostAppName: String? = nil,
    hostBundleID: String? = nil,
    isEnabled: Bool,
    isRunning: Bool = false,
    runningPID: UInt32? = nil,
    cpuPercentTenths: UInt32 = 0,
    memoryBytes: UInt64 = 0,
    isOrphaned: Bool = false,
    isAppleSystem: Bool = false,
    requiresAdmin: Bool = false,
    canToggleDirectly: Bool = false,
    canRemoveToTrash: Bool = false,
    statusNote: String? = nil
  ) {
    self.id = id
    self.label = label
    self.displayName = displayName
    self.kind = kind
    self.plistPath = plistPath
    self.programPath = programPath
    self.hostAppName = hostAppName
    self.hostBundleID = hostBundleID
    self.isEnabled = isEnabled
    self.isRunning = isRunning
    self.runningPID = runningPID
    self.cpuPercentTenths = cpuPercentTenths
    self.memoryBytes = memoryBytes
    self.isOrphaned = isOrphaned
    self.isAppleSystem = isAppleSystem
    self.requiresAdmin = requiresAdmin
    self.canToggleDirectly = canToggleDirectly
    self.canRemoveToTrash = canRemoveToTrash
    self.statusNote = statusNote
  }

  /// 返回将当前用户主目录折叠为波浪号后的紧凑配置路径展示文本。
  public var shortPlistPath: String? {
    guard let plistPath else { return nil }
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if plistPath.hasPrefix(home) {
      return "~" + plistPath.dropFirst(home.count)
    }
    return plistPath
  }

  /// 返回更新启用状态后的启动项副本。
  public func withEnabled(_ enabled: Bool) -> GlobalStartupItem {
    GlobalStartupItem(
      id: id,
      label: label,
      displayName: displayName,
      kind: kind,
      plistPath: plistPath,
      programPath: programPath,
      hostAppName: hostAppName,
      hostBundleID: hostBundleID,
      isEnabled: enabled,
      isRunning: enabled ? isRunning : false,
      runningPID: enabled ? runningPID : nil,
      cpuPercentTenths: enabled ? cpuPercentTenths : 0,
      memoryBytes: enabled ? memoryBytes : 0,
      isOrphaned: isOrphaned,
      isAppleSystem: isAppleSystem,
      requiresAdmin: requiresAdmin,
      canToggleDirectly: canToggleDirectly,
      canRemoveToTrash: canRemoveToTrash,
      statusNote: statusNote
    )
  }
}

/// 描述全机登录项与后台启动项扫描聚合后的完整清单。
public struct GlobalStartupInventory: Sendable, Equatable, Hashable, Codable {
  public let loginItems: [GlobalStartupItem]
  public let backgroundItems: [GlobalStartupItem]
  public let orphanedCount: UInt32
  public let runningCount: UInt32
  public let scannedAtEpochSecs: Int64

  /// 初始化全机登录项与后台启动项清单模型。
  public init(
    loginItems: [GlobalStartupItem] = [],
    backgroundItems: [GlobalStartupItem] = [],
    orphanedCount: UInt32 = 0,
    runningCount: UInt32 = 0,
    scannedAtEpochSecs: Int64 = 0
  ) {
    self.loginItems = loginItems
    self.backgroundItems = backgroundItems
    self.orphanedCount = orphanedCount
    self.runningCount = runningCount
    self.scannedAtEpochSecs = scannedAtEpochSecs
  }

  /// 合并返回全部登录项与后台启动项条目。
  public var allItems: [GlobalStartupItem] {
    loginItems + backgroundItems
  }
}

/// 描述单次实时进程采样采集到的单个活跃进程资源指标、保护状态及无响应标记。
public struct ProcessSample: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: UInt32 { pid }
  public let pid: UInt32
  public let ppid: UInt32
  public let uid: UInt32?
  public let name: String
  public let executablePath: String?
  public let bundleID: String?
  public let userName: String
  public let cpuPercentTenths: UInt32
  public let memoryBytes: UInt64
  public let cpuTimeSecs: UInt64
  public let isSystemProtected: Bool
  public let isSelfProcess: Bool
  public let isGuiApp: Bool
  public let protectionReason: String?
  public let isHung: Bool
  public let sampledName: String?

  /// 返回进程终止前用于身份防复用核验的原始采样进程名。
  public var expectedIdentityName: String {
    sampledName ?? name
  }

  /// 初始化单个活跃进程采样模型。
  public init(
    pid: UInt32,
    ppid: UInt32,
    uid: UInt32? = nil,
    name: String,
    executablePath: String? = nil,
    bundleID: String? = nil,
    userName: String,
    cpuPercentTenths: UInt32,
    memoryBytes: UInt64,
    cpuTimeSecs: UInt64,
    isSystemProtected: Bool = false,
    isSelfProcess: Bool = false,
    isGuiApp: Bool = false,
    protectionReason: String? = nil,
    isHung: Bool = false,
    sampledName: String? = nil
  ) {
    self.pid = pid
    self.ppid = ppid
    self.uid = uid
    self.name = name
    self.executablePath = executablePath
    self.bundleID = bundleID
    self.userName = userName
    self.cpuPercentTenths = cpuPercentTenths
    self.memoryBytes = memoryBytes
    self.cpuTimeSecs = cpuTimeSecs
    self.isSystemProtected = isSystemProtected
    self.isSelfProcess = isSelfProcess
    self.isGuiApp = isGuiApp
    self.protectionReason = protectionReason
    self.isHung = isHung
    self.sampledName = sampledName
  }

  /// 叠加 Swift 侧图形应用状态与无响应判定生成增强进程采样副本。
  public func withRunningAppOverlay(_ overlay: RunningAppProcessOverlay) -> ProcessSample {
    let resolvedName =
      overlay.localizedName.flatMap { $0.isEmpty ? nil : $0 } ?? name
    let resolvedBundleID = overlay.bundleID ?? bundleID
    let preservedSampledName = sampledName ?? (resolvedName == name ? nil : name)
    return ProcessSample(
      pid: pid,
      ppid: ppid,
      uid: uid,
      name: resolvedName,
      executablePath: executablePath,
      bundleID: resolvedBundleID,
      userName: userName,
      cpuPercentTenths: cpuPercentTenths,
      memoryBytes: memoryBytes,
      cpuTimeSecs: cpuTimeSecs,
      isSystemProtected: isSystemProtected,
      isSelfProcess: isSelfProcess,
      isGuiApp: isGuiApp || overlay.isRegularGuiApp,
      protectionReason: protectionReason,
      isHung: isHung || overlay.isUnresponsive,
      sampledName: preservedSampledName
    )
  }
}

/// 描述由 AppKit 运行态应用快照提取的图形应用名称、包标识与无响应叠加信息。
public struct RunningAppProcessOverlay: Sendable, Equatable, Hashable {
  public let pid: UInt32
  public let localizedName: String?
  public let bundleID: String?
  public let isRegularGuiApp: Bool
  public let isUnresponsive: Bool

  /// 初始化单个图形应用的运行态叠加信息。
  public init(
    pid: UInt32,
    localizedName: String?,
    bundleID: String?,
    isRegularGuiApp: Bool,
    isUnresponsive: Bool
  ) {
    self.pid = pid
    self.localizedName = localizedName
    self.bundleID = bundleID
    self.isRegularGuiApp = isRegularGuiApp
    self.isUnresponsive = isUnresponsive
  }
}

/// 描述全机实时进程采样的完整快照与高负载计数摘要。
public struct ProcessSnapshot: Sendable, Equatable, Hashable, Codable {
  public let processes: [ProcessSample]
  public let heavyCPUCount: UInt32
  public let heavyMemoryCount: UInt32
  public let totalProcessCount: UInt32
  public let sampledAtEpochSecs: Int64

  /// 初始化全机实时进程采样快照模型。
  public init(
    processes: [ProcessSample] = [],
    heavyCPUCount: UInt32 = 0,
    heavyMemoryCount: UInt32 = 0,
    totalProcessCount: UInt32 = 0,
    sampledAtEpochSecs: Int64 = 0
  ) {
    self.processes = processes
    self.heavyCPUCount = heavyCPUCount
    self.heavyMemoryCount = heavyMemoryCount
    self.totalProcessCount = totalProcessCount
    self.sampledAtEpochSecs = sampledAtEpochSecs
  }
}

/// 标识发送给目标进程的优雅退出或强制终止信号类型。
public enum ProcessSignalKind: String, CaseIterable, Sendable, Hashable, Codable {
  case gracefulTerminate = "graceful_terminate"
  case forceKill = "force_kill"
}

/// 描述单次进程退出或强制终止操作的执行回执。
public struct ProcessActionResult: Sendable, Equatable, Hashable, Codable {
  public let pid: UInt32
  public let processName: String
  public let succeeded: Bool
  public let message: String

  /// 初始化进程退出操作执行回执模型。
  public init(pid: UInt32, processName: String, succeeded: Bool, message: String) {
    self.pid = pid
    self.processName = processName
    self.succeeded = succeeded
    self.message = message
  }
}
