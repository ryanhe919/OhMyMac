// 提供跨模块状态变更广播总线与规范化路径匹配工具，确保清理、卸载、防护与性能变更实时同步。

import Foundation

/// 标识触发跨模块状态变更事件的源功能模块。
public enum WorkspaceMutationSource: String, Sendable, Equatable {
  case smartCare
  case deepCleanup
  case clutter
  case spaceLens
  case shredder
  case software
  case protection
  case malware
  case privacy
  case performance
  case cloud
  case menuBar
  case daemon
  case settings
}

/// 描述各工作区之间需要原地裁剪缓存或按需失效同步的领域变更事件。
public enum WorkspaceMutationEvent: Sendable, Equatable {
  case filesRemoved(
    source: WorkspaceMutationSource,
    itemIDs: Set<String>,
    paths: Set<String>,
    movedToTrash: Bool
  )
  case cloudFilesEvicted(paths: Set<String>)
  case trashEmptied(source: WorkspaceMutationSource, volumePaths: Set<String>)
  case softwareChanged(
    uninstalledBundleIDs: Set<String>,
    removedPaths: Set<String>,
    resolvedUpdateCount: Int
  )
  case softwareUpdatesSynced(installedCount: Int, outdatedCount: Int)
  case tccPermissionsChanged(source: WorkspaceMutationSource, bundleID: String?)
  case launchItemsChanged(source: WorkspaceMutationSource, plistPaths: Set<String>)
  case maintenanceCompleted(source: WorkspaceMutationSource)
  case malwareStateChanged(source: WorkspaceMutationSource, removedPaths: Set<String>)
  case privacyCleaned(source: WorkspaceMutationSource)
  case browserCareChanged(source: WorkspaceMutationSource)
  case ignoreRulesChanged(addedTargets: Set<String>)
  case ignoreRulesUpdated(
    source: WorkspaceMutationSource,
    scope: IgnoreScope?,
    addedTargets: Set<String>,
    removedTargets: Set<String>
  )
  case volumeEjected(source: WorkspaceMutationSource, mountPaths: Set<String>)
  case processTerminated(
    source: WorkspaceMutationSource,
    pid: UInt32,
    bundleID: String?,
    processName: String
  )
  case remoteCloudChanged(
    source: WorkspaceMutationSource,
    provider: RemoteCloudProvider,
    trashedCount: Int
  )
  case backgroundSmartCareScanCompleted
  case activityRecorded(source: WorkspaceMutationSource)
}

/// 提供跨模块一致的绝对路径标准化、父子目录包含关系判定及忽略目标匹配能力。
public enum WorkspacePathMatcher {
  /// 标准化绝对路径字符串，去除末尾斜杠并收敛 `/private/var` 与 `/private/tmp` 前缀差异。
  public static func normalize(_ rawPath: String) -> String {
    let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.hasPrefix("/") else { return "" }
    var standardized = URL(fileURLWithPath: trimmed).standardizedFileURL.path
    while standardized.count > 1 && standardized.hasSuffix("/") {
      standardized.removeLast()
    }
    if standardized == "/private/var" {
      return "/var"
    }
    if standardized.hasPrefix("/private/var/") {
      return "/var/" + String(standardized.dropFirst("/private/var/".count))
    }
    if standardized == "/private/tmp" {
      return "/tmp"
    }
    if standardized.hasPrefix("/private/tmp/") {
      return "/tmp/" + String(standardized.dropFirst("/private/tmp/".count))
    }
    return standardized
  }

  /// 将一组原始路径批量标准化并过滤非法或空路径。
  public static func normalizeSet<S: Sequence>(_ paths: S) -> Set<String>
  where S.Element == String {
    var result = Set<String>()
    for raw in paths {
      let normalized = normalize(raw)
      if !normalized.isEmpty {
        result.insert(normalized)
      }
    }
    return result
  }

  /// 按祖先路径分段 O(depth) 判断候选路径是否与任一已移除规范路径相等或为其子路径。
  public static func matches(_ candidatePath: String, against removedNormalizedPaths: Set<String>)
    -> Bool
  {
    guard !removedNormalizedPaths.isEmpty else { return false }
    let candidate = normalize(candidatePath)
    guard !candidate.isEmpty else { return false }
    if removedNormalizedPaths.contains(candidate) {
      return true
    }
    var idx = candidate.startIndex
    while idx < candidate.endIndex {
      if candidate[idx] == "/" && idx > candidate.startIndex {
        if removedNormalizedPaths.contains(String(candidate[..<idx])) {
          return true
        }
      }
      idx = candidate.index(after: idx)
    }
    return false
  }

  /// 判断候选项路径或标识是否命中新增忽略规则集合。
  public static func matchesIgnored(
    path: String,
    itemID: String,
    resourceID: String,
    targets: Set<String>
  ) -> Bool {
    guard !targets.isEmpty else { return false }
    if targets.contains(itemID) || targets.contains(resourceID) {
      return true
    }
    let normalizedTargets = normalizeSet(targets)
    return matches(path, against: normalizedTargets)
  }

  /// 复用已预标准化的忽略路径集合执行 O(depth) 匹配，消除循环内重复 `normalizeSet` 开销。
  public static func matchesIgnored(
    path: String,
    itemID: String,
    resourceID: String,
    rawTargets: Set<String>,
    normalizedPathTargets: Set<String>
  ) -> Bool {
    if rawTargets.contains(itemID) || rawTargets.contains(resourceID) {
      return true
    }
    return matches(path, against: normalizedPathTargets)
  }
}

/// 持有弱引用宿主对象与回调闭包的轻量事件订阅条目。
@MainActor
private final class WorkspaceMutationObserverEntry {
  let id: UUID
  weak var owner: AnyObject?
  let handler: @MainActor (WorkspaceMutationEvent) -> Void

  /// 初始化与特定宿主生命周期绑定的事件订阅条目。
  init(
    id: UUID,
    owner: AnyObject,
    handler: @escaping @MainActor (WorkspaceMutationEvent) -> Void
  ) {
    self.id = id
    self.owner = owner
    self.handler = handler
  }
}

/// 在主线程同步派发跨模块状态变更事件的共享中心总线，支持全局默认实例与测试隔离注入。
@MainActor
public final class WorkspaceMutationBus {
  public static let shared = WorkspaceMutationBus()  // 应用进程级共享跨模块状态变更总线实例

  private var entries: [WorkspaceMutationObserverEntry] = []

  /// 创建独立的跨模块变更总线实例以便测试隔离验证。
  public init() {}

  /// 绑定宿主对象生命周期注册事件订阅并在宿主释放后自动清理。
  @discardableResult
  public func subscribe(
    owner: AnyObject,
    handler: @escaping @MainActor (WorkspaceMutationEvent) -> Void
  ) -> UUID {
    pruneReleasedObservers()
    let id = UUID()
    entries.append(WorkspaceMutationObserverEntry(id: id, owner: owner, handler: handler))
    return id
  }

  /// 按订阅标识显式注销指定观察者。
  public func unsubscribe(_ id: UUID) {
    entries.removeAll { $0.id == id || $0.owner == nil }
  }

  /// 向全部存活订阅者同步广播一条跨模块状态变更事件。
  public func publish(_ event: WorkspaceMutationEvent) {
    pruneReleasedObservers()
    let snapshot = entries
    for entry in snapshot where entry.owner != nil {
      entry.handler(event)
    }
  }

  /// 清理宿主已释放的失效订阅记录以防止内存增长。
  private func pruneReleasedObservers() {
    entries.removeAll { $0.owner == nil }
  }
}
