// 为隐私痕迹状态容器提供跨模块变更订阅、物理删除路径精准过滤、浏览器退出感知与脏刷新补刷扩展。

import Foundation
import OhMyMacCore

extension PrivacyStore {
  private static let physicallyRemovedCategories: Set<PrivacyCategory> = [  // 清理后会在磁盘物理移除或清空目录的隐私类别集合
    .browserCache,
    .browserSession,
    .systemRecentItems,
  ]
  private static let browserBundleIdentifiers: Set<String> = [  // 支持隐私扫描的主流浏览器 Bundle ID 小写集合
    "com.apple.safari",
    "com.google.chrome",
    "com.google.chrome.canary",
    "company.thebrowser.browser",
    "com.microsoft.edgemac",
    "org.mozilla.firefox",
    "com.brave.browser",
  ]
  private static let browserProcessNames: Set<String> = [  // 支持隐私扫描的主流浏览器进程名小写集合
    "safari",
    "google chrome",
    "chrome",
    "arc",
    "microsoft edge",
    "edge",
    "firefox",
    "brave browser",
    "brave",
  ]

  /// 订阅跨模块状态变更总线，响应外部文件删除与浏览器退出事件并在忙碌期间保留脏标记。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .privacy, !paths.isEmpty else { return }
        let normalized = WorkspacePathMatcher.normalizeSet(paths)
        guard !normalized.isEmpty else { return }
        if self.isScanning || self.isMutationLocked {
          self.pendingExternalRemovedPaths.formUnion(normalized)
          return
        }
        self.pruneFindingsMatchingRemovedPaths(normalized)
      case .processTerminated(_, _, let bundleID, let processName):
        guard self.report != nil,
          Self.matchesSupportedBrowser(bundleID: bundleID, processName: processName)
        else {
          return
        }
        if self.isScanning || self.isMutationLocked {
          self.pendingExternalRefresh = true
          return
        }
        Task { @MainActor [weak self] in
          await self?.refresh()
        }
      default:
        break
      }
    }
  }

  /// 在隐私清理完成后仅对真实成功且物理移除的目录或文件执行引擎对账并精准广播跨模块事件。
  func publishPrivacyCleanMutations(
    findingsSnapshot: [PrivacyFinding],
    cleanReport: PrivacyCleanReport
  ) async {
    let physicallyRemoved = Self.resolvePhysicallyRemovedPaths(
      findings: findingsSnapshot,
      cleanReport: cleanReport
    )
    if !physicallyRemoved.isEmpty {
      let coreEngine = engine
      let pathList = Array(physicallyRemoved)
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: pathList,
          trashEmptied: false
        )
      }.value
      mutationBus.publish(
        .filesRemoved(
          source: .privacy,
          itemIDs: [],
          paths: physicallyRemoved,
          movedToTrash: false
        )
      )
    }
    if cleanReport.cleanedCount > 0 {
      mutationBus.publish(.privacyCleaned(source: .privacy))
    }
    if cleanReport.cleanedCount > 0 || cleanReport.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .privacy))
    }
  }

  /// 在扫描或确认锁定结束后补刷期间暂存的外部删除剪枝与浏览器状态刷新请求。
  func applyPendingExternalRefreshIfNeeded() async {
    guard !isScanning, !isMutationLocked else { return }
    let queuedPaths = pendingExternalRemovedPaths
    let needsRefresh = pendingExternalRefresh
    guard !queuedPaths.isEmpty || needsRefresh else { return }
    pendingExternalRemovedPaths.removeAll()
    pendingExternalRefresh = false
    if !queuedPaths.isEmpty {
      pruneFindingsMatchingRemovedPaths(queuedPaths)
    }
    if needsRefresh {
      await refresh()
    }
  }

  /// 按规范路径匹配规则从隐私扫描报告中移除已被外部清理掉的浏览器缓存或最近记录条目。
  func pruneFindingsMatchingRemovedPaths(_ paths: Set<String>) {
    guard let current = report else { return }
    let normalized = WorkspacePathMatcher.normalizeSet(paths)
    guard !normalized.isEmpty else { return }
    let remaining = current.findings.filter { finding in
      guard let targetPath = finding.targetPath else { return true }
      return !WorkspacePathMatcher.matches(targetPath, against: normalized)
    }
    guard remaining.count != current.findings.count else { return }
    let validIDs = Set(remaining.map(\.id))
    selectedFindingIDs.formIntersection(validIDs)
    report = PrivacyScanReport(
      findings: remaining,
      cookieWhitelist: current.cookieWhitelist,
      runningBrowsers: current.runningBrowsers,
      safariFdaRestricted: current.safariFdaRestricted,
      totalSizeBytes: remaining.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      totalItemCount: remaining.reduce(UInt64(0)) { $0 &+ $1.itemCount },
      warnings: current.warnings,
      durationMs: current.durationMs,
      scannedAtEpochSecs: current.scannedAtEpochSecs
    )
  }

  /// 仅筛选清理回执成功、属于物理删除类别且磁盘上已不存在或已清空缓存目录的规范路径集合。
  static func resolvePhysicallyRemovedPaths(
    findings: [PrivacyFinding],
    cleanReport: PrivacyCleanReport
  ) -> Set<String> {
    let succeededOutcomes = Dictionary(
      cleanReport.outcomes.filter(\.succeeded).map { ($0.findingID, $0) },
      uniquingKeysWith: { first, _ in first }
    )
    var paths: [String] = []
    for finding in findings {
      guard let outcome = succeededOutcomes[finding.id],
        physicallyRemovedCategories.contains(finding.category),
        let rawPath = finding.targetPath?.trimmingCharacters(in: .whitespacesAndNewlines),
        !rawPath.isEmpty
      else {
        continue
      }
      if isPhysicallyRemovedOnDisk(path: rawPath, category: finding.category, outcome: outcome) {
        paths.append(rawPath)
      }
    }
    return WorkspacePathMatcher.normalizeSet(paths)
  }

  /// 判断单条物理删除类隐私目标在磁盘上是否已移除或已被清空为真实空缓存目录。
  private static func isPhysicallyRemovedOnDisk(
    path: String,
    category: PrivacyCategory,
    outcome: PrivacyCleanOutcome
  ) -> Bool {
    var isDir = ObjCBool(false)
    let exists = FileManager.default.fileExists(atPath: path, isDirectory: &isDir)
    if !exists {
      return true
    }
    guard isDir.boolValue,
      outcome.itemsRemoved > 0,
      category == .browserCache || category == .browserSession
    else {
      return false
    }
    return (try? FileManager.default.contentsOfDirectory(atPath: path))?.isEmpty == true
  }

  /// 判断被终止进程的 Bundle ID 或进程名是否对应隐私清理监控的主流浏览器。
  static func matchesSupportedBrowser(bundleID: String?, processName: String) -> Bool {
    if let normalizedBundle = bundleID?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
      !normalizedBundle.isEmpty,
      browserBundleIdentifiers.contains(normalizedBundle)
    {
      return true
    }
    let normalizedName = processName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return browserProcessNames.contains(normalizedName)
  }
}
