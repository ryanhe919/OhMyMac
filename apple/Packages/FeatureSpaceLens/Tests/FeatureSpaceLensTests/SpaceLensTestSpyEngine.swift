// 提供空间透镜与文件粉碎机单元测试专用的核心引擎间谍，追踪对账顺序、调用次数与取消后预检模拟。

import Foundation
import OhMyMacCore

/// 包装模拟核心引擎以追踪对账顺序、调用次数、延迟对账与取消后局部销毁预检行为的测试间谍引擎。
final class RecordingSpaceLensEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let inner: MockOhMyMacEngine
  private let lock = NSLock()
  private var events: [String] = []
  private var reconcileCallCount = 0
  private var reconcileDelayMs: UInt64 = 0
  private var levelQueryPaths: [String] = []
  private var customSummaryOverride: SpaceLensSessionSummary?
  private var cancelShredOnExecute = false
  private var missingPathsAfterCancel: Set<String> = []
  private var simulateCanonicalPrivatePrefix = false

  /// 使用底层模拟引擎初始化空间透镜与粉碎机间谍引擎。
  init(inner: MockOhMyMacEngine) {
    self.inner = inner
  }

  /// 追加一条带序事件到共享调用时间线。
  func appendEvent(_ label: String) {
    lock.withLock { events.append(label) }
  }

  /// 读取当前完整调用时间线快照。
  func recordedEvents() -> [String] {
    lock.withLock { events }
  }

  /// 读取累计调用 reconcileRemovedPaths 的次数。
  func recordedReconcileCount() -> Int {
    lock.withLock { reconcileCallCount }
  }

  /// 读取累计通过 querySpaceLensLevel 请求的目录路径列表。
  func recordedLevelQueries() -> [String] {
    lock.withLock { levelQueryPaths }
  }

  /// 配置对账延迟毫秒数以验证主线程是否正确等待后台对账完成。
  func setReconcileDelayMs(_ delayMs: UInt64) {
    lock.withLock { reconcileDelayMs = delayMs }
  }

  /// 覆盖 spaceLensSessionSummary 返回值以验证外部刷新读取行为。
  func setCustomSummaryOverride(_ summary: SpaceLensSessionSummary?) {
    lock.withLock { customSummaryOverride = summary }
  }

  /// 启用或关闭模拟 Rust `fs::canonicalize` 将 `/var/` 返回为 `/private/var/` 的行为。
  func setSimulateCanonicalPrivatePrefix(_ enabled: Bool) {
    lock.withLock { simulateCanonicalPrivatePrefix = enabled }
  }

  /// 配置粉碎执行立即抛出取消异常并指定取消后预检中已不存在的文件路径集合。
  func configureCancelWithPartialShred(missingPaths: Set<String>) {
    lock.withLock {
      cancelShredOnExecute = true
      missingPathsAfterCancel = missingPaths
    }
  }

  /// 返回底层模拟引擎健康信息。
  func health() -> CoreHealthInfo { inner.health() }

  /// 返回 Homebrew 安装态。
  func isHomebrewInstalled() -> Bool { inner.isHomebrewInstalled() }

  /// 返回 mas 安装态。
  func isMasInstalled() -> Bool { inner.isMasInstalled() }

  /// 转发查询 App Store 过期列表。
  func checkMasOutdated() async throws -> [MasOutdatedEntry] {
    try await inner.checkMasOutdated()
  }

  /// 转发查询应用启动项。
  func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
    try await inner.inspectAppLaunchItems(appID: appID)
  }

  /// 返回缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { inner.cachedSoftware() }

  /// 转发软件扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await inner.scanSoftware(onProgress: onProgress)
  }

  /// 转发可移除路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try inner.validateRemovablePath(path)
  }

  /// 转发过期 Homebrew 查询。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await inner.checkBrewOutdated(greedy: greedy)
  }

  /// 转发应用存储明细查询。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await inner.inspectAppStorage(appID: appID)
  }

  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await inner.scanGlobalSpace()
  }

  /// 转发清理配置读取。
  func cleanupConfig() -> CleanupConfig { inner.cleanupConfig() }

  /// 转发清理配置保存。
  func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
    try inner.saveCleanupConfig(config)
  }

  /// 转发追加忽略路径。
  func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    try inner.addCleanupIgnoredPath(pathOrID)
  }

  /// 转发深度清理缓存报告。
  func cachedCleanupReport() -> CleanupScanReport? { inner.cachedCleanupReport() }

  /// 转发深度清理扫描。
  func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    try await inner.scanDeepCleanup(config: config, onProgress: onProgress)
  }

  /// 转发命令行清理执行。
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    await inner.executeCleanupAction(request)
  }

  /// 转发 Homebrew 升级。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await inner.runBrewUpgrade(
      operationID: operationID,
      tokens: tokens,
      isCask: isCask,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发 Homebrew Cask 纳管。
  func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await inner.runBrewAdoptCask(
      operationID: operationID,
      token: token,
      appdir: appdir,
      forceOverwrite: forceOverwrite,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发 Homebrew 安装。
  func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await inner.runBrewInstall(
      operationID: operationID,
      token: token,
      isCask: isCask,
      appdir: appdir,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发 mas 更新。
  func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    try await inner.runMasUpgrade(operationID: operationID, appIDs: appIDs, onLog: onLog)
  }

  /// 转发 mas 安装。
  func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    try await inner.runMasInstall(operationID: operationID, appID: appID, onLog: onLog)
  }

  /// 转发 pkg 安装。
  func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    try await inner.runPkgInstaller(
      operationID: operationID,
      pkgPath: pkgPath,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 转发取消操作请求。
  func cancelOperation(operationID: String) -> Bool {
    inner.cancelOperation(operationID: operationID)
  }

  /// 转发空间透镜扫描（开启规范化模拟时将 `/var/` 映射为 `/private/var/` 以复现 macOS 真实行为）。
  func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary {
    let effectiveRoot: String
    if lock.withLock({ simulateCanonicalPrivatePrefix }), rootPath.hasPrefix("/var/") {
      effectiveRoot = "/private" + rootPath
    } else {
      effectiveRoot = rootPath
    }
    return try await inner.scanSpaceLens(
      rootPath: effectiveRoot,
      operationID: operationID,
      onProgress: onProgress
    )
  }

  /// 记录查询路径并转发单层懒加载查询。
  func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView {
    lock.withLock { levelQueryPaths.append(path) }
    return try inner.querySpaceLensLevel(sessionID: sessionID, path: path, limit: limit)
  }

  /// 转发空间透镜剪枝。
  func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String],
    failedCount: UInt32
  ) throws -> SpaceLensSessionSummary {
    try inner.pruneSpaceLensPaths(
      sessionID: sessionID,
      removedPaths: removedPaths,
      failedCount: failedCount
    )
  }

  /// 返回自定义覆盖或底层引擎当前活跃的空间透镜会话摘要。
  func spaceLensSessionSummary() -> SpaceLensSessionSummary? {
    if let override = lock.withLock({ customSummaryOverride }) {
      return override
    }
    return inner.spaceLensSessionSummary()
  }

  /// 转发粉碎预检并按需对已模拟部分销毁路径返回文件不存在拦截原因。
  func inspectShredTargets(paths: [String]) async throws -> ShredPlanReport {
    let missing = lock.withLock { missingPathsAfterCancel }
    let base = try await inner.inspectShredTargets(paths: paths)
    guard !missing.isEmpty else { return base }
    let adjusted = base.targets.map { target -> ShredTargetInspection in
      if missing.contains(target.path) {
        return ShredTargetInspection(
          path: target.path,
          canonicalPath: nil,
          name: target.name,
          kind: target.kind,
          sizeBytes: 0,
          itemCount: 0,
          safety: .blocked(reason: "No such file or directory")
        )
      }
      return target
    }
    let allowed = adjusted.filter(\.isAllowed)
    return ShredPlanReport(
      targets: adjusted,
      allowedCount: UInt32(allowed.count),
      blockedCount: UInt32(adjusted.count - allowed.count),
      totalAllowedBytes: allowed.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      apfsCowNotice: base.apfsCowNotice
    )
  }

  /// 转发粉碎执行并模拟真实 Rust 引擎对成功粉碎路径的内建单次对账，或在配置为模拟中途取消时直接抛出 CancellationError。
  func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ShredExecutionReport {
    if lock.withLock({ cancelShredOnExecute }) {
      throw CancellationError()
    }
    let report = try await inner.executeShredTargets(
      paths: paths,
      mode: mode,
      confirmedIrreversible: confirmedIrreversible,
      operationID: operationID,
      onProgress: onProgress
    )
    let succeededPaths = report.outcomes.filter(\.succeeded).map(\.path)
    if !succeededPaths.isEmpty {
      _ = try? reconcileRemovedPaths(
        removedIDs: [],
        removedPaths: succeededPaths,
        trashEmptied: false
      )
    }
    return report
  }

  /// 记录调用序与调用次数、按需延迟后转发跨模块路径对账。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    let delayMs = lock.withLock { reconcileDelayMs }
    if delayMs > 0 {
      Thread.sleep(forTimeInterval: Double(delayMs) / 1000.0)
    }
    let result = try inner.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
    lock.withLock {
      reconcileCallCount += 1
      events.append("reconcileRemovedPaths:\(removedPaths.count)")
    }
    return result
  }
}
