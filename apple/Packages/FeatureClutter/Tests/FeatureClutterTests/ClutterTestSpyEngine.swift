// 提供杂乱整理单元测试专用的核心引擎调用顺序记录间谍，追踪活动落盘、跨模块对账与取消轨迹。

import Foundation
import OhMyMacCore

/// 包装模拟核心引擎并按调用顺序记录活动落盘、跨模块对账与取消操作轨迹的测试间谍引擎。
final class RecordingOrderClutterEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  let inner: MockOhMyMacEngine
  private let lock = NSLock()
  private var events: [String] = []
  private var cancelledIDs: [String] = []

  /// 使用底层模拟引擎实例初始化调用序记录间谍。
  init(inner: MockOhMyMacEngine) {
    self.inner = inner
  }

  /// 追加一条外部观测事件到共享时间线以便校验跨层先后顺序。
  func appendEvent(_ label: String) {
    lock.withLock { events.append(label) }
  }

  /// 读取当前已记录的完整调用事件时间线快照。
  func recordedEvents() -> [String] {
    lock.withLock { events }
  }

  /// 读取已调用取消接口的操作标识列表快照。
  func recordedCancelledIDs() -> [String] {
    lock.withLock { cancelledIDs }
  }

  /// 返回底层模拟引擎健康信息。
  func health() -> CoreHealthInfo { inner.health() }

  /// 返回底层模拟引擎 Homebrew 安装态。
  func isHomebrewInstalled() -> Bool { inner.isHomebrewInstalled() }

  /// 返回底层模拟引擎 mas 安装态。
  func isMasInstalled() -> Bool { inner.isMasInstalled() }

  /// 转发查询 App Store 过期列表。
  func checkMasOutdated() async throws -> [MasOutdatedEntry] {
    try await inner.checkMasOutdated()
  }

  /// 转发查询应用启动项。
  func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
    try await inner.inspectAppLaunchItems(appID: appID)
  }

  /// 返回底层缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { inner.cachedSoftware() }

  /// 转发软件扫描。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await inner.scanSoftware(onProgress: onProgress)
  }

  /// 转发可移除路径安全校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    try inner.validateRemovablePath(path)
  }

  /// 转发查询过期 Homebrew 软件包。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await inner.checkBrewOutdated(greedy: greedy)
  }

  /// 转发查询应用存储明细。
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

  /// 转发缓存深度清理报告读取。
  func cachedCleanupReport() -> CleanupScanReport? { inner.cachedCleanupReport() }

  /// 转发深度清理扫描。
  func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    try await inner.scanDeepCleanup(config: config, onProgress: onProgress)
  }

  /// 转发命令行清理动作执行。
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

  /// 转发 mas 批量更新。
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

  /// 转发系统 pkg 安装。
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

  /// 记录取消操作编号并转发至底层模拟引擎。
  func cancelOperation(operationID: String) -> Bool {
    lock.withLock { cancelledIDs.append(operationID) }
    return inner.cancelOperation(operationID: operationID)
  }

  /// 转发杂乱整理外置卷列表查询。
  func listClutterVolumes() async -> [ClutterVolumeOption] {
    await inner.listClutterVolumes()
  }

  /// 转发杂乱整理扫描。
  func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport {
    try await inner.scanClutter(request, onProgress: onProgress)
  }

  /// 转发相似图片混合扫描。
  func scanSimilarImages(
    scanRoots: [String],
    sensitivity: SimilarImageSensitivity,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagesReport {
    try await inner.scanSimilarImages(
      scanRoots: scanRoots,
      sensitivity: sensitivity,
      operationID: operationID,
      onProgress: onProgress
    )
  }

  /// 记录活动写入事件时间点并转发至底层引擎。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    appendEvent("recordActivity:\(event.action)")
    return try inner.recordActivity(event)
  }

  /// 记录跨模块对账事件时间点并转发至底层引擎。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    appendEvent("reconcileRemovedPaths:\(removedPaths.count)")
    return try inner.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }

  /// 转发活动历史列表查询。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    try inner.listActivities(limit: limit, module: module)
  }
}
