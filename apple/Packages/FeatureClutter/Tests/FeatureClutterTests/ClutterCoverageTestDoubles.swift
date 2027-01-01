// 提供杂乱整理覆盖率测试专用的可控异步引擎替身与确定性状态轮询辅助方法。

import Foundation
import OhMyMacCore

/// 支持确定性挂起扫描、注入报错/取消并记录取消操作编号的杂乱整理测试引擎。
final class ControllableClutterEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let inner: MockOhMyMacEngine
  private let lock = NSLock()
  private var clutterContinuations: [CheckedContinuation<ClutterScanReport, any Error>] = []
  private var clutterWaiters: [CheckedContinuation<Void, Never>] = []
  private var similarContinuations: [CheckedContinuation<SimilarImagesReport, any Error>] = []
  private var similarWaiters: [CheckedContinuation<Void, Never>] = []
  private var clutterStarted = 0
  private var similarStarted = 0
  private var holdClutterScans = false
  private var holdSimilarScans = false
  private var nextClutterError: (any Error)?
  private var nextSimilarError: (any Error)?
  private var cancelledIDs: [String] = []

  /// 初始化可控异步杂乱整理测试引擎。
  init(inner: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)) {
    self.inner = inner
  }

  /// 配置是否挂起主杂乱扫描以实现零休眠的代际取消竞态测试。
  func setHoldClutterScans(_ hold: Bool) {
    lock.withLock { holdClutterScans = hold }
  }

  /// 配置是否挂起相似图片扫描以实现零休眠的代际取消竞态测试。
  func setHoldSimilarScans(_ hold: Bool) {
    lock.withLock { holdSimilarScans = hold }
  }

  /// 设置下一次主杂乱扫描抛出的指定错误。
  func setNextClutterError(_ error: (any Error)?) {
    lock.withLock { nextClutterError = error }
  }

  /// 设置下一次相似图片扫描抛出的指定错误。
  func setNextSimilarError(_ error: (any Error)?) {
    lock.withLock { nextSimilarError = error }
  }

  /// 等待指定次数的主杂乱扫描进入挂起状态。
  func waitForClutterScans(_ target: Int) async {
    while lock.withLock({ clutterStarted < target }) {
      await withCheckedContinuation { cont in
        lock.withLock {
          if clutterStarted >= target {
            cont.resume()
          } else {
            clutterWaiters.append(cont)
          }
        }
      }
    }
  }

  /// 唤醒指定序号的挂起主杂乱扫描。
  func resumeClutterScan(at index: Int, with result: Result<ClutterScanReport, any Error>) {
    let cont = lock.withLock { clutterContinuations[index] }
    cont.resume(with: result)
  }

  /// 等待指定次数的相似图片扫描进入挂起状态。
  func waitForSimilarScans(_ target: Int) async {
    while lock.withLock({ similarStarted < target }) {
      await withCheckedContinuation { cont in
        lock.withLock {
          if similarStarted >= target {
            cont.resume()
          } else {
            similarWaiters.append(cont)
          }
        }
      }
    }
  }

  /// 唤醒指定序号的挂起相似图片扫描。
  func resumeSimilarScan(at index: Int, with result: Result<SimilarImagesReport, any Error>) {
    let cont = lock.withLock { similarContinuations[index] }
    cont.resume(with: result)
  }

  /// 读取已收到的取消操作编号列表快照。
  func recordedCancelledIDs() -> [String] {
    lock.withLock { cancelledIDs }
  }

  /// 返回底层模拟引擎健康状态。
  func health() -> CoreHealthInfo { inner.health() }

  /// 返回底层模拟缓存软件列表。
  func cachedSoftware() -> [SoftwareItem] { inner.cachedSoftware() }

  /// 转发软件扫描至底层模拟引擎。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    try await inner.scanSoftware(onProgress: onProgress)
  }

  /// 放行非系统目录的测试路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool {
    !path.hasPrefix("/System/")
  }

  /// 转发应用存储明细查询。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    try await inner.inspectAppStorage(appID: appID)
  }

  /// 转发全局空间扫描。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    try await inner.scanGlobalSpace()
  }

  /// 转发 Homebrew 过期检测。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    try await inner.checkBrewOutdated(greedy: greedy)
  }

  /// 转发 Homebrew 升级操作。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    true
  }

  /// 记录取消操作编号并转发至底层模拟引擎。
  func cancelOperation(operationID: String) -> Bool {
    lock.withLock { cancelledIDs.append(operationID) }
    return inner.cancelOperation(operationID: operationID)
  }

  /// 转发外置卷列表查询。
  func listClutterVolumes() async -> [ClutterVolumeOption] {
    await inner.listClutterVolumes()
  }

  /// 执行支持确定性挂起或错误注入的杂乱整理扫描。
  func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport {
    let injectedError = lock.withLock { () -> (any Error)? in
      let err = nextClutterError
      nextClutterError = nil
      return err
    }
    if let injectedError {
      throw injectedError
    }
    if lock.withLock({ holdClutterScans }) {
      return try await withCheckedThrowingContinuation { cont in
        let waiters = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
          clutterStarted += 1
          clutterContinuations.append(cont)
          let pending = clutterWaiters
          clutterWaiters.removeAll()
          return pending
        }
        for waiter in waiters {
          waiter.resume()
        }
      }
    }
    return try await inner.scanClutter(request, onProgress: onProgress)
  }

  /// 执行支持确定性挂起或错误注入的相似图片扫描。
  func scanSimilarImages(
    scanRoots: [String],
    sensitivity: SimilarImageSensitivity,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagesReport {
    let injectedError = lock.withLock { () -> (any Error)? in
      let err = nextSimilarError
      nextSimilarError = nil
      return err
    }
    if let injectedError {
      throw injectedError
    }
    if lock.withLock({ holdSimilarScans }) {
      return try await withCheckedThrowingContinuation { cont in
        let waiters = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
          similarStarted += 1
          similarContinuations.append(cont)
          let pending = similarWaiters
          similarWaiters.removeAll()
          return pending
        }
        for waiter in waiters {
          waiter.resume()
        }
      }
    }
    return try await inner.scanSimilarImages(
      scanRoots: scanRoots,
      sensitivity: sensitivity,
      operationID: operationID,
      onProgress: onProgress
    )
  }

  /// 转发操作历史写入。
  func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    try inner.recordActivity(event)
  }

  /// 转发跨模块移除路径对账。
  func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    try inner.reconcileRemovedPaths(
      removedIDs: removedIDs,
      removedPaths: removedPaths,
      trashEmptied: trashEmptied
    )
  }

  /// 转发操作历史列表读取。
  func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    try inner.listActivities(limit: limit, module: module)
  }
}

/// 在主线程按单调时钟轮询等待条件满足，避免非确定性固定休眠。
@MainActor
func waitForClutterCondition(
  timeout: Duration = .seconds(3),
  pollInterval: Duration = .milliseconds(10),
  condition: @MainActor () -> Bool
) async -> Bool {
  let clock = ContinuousClock()
  let deadline = clock.now.advanced(by: timeout)
  while !condition() {
    if clock.now >= deadline {
      return false
    }
    try? await Task.sleep(for: pollInterval)
  }
  return true
}
