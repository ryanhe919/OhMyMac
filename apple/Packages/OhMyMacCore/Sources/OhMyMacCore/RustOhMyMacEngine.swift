// 通过 UniFFI 桥接调用底层 Rust 核心引擎实现协议能力
import Foundation
internal import OhMyMacCoreBindings
import Synchronization

/// 保存带扫描代际号的内存展示快照，防止过期异步安全采集回写覆盖最新清单。
private struct DisplaySnapshotState: Sendable {
  var generation: UInt64 = 0
  var items: [SoftwareItem]?
}

/// 基于 Rust 核心库实现的生产级引擎实例
public final class RustOhMyMacEngine: OhMyMacEngineProtocol, Sendable {
  let handle: OhMyMacCoreHandle
  private let displaySnapshot = Mutex<DisplaySnapshotState>(DisplaySnapshotState())

  /// 初始化底层 Rust 核心引擎句柄
  public init() {
    self.handle = OhMyMacCoreHandle()
  }

  /// 使用已构造的底层 FFI 句柄初始化引擎实例
  init(handle: OhMyMacCoreHandle) {
    self.handle = handle
  }

  /// 使用独立内存持久化数据库初始化隔离引擎实例（适用于测试场景）
  public init(inMemory: Bool) throws {
    if inMemory {
      do {
        self.handle = try OhMyMacCoreHandle.newInMemory()
      } catch let error as FfiError {
        throw Self.mapError(error)
      }
    } else {
      self.handle = OhMyMacCoreHandle()
    }
  }

  /// 获取底层引擎的健康状态与运行时元数据
  public func health() -> CoreHealthInfo {
    let raw = handle.health()
    return CoreHealthInfo(
      engineVersion: raw.engineVersion,
      rustTarget: raw.rustTarget,
      hostArch: raw.hostArch,
      registeredProviders: raw.registeredProviders,
      uptimeMs: raw.uptimeMs
    )
  }

  /// 检测本机是否安装可用的 Homebrew 环境
  public func isHomebrewInstalled() -> Bool {
    handle.isHomebrewInstalled()
  }

  /// 检测本机是否安装可用的 mas 命令行工具
  public func isMasInstalled() -> Bool {
    handle.isMasInstalled()
  }

  /// 获取最近一次扫描缓存的已安装软件清单
  public func cachedSoftware() -> [SoftwareItem] {
    displaySnapshot.withLock { $0.items } ?? handle.cachedSoftware().map(Self.mapItem)
  }

  /// 扫描本机已安装软件并补全应用展示信息
  public func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let rawItems = try await handle.scanSoftware(listener: listener)
      let items = rawItems.map { Self.mapItem($0).withIndexedApplicationInfo() }
      displaySnapshot.withLock { state in
        state.generation &+= 1
        state.items = items
      }
      return items
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 异步采集应用包的静态代码签名、Team ID 与公证状态并按代际安全合并展示缓存
  public func enrichSoftwareSecurityMetadata(
    appIDs: [String]?,
    operationID: String?
  ) async throws -> [SoftwareItem] {
    let snapshotBefore = displaySnapshot.withLock { $0 }
    do {
      let rawItems = try await handle.enrichSoftwareSecurityMetadata(
        appIds: appIDs,
        operationId: operationID
      )
      let mappedByID = Dictionary(
        rawItems.map { ($0.id, Self.mapItem($0)) },
        uniquingKeysWith: { _, latest in latest }
      )
      let merged: [SoftwareItem]
      if let existing = snapshotBefore.items {
        var seen = Set<String>()
        var updated = existing.map { item -> SoftwareItem in
          seen.insert(item.id)
          guard let fresh = mappedByID[item.id] else { return item }
          return item.withSecurityMetadata(
            codeSignStatus: fresh.codeSignStatus,
            signingTeamID: fresh.signingTeamID,
            notarizationStatus: fresh.notarizationStatus
          )
        }
        for raw in rawItems where !seen.contains(raw.id) {
          updated.append(Self.mapItem(raw).withIndexedApplicationInfo())
        }
        merged = updated
      } else {
        merged = rawItems.map { Self.mapItem($0).withIndexedApplicationInfo() }
      }
      return displaySnapshot.withLock { state in
        guard state.generation == snapshotBefore.generation else {
          return state.items ?? merged
        }
        state.items = merged
        return merged
      }
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 校验指定路径是否满足安全移除条件
  public func validateRemovablePath(_ path: String) throws -> Bool {
    do {
      return try handle.validateRemovablePath(path: path)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 获取当前持久化的深度清理扫描配置
  public func cleanupConfig() -> CleanupConfig {
    Self.mapCleanupConfig(handle.cleanupConfig())
  }

  /// 持久化保存深度清理扫描配置
  public func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
    do {
      let saved = try handle.saveCleanupConfig(config: Self.toFfiCleanupConfig(config))
      return Self.mapCleanupConfig(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将路径或资源标识添加至深度清理忽略清单
  public func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    do {
      let saved = try handle.addCleanupIgnoredPath(pathOrId: pathOrID)
      return Self.mapCleanupConfig(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 获取最近一次缓存的深度清理扫描报告
  public func cachedCleanupReport() -> CleanupScanReport? {
    handle.cachedCleanupReport().map(Self.mapCleanupReport)
  }

  /// 执行深度清理全量或自定义配置扫描
  public func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let raw = try await handle.scanDeepCleanup(
        config: config.map(Self.toFfiCleanupConfig),
        listener: listener
      )
      return Self.mapCleanupReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 执行单项命令行清理任务并返回回收结果
  public func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    let raw = await handle.executeCleanupAction(request: Self.toFfiActionRequest(request))
    return CleanupActionOutcome(
      itemID: raw.itemId,
      succeeded: raw.succeeded,
      reclaimedBytes: raw.reclaimedBytes,
      message: raw.message
    )
  }

  /// 分析单个应用的存储占用明细与关联产物
  public func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    do {
      let raw = try await handle.inspectAppStorage(appId: appID)
      return Self.mapBreakdown(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询指定应用关联的后台启动项记录列表
  public func inspectAppLaunchItems(appID: String) async throws -> [LaunchItemRecord] {
    do {
      let raw = try await handle.inspectAppLaunchItems(appId: appID)
      return raw.map(Self.mapLaunchItem)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按请求参数启用或禁用指定的后台启动项
  public func setLaunchItemEnabled(
    _ request: LaunchItemToggleRequest,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
    do {
      return try await handle.setLaunchItemEnabled(
        request: FfiLaunchItemToggleRequest(
          operationId: request.operationID,
          label: request.label,
          plistPath: request.plistPath,
          scope: Self.toFfiLaunchScope(request.scope),
          enabled: request.enabled
        ),
        listener: listener,
        askpass: askpass
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 重置指定应用在某项系统隐私服务中的授权记录
  public func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    try TccPermissionInspector.validateRevocation(service: service, bundleID: bundleID)
    do {
      return try await handle.resetAppTccPermission(service: service, bundleId: bundleID)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 清除指定应用的偏好设置缓存
  public func clearAppDefaultsCache(bundleID: String) async throws -> Bool {
    do {
      return try await handle.clearAppDefaultsCache(bundleId: bundleID)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 执行全局磁盘缓存与孤立残留空间扫描
  public func scanGlobalSpace() async throws -> GlobalSpaceReport {
    do {
      let raw = try await handle.scanGlobalSpace()
      return Self.mapGlobalSpace(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询本机过期的 Homebrew 软件包列表
  public func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    do {
      let raw = try await handle.checkBrewOutdated(greedy: greedy)
      return raw.map(Self.mapBrewOutdated)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询本机过期的 Mac App Store 应用列表
  public func checkMasOutdated() async throws -> [MasOutdatedEntry] {
    do {
      let raw = try await handle.checkMasOutdated()
      return raw.map {
        MasOutdatedEntry(
          appID: $0.appId,
          name: $0.name,
          installedVersion: $0.installedVersion,
          latestVersion: $0.latestVersion
        )
      }
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 执行指定的 Homebrew 软件包升级操作
  public func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
    do {
      return try await handle.runBrewUpgrade(
        operationId: operationID,
        tokens: tokens,
        isCask: isCask,
        listener: listener,
        askpass: askpass
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将独立安装应用纳管至 Homebrew Cask 并执行更新
  public func runBrewAdoptCask(
    operationID: String,
    token: String,
    appdir: String?,
    forceOverwrite: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
    do {
      return try await handle.runBrewAdoptCask(
        request: FfiBrewAdoptCaskRequest(
          operationId: operationID,
          token: token,
          appdir: appdir,
          forceOverwrite: forceOverwrite
        ),
        listener: listener,
        askpass: askpass
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 安装指定的 Homebrew 软件包
  public func runBrewInstall(
    operationID: String,
    token: String,
    isCask: Bool,
    appdir: String?,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
    do {
      return try await handle.runBrewInstall(
        request: FfiBrewInstallRequest(
          operationId: operationID,
          token: token,
          isCask: isCask,
          appdir: appdir
        ),
        listener: listener,
        askpass: askpass
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 固定或取消固定指定 Homebrew 软件包的当前版本
  public func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
    do {
      return try await handle.runBrewPin(token: token, isCask: isCask, pin: pin)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 清理指定 Homebrew 软件包对应的下载与旧版本缓存
  public func runBrewCleanupTokens(
    operationID: String,
    tokens: [String],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    do {
      return try await handle.runBrewCleanupTokens(
        operationId: operationID,
        tokens: tokens,
        listener: listener
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 升级指定的 Mac App Store 应用列表
  public func runMasUpgrade(
    operationID: String,
    appIDs: [UInt64],
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    do {
      return try await handle.runMasUpgrade(
        operationId: operationID,
        appIds: appIDs,
        listener: listener
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 安装指定的 Mac App Store 应用
  public func runMasInstall(
    operationID: String,
    appID: UInt64,
    onLog: (@Sendable (OperationLogEvent) -> Void)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    do {
      return try await handle.runMasInstall(
        operationId: operationID,
        appId: appID,
        listener: listener
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 通过系统安装器执行指定路径的 pkg 安装包
  public func runPkgInstaller(
    operationID: String,
    pkgPath: String,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    let listener: OperationLogListener? = onLog.map { OperationLogBridge(handler: $0) }
    let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
    do {
      return try await handle.runPkgInstaller(
        operationId: operationID,
        pkgPath: pkgPath,
        listener: listener,
        askpass: askpass
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 取消正在执行的长耗时后台操作
  public func cancelOperation(operationID: String) -> Bool {
    handle.cancelOperation(operationId: operationID)
  }
}

/// 将 Rust 扫描进度监听回调转发至 Swift 闭包
final class ProgressCallbackBridge: ScanProgressListener, Sendable {
  private let handler: @Sendable (ScanProgressEvent) -> Void

  /// 创建进度回调桥接器
  init(handler: @escaping @Sendable (ScanProgressEvent) -> Void) {
    self.handler = handler
  }

  /// 接收底层进度事件并转换为领域进度模型后转发
  func onProgress(event: FfiScanProgressEvent) {
    handler(
      ScanProgressEvent(
        stage: event.stage,
        message: event.message,
        completedSteps: event.completedSteps,
        totalSteps: event.totalSteps,
        discoveredCount: event.discoveredCount
      )
    )
  }
}

/// 将 Rust 操作日志监听回调转发至 Swift 闭包
private final class OperationLogBridge: OperationLogListener, Sendable {
  private let handler: @Sendable (OperationLogEvent) -> Void

  /// 创建操作日志回调桥接器
  init(handler: @escaping @Sendable (OperationLogEvent) -> Void) {
    self.handler = handler
  }

  /// 接收底层日志事件并转换为领域日志模型后转发
  func onLog(event: FfiOperationLogEvent) {
    handler(
      OperationLogEvent(
        operationID: event.operationId,
        stream: event.stream,
        line: event.line,
        progress: event.progress,
        isFinished: event.isFinished,
        succeeded: event.succeeded
      )
    )
  }
}

/// 将 Rust 管理员提权询问回调转发至 Swift 闭包
internal final class SudoAskpassBridge: SudoAskpassProvider, Sendable {
  private let handler: @Sendable (SudoPromptRequest) -> String?

  /// 创建管理员提权回调桥接器
  init(handler: @escaping @Sendable (SudoPromptRequest) -> String?) {
    self.handler = handler
  }

  /// 接收底层提权请求并向宿主获取密码输入
  func requestPassword(request: FfiSudoPromptRequest) -> String? {
    handler(
      SudoPromptRequest(
        operationID: request.operationId,
        prompt: request.prompt,
        attempt: request.attempt
      )
    )
  }
}
