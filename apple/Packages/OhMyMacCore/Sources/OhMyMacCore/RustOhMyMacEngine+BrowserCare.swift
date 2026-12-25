// 通过 UniFFI 桥接浏览器管家实时标签遥测查询、标签治理动作派发及 Native Messaging 宿主清单管理接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 初始化绑定隔离浏览器管家桥接目录与应用支持目录的内存态 Rust 引擎实例（供端到端测试安全使用）。
  public convenience init(
    browserCareBridgeDir: String,
    browserCareAppSupportDir: String
  ) throws {
    do {
      let handle = try OhMyMacCoreHandle.newInMemoryWithBrowserCareDirs(
        bridgeDir: browserCareBridgeDir,
        appSupportDir: browserCareAppSupportDir
      )
      self.init(handle: handle)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 读取全机 Chromium 浏览器管家实时标签负载与 Native Messaging 宿主清单注册总览。
  public func browserCareOverview() -> BrowserCareOverview {
    Self.mapBrowserCareOverview(handle.browserCareOverview())
  }

  /// 异步调用 Rust 核心引擎经由同 UID 本地套接字派发浏览器标签治理动作。
  public func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    do {
      let raw = try await handle.executeBrowserCareAction(
        request: Self.mapBrowserCareActionRequestToFfi(request)
      )
      return Self.mapBrowserCareActionResult(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 校验扩展 ID 与宿主二进制并原子写入目标 Chromium 浏览器的 Native Messaging Host 清单。
  public func registerBrowserCareHost(
    _ request: BrowserCareRegisterRequest
  ) throws -> [BrowserCareHostInstallEntry] {
    do {
      let raw = try handle.registerBrowserCareHost(
        request: Self.mapBrowserCareRegisterRequestToFfi(request)
      )
      return raw.map(Self.mapBrowserCareHostInstallEntry)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 安全卸载目标 Chromium 浏览器的 Native Messaging Host 清单文件。
  public func unregisterBrowserCareHost(
    browsers: [ChromiumBrowserKind]
  ) throws -> [BrowserCareHostInstallEntry] {
    do {
      let raw = try handle.unregisterBrowserCareHost(
        browsers: browsers.map(Self.mapChromiumBrowserKindToFfi)
      )
      return raw.map(Self.mapBrowserCareHostInstallEntry)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift Chromium 浏览器枚举映射为 UniFFI 枚举。
  static func mapChromiumBrowserKindToFfi(_ kind: ChromiumBrowserKind) -> FfiChromiumBrowserKind {
    switch kind {
    case .chrome: .chrome
    case .arc: .arc
    case .edge: .edge
    case .brave: .brave
    }
  }

  /// 将 UniFFI Chromium 浏览器枚举映射为 Swift 领域枚举。
  static func mapChromiumBrowserKindFromFfi(_ raw: FfiChromiumBrowserKind) -> ChromiumBrowserKind {
    switch raw {
    case .chrome: .chrome
    case .arc: .arc
    case .edge: .edge
    case .brave: .brave
    }
  }

  /// 将 Swift 标签治理动作枚举映射为 UniFFI 枚举。
  static func mapBrowserCareActionKindToFfi(
    _ kind: BrowserCareActionKind
  ) -> FfiBrowserCareActionKind {
    switch kind {
    case .closeDuplicates: .closeDuplicates
    case .discardInactive: .discardInactive
    case .closeDomainTabs: .closeDomainTabs
    }
  }

  /// 将 UniFFI 标签治理动作枚举映射为 Swift 领域枚举。
  static func mapBrowserCareActionKindFromFfi(
    _ raw: FfiBrowserCareActionKind
  ) -> BrowserCareActionKind {
    switch raw {
    case .closeDuplicates: .closeDuplicates
    case .discardInactive: .discardInactive
    case .closeDomainTabs: .closeDomainTabs
    }
  }

  /// 将 UniFFI 域名聚合条目映射为 Swift 领域模型。
  static func mapBrowserCareDomainSummary(
    _ raw: FfiBrowserCareDomainSummary
  ) -> BrowserCareDomainSummary {
    BrowserCareDomainSummary(
      domain: raw.domain,
      tabCount: raw.tabCount,
      duplicateCount: raw.duplicateCount,
      inactiveCount: raw.inactiveCount,
      closableCount: raw.closableCount
    )
  }

  /// 将 UniFFI 单浏览器遥测快照映射为 Swift 领域模型。
  static func mapBrowserCareBrowserSnapshot(
    _ raw: FfiBrowserCareBrowserSnapshot
  ) -> BrowserCareBrowserSnapshot {
    BrowserCareBrowserSnapshot(
      browser: mapChromiumBrowserKindFromFfi(raw.browser),
      displayName: raw.displayName,
      connected: raw.connected,
      updatedEpochSecs: raw.updatedEpochSecs,
      totalTabs: raw.totalTabs,
      duplicateTabs: raw.duplicateTabs,
      inactiveTabs: raw.inactiveTabs,
      discardedTabs: raw.discardedTabs,
      pinnedTabs: raw.pinnedTabs,
      audibleTabs: raw.audibleTabs,
      domains: raw.domains.map(mapBrowserCareDomainSummary)
    )
  }

  /// 将 UniFFI Native Messaging Host 注册条目映射为 Swift 领域模型。
  static func mapBrowserCareHostInstallEntry(
    _ raw: FfiBrowserCareHostInstallEntry
  ) -> BrowserCareHostInstallEntry {
    BrowserCareHostInstallEntry(
      browser: mapChromiumBrowserKindFromFfi(raw.browser),
      displayName: raw.displayName,
      manifestPath: raw.manifestPath,
      installed: raw.installed,
      executablePath: raw.executablePath,
      allowedExtensionIDs: raw.allowedExtensionIds
    )
  }

  /// 将 UniFFI 浏览器管家全机总览映射为 Swift 领域模型。
  static func mapBrowserCareOverview(_ raw: FfiBrowserCareOverview) -> BrowserCareOverview {
    BrowserCareOverview(
      browsers: raw.browsers.map(mapBrowserCareBrowserSnapshot),
      hostInstallations: raw.hostInstallations.map(mapBrowserCareHostInstallEntry),
      totalTabs: raw.totalTabs,
      totalDuplicateTabs: raw.totalDuplicateTabs,
      totalInactiveTabs: raw.totalInactiveTabs,
      totalDiscardedTabs: raw.totalDiscardedTabs,
      connectedBrowserCount: raw.connectedBrowserCount,
      staleThresholdSecs: raw.staleThresholdSecs,
      warnings: raw.warnings
    )
  }

  /// 将 Swift 标签治理动作请求映射为 UniFFI 请求。
  static func mapBrowserCareActionRequestToFfi(
    _ req: BrowserCareActionRequest
  ) -> FfiBrowserCareActionRequest {
    FfiBrowserCareActionRequest(
      action: mapBrowserCareActionKindToFfi(req.action),
      browser: req.browser.map(mapChromiumBrowserKindToFfi),
      minIdleMinutes: req.minIdleMinutes,
      domain: req.domain
    )
  }

  /// 将 UniFFI 标签治理动作结果映射为 Swift 领域模型。
  static func mapBrowserCareActionResult(
    _ raw: FfiBrowserCareActionResult
  ) -> BrowserCareActionResult {
    BrowserCareActionResult(
      succeeded: raw.succeeded,
      action: mapBrowserCareActionKindFromFfi(raw.action),
      affectedTabs: raw.affectedTabs,
      skippedProtectedTabs: raw.skippedProtectedTabs,
      summary: raw.summary,
      error: raw.error
    )
  }

  /// 将 Swift Native Messaging Host 清单注册请求映射为 UniFFI 请求。
  static func mapBrowserCareRegisterRequestToFfi(
    _ req: BrowserCareRegisterRequest
  ) -> FfiBrowserCareRegisterRequest {
    FfiBrowserCareRegisterRequest(
      extensionId: req.extensionID,
      browsers: req.browsers.map(mapChromiumBrowserKindToFfi),
      hostExecutablePath: req.hostExecutablePath
    )
  }
}
