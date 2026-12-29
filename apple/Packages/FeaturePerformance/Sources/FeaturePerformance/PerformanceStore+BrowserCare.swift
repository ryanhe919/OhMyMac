// 扩展性能维护状态容器以提供浏览器管家（Browser Care）实时遥测加载、异步宿主配置、二次确认清理与并发防重入逻辑。

import Foundation
import OhMyMacCore

/// 描述按域名批量关闭浏览器标签页前的待用户二次确认上下文。
public struct PendingBrowserCareDomainCloseRequest: Identifiable, Sendable, Equatable {
  public var id: String { "\(browser?.rawValue ?? "all"):\(domain)" }
  public let domain: String
  public let browser: ChromiumBrowserKind?
  public let closableCount: UInt32

  /// 初始化待确认的按域名批量关闭标签请求。
  public init(domain: String, browser: ChromiumBrowserKind?, closableCount: UInt32) {
    self.domain = domain
    self.browser = browser
    self.closableCount = closableCount
  }
}

/// 标识浏览器管家闲置休眠阈值的快捷档位选项。
public enum BrowserCareIdlePreset: UInt32, CaseIterable, Identifiable, Sendable, Hashable {
  case fifteenMinutes = 15
  case thirtyMinutes = 30
  case sixtyMinutes = 60

  public var id: UInt32 { rawValue }

  /// 返回面向界面展示的简短闲置时间档位文案。
  public var displayName: String {
    switch self {
    case .fifteenMinutes: return L10n.tr("perf.browserCare.idle.15m")
    case .thirtyMinutes: return L10n.tr("perf.browserCare.idle.30m")
    case .sixtyMinutes: return L10n.tr("perf.browserCare.idle.60m")
    }
  }
}

extension PerformanceStore {
  /// 返回当前按浏览器筛选后的快照列表。
  public var filteredBrowserCareSnapshots: [BrowserCareBrowserSnapshot] {
    guard let filter = browserCareFilter else {
      return browserCareOverview.browsers
    }
    return browserCareOverview.browsers.filter { $0.browser == filter }
  }

  /// 返回当前筛选范围内的在线总标签页数。
  public var displayedBrowserCareTotalTabs: UInt32 {
    filteredBrowserCareSnapshots.filter(\.connected).reduce(0) { $0 &+ $1.totalTabs }
  }

  /// 返回当前筛选范围内的在线可关闭重复标签数。
  public var displayedBrowserCareDuplicateTabs: UInt32 {
    filteredBrowserCareSnapshots.filter(\.connected).reduce(0) { $0 &+ $1.duplicateTabs }
  }

  /// 返回当前筛选范围内的在线可休眠不活跃标签数。
  public var displayedBrowserCareInactiveTabs: UInt32 {
    filteredBrowserCareSnapshots.filter(\.connected).reduce(0) { $0 &+ $1.inactiveTabs }
  }

  /// 返回当前筛选范围内的在线已休眠标签数。
  public var displayedBrowserCareDiscardedTabs: UInt32 {
    filteredBrowserCareSnapshots.filter(\.connected).reduce(0) { $0 &+ $1.discardedTabs }
  }

  /// 返回当前筛选范围内的在线浏览器连接数。
  public var displayedBrowserCareConnectedCount: Int {
    filteredBrowserCareSnapshots.filter(\.connected).count
  }

  /// 将当前筛选范围内全部在线浏览器的域名统计合并汇总并按标签数降序排列。
  public var aggregatedBrowserCareDomains: [BrowserCareDomainSummary] {
    var byDomain: [String: BrowserCareDomainSummary] = [:]
    for snap in filteredBrowserCareSnapshots where snap.connected {
      for item in snap.domains {
        if let existing = byDomain[item.domain] {
          byDomain[item.domain] = BrowserCareDomainSummary(
            domain: item.domain,
            tabCount: existing.tabCount &+ item.tabCount,
            duplicateCount: existing.duplicateCount &+ item.duplicateCount,
            inactiveCount: existing.inactiveCount &+ item.inactiveCount,
            closableCount: existing.closableCount &+ item.closableCount
          )
        } else {
          byDomain[item.domain] = item
        }
      }
    }
    return byDomain.values.sorted { lhs, rhs in
      if lhs.tabCount != rhs.tabCount { return lhs.tabCount > rhs.tabCount }
      return lhs.domain < rhs.domain
    }
  }

  /// 返回已安装 Native Messaging Host 清单的 Chromium 浏览器数量。
  public var installedBrowserCareHostCount: Int {
    browserCareOverview.hostInstallations.filter(\.installed).count
  }

  /// 校验用户输入的扩展 ID 是否严格匹配 32 位小写 a..=p Chromium 扩展 ID 格式。
  public func validateExtensionID(_ candidate: String) -> Bool {
    BrowserCareRegisterRequest.isValidChromiumExtensionID(candidate)
  }

  /// 更新浏览器管家闲置休眠分钟阈值并异步刷新实时遥测快照。
  public func setBrowserCareIdleMinutes(_ minutes: UInt32) {
    browserCareIdleMinutes = minutes
    guard hasLoadedBrowserCare, !isLoadingBrowserCare, !isRunningBrowserCareAction else { return }
    Task { @MainActor [weak self] in
      await self?.refreshBrowserCare()
    }
  }

  /// 更新浏览器管家闲置休眠分钟阈值并等待实时遥测快照刷新完成。
  public func updateBrowserCareIdleMinutes(_ minutes: UInt32) async {
    browserCareIdleMinutes = minutes
    guard hasLoadedBrowserCare else { return }
    await refreshBrowserCare()
  }

  /// 首次进入浏览器管家标签页时异步加载最新实时总览与宿主注册状态。
  public func loadBrowserCareIfNeeded() async {
    guard !hasLoadedBrowserCare, !isLoadingBrowserCare else { return }
    await refreshBrowserCare()
  }

  /// 带独立读代际号隔离地刷新全机 Chromium 浏览器管家实时快照与宿主注册状态，不干扰在途清理锁。
  public func refreshBrowserCare() async {
    guard !isLoadingBrowserCare, !isRunningBrowserCareAction else { return }
    browserCareRefreshGeneration &+= 1
    let generation = browserCareRefreshGeneration
    isLoadingBrowserCare = true
    defer {
      if browserCareRefreshGeneration == generation {
        isLoadingBrowserCare = false
      }
    }
    let coreEngine = engine
    let latest = await Task.detached(priority: .userInitiated) {
      coreEngine.browserCareOverview()
    }.value
    guard browserCareRefreshGeneration == generation, !Task.isCancelled else { return }
    browserCareOverview = latest
    hasLoadedBrowserCare = true
  }

  /// 向指定或全部在线浏览器派发一键关闭重复 URL 标签页动作（保留优先级最高副本）。
  public func closeDuplicateBrowserTabs(browser: ChromiumBrowserKind? = nil) async {
    await runBrowserCareAction(
      BrowserCareActionRequest(
        action: .closeDuplicates,
        browser: browser ?? browserCareFilter,
        minIdleMinutes: browserCareIdleMinutes
      )
    )
  }

  /// 向指定或全部在线浏览器派发一键休眠长期不活跃标签页动作。
  public func discardInactiveBrowserTabs(
    browser: ChromiumBrowserKind? = nil,
    minIdleMinutes: UInt32? = nil
  ) async {
    let resolvedIdle = minIdleMinutes ?? browserCareIdleMinutes
    await runBrowserCareAction(
      BrowserCareActionRequest(
        action: .discardInactive,
        browser: browser ?? browserCareFilter,
        minIdleMinutes: resolvedIdle
      )
    )
  }

  /// 请求按域名批量关闭标签页并弹出显式二次确认弹窗（不直接执行关闭）。
  public func requestCloseDomainTabs(
    domain: String,
    browser: ChromiumBrowserKind? = nil,
    closableCount: UInt32 = 0
  ) {
    guard !isRunningBrowserCareAction else { return }
    let resolvedCount: UInt32
    if closableCount > 0 {
      resolvedCount = closableCount
    } else {
      resolvedCount =
        aggregatedBrowserCareDomains.first(where: { $0.domain == domain })?.closableCount ?? 0
    }
    pendingCloseDomainRequest = PendingBrowserCareDomainCloseRequest(
      domain: domain,
      browser: browser ?? browserCareFilter,
      closableCount: resolvedCount
    )
  }

  /// 取消当前待确认的按域名批量关闭标签页弹窗。
  public func cancelCloseDomainTabs() {
    pendingCloseDomainRequest = nil
  }

  /// 确认执行按域名批量关闭非受保护标签页（支持接收弹窗闭包捕获的显式请求以免疫 SwiftUI 先 dismiss 时序）。
  public func confirmCloseDomainTabs(
    _ explicitRequest: PendingBrowserCareDomainCloseRequest? = nil
  ) async {
    guard let pending = explicitRequest ?? pendingCloseDomainRequest else { return }
    pendingCloseDomainRequest = nil
    await runBrowserCareAction(
      BrowserCareActionRequest(
        action: .closeDomainTabs,
        browser: pending.browser,
        minIdleMinutes: browserCareIdleMinutes,
        domain: pending.domain
      )
    )
  }

  /// 在后台线程异步校验扩展 ID 并为选定 Chromium 浏览器原子注册 Native Messaging Host 清单。
  @discardableResult
  public func registerBrowserCareHost(
    extensionID: String,
    browsers: [ChromiumBrowserKind],
    hostExecutablePath: String? = nil
  ) async -> Bool {
    guard !isRunningBrowserCareAction else { return false }
    guard validateExtensionID(extensionID) else {
      browserCareError = L10n.tr("perf.browserCare.host.invalidExtensionID")
      return false
    }
    isRunningBrowserCareAction = true
    browserCareNotice = nil
    browserCareError = nil
    defer { isRunningBrowserCareAction = false }

    let coreEngine = engine
    let trimmedExec = hostExecutablePath?.trimmingCharacters(in: .whitespacesAndNewlines)
    let request = BrowserCareRegisterRequest(
      extensionID: extensionID,
      browsers: browsers,
      hostExecutablePath: trimmedExec?.isEmpty == false ? trimmedExec : nil
    )
    let outcome: Result<[BrowserCareHostInstallEntry], Error> =
      await Task.detached(priority: .userInitiated) {
        Result { try coreEngine.registerBrowserCareHost(request) }
      }.value

    switch outcome {
    case .success(let entries):
      browserCareRefreshGeneration &+= 1
      browserCareOverview = browserCareOverview.replacingHostInstallations(entries)
      hasLoadedBrowserCare = true
      let count = entries.filter(\.installed).count
      browserCareNotice = L10n.tr("perf.browserCare.host.registerSuccess", Int64(count))
      mutationBus.publish(.browserCareChanged(source: .performance))
      return true
    case .failure(let error):
      browserCareError = error.localizedDescription
      return false
    }
  }

  /// 在后台线程异步安全卸载选定 Chromium 浏览器的 Native Messaging Host 清单并更新展示状态。
  @discardableResult
  public func unregisterBrowserCareHost(browsers: [ChromiumBrowserKind]) async -> Bool {
    guard !isRunningBrowserCareAction else { return false }
    isRunningBrowserCareAction = true
    browserCareNotice = nil
    browserCareError = nil
    defer { isRunningBrowserCareAction = false }

    let coreEngine = engine
    let outcome: Result<[BrowserCareHostInstallEntry], Error> =
      await Task.detached(priority: .userInitiated) {
        Result { try coreEngine.unregisterBrowserCareHost(browsers: browsers) }
      }.value

    switch outcome {
    case .success(let entries):
      browserCareRefreshGeneration &+= 1
      browserCareOverview = browserCareOverview.replacingHostInstallations(entries)
      hasLoadedBrowserCare = true
      browserCareNotice = L10n.tr("perf.browserCare.host.unregisterSuccess")
      mutationBus.publish(.browserCareChanged(source: .performance))
      return true
    case .failure(let error):
      browserCareError = error.localizedDescription
      return false
    }
  }

  /// 关闭浏览器管家成功提示横幅。
  public func dismissBrowserCareNotice() {
    browserCareNotice = nil
  }

  /// 关闭浏览器管家错误提示横幅。
  public func dismissBrowserCareError() {
    browserCareError = nil
  }

  /// 带无条件清理重入互斥锁地执行单次浏览器标签治理动作，并在后台线程刷新最新遥测总览。
  private func runBrowserCareAction(_ request: BrowserCareActionRequest) async {
    guard !isRunningBrowserCareAction else { return }
    isRunningBrowserCareAction = true
    browserCareNotice = nil
    browserCareError = nil
    defer { isRunningBrowserCareAction = false }

    do {
      let result = try await engine.executeBrowserCareAction(request)
      if result.succeeded {
        if request.action == .discardInactive {
          browserCareSnapshotIdleMinutes = request.minIdleMinutes
        }
        browserCareNotice = result.summary
        mutationBus.publish(.browserCareChanged(source: .performance))
      } else {
        browserCareError = result.error ?? result.summary
      }
      if result.affectedTabs > 0 {
        mutationBus.publish(.activityRecorded(source: .performance))
      }
      let coreEngine = engine
      let refreshed = await Task.detached(priority: .userInitiated) {
        coreEngine.browserCareOverview()
      }.value
      browserCareRefreshGeneration &+= 1
      browserCareOverview = refreshed
      hasLoadedBrowserCare = true
    } catch {
      browserCareError = error.localizedDescription
    }
  }
}
