// 为模拟引擎提供浏览器管家（Browser Care）确定性多浏览器标签样本、动态清理演进与宿主注册状态容器。

import Foundation

/// 维护模拟引擎浏览器管家实时快照、宿主安装清单与动作调用记录的线程安全状态容器。
public final class MockBrowserCareState: @unchecked Sendable {
  let lock = NSLock()
  var currentOverview: BrowserCareOverview
  var actionRequests: [BrowserCareActionRequest] = []
  var actionErrorMessage: String?

  /// 使用默认四浏览器混合在线与离线样本初始化模拟浏览器管家状态容器。
  public init(overview: BrowserCareOverview = MockOhMyMacEngine.makeSampleBrowserCareOverview()) {
    self.currentOverview = overview
  }

  /// 将模拟浏览器管家状态切换为全离线未安装空状态场景。
  public func configureEmpty() {
    lock.withLock {
      currentOverview = MockOhMyMacEngine.makeEmptyBrowserCareOverview()
    }
  }

  /// 覆盖模拟引擎返回的浏览器管家总览状态。
  public func setOverview(_ overview: BrowserCareOverview) {
    lock.withLock {
      currentOverview = overview
    }
  }

  /// 注入模拟标签治理动作失败错误文案以测试异常回退路径。
  public func setActionError(_ message: String?) {
    lock.withLock {
      actionErrorMessage = message
    }
  }

  /// 读取累计记录的全部标签治理动作请求历史。
  public func recordedActionRequests() -> [BrowserCareActionRequest] {
    lock.withLock { actionRequests }
  }
}

extension MockOhMyMacEngine {
  private static let fixedBrowserCareEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单测使用的确定性时间戳
  public static let sampleBrowserCareExtensionID =  // 样本宿主清单绑定的扩展 ID
    "abcdefghijklmnopabcdefghijklmnop"

  /// 构造包含 Chrome/Arc 在线、Edge 已安装离线与 Brave 未安装的逼真多浏览器夹具。
  public static func makeSampleBrowserCareOverview() -> BrowserCareOverview {
    let chrome = BrowserCareBrowserSnapshot(
      browser: .chrome,
      connected: true,
      updatedEpochSecs: fixedBrowserCareEpochSecs,
      totalTabs: 28,
      duplicateTabs: 5,
      inactiveTabs: 11,
      discardedTabs: 6,
      pinnedTabs: 3,
      audibleTabs: 1,
      domains: [
        BrowserCareDomainSummary(
          domain: "github.com",
          tabCount: 9,
          duplicateCount: 3,
          inactiveCount: 4,
          closableCount: 7
        ),
        BrowserCareDomainSummary(
          domain: "figma.com",
          tabCount: 7,
          duplicateCount: 1,
          inactiveCount: 3,
          closableCount: 6
        ),
        BrowserCareDomainSummary(
          domain: "linear.app",
          tabCount: 6,
          duplicateCount: 1,
          inactiveCount: 2,
          closableCount: 4
        ),
        BrowserCareDomainSummary(
          domain: "docs.swift.org",
          tabCount: 6,
          duplicateCount: 0,
          inactiveCount: 2,
          closableCount: 6
        ),
      ]
    )
    let arc = BrowserCareBrowserSnapshot(
      browser: .arc,
      connected: true,
      updatedEpochSecs: fixedBrowserCareEpochSecs - 12,
      totalTabs: 16,
      duplicateTabs: 2,
      inactiveTabs: 4,
      discardedTabs: 3,
      pinnedTabs: 4,
      audibleTabs: 0,
      domains: [
        BrowserCareDomainSummary(
          domain: "github.com",
          tabCount: 6,
          duplicateCount: 1,
          inactiveCount: 2,
          closableCount: 5
        ),
        BrowserCareDomainSummary(
          domain: "developer.apple.com",
          tabCount: 5,
          duplicateCount: 1,
          inactiveCount: 1,
          closableCount: 4
        ),
        BrowserCareDomainSummary(
          domain: "notion.so",
          tabCount: 5,
          duplicateCount: 0,
          inactiveCount: 1,
          closableCount: 3
        ),
      ]
    )
    let edge = BrowserCareBrowserSnapshot(
      browser: .edge,
      connected: false,
      updatedEpochSecs: fixedBrowserCareEpochSecs - 900,
      totalTabs: 8,
      duplicateTabs: 1,
      inactiveTabs: 3,
      discardedTabs: 1,
      pinnedTabs: 1,
      audibleTabs: 0,
      domains: []
    )
    let installs = makeSampleHostInstallations(installedBrowsers: [.chrome, .arc, .edge])
    return recomputeBrowserCareTotals(browsers: [chrome, arc, edge], hostInstallations: installs)
  }

  /// 构造全部浏览器未连接且未安装 Native Messaging Host 的引导空状态夹具。
  public static func makeEmptyBrowserCareOverview() -> BrowserCareOverview {
    BrowserCareOverview(
      browsers: [],
      hostInstallations: makeSampleHostInstallations(installedBrowsers: []),
      totalTabs: 0,
      totalDuplicateTabs: 0,
      totalInactiveTabs: 0,
      totalDiscardedTabs: 0,
      connectedBrowserCount: 0,
      staleThresholdSecs: BrowserCareOverview.defaultStaleThresholdSecs,
      warnings: []
    )
  }

  /// 返回当前内存模拟的浏览器管家实时总览。
  public func browserCareOverview() -> BrowserCareOverview {
    browserCareMock.lock.withLock { browserCareMock.currentOverview }
  }

  /// 模拟向在线浏览器派发清理动作并实时更新模拟状态中的标签计数。
  public func executeBrowserCareAction(
    _ request: BrowserCareActionRequest
  ) async throws -> BrowserCareActionResult {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(simulatedDelayMs, 40)))
    }
    if let errMsg = browserCareMock.lock.withLock({ browserCareMock.actionErrorMessage }) {
      throw OhMyMacEngineError.operationFailed(errMsg)
    }

    return browserCareMock.lock.withLock { () -> BrowserCareActionResult in
      browserCareMock.actionRequests.append(request)
      let current = browserCareMock.currentOverview
      let matchingOnline = current.browsers.filter { snap in
        snap.connected && (request.browser == nil || request.browser == snap.browser)
      }
      if matchingOnline.isEmpty {
        let msg = L10n.tr("perf.browserCare.error.disconnected")
        return BrowserCareActionResult(
          succeeded: false,
          action: request.action,
          affectedTabs: 0,
          skippedProtectedTabs: 0,
          summary: msg,
          error: msg
        )
      }

      var totalAffected: UInt32 = 0
      var totalSkipped: UInt32 = 0
      let updatedBrowsers = current.browsers.map { snap -> BrowserCareBrowserSnapshot in
        guard snap.connected && (request.browser == nil || request.browser == snap.browser) else {
          return snap
        }
        let outcome = Self.applyMockBrowserCareAction(to: snap, request: request)
        totalAffected &+= outcome.affected
        totalSkipped &+= outcome.skipped
        return outcome.updated
      }
      browserCareMock.currentOverview = Self.recomputeBrowserCareTotals(
        browsers: updatedBrowsers,
        hostInstallations: current.hostInstallations
      )
      let summary = Self.formatMockActionSummary(
        action: request.action,
        affected: totalAffected,
        skipped: totalSkipped
      )
      return BrowserCareActionResult(
        succeeded: true,
        action: request.action,
        affectedTabs: totalAffected,
        skippedProtectedTabs: totalSkipped,
        summary: summary,
        error: nil
      )
    }
  }

  /// 模拟校验扩展 ID 并将选定浏览器标记为已安装 Native Messaging Host 清单。
  public func registerBrowserCareHost(
    _ request: BrowserCareRegisterRequest
  ) throws -> [BrowserCareHostInstallEntry] {
    guard BrowserCareRegisterRequest.isValidChromiumExtensionID(request.extensionID) else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("perf.browserCare.host.invalidExtensionID"))
    }
    let targets = Set(
      request.browsers.isEmpty ? ChromiumBrowserKind.allCases : request.browsers
    )
    return browserCareMock.lock.withLock {
      let updated = browserCareMock.currentOverview.hostInstallations.map { entry in
        guard targets.contains(entry.browser) else { return entry }
        return BrowserCareHostInstallEntry(
          browser: entry.browser,
          displayName: entry.displayName,
          manifestPath: entry.manifestPath,
          installed: true,
          executablePath: request.hostExecutablePath ?? "/opt/homebrew/bin/omm",
          allowedExtensionIDs: [request.extensionID]
        )
      }
      browserCareMock.currentOverview = Self.recomputeBrowserCareTotals(
        browsers: browserCareMock.currentOverview.browsers,
        hostInstallations: updated
      )
      return updated
    }
  }

  /// 模拟从选定浏览器卸载 Native Messaging Host 清单并返回最新清单列表。
  public func unregisterBrowserCareHost(
    browsers: [ChromiumBrowserKind]
  ) throws -> [BrowserCareHostInstallEntry] {
    let targets = Set(browsers.isEmpty ? ChromiumBrowserKind.allCases : browsers)
    return browserCareMock.lock.withLock {
      let updated = browserCareMock.currentOverview.hostInstallations.map { entry in
        guard targets.contains(entry.browser) else { return entry }
        return BrowserCareHostInstallEntry(
          browser: entry.browser,
          displayName: entry.displayName,
          manifestPath: entry.manifestPath,
          installed: false,
          executablePath: nil,
          allowedExtensionIDs: []
        )
      }
      browserCareMock.currentOverview = Self.recomputeBrowserCareTotals(
        browsers: browserCareMock.currentOverview.browsers,
        hostInstallations: updated
      )
      return updated
    }
  }

  /// 对单个模拟浏览器快照应用关闭重复、休眠不活跃或按域名关闭并计算受影响与受保护跳过数量。
  private static func applyMockBrowserCareAction(
    to snap: BrowserCareBrowserSnapshot,
    request: BrowserCareActionRequest
  ) -> (updated: BrowserCareBrowserSnapshot, affected: UInt32, skipped: UInt32) {
    switch request.action {
    case .closeDuplicates:
      let affected = snap.duplicateTabs
      let nextDomains = snap.domains.compactMap { item -> BrowserCareDomainSummary? in
        let nextTotal =
          item.tabCount >= item.duplicateCount ? item.tabCount - item.duplicateCount : 0
        guard nextTotal > 0 else { return nil }
        let nextClosable =
          item.closableCount >= item.duplicateCount ? item.closableCount - item.duplicateCount : 0
        return BrowserCareDomainSummary(
          domain: item.domain,
          tabCount: nextTotal,
          duplicateCount: 0,
          inactiveCount: min(item.inactiveCount, nextTotal),
          closableCount: nextClosable
        )
      }
      let next = BrowserCareBrowserSnapshot(
        browser: snap.browser,
        displayName: snap.displayName,
        connected: snap.connected,
        updatedEpochSecs: snap.updatedEpochSecs + 1,
        totalTabs: snap.totalTabs >= affected ? snap.totalTabs - affected : 0,
        duplicateTabs: 0,
        inactiveTabs: snap.inactiveTabs,
        discardedTabs: snap.discardedTabs,
        pinnedTabs: snap.pinnedTabs,
        audibleTabs: snap.audibleTabs,
        domains: nextDomains
      )
      return (next, affected, snap.pinnedTabs)

    case .discardInactive:
      let affected = snap.inactiveTabs
      let nextDomains = snap.domains.map { item in
        BrowserCareDomainSummary(
          domain: item.domain,
          tabCount: item.tabCount,
          duplicateCount: item.duplicateCount,
          inactiveCount: 0,
          closableCount: item.closableCount
        )
      }
      let next = BrowserCareBrowserSnapshot(
        browser: snap.browser,
        displayName: snap.displayName,
        connected: snap.connected,
        updatedEpochSecs: snap.updatedEpochSecs + 1,
        totalTabs: snap.totalTabs,
        duplicateTabs: snap.duplicateTabs,
        inactiveTabs: 0,
        discardedTabs: snap.discardedTabs &+ affected,
        pinnedTabs: snap.pinnedTabs,
        audibleTabs: snap.audibleTabs,
        domains: nextDomains
      )
      return (next, affected, snap.pinnedTabs &+ snap.audibleTabs)

    case .closeDomainTabs:
      let target = (request.domain ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
      guard let match = snap.domains.first(where: { $0.domain == target }) else {
        return (snap, 0, 0)
      }
      let affected = match.closableCount
      let skipped = match.tabCount >= affected ? match.tabCount - affected : 0
      let nextDomains = snap.domains.compactMap { item -> BrowserCareDomainSummary? in
        guard item.domain == target else { return item }
        guard skipped > 0 else { return nil }
        return BrowserCareDomainSummary(
          domain: item.domain,
          tabCount: skipped,
          duplicateCount: 0,
          inactiveCount: 0,
          closableCount: 0
        )
      }
      let next = BrowserCareBrowserSnapshot(
        browser: snap.browser,
        displayName: snap.displayName,
        connected: snap.connected,
        updatedEpochSecs: snap.updatedEpochSecs + 1,
        totalTabs: snap.totalTabs >= affected ? snap.totalTabs - affected : 0,
        duplicateTabs: snap.duplicateTabs >= match.duplicateCount
          ? snap.duplicateTabs - match.duplicateCount : 0,
        inactiveTabs: snap.inactiveTabs >= match.inactiveCount
          ? snap.inactiveTabs - match.inactiveCount : 0,
        discardedTabs: snap.discardedTabs,
        pinnedTabs: snap.pinnedTabs,
        audibleTabs: snap.audibleTabs,
        domains: nextDomains
      )
      return (next, affected, skipped)
    }
  }

  /// 按当前在线浏览器列表重算浏览器管家总览的全局汇总计数。
  private static func recomputeBrowserCareTotals(
    browsers: [BrowserCareBrowserSnapshot],
    hostInstallations: [BrowserCareHostInstallEntry]
  ) -> BrowserCareOverview {
    let online = browsers.filter(\.connected)
    return BrowserCareOverview(
      browsers: browsers,
      hostInstallations: hostInstallations,
      totalTabs: online.reduce(0) { $0 &+ $1.totalTabs },
      totalDuplicateTabs: online.reduce(0) { $0 &+ $1.duplicateTabs },
      totalInactiveTabs: online.reduce(0) { $0 &+ $1.inactiveTabs },
      totalDiscardedTabs: online.reduce(0) { $0 &+ $1.discardedTabs },
      connectedBrowserCount: UInt32(online.count),
      staleThresholdSecs: BrowserCareOverview.defaultStaleThresholdSecs,
      warnings: []
    )
  }

  /// 构造四款 Chromium 浏览器的确定性 Native Messaging Host 注册清单样本。
  private static func makeSampleHostInstallations(
    installedBrowsers: Set<ChromiumBrowserKind>
  ) -> [BrowserCareHostInstallEntry] {
    let paths: [(ChromiumBrowserKind, String)] = [
      (
        .chrome,
        "/Users/demo/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.ohmymac.browser_care.json"
      ),
      (
        .arc,
        "/Users/demo/Library/Application Support/Arc/User Data/NativeMessagingHosts/com.ohmymac.browser_care.json"
      ),
      (
        .edge,
        "/Users/demo/Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.ohmymac.browser_care.json"
      ),
      (
        .brave,
        "/Users/demo/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.ohmymac.browser_care.json"
      ),
    ]
    return paths.map { browser, path in
      let installed = installedBrowsers.contains(browser)
      return BrowserCareHostInstallEntry(
        browser: browser,
        manifestPath: path,
        installed: installed,
        executablePath: installed ? "/opt/homebrew/bin/omm" : nil,
        allowedExtensionIDs: installed ? [sampleBrowserCareExtensionID] : []
      )
    }
  }

  /// 构造模拟动作执行结果的简洁本地化反馈摘要。
  private static func formatMockActionSummary(
    action: BrowserCareActionKind,
    affected: UInt32,
    skipped: UInt32
  ) -> String {
    switch action {
    case .closeDuplicates:
      return L10n.tr("perf.browserCare.notice.closedDuplicates", Int64(affected), Int64(skipped))
    case .discardInactive:
      return L10n.tr("perf.browserCare.notice.discardedInactive", Int64(affected), Int64(skipped))
    case .closeDomainTabs:
      return L10n.tr("perf.browserCare.notice.closedDomain", Int64(affected), Int64(skipped))
    }
  }
}
