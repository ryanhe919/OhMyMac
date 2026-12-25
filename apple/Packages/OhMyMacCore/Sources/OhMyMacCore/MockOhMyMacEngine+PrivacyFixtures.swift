// 为模拟引擎提供浏览器隐私痕迹、运行中保护、Cookie 白名单与系统最近记录/Wi-Fi 的确定性测试夹具。

import Foundation

/// 维护模拟引擎中隐私痕迹扫描报告、Cookie 站点白名单与清理调用记录的可变状态容器。
public final class MockPrivacyState: @unchecked Sendable {
  let lock = NSLock()
  var customFindings: [PrivacyFinding]?
  var whitelist: [String] = ["apple.com", "github.com", "google.com"]
  var runningBrowsers: Set<BrowserKind> = [.chrome]
  var safariFdaRestricted = false
  var isEmptyScenario = false
  var forcedFailureIDs: [String: String] = [:]
  var cleanCallCount = 0
  var lastCleanedIDs: [String] = []

  /// 初始化默认模拟隐私状态容器。
  public init() {}

  /// 将模拟隐私状态切换为空数据场景。
  public func configureEmpty() {
    lock.withLock {
      isEmptyScenario = true
      customFindings = []
      runningBrowsers = []
      safariFdaRestricted = false
    }
  }

  /// 覆写模拟隐私发现条目、运行中浏览器集合、Safari 权限受限状态与白名单。
  public func configure(
    findings: [PrivacyFinding]? = nil,
    runningBrowsers: Set<BrowserKind> = [.chrome],
    safariFdaRestricted: Bool = false,
    whitelist: [String]? = nil
  ) {
    lock.withLock {
      isEmptyScenario = false
      if let findings {
        customFindings = findings
      }
      self.runningBrowsers = runningBrowsers
      self.safariFdaRestricted = safariFdaRestricted
      if let whitelist {
        self.whitelist = whitelist.sorted()
      }
    }
  }

  /// 配置在模拟隐私清理时强制失败的条目编号与原因映射。
  public func setForcedFailure(findingID: String, reason: String) {
    lock.withLock {
      forcedFailureIDs[findingID] = reason
    }
  }

  /// 返回模拟隐私清理调用次数与最近一次提交的条目编号快照。
  public func cleanSnapshot() -> (count: Int, ids: [String]) {
    lock.withLock { (cleanCallCount, lastCleanedIDs) }
  }
}

extension MockOhMyMacEngine {
  private static let fixedPrivacyEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单测使用的确定性隐私扫描时间戳
  private static let mockRunningSkipReason =  // 模拟运行中浏览器保护跳过说明
    "Browser is currently running; quit it before cleaning to prevent profile corruption"

  /// 构造覆盖主流浏览器、运行态锁定、白名单 Cookie、系统最近记录与 Wi-Fi 历史的确定性隐私报告。
  public static func makeSamplePrivacyReport(
    safariFdaRestricted: Bool = false,
    runningBrowsers: Set<BrowserKind> = [.chrome],
    cookieWhitelist: [String] = ["apple.com", "github.com", "google.com"]
  ) -> PrivacyScanReport {
    let findings = makeSamplePrivacyFindings(
      safariFdaRestricted: safariFdaRestricted,
      runningBrowsers: runningBrowsers,
      whitelistCount: UInt64(cookieWhitelist.count)
    )
    let totalSize = findings.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let totalItems = findings.reduce(UInt64(0)) { $0 &+ $1.itemCount }
    var warnings: [String] = []
    if safariFdaRestricted {
      warnings.append("Safari privacy directory requires Full Disk Access (permission denied)")
    }
    return PrivacyScanReport(
      findings: findings,
      cookieWhitelist: cookieWhitelist.sorted(),
      runningBrowsers: BrowserKind.allCases.filter { runningBrowsers.contains($0) },
      safariFdaRestricted: safariFdaRestricted,
      totalSizeBytes: totalSize,
      totalItemCount: totalItems,
      warnings: warnings,
      durationMs: 28,
      scannedAtEpochSecs: fixedPrivacyEpochSecs
    )
  }

  /// 模拟异步执行全量隐私痕迹只读扫描。
  public func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 60)))
    }
    if let opID = operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw CancellationError()
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    let snapshot = privacyMock.lock.withLock {
      (
        custom: privacyMock.customFindings,
        whitelist: privacyMock.whitelist,
        running: privacyMock.runningBrowsers,
        restricted: privacyMock.safariFdaRestricted,
        isEmpty: privacyMock.isEmptyScenario
      )
    }
    if snapshot.isEmpty {
      return PrivacyScanReport(
        cookieWhitelist: snapshot.whitelist,
        scannedAtEpochSecs: Self.fixedPrivacyEpochSecs
      )
    }
    if let custom = snapshot.custom {
      let totalSize = custom.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let totalItems = custom.reduce(UInt64(0)) { $0 &+ $1.itemCount }
      return PrivacyScanReport(
        findings: custom,
        cookieWhitelist: snapshot.whitelist,
        runningBrowsers: BrowserKind.allCases.filter { snapshot.running.contains($0) },
        safariFdaRestricted: snapshot.restricted,
        totalSizeBytes: totalSize,
        totalItemCount: totalItems,
        warnings: snapshot.restricted
          ? ["Safari privacy directory requires Full Disk Access (permission denied)"]
          : [],
        durationMs: 22,
        scannedAtEpochSecs: Self.fixedPrivacyEpochSecs
      )
    }
    return Self.makeSamplePrivacyReport(
      safariFdaRestricted: snapshot.restricted,
      runningBrowsers: snapshot.running,
      cookieWhitelist: snapshot.whitelist
    )
  }

  /// 模拟异步执行选定隐私痕迹清理，严格跳过运行中浏览器并更新模拟剩余条目与活动历史。
  public func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport {
    guard !findingIDs.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("at least one privacy finding id is required")
    }
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 80)))
    }
    if let opID = operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw CancellationError()
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }

    let report = try await scanPrivacyTraces(operationID: nil)
    let byID = Dictionary(report.findings.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
    let state = privacyMock.lock.withLock {
      (
        running: privacyMock.runningBrowsers,
        failures: privacyMock.forcedFailureIDs
      )
    }

    let summary = evaluateMockPrivacyClean(
      findingIDs: findingIDs,
      byID: byID,
      running: state.running,
      failures: state.failures
    )

    if !dryRun {
      commitMockPrivacyClean(
        findingIDs: findingIDs,
        report: report,
        removedIDs: summary.removedIDs,
        cleanReport: summary.cleanReport
      )
    }
    return summary.cleanReport
  }

  /// 按当前模拟运行态与失败注入配置逐条评估清理回执与汇总计数。
  private func evaluateMockPrivacyClean(
    findingIDs: [String],
    byID: [String: PrivacyFinding],
    running: Set<BrowserKind>,
    failures: [String: String]
  ) -> (cleanReport: PrivacyCleanReport, removedIDs: Set<String>) {
    var outcomes: [PrivacyCleanOutcome] = []
    var warnings: [String] = []
    var cleanedCount: UInt32 = 0
    var skippedCount: UInt32 = 0
    var failedCount: UInt32 = 0
    var totalBytes: UInt64 = 0
    var removedIDs = Set<String>()

    for id in findingIDs {
      guard let finding = byID[id] else {
        failedCount &+= 1
        let msg = "unknown privacy finding id: \(id)"
        warnings.append(msg)
        outcomes.append(PrivacyCleanOutcome(findingID: id, succeeded: false, error: msg))
        continue
      }
      if let forced = failures[id] {
        failedCount &+= 1
        warnings.append("\(id): \(forced)")
        outcomes.append(PrivacyCleanOutcome(findingID: id, succeeded: false, error: forced))
        continue
      }
      if let browser = finding.browser, running.contains(browser) {
        skippedCount &+= 1
        warnings.append("\(id): \(Self.mockRunningSkipReason)")
        outcomes.append(
          PrivacyCleanOutcome(
            findingID: id,
            succeeded: false,
            preservedWhitelistedCookies: finding.whitelistedCookieCount,
            skippedReason: Self.mockRunningSkipReason
          )
        )
        continue
      }
      cleanedCount &+= 1
      totalBytes = totalBytes &+ finding.sizeBytes
      removedIDs.insert(id)
      outcomes.append(
        PrivacyCleanOutcome(
          findingID: id,
          succeeded: true,
          itemsRemoved: finding.itemCount.saturatingSubtract(finding.whitelistedCookieCount),
          bytesReclaimed: finding.sizeBytes,
          preservedWhitelistedCookies: finding.whitelistedCookieCount
        )
      )
    }

    let cleanReport = PrivacyCleanReport(
      dryRun: false,
      outcomes: outcomes,
      cleanedCount: cleanedCount,
      skippedCount: skippedCount,
      failedCount: failedCount,
      totalReclaimedBytes: totalBytes,
      warnings: warnings,
      durationMs: 18
    )
    return (cleanReport, removedIDs)
  }

  /// 在非预演清理完成后更新模拟剩余发现列表并写入操作历史记录。
  private func commitMockPrivacyClean(
    findingIDs: [String],
    report: PrivacyScanReport,
    removedIDs: Set<String>,
    cleanReport: PrivacyCleanReport
  ) {
    privacyMock.lock.withLock {
      privacyMock.cleanCallCount += 1
      privacyMock.lastCleanedIDs = findingIDs
      let base = privacyMock.customFindings ?? report.findings
      privacyMock.customFindings = base.filter { !removedIDs.contains($0.id) }
    }
    if cleanReport.cleanedCount > 0 || cleanReport.failedCount > 0 {
      let status: ActivityStatus =
        cleanReport.cleanedCount == 0 && cleanReport.failedCount > 0
        ? .failed
        : (cleanReport.failedCount > 0 || cleanReport.skippedCount > 0 ? .partial : .succeeded)
      _ = try? recordActivity(
        NewActivityEvent(
          module: .protection,
          action: "clean_privacy_traces",
          title: "隐私痕迹清理（\(cleanReport.cleanedCount) 项）",
          detail:
            "清理 \(cleanReport.cleanedCount) 项，跳过 \(cleanReport.skippedCount) 项，失败 \(cleanReport.failedCount) 项",
          reclaimedBytes: cleanReport.totalReclaimedBytes,
          itemCount: cleanReport.cleanedCount &+ cleanReport.skippedCount
            &+ cleanReport.failedCount,
          status: status
        )
      )
    }
  }

  /// 返回模拟引擎当前保存的 Cookie 站点白名单域名列表。
  public func listCookieWhitelist() throws -> [String] {
    privacyMock.lock.withLock { privacyMock.whitelist }
  }

  /// 校验并幂等添加一条模拟 Cookie 站点白名单域名。
  public func addCookieWhitelistDomain(_ domain: String) throws -> [String] {
    let normalized = try Self.validateMockCookieDomain(domain)
    return privacyMock.lock.withLock {
      if !privacyMock.whitelist.contains(normalized) {
        privacyMock.whitelist.append(normalized)
        privacyMock.whitelist.sort()
      }
      return privacyMock.whitelist
    }
  }

  /// 从模拟 Cookie 站点白名单移除指定域名并返回最新有序列表。
  public func removeCookieWhitelistDomain(_ domain: String) throws -> [String] {
    let normalized = try Self.validateMockCookieDomain(domain)
    return privacyMock.lock.withLock {
      privacyMock.whitelist.removeAll { $0 == normalized }
      return privacyMock.whitelist
    }
  }

  /// 校验模拟环境输入的 Cookie 白名单域名格式，与 Rust 领域规则保持一致。
  private static func validateMockCookieDomain(_ raw: String) throws -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let stripped = trimmed.hasPrefix(".") ? String(trimmed.dropFirst()) : trimmed
    let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
    guard !stripped.isEmpty,
      stripped.count <= 253,
      !stripped.contains(".."),
      !stripped.hasPrefix("."),
      !stripped.hasSuffix("."),
      stripped.unicodeScalars.allSatisfy({ allowed.contains($0) })
    else {
      throw OhMyMacEngineError.invalidArgument("invalid cookie whitelist domain: \(raw)")
    }
    let labels = stripped.split(separator: ".")
    let validLabels =
      (labels.count >= 2 || stripped == "localhost")
      && labels.allSatisfy { !$0.isEmpty && !$0.hasPrefix("-") && !$0.hasSuffix("-") }
      && (labels.count < 2 || (labels.last?.count ?? 0) >= 2)
    guard validLabels else {
      throw OhMyMacEngineError.invalidArgument("invalid cookie whitelist domain: \(raw)")
    }
    return stripped
  }

  /// 构造包含 Safari、Chrome（运行态）、Arc、Firefox、系统最近记录与 Wi-Fi 历史的样本条目。
  private static func makeSamplePrivacyFindings(
    safariFdaRestricted: Bool,
    runningBrowsers: Set<BrowserKind>,
    whitelistCount: UInt64
  ) -> [PrivacyFinding] {
    let protectedCount = whitelistCount * 6
    var items: [PrivacyFinding] = []
    if !safariFdaRestricted {
      items.append(
        contentsOf: makeSampleSafariFindings(
          isRunning: runningBrowsers.contains(.safari),
          protectedCount: protectedCount
        )
      )
    }
    items.append(
      contentsOf: makeSampleThirdPartyBrowserFindings(
        runningBrowsers: runningBrowsers,
        protectedCount: protectedCount
      )
    )
    items.append(contentsOf: makeSampleSystemPrivacyFindings())
    return items
  }

  /// 构造 Safari 浏览历史与受白名单保护 Cookies 的确定性样本条目。
  private static func makeSampleSafariFindings(
    isRunning: Bool,
    protectedCount: UInt64
  ) -> [PrivacyFinding] {
    [
      PrivacyFinding(
        id: "privacy:browser:safari:default:browser_history",
        category: .browserHistory,
        browser: .safari,
        profileName: "Default",
        title: "Safari · Browsing History",
        subtitle: "Default · ~/Library/Safari/History.db",
        targetPath: "/Users/demo/Library/Safari/History.db",
        sizeBytes: 14_200_000,
        itemCount: 842,
        browserRunning: isRunning,
        requiresFda: true,
        isSelectable: !isRunning
      ),
      PrivacyFinding(
        id: "privacy:browser:safari:default:browser_cookies",
        category: .browserCookies,
        browser: .safari,
        profileName: "Default",
        title: "Safari · Cookies",
        subtitle: "Default · ~/Library/Cookies/Cookies.binarycookies",
        targetPath: "/Users/demo/Library/Cookies/Cookies.binarycookies",
        sizeBytes: 3_640_000,
        itemCount: 186,
        browserRunning: isRunning,
        requiresFda: true,
        whitelistedCookieCount: min(protectedCount, 18),
        isSelectable: !isRunning
      ),
    ]
  }

  /// 构造 Chrome、Arc 与 Firefox 第三方浏览器的确定性隐私样本条目。
  private static func makeSampleThirdPartyBrowserFindings(
    runningBrowsers: Set<BrowserKind>,
    protectedCount: UInt64
  ) -> [PrivacyFinding] {
    let chromeRunning = runningBrowsers.contains(.chrome)
    let arcRunning = runningBrowsers.contains(.arc)
    let firefoxRunning = runningBrowsers.contains(.firefox)
    return [
      PrivacyFinding(
        id: "privacy:browser:chrome:default:browser_history",
        category: .browserHistory,
        browser: .chrome,
        profileName: "Default",
        title: "Google Chrome · Browsing History",
        subtitle: "Default · ~/Library/Application Support/Google/Chrome/Default/History",
        targetPath: "/Users/demo/Library/Application Support/Google/Chrome/Default/History",
        sizeBytes: 28_400_000,
        itemCount: 1_920,
        browserRunning: chromeRunning,
        isSelectable: !chromeRunning
      ),
      PrivacyFinding(
        id: "privacy:browser:chrome:default:browser_cookies",
        category: .browserCookies,
        browser: .chrome,
        profileName: "Default",
        title: "Google Chrome · Cookies",
        subtitle: "Default · ~/Library/Application Support/Google/Chrome/Default/Network/Cookies",
        targetPath: "/Users/demo/Library/Application Support/Google/Chrome/Default/Network/Cookies",
        sizeBytes: 6_200_000,
        itemCount: 412,
        browserRunning: chromeRunning,
        whitelistedCookieCount: min(protectedCount + 6, 36),
        isSelectable: !chromeRunning
      ),
      PrivacyFinding(
        id: "privacy:browser:arc:default:browser_cache",
        category: .browserCache,
        browser: .arc,
        profileName: "Default",
        title: "Arc · Cache",
        subtitle: "Default · ~/Library/Caches/company.thebrowser.Browser/Default/Cache",
        targetPath: "/Users/demo/Library/Caches/company.thebrowser.Browser/Default/Cache",
        sizeBytes: 184_000_000,
        itemCount: 1_240,
        browserRunning: arcRunning,
        isSelectable: !arcRunning
      ),
      PrivacyFinding(
        id: "privacy:browser:firefox:dev_edition:browser_cookies",
        category: .browserCookies,
        browser: .firefox,
        profileName: "dev.default-release",
        title: "Firefox · Cookies",
        subtitle:
          "dev.default-release · ~/Library/Application Support/Firefox/Profiles/dev.default-release/cookies.sqlite",
        targetPath:
          "/Users/demo/Library/Application Support/Firefox/Profiles/dev.default-release/cookies.sqlite",
        sizeBytes: 4_850_000,
        itemCount: 248,
        browserRunning: firefoxRunning,
        whitelistedCookieCount: min(protectedCount, 24),
        isSelectable: !firefoxRunning
      ),
      PrivacyFinding(
        id: "privacy:browser:firefox:dev_edition:browser_autofill",
        category: .browserAutofill,
        browser: .firefox,
        profileName: "dev.default-release",
        title: "Firefox · Autofill Data",
        subtitle:
          "dev.default-release · ~/Library/Application Support/Firefox/Profiles/dev.default-release/formhistory.sqlite",
        targetPath:
          "/Users/demo/Library/Application Support/Firefox/Profiles/dev.default-release/formhistory.sqlite",
        sizeBytes: 920_000,
        itemCount: 64,
        browserRunning: firefoxRunning,
        isSelectable: !firefoxRunning
      ),
    ]
  }

  /// 构造系统最近记录（.sfl3 / Finder plist）与首选 Wi-Fi 历史的确定性样本条目。
  private static func makeSampleSystemPrivacyFindings() -> [PrivacyFinding] {
    [
      PrivacyFinding(
        id: "privacy:recent:sfl:recent_documents",
        category: .systemRecentItems,
        title: "Recent Documents (.sfl3)",
        subtitle:
          "~/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
        targetPath:
          "/Users/demo/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
        sizeBytes: 245_760,
        itemCount: 30,
        isSelectable: true
      ),
      PrivacyFinding(
        id: "privacy:recent:finder_plist",
        category: .systemRecentItems,
        title: "Finder Recent Folders & Go-To History",
        subtitle: "~/Library/Preferences/com.apple.finder.plist",
        targetPath: "/Users/demo/Library/Preferences/com.apple.finder.plist",
        sizeBytes: 65_536,
        itemCount: 18,
        isSelectable: true
      ),
      PrivacyFinding(
        id: "privacy:wifi:en0:416972706f7274",
        category: .wifiHistory,
        title: "Airport-Free-WiFi",
        subtitle: "Preferred Wi-Fi Network (en0)",
        ssid: "Airport-Free-WiFi",
        wifiInterface: "en0",
        sizeBytes: 0,
        itemCount: 1,
        isSelectable: true
      ),
      PrivacyFinding(
        id: "privacy:wifi:en0:436f66666565",
        category: .wifiHistory,
        title: "CoffeeShop-Guest-5G",
        subtitle: "Preferred Wi-Fi Network (en0)",
        ssid: "CoffeeShop-Guest-5G",
        wifiInterface: "en0",
        sizeBytes: 0,
        itemCount: 1,
        isSelectable: true
      ),
    ]
  }
}

extension UInt64 {
  /// 执行不发生下溢的饱和减法运算。
  fileprivate func saturatingSubtract(_ rhs: UInt64) -> UInt64 {
    self > rhs ? self - rhs : 0
  }
}
