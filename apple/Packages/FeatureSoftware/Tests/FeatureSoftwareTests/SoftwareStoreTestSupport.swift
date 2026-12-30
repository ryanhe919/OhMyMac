// 软件管理测试共享离线网络桩、模拟引擎与高容量合成样本构造器。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Synchronization

/// 为测试套件提供零外网依赖的离线网络协议桩。
final class OfflineStubURLProtocol: URLProtocol, @unchecked Sendable {
  /// 拦截测试期间发起的全部网络请求。
  override class func canInit(with request: URLRequest) -> Bool { true }

  /// 原样返回规范化网络请求对象。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 立即返回空 JSON 成功响应以避免测试触发外网访问。
  override func startLoading() {
    guard let url = request.url,
      let response = HTTPURLResponse(
        url: url,
        statusCode: 200,
        httpVersion: "HTTP/1.1",
        headerFields: nil
      )
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    let body = url.host == "itunes.apple.com" ? Data("{\"results\":[]}".utf8) : Data("[]".utf8)
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: body)
    client?.urlProtocolDidFinishLoading(self)
  }

  /// 停止加载时无需额外清理操作。
  override func stopLoading() {}
}

/// 封装测试状态容器初始化所需的可选附加配置项。
struct StoreFixtureOptions {
  var updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
  var breakdowns: [SoftwareItem.ID: AppStorageBreakdown] = [:]
  var isUpgrading = false
  var upgradeItemStates: [SoftwareItem.ID: BrewUpgradeItemState] = [:]
  var activeUpgradeItemID: SoftwareItem.ID?
}

/// 构造使用离线更新检查器的软件管理测试状态容器。
@MainActor
func makeTestStore(
  items: [SoftwareItem],
  engine: (any OhMyMacEngineProtocol)? = nil,
  rulesStore: UpdateRulesStore? = nil,
  options: StoreFixtureOptions = StoreFixtureOptions()
) -> SoftwareStore {
  let config = URLSessionConfiguration.ephemeral
  config.protocolClasses = [OfflineStubURLProtocol.self]
  let session = URLSession(configuration: config)
  let resolvedEngine = engine ?? UnitTestEngine(items: items, breakdowns: options.breakdowns)
  return SoftwareStore(
    engine: resolvedEngine,
    autoRefreshOnAppear: false,
    updateChecker: UpdateCheckService(session: session),
    updateRulesStore: rulesStore,
    initialItems: items,
    initialUpdateStatuses: options.updateStatuses,
    initialBreakdowns: options.breakdowns,
    initialIsUpgrading: options.isUpgrading,
    initialUpgradeItemStates: options.upgradeItemStates,
    initialActiveUpgradeItemID: options.activeUpgradeItemID, mutationBus: WorkspaceMutationBus()
  )
}

/// 在有限轮询窗口内等待主线程异步条件成立。
@MainActor
func waitUntil(condition: () -> Bool) async {
  for _ in 0..<200 where !condition() {
    try? await Task.sleep(for: .milliseconds(10))
  }
}

/// 可记录固定调用与路径校验并支持动态切换状态的单元测试引擎。
final class UnitTestEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let lock = NSLock()
  private var itemsStorage: [SoftwareItem]
  private var outdatedStorage: [BrewOutdatedEntry]
  private var masOutdatedStorage: [MasOutdatedEntry]
  private var breakdownsStorage: [SoftwareItem.ID: AppStorageBreakdown]
  private var homebrewInstalledFlag: Bool
  private var masInstalledFlag: Bool
  private var pinShouldSucceedFlag = true
  private var pinCallsStorage: [(token: String, isCask: Bool, pin: Bool)] = []
  private var validatedPathsStorage: [String] = []

  /// 创建包含预设清单、过期条目与存储明细的单元测试引擎。
  init(
    items: [SoftwareItem],
    outdated: [BrewOutdatedEntry] = [],
    masOutdated: [MasOutdatedEntry] = [],
    breakdowns: [SoftwareItem.ID: AppStorageBreakdown] = [:],
    homebrewInstalled: Bool = true,
    masInstalled: Bool = true
  ) {
    self.itemsStorage = items
    self.outdatedStorage = outdated
    self.masOutdatedStorage = masOutdated
    self.breakdownsStorage = breakdowns
    self.homebrewInstalledFlag = homebrewInstalled
    self.masInstalledFlag = masInstalled
  }

  var pinCalls: [(token: String, isCask: Bool, pin: Bool)] {
    lock.withLock { pinCallsStorage }
  }

  var validatedPaths: [String] {
    lock.withLock { validatedPathsStorage }
  }

  /// 更新模拟引擎中的过期列表以模拟上游新版本发布。
  func setOutdatedEntries(_ entries: [BrewOutdatedEntry]) {
    lock.withLock { outdatedStorage = entries }
  }

  /// 设置版本固定接口是否返回成功。
  func setPinShouldSucceed(_ value: Bool) {
    lock.withLock { pinShouldSucceedFlag = value }
  }

  /// 返回默认健康状态快照。
  func health() -> CoreHealthInfo { MockOhMyMacEngine.defaultHealth }

  /// 返回 Homebrew 可用性标记。
  func isHomebrewInstalled() -> Bool { lock.withLock { homebrewInstalledFlag } }

  /// 返回 mas 工具可用性标记。
  func isMasInstalled() -> Bool { lock.withLock { masInstalledFlag } }

  /// 返回当前缓存的软件条目列表。
  func cachedSoftware() -> [SoftwareItem] { lock.withLock { itemsStorage } }

  /// 返回最新软件清单并上报一次完成进度事件。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    let snapshot = lock.withLock { itemsStorage }
    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "done",
        completedSteps: 2,
        totalSteps: 2,
        discoveredCount: UInt32(snapshot.count)
      )
    )
    return snapshot
  }

  /// 记录路径校验请求并拦截受保护系统路径与版本库目录。
  func validateRemovablePath(_ path: String) throws -> Bool {
    lock.withLock { validatedPathsStorage.append(path) }
    if path.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      throw OhMyMacEngineError.invalidArgument("路径不能为空")
    }
    if path.hasPrefix("/System/") || path == "/" || path == "/Applications"
      || path.contains("/.git")
    {
      throw OhMyMacEngineError.protectedPath("受保护的系统路径不可修改：\(path)")
    }
    return true
  }

  /// 返回指定应用的预置存储分解明细。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    if let existing = lock.withLock({ breakdownsStorage[appID] }) {
      return existing
    }
    return AppStorageBreakdown(
      appID: appID,
      binaryBytes: 0,
      cacheBytes: 0,
      userDataBytes: 0,
      otherBytes: 0,
      artifacts: []
    )
  }

  /// 返回空的全局空间扫描报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0,
      totalOrphanBytes: 0,
      totalQuickCleanBytes: 0,
      appCacheSummaries: [],
      orphanGroups: [],
      quickCleanItems: []
    )
  }

  /// 返回当前配置的 Homebrew 过期软件条目列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    lock.withLock { outdatedStorage }
  }

  /// 返回当前配置的 App Store 过期软件条目列表。
  func checkMasOutdated() async throws -> [MasOutdatedEntry] {
    lock.withLock { masOutdatedStorage }
  }

  /// 模拟 Homebrew 升级成功返回。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 记录固定调用并在成功时同步更新目标软件与过期条目的固定状态。
  func runBrewPin(token: String, isCask: Bool, pin: Bool) async throws -> Bool {
    lock.withLock {
      pinCallsStorage.append((token, isCask, pin))
      guard pinShouldSucceedFlag else { return false }
      itemsStorage = itemsStorage.map { item in
        guard item.brewToken == token else { return item }
        return SoftwareItem(
          id: item.id,
          name: item.name,
          bundleID: item.bundleID,
          version: item.version,
          bundleVersion: item.bundleVersion,
          source: item.source,
          installPath: item.installPath,
          diskBytes: item.diskBytes,
          isProtected: item.isProtected,
          brewToken: item.brewToken,
          installedOnRequest: item.installedOnRequest,
          isPinned: pin,
          masAppID: item.masAppID,
          codeSignStatus: item.codeSignStatus,
          signingTeamID: item.signingTeamID,
          notarizationStatus: item.notarizationStatus,
          isLegacy32Bit: item.isLegacy32Bit
        )
      }
      outdatedStorage = outdatedStorage.map { entry in
        guard entry.token == token, entry.isCask == isCask else { return entry }
        return BrewOutdatedEntry(
          token: entry.token,
          isCask: entry.isCask,
          installedVersions: entry.installedVersions,
          currentVersion: entry.currentVersion,
          pinned: pin,
          installedOnRequest: entry.installedOnRequest
        )
      }
      return true
    }
  }

  /// 模拟取消运行中的后台操作。
  func cancelOperation(operationID: String) -> Bool { true }
}

/// 封装高容量合成软件样本及其精确统计基线。
struct SyntheticCorpus {
  let items: [SoftwareItem]
  let updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus]
  let visibleCount: Int
  let transitiveCount: Int
  let countByFilter: [SoftwareFilter: Int]
  let countByChannel: [UpdateChannelFilter: Int]
  let largeOrUnusedCount: Int
  let adoptableCount: Int
  let totalInventoryBytes: UInt64
}

/// 按确定性分布构造高容量全来源多渠道合成测试样本集。
enum SyntheticCorpusBuilder {
  private static let staleEpochOffsetSeconds: TimeInterval = 140 * 24 * 3_600  // 闲置样本偏移秒数
  private static let recentEpochOffsetSeconds: TimeInterval = 2 * 24 * 3_600  // 活跃样本偏移秒数

  /// 构造指定规模的合成软件清单、更新状态映射及精确基线统计。
  static func build(count: Int) -> SyntheticCorpus {
    let now = Date()
    let staleEpoch = UInt64(
      now.addingTimeInterval(-staleEpochOffsetSeconds).timeIntervalSince1970)
    let recentEpoch = UInt64(
      now.addingTimeInterval(-recentEpochOffsetSeconds).timeIntervalSince1970)

    var items: [SoftwareItem] = []
    items.reserveCapacity(count)
    var statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
    statuses.reserveCapacity(count)
    var countByFilter: [SoftwareFilter: Int] = Dictionary(
      uniqueKeysWithValues: SoftwareFilter.allCases.map { ($0, 0) })
    var countByChannel: [UpdateChannelFilter: Int] = Dictionary(
      uniqueKeysWithValues: UpdateChannelFilter.allCases.map { ($0, 0) })
    var transitiveCount = 0
    var largeOrUnusedCount = 0
    var adoptableCount = 0
    var totalInventoryBytes: UInt64 = 0

    for idx in 0..<count {
      let item = makeItem(index: idx, staleEpoch: staleEpoch, recentEpoch: recentEpoch)
      items.append(item)
      if let status = makeStatus(for: item, index: idx) {
        statuses[item.id] = status
      }
      if item.isTransitiveFormulaDependency {
        transitiveCount += 1
        continue
      }
      countByFilter[.all, default: 0] += 1
      countByFilter[filterForSource(item.source), default: 0] += 1
      if item.isLargeOrUnused { largeOrUnusedCount += 1 }
      totalInventoryBytes = totalInventoryBytes &+ (item.diskBytes ?? 0)
      if let status = statuses[item.id] {
        accumulateChannelCounts(
          item: item,
          status: status,
          counts: &countByChannel,
          adoptableCount: &adoptableCount
        )
      }
    }

    return SyntheticCorpus(
      items: items,
      updateStatuses: statuses,
      visibleCount: count - transitiveCount,
      transitiveCount: transitiveCount,
      countByFilter: countByFilter,
      countByChannel: countByChannel,
      largeOrUnusedCount: largeOrUnusedCount,
      adoptableCount: adoptableCount,
      totalInventoryBytes: totalInventoryBytes
    )
  }

  /// 按确定性分布规则构造单条合成软件记录。
  private static func makeItem(
    index: Int,
    staleEpoch: UInt64,
    recentEpoch: UInt64
  ) -> SoftwareItem {
    let padded = String(format: "%04d", index)
    let group = String(format: "%02d", (index / 10) % 25)
    let vendor = String(format: "%03d", (index / 10) % 250)
    let version = "v\((index / 10) % 25).4.0"
    let diskBytes: UInt64? =
      switch (index / 10) % 5 {
      case 0: nil
      case 1: 0
      case 2: UInt64(50_000_000 + index * 1_000)
      case 3: UInt64(450_000_000 + index * 1_000)
      default: UInt64(1_200_000_000 + index * 2_000)
      }
    let lastUsed = (index / 10) % 7 == 0 ? staleEpoch : recentEpoch
    let pinned = (index / 10) % 10 == 6

    switch index % 10 {
    case 0, 1:
      return SoftwareItem(
        id: "mas-\(padded)", name: "App-\(padded)",
        bundleID: "com.stress.vendor\(vendor).app\(padded)", version: version, source: .appStore,
        installPath: "/Applications/Group\(group)/App-\(padded).app", diskBytes: diskBytes,
        masAppID: UInt64(100_000 + index), lastUsedEpoch: lastUsed)
    case 2, 3:
      return SoftwareItem(
        id: "ind-\(padded)", name: "App-\(padded)",
        bundleID: "com.stress.vendor\(vendor).ind\(padded)", version: version, source: .appBundle,
        installPath: "/Applications/Group\(group)/App-\(padded).app", diskBytes: diskBytes,
        lastUsedEpoch: lastUsed)
    case 4, 5:
      return SoftwareItem(
        id: "cask-\(padded)", name: "App-\(padded)",
        bundleID: "com.stress.vendor\(vendor).cask\(padded)", version: version,
        source: .homebrewCask, installPath: "/Applications/Group\(group)/App-\(padded).app",
        diskBytes: diskBytes, brewToken: "cask-\(padded)", installedOnRequest: true,
        isPinned: pinned, lastUsedEpoch: lastUsed)
    case 6, 7:
      return SoftwareItem(
        id: "form-\(padded)", name: "App-\(padded)",
        bundleID: "com.stress.vendor\(vendor).form\(padded)", version: version,
        source: .homebrewFormula, installPath: "/Applications/Group\(group)/Formula-\(padded)",
        diskBytes: diskBytes, brewToken: "formula-\(padded)", installedOnRequest: true,
        isPinned: pinned, lastUsedEpoch: lastUsed)
    case 8:
      return SoftwareItem(
        id: "dep-\(padded)", name: "Dep-\(padded)", version: version, source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/dep-\(padded)", diskBytes: diskBytes,
        brewToken: "dep-\(padded)", installedOnRequest: false)
    default:
      return SoftwareItem(
        id: "sys-\(padded)", name: "App-\(padded)",
        bundleID: "com.stress.vendor\(vendor).sys\(padded)", version: version, source: .system,
        installPath: "/Applications/Group\(group)/Sys-\(padded).app", diskBytes: diskBytes,
        isProtected: true, lastUsedEpoch: lastUsed)
    }
  }

  /// 按确定性分布为单条合成软件分配多渠道更新状态。
  private static func makeStatus(for item: SoftwareItem, index: Int) -> SoftwareUpdateStatus? {
    if item.source == .system { return nil }
    let bucket = (index / 10) % 10
    if bucket < 3 {
      return makeOutdatedStatus(for: item)
    }
    if bucket < 6 {
      let adoptToken = item.source == .appBundle && bucket == 3 ? "adopt-\(item.id)" : nil
      return .upToDate(
        latestVersion: item.version, channel: channelForSource(item.source),
        adoptableCaskToken: adoptToken)
    }
    if bucket == 6, let token = item.brewToken {
      return .pinned(
        latestVersion: "99.0.0", channel: channelForSource(item.source), token: token,
        isCask: item.source == .homebrewCask)
    }
    if bucket == 7 {
      let rule = UserUpdateRule(
        targetKey: item.stableRuleKey, appName: item.name, kind: .ignoreAll)
      return .ignored(latestVersion: "99.0.0", channel: channelForSource(item.source), rule: rule)
    }
    return .unsupported(reason: "synthetic unsupported")
  }

  /// 为待更新的合成软件生成对应渠道的可更新状态与执行方案。
  private static func makeOutdatedStatus(for item: SoftwareItem) -> SoftwareUpdateStatus {
    switch item.source {
    case .homebrewCask:
      return .updateAvailable(
        latestVersion: "99.1.0", channel: .homebrewCask,
        execution: .brewUpgrade(token: item.brewToken ?? item.id, isCask: true))
    case .homebrewFormula:
      return .updateAvailable(
        latestVersion: "99.1.0", channel: .homebrewFormula,
        execution: .brewUpgrade(token: item.brewToken ?? item.id, isCask: false))
    case .appStore:
      return .updateAvailable(
        latestVersion: "99.1.0", channel: .appStore,
        execution: .masUpgrade(appID: item.masAppID ?? 1))
    case .appBundle:
      return .updateAvailable(
        latestVersion: "99.1.0", channel: .caskCatalog,
        execution: .brewCaskAdopt(token: "adopt-\(item.id)", requiresAdmin: false))
    case .system, .unknown:
      return .systemManaged
    }
  }

  /// 累计单条合成软件在更新中心各渠道筛选分类中的基线计数。
  private static func accumulateChannelCounts(
    item: SoftwareItem,
    status: SoftwareUpdateStatus,
    counts: inout [UpdateChannelFilter: Int],
    adoptableCount: inout Int
  ) {
    if status.isUpdateAvailable {
      counts[.allOutdated, default: 0] += 1
      switch item.source {
      case .homebrewCask: counts[.brewCask, default: 0] += 1
      case .homebrewFormula: counts[.brewFormula, default: 0] += 1
      case .appStore: counts[.appStore, default: 0] += 1
      case .appBundle: counts[.independent, default: 0] += 1
      case .system, .unknown: break
      }
      return
    }
    if case .upToDate(_, _, _, let adoptToken) = status {
      counts[.upToDate, default: 0] += 1
      if item.source == .appBundle, adoptToken != nil { adoptableCount += 1 }
    } else if status.isMutedOrPinned {
      counts[.pinnedOrIgnored, default: 0] += 1
    } else if case .unsupported = status {
      counts[.unsupported, default: 0] += 1
    }
  }

  /// 将安装来源映射到对应的主来源筛选器枚举值。
  private static func filterForSource(_ source: InstallSource) -> SoftwareFilter {
    switch source {
    case .appStore: .appStore
    case .appBundle: .independent
    case .homebrewCask: .brewCask
    case .homebrewFormula: .brewFormula
    case .system: .system
    case .unknown: .all
    }
  }

  /// 将安装来源映射到默认的更新检查渠道枚举值。
  private static func channelForSource(_ source: InstallSource) -> UpdateCheckChannel {
    switch source {
    case .appStore: .appStore
    case .appBundle: .caskCatalog
    case .homebrewCask: .homebrewCask
    case .homebrewFormula: .homebrewFormula
    case .system: .system
    case .unknown: .unsupported
    }
  }
}
