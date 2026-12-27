// 协调多渠道软件更新检查并汇总 Homebrew、App Store 与独立应用的更新状态。

import Foundation

/// 负责聚合多来源软件更新检查并结合用户规则生成最终更新状态的服务。
public actor UpdateCheckService {
  /// 封装独立应用更新评估所需的共享上下文数据。
  private struct IndependentEvaluationContext {
    let hasBrew: Bool
    let caskCatalog: [String: [PublicCaskRecord]]
    let sparkleReleases: [SoftwareItem.ID: SparkleRelease]
    let rulesStore: UpdateRulesStore?
  }

  let session: URLSession
  var cachedCaskCatalog: (fetchedAt: Date, byAppFilename: [String: [PublicCaskRecord]])?

  /// 创建使用自定义或默认带重定向防降级与 SSRF 守卫的临时网络会话的更新检查服务。
  public init(session: URLSession? = nil) {
    if let session {
      self.session = session
    } else {
      let config = URLSessionConfiguration.ephemeral
      config.timeoutIntervalForRequest = 15
      config.timeoutIntervalForResource = 60
      config.waitsForConnectivity = false
      config.urlCache = nil
      config.httpCookieStorage = nil
      config.httpShouldSetCookies = false
      let delegate = UpdaterRedirectSecurityDelegate(allowHTTP: false)
      self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }
  }

  /// 并发查询全部受支持更新渠道并返回各软件项的最终更新状态映射。
  public func checkUpdates(
    for items: [SoftwareItem],
    engine: any OhMyMacEngineProtocol,
    greedyBrew: Bool = true,
    rulesStore: UpdateRulesStore? = nil
  ) async -> [SoftwareItem.ID: SoftwareUpdateStatus] {
    var results: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
    let hasBrew = engine.isHomebrewInstalled()
    let hasMas = engine.isMasInstalled()

    for item in items where item.source == .system {
      results[item.id] = .systemManaged
    }

    async let brewTask: [BrewOutdatedEntry] =
      hasBrew
      ? ((try? await engine.checkBrewOutdated(greedy: greedyBrew)) ?? [])
      : []
    async let masCLITask: [MasOutdatedEntry] =
      hasMas
      ? ((try? await engine.checkMasOutdated()) ?? [])
      : []

    let masApps = items.filter { $0.source == .appStore && $0.bundleID != nil }
    async let masLookupTask: [String: ITunesLookupItem] = fetchITunesLookup(
      bundleIDs: masApps.compactMap(\.bundleID)
    )

    let sparkleApps = items.filter {
      $0.source != .system && $0.source != .appStore && $0.sparkleFeedURL != nil
    }
    async let sparkleTask: [SoftwareItem.ID: SparkleRelease] = fetchSparkleFeeds(for: sparkleApps)

    let independentApps = items.filter {
      $0.source == .appBundle && $0.installPath.hasSuffix(".app")
    }
    let needsCatalog =
      hasBrew
      ? !independentApps.isEmpty
      : independentApps.contains(where: { $0.sparkleFeedURL == nil })
    async let catalogTask: [String: [PublicCaskRecord]] =
      needsCatalog ? fetchPublicCaskCatalog() : [:]

    let (brewOutdated, masCLIOutdated, masLookup, sparkleReleases, caskCatalog) = await (
      brewTask, masCLITask, masLookupTask, sparkleTask, catalogTask
    )

    let brewResults = evaluateHomebrewUpdates(
      for: items,
      outdatedEntries: brewOutdated,
      sparkleReleases: sparkleReleases,
      rulesStore: rulesStore
    )
    results.merge(brewResults) { _, new in new }

    let masResults = evaluateAppStoreUpdates(
      for: masApps,
      cliOutdated: masCLIOutdated,
      lookup: masLookup,
      hasMas: hasMas,
      rulesStore: rulesStore
    )
    results.merge(masResults) { _, new in new }

    let context = IndependentEvaluationContext(
      hasBrew: hasBrew,
      caskCatalog: caskCatalog,
      sparkleReleases: sparkleReleases,
      rulesStore: rulesStore
    )
    for item in items where results[item.id] == nil {
      results[item.id] = evaluateIndependentItem(item, context: context)
    }

    return results
  }

  /// 汇总所有由 Homebrew 管理的软件项更新状态。
  private func evaluateHomebrewUpdates(
    for items: [SoftwareItem],
    outdatedEntries: [BrewOutdatedEntry],
    sparkleReleases: [SoftwareItem.ID: SparkleRelease],
    rulesStore: UpdateRulesStore?
  ) -> [SoftwareItem.ID: SoftwareUpdateStatus] {
    let outdatedByKey = indexBrewOutdatedEntries(outdatedEntries)
    var results: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
    for item in items where item.source == .homebrewCask || item.source == .homebrewFormula {
      results[item.id] = evaluateHomebrewItem(
        item,
        outdatedByKey: outdatedByKey,
        sparkleReleases: sparkleReleases,
        rulesStore: rulesStore
      )
    }
    return results
  }

  /// 为 Homebrew 过期条目建立去重后的全名与短名查询索引。
  private func indexBrewOutdatedEntries(
    _ entries: [BrewOutdatedEntry]
  ) -> [String: BrewOutdatedEntry] {
    var outdatedByKey: [String: BrewOutdatedEntry] = [:]
    for entry in entries {
      let prefix = entry.isCask ? "cask" : "formula"
      let fullKey = "\(prefix):\(entry.token.lowercased())"
      outdatedByKey[fullKey] = outdatedByKey[fullKey] ?? entry
      if let shortToken = entry.token.split(separator: "/").last {
        let shortKey = "\(prefix):\(shortToken.lowercased())"
        outdatedByKey[shortKey] = outdatedByKey[shortKey] ?? entry
      }
    }
    return outdatedByKey
  }

  /// 评估单个 Homebrew 软件包或应用的更新状态。
  private func evaluateHomebrewItem(
    _ item: SoftwareItem,
    outdatedByKey: [String: BrewOutdatedEntry],
    sparkleReleases: [SoftwareItem.ID: SparkleRelease],
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    let isCask = item.source == .homebrewCask
    let channel: UpdateCheckChannel = isCask ? .homebrewCask : .homebrewFormula
    let token = item.brewToken ?? item.name
    let key = "\(isCask ? "cask" : "formula"):\(token.lowercased())"

    if let entry = outdatedByKey[key] {
      return evaluateOutdatedBrewEntry(
        item: item,
        entry: entry,
        token: token,
        channel: channel,
        rulesStore: rulesStore
      )
    }

    if item.isPinned {
      return .pinned(latestVersion: item.version, channel: channel, token: token, isCask: isCask)
    }

    if let sparkle = sparkleReleases[item.id],
      Self.isSparkleReleaseNewer(sparkle, than: item)
    {
      return resolveSparkleUpdateOrIgnore(for: item, sparkle: sparkle, rulesStore: rulesStore)
    }
    return .upToDate(latestVersion: item.version, channel: channel)
  }

  /// 结合固定状态、忽略规则与本地领先版本校验生成 Homebrew 过期项状态。
  private func evaluateOutdatedBrewEntry(
    item: SoftwareItem,
    entry: BrewOutdatedEntry,
    token: String,
    channel: UpdateCheckChannel,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    let isCask = item.source == .homebrewCask
    if entry.pinned || item.isPinned {
      return .pinned(
        latestVersion: entry.currentVersion,
        channel: channel,
        token: token,
        isCask: isCask
      )
    }
    if let rule = rulesStore?.matchesIgnoreRule(
      for: item.stableRuleKey,
      latestVersion: entry.currentVersion
    ) {
      return .ignored(latestVersion: entry.currentVersion, channel: channel, rule: rule)
    }

    let installedVer = item.version ?? entry.installedVersions.last ?? ""
    if isCask && !installedVer.isEmpty
      && !VersionComparator.isNewer(entry.currentVersion, than: installedVer)
    {
      return .upToDate(
        latestVersion: installedVer,
        channel: channel,
        note: L10n.tr("updateCheck.localAhead")
      )
    }

    return .updateAvailable(
      latestVersion: entry.currentVersion,
      channel: channel,
      releaseNotes: nil,
      releaseDate: nil,
      actionURL: nil,
      execution: .brewUpgrade(token: token, isCask: isCask)
    )
  }

  /// 按当前环境是否存在 Homebrew 分流评估独立应用的更新渠道。
  private func evaluateIndependentItem(
    _ item: SoftwareItem,
    context: IndependentEvaluationContext
  ) -> SoftwareUpdateStatus {
    guard item.source == .appBundle else {
      return .unsupported(reason: L10n.tr("updateCheck.sourceUnsupported"))
    }

    let fileName = URL(fileURLWithPath: item.installPath).lastPathComponent.lowercased()
    let caskCandidate = Self.selectVerifiedCask(
      for: item,
      candidates: context.caskCatalog[fileName] ?? []
    )
    let sparkleRelease = context.sparkleReleases[item.id]

    if context.hasBrew {
      return evaluateIndependentWithBrew(
        item,
        caskCandidate: caskCandidate,
        sparkleRelease: sparkleRelease,
        rulesStore: context.rulesStore
      )
    }
    return evaluateIndependentWithoutBrew(
      item,
      caskCandidate: caskCandidate,
      sparkleRelease: sparkleRelease,
      rulesStore: context.rulesStore
    )
  }

  /// 在已安装 Homebrew 环境下按目录优先、直连回退策略评估独立应用更新。
  private func evaluateIndependentWithBrew(
    _ item: SoftwareItem,
    caskCandidate: PublicCaskRecord?,
    sparkleRelease: SparkleRelease?,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    if let record = caskCandidate {
      let latest = record.cleanVersion
      if Self.isCaskVersionNewer(
        record,
        installedShort: item.version ?? "",
        installedBuild: item.bundleVersion
      ) {
        if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: latest)
        {
          return .ignored(latestVersion: latest, channel: .caskCatalog, rule: rule)
        }
        return .updateAvailable(
          latestVersion: latest,
          channel: .caskCatalog,
          releaseNotes: record.desc,
          releaseDate: nil,
          actionURL: Self.validatedHTTPSURL(record.homepage),
          execution: .brewCaskAdopt(
            token: record.token,
            requiresAdmin: record.requiresAdmin,
            forceOverwrite: true
          )
        )
      }

      if let sparkle = sparkleRelease, Self.isSparkleReleaseNewer(sparkle, than: item) {
        return resolveSparkleUpdateOrIgnore(for: item, sparkle: sparkle, rulesStore: rulesStore)
      }
      return .upToDate(
        latestVersion: latest.isEmpty ? item.version : latest,
        channel: .caskCatalog,
        note: L10n.tr("updateCheck.adoptableNote", record.token),
        adoptableCaskToken: record.token
      )
    }

    if let sparkle = sparkleRelease {
      return resolveSparkleCandidate(for: item, sparkle: sparkle, rulesStore: rulesStore)
    }
    return .unsupported(reason: L10n.tr("updateCheck.noSourceWithBrew"))
  }

  /// 在未安装 Homebrew 环境下按直连优先、只读目录回退策略评估独立应用更新。
  private func evaluateIndependentWithoutBrew(
    _ item: SoftwareItem,
    caskCandidate: PublicCaskRecord?,
    sparkleRelease: SparkleRelease?,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    if let sparkle = sparkleRelease {
      return resolveSparkleCandidate(for: item, sparkle: sparkle, rulesStore: rulesStore)
    }

    if let record = caskCandidate {
      return resolveReadOnlyCaskStatus(for: item, record: record, rulesStore: rulesStore)
    }
    return .unsupported(reason: L10n.tr("updateCheck.noSparkleSource"))
  }

  /// 将独立应用的直连订阅解析结果转换为可更新、已忽略或最新状态。
  private func resolveSparkleCandidate(
    for item: SoftwareItem,
    sparkle: SparkleRelease,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    if Self.isSparkleReleaseNewer(sparkle, than: item) {
      return resolveSparkleUpdateOrIgnore(for: item, sparkle: sparkle, rulesStore: rulesStore)
    }
    return .upToDate(latestVersion: sparkle.displayVersion, channel: .sparkle)
  }

  /// 结合忽略规则将较新的直连版本转换为对应更新状态。
  private func resolveSparkleUpdateOrIgnore(
    for item: SoftwareItem,
    sparkle: SparkleRelease,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    if let rule = rulesStore?.matchesIgnoreRule(
      for: item.stableRuleKey,
      latestVersion: sparkle.displayVersion
    ) {
      return .ignored(latestVersion: sparkle.displayVersion, channel: .sparkle, rule: rule)
    }
    return Self.makeSparkleUpdateStatus(sparkle)
  }

  /// 在无包管理器环境下基于公开目录生成只读版本提醒状态。
  private func resolveReadOnlyCaskStatus(
    for item: SoftwareItem,
    record: PublicCaskRecord,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    let latest = record.cleanVersion
    guard
      Self.isCaskVersionNewer(
        record,
        installedShort: item.version ?? "",
        installedBuild: item.bundleVersion
      )
    else {
      return .upToDate(latestVersion: latest.isEmpty ? item.version : latest, channel: .caskCatalog)
    }

    if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: latest) {
      return .ignored(latestVersion: latest, channel: .caskCatalog, rule: rule)
    }

    let note = [
      record.desc,
      L10n.tr("updateCheck.noBrewFallbackNote"),
    ]
    .compactMap { $0 }
    .filter { !$0.isEmpty }
    .joined(separator: "\n")

    return .updateAvailable(
      latestVersion: latest,
      channel: .caskCatalog,
      releaseNotes: note,
      releaseDate: nil,
      actionURL: Self.validatedHTTPSURL(record.homepage),
      execution: .openExternal
    )
  }
}
