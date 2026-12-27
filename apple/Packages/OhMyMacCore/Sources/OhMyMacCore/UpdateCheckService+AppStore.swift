// 提供 App Store 应用目录查询与商店更新状态评估扩展。

import Foundation

extension UpdateCheckService {
  private static let iTunesBatchSize = 20  // 单次商店接口批量查询的应用标识数量上限

  /// 映射商店接口批量查询响应的顶层容器。
  struct ITunesLookupResponse: Decodable {
    let results: [ITunesLookupItem]
  }

  /// 映射商店接口返回的单个应用版本与说明信息。
  struct ITunesLookupItem: Decodable, Sendable {
    let bundleId: String
    let version: String
    let trackId: Int?
    let releaseNotes: String?
    let currentVersionReleaseDate: String?
  }

  /// 批量查询指定应用标识在商店中的最新版本元数据。
  func fetchITunesLookup(bundleIDs: [String]) async -> [String: ITunesLookupItem] {
    guard !bundleIDs.isEmpty else { return [:] }
    var found: [String: ITunesLookupItem] = [:]

    let cnMatches = await queryITunesRegion(bundleIDs: bundleIDs, country: "cn")
    for (key, value) in cnMatches {
      found[key] = value
    }

    let missing = bundleIDs.filter { found[$0.lowercased()] == nil }
    if !missing.isEmpty {
      let usMatches = await queryITunesRegion(bundleIDs: missing, country: "us")
      for (key, value) in usMatches where found[key] == nil {
        found[key] = value
      }
    }
    return found
  }

  /// 汇总全部商店来源应用的更新检查结果。
  func evaluateAppStoreUpdates(
    for items: [SoftwareItem],
    cliOutdated: [MasOutdatedEntry],
    lookup: [String: ITunesLookupItem],
    hasMas: Bool,
    rulesStore: UpdateRulesStore?
  ) -> [SoftwareItem.ID: SoftwareUpdateStatus] {
    let masByID: [UInt64: MasOutdatedEntry] = Dictionary(
      cliOutdated.map { ($0.appID, $0) },
      uniquingKeysWith: { existing, _ in existing }
    )
    let masByName: [String: MasOutdatedEntry] = Dictionary(
      cliOutdated.map { ($0.name.lowercased(), $0) },
      uniquingKeysWith: { existing, _ in existing }
    )

    var results: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
    for item in items {
      let bundleID = item.bundleID?.lowercased() ?? ""
      let storeInfo = lookup[bundleID]
      let cliEntry = item.masAppID.flatMap { masByID[$0] } ?? masByName[item.name.lowercased()]
      results[item.id] = evaluateSingleAppStoreItem(
        item,
        cliEntry: cliEntry,
        storeInfo: storeInfo,
        hasMas: hasMas,
        rulesStore: rulesStore
      )
    }
    return results
  }

  /// 结合命令行检测结果与商店接口元数据评估单个商店应用的更新状态。
  private func evaluateSingleAppStoreItem(
    _ item: SoftwareItem,
    cliEntry: MasOutdatedEntry?,
    storeInfo: ITunesLookupItem?,
    hasMas: Bool,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    if let cliEntry {
      if let rule = rulesStore?.matchesIgnoreRule(
        for: item.stableRuleKey,
        latestVersion: cliEntry.latestVersion
      ) {
        return .ignored(latestVersion: cliEntry.latestVersion, channel: .appStore, rule: rule)
      }
      let storeURL = URL(string: "macappstore://itunes.apple.com/app/id\(cliEntry.appID)")
      return .updateAvailable(
        latestVersion: cliEntry.latestVersion,
        channel: .appStore,
        releaseNotes: storeInfo?.releaseNotes,
        releaseDate: formatISODate(storeInfo?.currentVersionReleaseDate),
        actionURL: storeURL,
        execution: .masUpgrade(appID: cliEntry.appID)
      )
    }

    if let storeInfo {
      return evaluateStoreLookupMatch(
        item: item,
        storeInfo: storeInfo,
        hasMas: hasMas,
        rulesStore: rulesStore
      )
    }

    if hasMas && item.masAppID != nil {
      return .upToDate(latestVersion: item.version, channel: .appStore)
    }
    return .unsupported(reason: L10n.tr("updateCheck.appStoreNotFound"))
  }

  /// 基于商店元数据判断应用是否存在可安装的新版本。
  private func evaluateStoreLookupMatch(
    item: SoftwareItem,
    storeInfo: ITunesLookupItem,
    hasMas: Bool,
    rulesStore: UpdateRulesStore?
  ) -> SoftwareUpdateStatus {
    let installed = item.version ?? ""
    guard !installed.isEmpty && VersionComparator.isNewer(storeInfo.version, than: installed) else {
      return .upToDate(latestVersion: storeInfo.version, channel: .appStore)
    }

    if let rule = rulesStore?.matchesIgnoreRule(
      for: item.stableRuleKey,
      latestVersion: storeInfo.version
    ) {
      return .ignored(latestVersion: storeInfo.version, channel: .appStore, rule: rule)
    }

    let resolvedTrackID = item.masAppID ?? storeInfo.trackId.map(UInt64.init)
    let storeURL =
      resolvedTrackID.flatMap { URL(string: "macappstore://itunes.apple.com/app/id\($0)") }
      ?? URL(string: "macappstore://showUpdatesPage")
    let execution: UpdateExecutionPlan
    if hasMas, let resolvedTrackID {
      execution = .masUpgrade(appID: resolvedTrackID)
    } else {
      execution = .openExternal
    }

    return .updateAvailable(
      latestVersion: storeInfo.version,
      channel: .appStore,
      releaseNotes: storeInfo.releaseNotes,
      releaseDate: formatISODate(storeInfo.currentVersionReleaseDate),
      actionURL: storeURL,
      execution: execution
    )
  }

  /// 按指定国家区域分批拉取商店应用元数据。
  private func queryITunesRegion(
    bundleIDs: [String],
    country: String
  ) async -> [String: ITunesLookupItem] {
    var result: [String: ITunesLookupItem] = [:]
    for chunkStart in stride(from: 0, to: bundleIDs.count, by: Self.iTunesBatchSize) {
      let chunkEnd = min(chunkStart + Self.iTunesBatchSize, bundleIDs.count)
      let chunk = Array(bundleIDs[chunkStart..<chunkEnd])
      let items = await fetchITunesBatch(bundleIDs: chunk, country: country)
      for item in items {
        result[item.bundleId.lowercased()] = item
      }
    }
    return result
  }

  /// 请求单批商店查询接口并解码返回结果列表。
  private func fetchITunesBatch(bundleIDs: [String], country: String) async -> [ITunesLookupItem] {
    var components = URLComponents(string: "https://itunes.apple.com/lookup")
    components?.queryItems = [
      URLQueryItem(name: "bundleId", value: bundleIDs.joined(separator: ",")),
      URLQueryItem(name: "country", value: country),
      URLQueryItem(name: "entity", value: "macSoftware"),
    ]
    guard let url = components?.url else { return [] }
    do {
      let (data, http) = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: url),
        maxBytes: UpdaterNetworkGuard.defaultMetadataMaxBytes
      )
      guard (200..<300).contains(http.statusCode) else {
        return []
      }
      return try JSONDecoder().decode(ITunesLookupResponse.self, from: data).results
    } catch {
      return []
    }
  }

  /// 将标准时间字符串格式化为简洁的日期展示文本。
  private func formatISODate(_ raw: String?) -> String? {
    guard let raw, !raw.isEmpty else { return nil }
    let iso = ISO8601DateFormatter()
    guard let date = iso.date(from: raw) else { return raw }
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "zh_CN")
    formatter.dateFormat = "yyyy-MM-dd"
    return formatter.string(from: date)
  }
}
