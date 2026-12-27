// 提供 Homebrew 公开 Cask 目录拉取、解析、身份核验与版本比较扩展。

import Foundation

extension UpdateCheckService {
  private static let catalogCacheTTLSeconds: TimeInterval = 1800  // 公开目录内存缓存有效时长秒数
  private static let minimumMatchScore = 45  // 候选目录记录通过身份匹配所需的最低分值
  private static let minimumNumericBuildLength = 4  // 判定纯数字构建号所需的最小字符长度

  /// 表示从公开目录解析出的单个应用配方元数据。
  public struct PublicCaskRecord: Equatable, Sendable {
    public let token: String
    public let names: [String]
    public let version: String
    public let desc: String?
    public let homepage: String?
    public let requiresAdmin: Bool
    public let quitBundleIDs: [String]
    public let identityTokensLowercased: Set<String>
    public let identityCorpusLowercased: String

    /// 创建包含身份线索与版本信息的公开目录记录。
    public init(
      token: String,
      names: [String],
      version: String,
      desc: String? = nil,
      homepage: String? = nil,
      requiresAdmin: Bool = false,
      quitBundleIDs: [String] = [],
      identityTokensLowercased: Set<String> = [],
      identityCorpusLowercased: String = ""
    ) {
      self.token = token
      self.names = names
      self.version = version
      self.desc = desc
      self.homepage = homepage
      self.requiresAdmin = requiresAdmin
      self.quitBundleIDs = quitBundleIDs
      self.identityTokensLowercased = identityTokensLowercased
      self.identityCorpusLowercased = identityCorpusLowercased
    }

    /// 返回剔除附加构建标识后的主版本号字符串。
    public var cleanVersion: String {
      let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
      if trimmed.lowercased() == "latest" { return "" }
      if let comma = trimmed.firstIndex(of: ",") {
        return String(trimmed[..<comma])
      }
      return trimmed
    }

    /// 返回版本号中逗号分隔的附加构建标识列表。
    public var extraVersionComponents: [String] {
      let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
      let parts = trimmed.split(separator: ",").map {
        String($0).trimmingCharacters(in: .whitespacesAndNewlines)
      }
      return parts.count > 1 ? Array(parts.dropFirst()) : []
    }

    /// 判断配方标识符是否对应预发布或特定固定版本频道。
    public var isPrereleaseOrVersionedToken: Bool {
      let lower = token.lowercased()
      if lower.contains("@") { return true }
      let suffixes = [
        "-beta", "-nightly", "-canary", "-preview", "-dev", "-eap", "-insiders", "-lts",
      ]
      return suffixes.contains { lower.hasSuffix($0) }
    }
  }

  /// 封装本地应用用于防跨厂商冲突核验的身份特征。
  private struct LocalVendorIdentity {
    let bundleID: String?
    let name: String
    let wantsVariant: Bool
    let vendorPrefix: String?
    let vendorLabel: String?
  }

  /// 比较目录配方版本与本地已安装主版本号及构建号以判断是否可升级。
  static func isCaskVersionNewer(
    _ record: PublicCaskRecord,
    installedShort: String,
    installedBuild: String?
  ) -> Bool {
    let latest = record.cleanVersion
    let short = installedShort.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !short.isEmpty, !latest.isEmpty else { return false }

    if let rawBuild = installedBuild?.trimmingCharacters(in: .whitespacesAndNewlines),
      !rawBuild.isEmpty
    {
      if rawBuild != short {
        let combined = "\(short).\(rawBuild)"
        if VersionComparator.compare(latest, combined) != .orderedDescending {
          return false
        }
      }
      let isNumericBuild =
        rawBuild.count >= minimumNumericBuildLength && rawBuild.allSatisfy(\.isNumber)
      if isNumericBuild,
        record.extraVersionComponents.contains(rawBuild),
        latest.hasPrefix(short)
      {
        return false
      }
    }

    return VersionComparator.isNewer(latest, than: short)
  }

  /// 从同名候选配方中选出通过严格身份校验的最佳匹配记录。
  static func selectVerifiedCask(
    for item: SoftwareItem,
    candidates: [PublicCaskRecord]
  ) -> PublicCaskRecord? {
    guard !candidates.isEmpty else { return nil }
    let identity = extractLocalVendorIdentity(for: item)
    let scored = candidates.compactMap { record -> (record: PublicCaskRecord, score: Int)? in
      guard let score = scoreCaskCandidate(record, identity: identity) else { return nil }
      return (record, score)
    }

    return scored.max { lhs, rhs in
      if lhs.score != rhs.score { return lhs.score < rhs.score }
      return lhs.record.token.count > rhs.record.token.count
    }?.record
  }

  /// 获取带内存缓存的公开应用目录映射表。
  func fetchPublicCaskCatalog() async -> [String: [PublicCaskRecord]] {
    if let cached = cachedCaskCatalog,
      Date().timeIntervalSince(cached.fetchedAt) < Self.catalogCacheTTLSeconds
    {
      return cached.byAppFilename
    }
    guard let url = URL(string: "https://formulae.brew.sh/api/cask.json") else {
      return cachedCaskCatalog?.byAppFilename ?? [:]
    }
    do {
      let (data, http) = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: url),
        maxBytes: UpdaterNetworkGuard.defaultCatalogMaxBytes
      )
      guard (200..<300).contains(http.statusCode) else {
        return cachedCaskCatalog?.byAppFilename ?? [:]
      }
      let parsed = Self.parsePublicCaskCatalogJSON(data)
      if !parsed.isEmpty {
        cachedCaskCatalog = (Date(), parsed)
        return parsed
      }
      return cachedCaskCatalog?.byAppFilename ?? [:]
    } catch {
      return cachedCaskCatalog?.byAppFilename ?? [:]
    }
  }

  /// 解析公开应用目录数据并按应用包文件名建立候选索引。
  static func parsePublicCaskCatalogJSON(_ data: Data) -> [String: [PublicCaskRecord]] {
    guard let raw = try? JSONSerialization.jsonObject(with: data),
      let list = raw as? [[String: Any]]
    else { return [:] }

    var byApp: [String: [PublicCaskRecord]] = [:]
    for entry in list {
      guard let parsed = parseSingleCaskEntry(entry) else { continue }
      for key in Set(parsed.appNames) {
        byApp[key, default: []].append(parsed.record)
      }
    }
    return byApp
  }

  /// 提取本地应用的标识、名称与厂商前缀以便进行身份核验。
  private static func extractLocalVendorIdentity(for item: SoftwareItem) -> LocalVendorIdentity {
    let localBid = item.bundleID?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let localName = item.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let wantsVariant = looksLikeChannelVariant(name: localName, bundleID: localBid)

    var vendorPrefix: String?
    var vendorLabel: String?
    if let localBid {
      let parts = localBid.split(separator: ".").map(String.init)
      if parts.count >= 2 {
        vendorPrefix = "\(parts[0]).\(parts[1])"
        let generic = Set([
          "apple", "github", "electron", "google", "todesktop", "install4j", "mac", "app",
          "desktop",
        ])
        if parts[1].count >= 4 && !generic.contains(parts[1]) {
          vendorLabel = parts[1]
        }
      }
    }

    return LocalVendorIdentity(
      bundleID: localBid,
      name: localName,
      wantsVariant: wantsVariant,
      vendorPrefix: vendorPrefix,
      vendorLabel: vendorLabel
    )
  }

  /// 校验候选目录记录的身份一致性并计算匹配置信度分值。
  private static func scoreCaskCandidate(
    _ record: PublicCaskRecord,
    identity: LocalVendorIdentity
  ) -> Int? {
    let corpus = record.identityCorpusLowercased
    let homepageHost = record.homepage.flatMap(URL.init(string:))?.host?.lowercased() ?? ""

    let exactBidMatch = matchesExactBundleID(record: record, bundleID: identity.bundleID)
    let vendorInCorpus =
      identity.vendorPrefix.map { containsTokenBoundary(corpus, token: $0) } ?? false
    let vendorInHost = identity.vendorLabel.map { homepageHost.contains($0) } ?? false
    let exactNameMatch = record.names.contains { $0.lowercased() == identity.name }

    if let localBid = identity.bundleID {
      if !record.quitBundleIDs.isEmpty, !exactBidMatch, !vendorInCorpus, !vendorInHost {
        let quitMatchesVendor = record.quitBundleIDs.contains { quitID in
          let lower = quitID.lowercased()
          if lower == localBid { return true }
          return identity.vendorPrefix.map { lower.hasPrefix($0 + ".") } ?? false
        }
        if !quitMatchesVendor { return nil }
      }
      if !exactBidMatch && !vendorInCorpus && !vendorInHost {
        return nil
      }
    }

    var score = 0
    if exactBidMatch { score += 100 }
    if vendorInCorpus { score += 60 }
    if vendorInHost { score += 45 }
    if exactNameMatch { score += 30 }

    guard score >= minimumMatchScore || (identity.bundleID == nil && exactNameMatch) else {
      return nil
    }

    if !identity.wantsVariant && !record.isPrereleaseOrVersionedToken {
      score += 40
    } else if identity.wantsVariant && record.isPrereleaseOrVersionedToken {
      score += 20
    }
    return score
  }

  /// 检查候选目录记录是否精确包含目标应用标识。
  private static func matchesExactBundleID(
    record: PublicCaskRecord,
    bundleID: String?
  ) -> Bool {
    guard let bundleID else { return false }
    if record.identityTokensLowercased.contains(bundleID) { return true }
    return containsTokenBoundary(record.identityCorpusLowercased, token: bundleID)
  }

  /// 检查语料文本中是否存在按标识符边界完整匹配的目标词元。
  private static func containsTokenBoundary(_ corpus: String, token: String) -> Bool {
    guard !token.isEmpty else { return false }
    var searchRange = corpus.startIndex..<corpus.endIndex
    while let found = corpus.range(of: token, range: searchRange) {
      let leftOK = isLeftTokenBoundary(in: corpus, index: found.lowerBound)
      let rightOK = isRightTokenBoundary(in: corpus, index: found.upperBound)
      if leftOK && rightOK { return true }
      searchRange = found.upperBound..<corpus.endIndex
    }
    return false
  }

  /// 判断匹配起点左侧是否处于非标识符字符边界。
  private static func isLeftTokenBoundary(in text: String, index: String.Index) -> Bool {
    if index == text.startIndex { return true }
    let prev = text[text.index(before: index)]
    return !(prev.isLetter || prev.isNumber || prev == "." || prev == "-" || prev == "_")
  }

  /// 判断匹配终点右侧是否处于非标识符字符边界。
  private static func isRightTokenBoundary(in text: String, index: String.Index) -> Bool {
    if index == text.endIndex { return true }
    let next = text[index]
    return !(next.isLetter || next.isNumber || next == "-" || next == "_")
  }

  /// 解析单个目录条目字典并提取其关联应用名称与标准化记录。
  private static func parseSingleCaskEntry(
    _ entry: [String: Any]
  ) -> (appNames: [String], record: PublicCaskRecord)? {
    if (entry["disabled"] as? Bool) == true || (entry["deprecated"] as? Bool) == true {
      return nil
    }
    guard let token = entry["token"] as? String,
      let version = entry["version"] as? String,
      version.lowercased() != "latest",
      let artifacts = entry["artifacts"] as? [[String: Any]]
    else { return nil }

    let names = entry["name"] as? [String] ?? []
    let desc = entry["desc"] as? String
    let homepage = entry["homepage"] as? String

    var appFileNames: [String] = []
    var requiresAdmin = false
    var quitBundleIDs: [String] = []
    var identityTokens = Set<String>()
    var corpusParts: [String] = [token]
    corpusParts.append(contentsOf: names)
    if let homepage { corpusParts.append(homepage) }

    for artifact in artifacts {
      appFileNames.append(contentsOf: extractArtifactAppNames(from: artifact))
      if artifact["pkg"] != nil || artifact["installer"] != nil {
        requiresAdmin = true
      }
      if let uninstall = artifact["uninstall"] {
        let uninstallNeedsAdmin = inspectUninstallArtifact(
          uninstall,
          corpusParts: &corpusParts,
          identityTokens: &identityTokens,
          quitBundleIDs: &quitBundleIDs
        )
        requiresAdmin = requiresAdmin || uninstallNeedsAdmin
      }
      if let zap = artifact["zap"] {
        collectStrings(from: zap, into: &corpusParts, tokens: &identityTokens)
      }
    }

    guard !appFileNames.isEmpty else { return nil }
    let record = PublicCaskRecord(
      token: token,
      names: names,
      version: version,
      desc: desc,
      homepage: homepage,
      requiresAdmin: requiresAdmin,
      quitBundleIDs: quitBundleIDs,
      identityTokensLowercased: identityTokens,
      identityCorpusLowercased: corpusParts.joined(separator: " ").lowercased()
    )
    return (appFileNames, record)
  }

  /// 从单个构建产物声明中提取所有目标应用包文件名。
  private static func extractArtifactAppNames(from artifact: [String: Any]) -> [String] {
    guard let apps = artifact["app"] as? [Any] else { return [] }
    var names: [String] = []
    for app in apps {
      if let name = app as? String {
        names.append(URL(fileURLWithPath: name).lastPathComponent.lowercased())
      } else if let pair = app as? [Any], !pair.isEmpty {
        names.append(contentsOf: extractRenamedAppPair(pair))
      }
    }
    return names
  }

  /// 解析带重命名目标配置的应用产物数组条目。
  private static func extractRenamedAppPair(_ pair: [Any]) -> [String] {
    if pair.count > 1,
      let opts = pair[1] as? [String: Any],
      let target = opts["target"] as? String
    {
      return [URL(fileURLWithPath: target).lastPathComponent.lowercased()]
    }
    if let first = pair[0] as? String {
      return [URL(fileURLWithPath: first).lastPathComponent.lowercased()]
    }
    return []
  }

  /// 解析卸载声明中的退出标识、语料词元并判断是否需要管理员权限。
  private static func inspectUninstallArtifact(
    _ uninstall: Any,
    corpusParts: inout [String],
    identityTokens: inout Set<String>,
    quitBundleIDs: inout [String]
  ) -> Bool {
    collectStrings(from: uninstall, into: &corpusParts, tokens: &identityTokens)
    guard let entries = uninstall as? [[String: Any]] else { return false }

    var requiresAdmin = false
    for entry in entries {
      if requiresAdminForUninstallEntry(entry) {
        requiresAdmin = true
      }
      if let quit = entry["quit"] as? String {
        quitBundleIDs.append(quit)
        identityTokens.insert(quit.lowercased())
      } else if let quits = entry["quit"] as? [String] {
        quitBundleIDs.append(contentsOf: quits)
        for quit in quits {
          identityTokens.insert(quit.lowercased())
        }
      }
    }
    return requiresAdmin
  }

  /// 判断单条卸载配置是否涉及系统级目录或特权操作。
  private static func requiresAdminForUninstallEntry(_ entry: [String: Any]) -> Bool {
    if entry["pkgutil"] != nil || entry["script"] != nil || entry["early_script"] != nil
      || entry["kext"] != nil
    {
      return true
    }
    for key in ["delete", "rmdir"] {
      var paths: [String] = []
      if let single = entry[key] as? String { paths.append(single) }
      if let list = entry[key] as? [String] { paths.append(contentsOf: list) }
      if paths.contains(where: {
        $0.hasPrefix("/Library/") || $0.hasPrefix("/usr/") || $0.hasPrefix("/etc/")
      }) {
        return true
      }
    }
    return false
  }

  /// 递归收集任意嵌套数据结构中的文本内容与候选标识词元。
  private static func collectStrings(
    from value: Any,
    into out: inout [String],
    tokens: inout Set<String>
  ) {
    if let text = value as? String {
      out.append(text)
      let last = URL(fileURLWithPath: text).lastPathComponent.lowercased()
      let clean = last.hasSuffix(".plist") ? String(last.dropLast(6)) : last
      if clean.contains(".") {
        tokens.insert(clean)
      }
    } else if let array = value as? [Any] {
      for item in array {
        collectStrings(from: item, into: &out, tokens: &tokens)
      }
    } else if let dict = value as? [String: Any] {
      for (_, nested) in dict {
        collectStrings(from: nested, into: &out, tokens: &tokens)
      }
    }
  }
}
