// 提供 Sparkle Appcast 订阅拉取、解析、版本比较与更新状态构建能力。

import Foundation

extension UpdateCheckService {
  /// 表示从 Sparkle Appcast 订阅中提取的单个发布版本元数据。
  public struct SparkleRelease: Equatable, Sendable {
    public let shortVersion: String?
    public let buildVersion: String?
    public let pubDate: String?
    public let releaseNotes: String?
    public let releaseNotesURL: URL?
    public let downloadURL: URL?
    public let edSignature: String?
    public let expectedLength: UInt64?
    public let minimumSystemVersion: String?
    public let channel: String?

    /// 返回优先展示的对外版本号或构建版本号。
    public var displayVersion: String {
      if let shortVersion, !shortVersion.isEmpty { return shortVersion }
      return buildVersion ?? ""
    }
  }

  /// 解析 Sparkle Appcast 订阅内容并筛选当前系统兼容的最新版本。
  public final class SparkleXMLParser: NSObject, XMLParserDelegate {
    private static let maxReleaseNotesLength = 4000  // 发布说明文本保留的最大字符数
    private static let htmlTagDetectionPattern = "<[A-Za-z/!][^>]*>"  // HTML 标签检测模式
    private static let htmlScriptStylePattern =  // 脚本样式剥离模式
      "(?is)<(script|style)\\b[^>]*>.*?</\\1>"
    private static let htmlLinkPattern =  // 安全链接提取模式
      "(?is)<a\\b[^>]*href\\s*=\\s*[\"'](https?:" + "//[^\"']+)[\"'][^>]*>(.*?)</a>"
    private static let htmlTagMarkdownRules: [(String, String)] = [  // HTML 转 Markdown 规则表
      ("(?is)<h1\\b[^>]*>(.*?)</h1>", "\n\n# $1\n\n"),
      ("(?is)<h2\\b[^>]*>(.*?)</h2>", "\n\n## $1\n\n"),
      ("(?is)<h3\\b[^>]*>(.*?)</h3>", "\n\n### $1\n\n"),
      ("(?is)<h[4-6]\\b[^>]*>(.*?)</h[4-6]>", "\n\n#### $1\n\n"),
      ("(?is)<(?:strong|b)\\b[^>]*>(.*?)</(?:strong|b)>", "**$1**"),
      ("(?is)<(?:em|i)\\b[^>]*>(.*?)</(?:em|i)>", "*$1*"),
      ("(?is)<code\\b[^>]*>(.*?)</code>", "`$1`"),
      ("(?i)<br\\s*/?>", "\n"),
      ("(?i)<hr\\s*/?>", "\n\n---\n\n"),
      ("(?i)<li\\b[^>]*>", "\n- "),
      ("(?i)</li>", "\n"),
      ("(?i)</?(?:p|div|ul|ol|section|article|blockquote)\\b[^>]*>", "\n\n"),
      ("<[^>]+>", ""),
    ]

    private var releases: [SparkleRelease] = []
    private var inItem = false
    private var deltasDepth = 0
    private var currentElement = ""
    private var currentShortVersionBuf = ""
    private var currentBuildVersionBuf = ""
    private var currentPubDate = ""
    private var currentDescription = ""
    private var currentReleaseNotesLink = ""
    private var currentMinSysVer = ""
    private var currentChannel = ""
    private var currentDownloadURL: URL?
    private var currentEdSignature: String?
    private var currentLength: UInt64?
    private var hasValidMacOSEnclosure = false
    private var sawAnyEnclosure = false

    /// 解析订阅数据并返回满足频道与系统版本要求的最新发布记录。
    public static func parseLatestRelease(
      from data: Data,
      hostOSVersion: String? = nil,
      allowPrereleaseChannels: Bool = false
    ) -> SparkleRelease? {
      let parser = XMLParser(data: data)
      let delegate = SparkleXMLParser()
      parser.delegate = delegate
      parser.shouldProcessNamespaces = false
      parser.shouldResolveExternalEntities = false
      guard parser.parse() else { return nil }

      let osVersion = hostOSVersion ?? currentHostOSVersionString()
      let compatible = delegate.releases.filter { release in
        isCompatibleRelease(
          release,
          hostOSVersion: osVersion,
          allowPrereleaseChannels: allowPrereleaseChannels
        )
      }

      return compatible.max { lhs, rhs in
        let ord = VersionComparator.compare(lhs.displayVersion, rhs.displayVersion)
        if ord != .orderedSame { return ord == .orderedAscending }
        if let leftBuild = lhs.buildVersion, let rightBuild = rhs.buildVersion {
          return VersionComparator.compare(leftBuild, rightBuild) == .orderedAscending
        }
        return false
      }
    }

    /// 响应标签开始事件以初始化条目状态或读取附件属性。
    public func parser(
      _ parser: XMLParser,
      didStartElement elementName: String,
      namespaceURI: String?,
      qualifiedName qName: String?,
      attributes attributeDict: [String: String] = [:]
    ) {
      currentElement = elementName
      if elementName == "item" {
        resetCurrentItemState()
      } else if inItem && elementName == "sparkle:deltas" {
        deltasDepth += 1
      } else if inItem && deltasDepth == 0 && elementName == "enclosure" {
        parseEnclosureAttributes(attributeDict)
      }
    }

    /// 累积当前条目内受关注元素的文本片段。
    public func parser(_ parser: XMLParser, foundCharacters string: String) {
      guard inItem, deltasDepth == 0 else { return }
      switch currentElement {
      case "sparkle:shortVersionString":
        currentShortVersionBuf += string
      case "sparkle:version":
        currentBuildVersionBuf += string
      case "sparkle:minimumSystemVersion":
        currentMinSysVer += string
      case "sparkle:releaseNotesLink":
        currentReleaseNotesLink += string
      case "sparkle:channel":
        currentChannel += string
      case "pubDate":
        currentPubDate += string
      case "description":
        currentDescription += string
      default:
        break
      }
    }

    /// 响应标签结束事件并在条目闭合时沉淀发布记录。
    public func parser(
      _ parser: XMLParser,
      didEndElement elementName: String,
      namespaceURI: String?,
      qualifiedName qName: String?
    ) {
      if inItem && elementName == "sparkle:deltas" {
        deltasDepth = max(0, deltasDepth - 1)
      } else if elementName == "item" {
        finalizeCurrentItem()
      }
      currentElement = ""
    }

    /// 判断候选发布记录是否满足当前系统版本与频道筛选策略。
    private static func isCompatibleRelease(
      _ release: SparkleRelease,
      hostOSVersion: String,
      allowPrereleaseChannels: Bool
    ) -> Bool {
      if !allowPrereleaseChannels, let channel = release.channel, !channel.isEmpty {
        let lower = channel.lowercased()
        if lower != "release" && lower != "stable" && lower != "default" {
          return false
        }
      }
      if let minOS = release.minimumSystemVersion, !minOS.isEmpty {
        return VersionComparator.compare(hostOSVersion, minOS) != .orderedAscending
      }
      return true
    }

    /// 获取当前宿主机操作系统的标准版本号文本。
    private static func currentHostOSVersionString() -> String {
      let version = ProcessInfo.processInfo.operatingSystemVersion
      return "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
    }

    /// 重置单个条目解析过程中使用的临时缓存字段。
    private func resetCurrentItemState() {
      inItem = true
      deltasDepth = 0
      currentShortVersionBuf = ""
      currentBuildVersionBuf = ""
      currentPubDate = ""
      currentDescription = ""
      currentReleaseNotesLink = ""
      currentMinSysVer = ""
      currentChannel = ""
      currentDownloadURL = nil
      currentEdSignature = nil
      currentLength = nil
      hasValidMacOSEnclosure = false
      sawAnyEnclosure = false
    }

    /// 解析单个下载附件节点中的平台、地址、版本与签名属性。
    private func parseEnclosureAttributes(_ attributeDict: [String: String]) {
      sawAnyEnclosure = true
      let osAttr = attributeDict["sparkle:os"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
      if let osAttr, !osAttr.isEmpty, osAttr != "macos", osAttr != "osx" {
        return
      }
      if let rawURL = attributeDict["url"]?.trimmingCharacters(in: .whitespacesAndNewlines),
        let parsed = URL(string: rawURL),
        parsed.pathExtension.lowercased() != "delta"
      {
        currentDownloadURL = parsed
        hasValidMacOSEnclosure = true
      }
      if let shortVer = attributeDict["sparkle:shortVersionString"]?.trimmingCharacters(
        in: .whitespacesAndNewlines),
        !shortVer.isEmpty
      {
        currentShortVersionBuf = shortVer
      }
      if let buildVer = attributeDict["sparkle:version"]?.trimmingCharacters(
        in: .whitespacesAndNewlines),
        !buildVer.isEmpty
      {
        currentBuildVersionBuf = buildVer
      }
      if let signature = attributeDict["sparkle:edSignature"]?.trimmingCharacters(
        in: .whitespacesAndNewlines),
        !signature.isEmpty
      {
        currentEdSignature = signature
      }
      if let lenStr = attributeDict["length"]?.trimmingCharacters(in: .whitespacesAndNewlines),
        let length = UInt64(lenStr)
      {
        currentLength = length
      }
    }

    /// 整理当前条目的解析结果并追加至候选发布列表。
    private func finalizeCurrentItem() {
      let validOS = !sawAnyEnclosure || hasValidMacOSEnclosure
      let shortClean = currentShortVersionBuf.trimmingCharacters(in: .whitespacesAndNewlines)
      let buildClean = currentBuildVersionBuf.trimmingCharacters(in: .whitespacesAndNewlines)
      let displayVer = !shortClean.isEmpty ? shortClean : buildClean
      if validOS && !displayVer.isEmpty {
        let cleanedNotes = Self.convertHTMLToMarkdown(currentDescription)
          .trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedDate = currentPubDate.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedMinOS = currentMinSysVer.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedNotesLink = currentReleaseNotesLink.trimmingCharacters(
          in: .whitespacesAndNewlines)
        let cleanedChannel = currentChannel.trimmingCharacters(in: .whitespacesAndNewlines)
        releases.append(
          SparkleRelease(
            shortVersion: shortClean.isEmpty ? nil : shortClean,
            buildVersion: buildClean.isEmpty ? nil : buildClean,
            pubDate: cleanedDate.isEmpty ? nil : cleanedDate,
            releaseNotes: cleanedNotes.isEmpty
              ? nil : String(cleanedNotes.prefix(Self.maxReleaseNotesLength)),
            releaseNotesURL: cleanedNotesLink.isEmpty ? nil : URL(string: cleanedNotesLink),
            downloadURL: currentDownloadURL,
            edSignature: currentEdSignature,
            expectedLength: currentLength,
            minimumSystemVersion: cleanedMinOS.isEmpty ? nil : cleanedMinOS,
            channel: cleanedChannel.isEmpty ? nil : cleanedChannel
          )
        )
      }
      inItem = false
      deltasDepth = 0
    }

    /// 将 Appcast 订阅描述中的常见 HTML 标签保留结构地转换为轻量 Markdown 文本。
    public static func convertHTMLToMarkdown(_ raw: String) -> String {
      guard !raw.isEmpty else { return "" }
      let hasHTMLTag =
        raw.range(of: Self.htmlTagDetectionPattern, options: .regularExpression) != nil
      guard hasHTMLTag else {
        return normalizeMarkdownLines(decodeBasicHTMLEntities(raw), preserveIndentation: true)
      }

      var text =
        raw
        .replacingOccurrences(
          of: Self.htmlScriptStylePattern,
          with: "",
          options: .regularExpression
        )
        .replacingOccurrences(
          of: Self.htmlLinkPattern,
          with: "[$2]($1)",
          options: .regularExpression
        )

      for (pattern, template) in Self.htmlTagMarkdownRules {
        text = text.replacingOccurrences(of: pattern, with: template, options: .regularExpression)
      }
      return normalizeMarkdownLines(decodeBasicHTMLEntities(text))
    }

    /// 解码订阅描述中常见的 HTML 命名字符实体。
    private static func decodeBasicHTMLEntities(_ text: String) -> String {
      text
        .replacingOccurrences(of: "&amp;", with: "&")
        .replacingOccurrences(of: "&lt;", with: "<")
        .replacingOccurrences(of: "&gt;", with: ">")
        .replacingOccurrences(of: "&quot;", with: "\"")
        .replacingOccurrences(of: "&#39;", with: "'")
        .replacingOccurrences(of: "&apos;", with: "'")
        .replacingOccurrences(of: "&nbsp;", with: " ")
    }

    /// 规整转换后的逐行空白并压缩多余连续空行。
    private static func normalizeMarkdownLines(
      _ text: String,
      preserveIndentation: Bool = false
    ) -> String {
      let normalized =
        text
        .replacingOccurrences(of: "\r\n", with: "\n")
        .replacingOccurrences(of: "\r", with: "\n")
      let cleanedLines = normalized.split(separator: "\n", omittingEmptySubsequences: false).map {
        let rawLine = String($0)
        if preserveIndentation {
          return rawLine.replacingOccurrences(
            of: #"[ \t]+$"#, with: "", options: .regularExpression)
        }
        return
          rawLine
          .replacingOccurrences(of: #"[ \t]+"#, with: " ", options: .regularExpression)
          .trimmingCharacters(in: .whitespaces)
      }
      return
        cleanedLines
        .joined(separator: "\n")
        .replacingOccurrences(of: #"\n{3,}"#, with: "\n\n", options: .regularExpression)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }
  }

  /// 校验并返回安全的加密网页链接地址。
  static func validatedHTTPSURL(_ raw: String?) -> URL? {
    guard let raw, let url = URL(string: raw),
      url.scheme?.lowercased() == "https"
    else { return nil }
    return url
  }

  /// 根据解析得到的直连发布信息构建对外更新状态与执行方案。
  static func makeSparkleUpdateStatus(_ sparkle: SparkleRelease) -> SoftwareUpdateStatus {
    let execution: UpdateExecutionPlan
    if let url = sparkle.downloadURL,
      Self.isSupportedSparkleDownloadURL(url)
    {
      execution = .sparkleDirect(
        downloadURL: url,
        edSignature: sparkle.edSignature,
        expectedLength: sparkle.expectedLength,
        minimumSystemVersion: sparkle.minimumSystemVersion,
        releaseNotesURL: sparkle.releaseNotesURL.flatMap {
          $0.scheme?.lowercased() == "https" ? $0 : nil
        }
      )
    } else {
      execution = .openExternal
    }

    let safeActionURL: URL? = [sparkle.downloadURL, sparkle.releaseNotesURL]
      .compactMap { $0 }
      .first { $0.scheme?.lowercased() == "https" }

    return .updateAvailable(
      latestVersion: sparkle.displayVersion,
      channel: .sparkle,
      releaseNotes: sparkle.releaseNotes,
      releaseDate: sparkle.pubDate,
      actionURL: safeActionURL,
      execution: execution
    )
  }

  /// 判断下载地址的协议与格式是否支持应用内直连更新。
  static func isSupportedSparkleDownloadURL(_ url: URL) -> Bool {
    guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
      return false
    }
    return url.pathExtension.lowercased() != "delta"
  }

  /// 比较直连订阅版本与当前已安装应用版本以判断是否需要升级。
  static func isSparkleReleaseNewer(_ sparkle: SparkleRelease, than item: SoftwareItem) -> Bool {
    let installedShort = item.version?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    let installedBuild = item.bundleVersion?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

    if let short = sparkle.shortVersion, !short.isEmpty, !installedShort.isEmpty {
      let ord = VersionComparator.compare(short, installedShort)
      if ord == .orderedDescending { return true }
      if ord == .orderedAscending { return false }
      if let build = sparkle.buildVersion, !build.isEmpty, !installedBuild.isEmpty,
        build != short, installedBuild != installedShort
      {
        return VersionComparator.isNewer(build, than: installedBuild)
      }
      return false
    }

    let candidate = sparkle.displayVersion
    let baseline = !installedShort.isEmpty ? installedShort : installedBuild
    guard !candidate.isEmpty, !baseline.isEmpty else { return false }
    return VersionComparator.isNewer(candidate, than: baseline)
  }

  /// 判断应用名称或标识是否属于预发布或特定测试频道变体。
  static func looksLikeChannelVariant(name: String, bundleID: String?) -> Bool {
    let combined = "\(name) \(bundleID ?? "")".lowercased()
    let markers = ["beta", "nightly", "canary", "insiders", "preview", "eap", "lts"]
    return markers.contains { combined.contains($0) }
  }

  /// 并发拉取并解析全部支持直连订阅的应用更新源。
  func fetchSparkleFeeds(for items: [SoftwareItem]) async -> [SoftwareItem.ID: SparkleRelease] {
    await withTaskGroup(of: (SoftwareItem.ID, SparkleRelease?).self) { group in
      for item in items {
        guard let url = eligibleSparkleFeedURL(for: item) else { continue }
        let allowPrerelease = Self.looksLikeChannelVariant(
          name: item.version ?? "",
          bundleID: item.bundleID
        )
        group.addTask { [session] in
          let release = await Self.fetchSingleSparkleFeed(
            url: url,
            session: session,
            allowPrerelease: allowPrerelease
          )
          return (item.id, release)
        }
      }
      var map: [SoftwareItem.ID: SparkleRelease] = [:]
      for await (id, release) in group {
        if let release { map[id] = release }
      }
      return map
    }
  }

  /// 校验应用声明的订阅地址满足公网主机、非内网 SSRF 与协议安全访问条件。
  private func eligibleSparkleFeedURL(for item: SoftwareItem) -> URL? {
    guard let rawURL = item.sparkleFeedURL,
      let url = URL(string: rawURL),
      let scheme = url.scheme?.lowercased(),
      scheme == "https" || (scheme == "http" && item.sparklePublicEDKey != nil)
    else {
      return nil
    }
    guard (try? UpdaterNetworkGuard.validateURL(url, allowHTTP: scheme == "http")) != nil else {
      return nil
    }
    return url
  }

  /// 拉取并解析单个直连订阅地址的最新兼容版本（带公网 DNS 复核与 4 MiB 流式上限）。
  private static func fetchSingleSparkleFeed(
    url: URL,
    session: URLSession,
    allowPrerelease: Bool
  ) async -> SparkleRelease? {
    do {
      let hasCustomProtocol = !(session.configuration.protocolClasses ?? []).isEmpty
      if !hasCustomProtocol {
        try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(for: url)
      }
      let (data, http) = try await UpdaterNetworkGuard.fetchBoundedData(
        session: session,
        request: URLRequest(url: url),
        maxBytes: UpdaterNetworkGuard.defaultMetadataMaxBytes
      )
      guard (200..<300).contains(http.statusCode) else {
        return nil
      }
      return SparkleXMLParser.parseLatestRelease(
        from: data,
        allowPrereleaseChannels: allowPrerelease
      )
    } catch {
      return nil
    }
  }
}
