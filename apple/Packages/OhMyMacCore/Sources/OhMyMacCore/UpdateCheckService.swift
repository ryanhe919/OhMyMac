import Foundation

/// Multi-channel macOS software update checker supporting:
/// 1. Homebrew Formula & Cask (`brew outdated --json=v2`, respecting `brew pin` and self-update drift)
/// 2. Mac App Store (`mas outdated` when `mas` CLI is installed for 1-click updates, else batched iTunes Lookup API)
/// 3. Route A (priority when Homebrew is installed): Homebrew official Cask catalog (`formulae.brew.sh/api/cask.json`)
///    with disabled/deprecated filtering, strict Bundle ID / vendor identity verification, build-number awareness,
///    and both `--force` upgrade adoption AND non-destructive `--adopt` discovery for up-to-date apps.
/// 4. Route B (fallback when Route A has no match, or directly when Homebrew is not installed):
///    Sparkle Appcast XML feeds (`SUFeedURL`) with chunk-safe XML parsing, channel/delta/OS filtering,
///    and direct in-app verified replacement.
/// 5. Persisted user Pin / Ignore rules via `UpdateRulesStore`.
public actor UpdateCheckService {
    private let session: URLSession
    private var cachedCaskCatalog: (fetchedAt: Date, byAppFilename: [String: [PublicCaskRecord]])?

    public init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 15
            config.timeoutIntervalForResource = 60
            config.waitsForConnectivity = false
            self.session = URLSession(configuration: config)
        }
    }

    public func checkUpdates(
        for items: [SoftwareItem],
        engine: any OhMyMacEngineProtocol,
        greedyBrew: Bool = true,
        rulesStore: UpdateRulesStore? = nil
    ) async -> [SoftwareItem.ID: SoftwareUpdateStatus] {
        var results: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
        let hasBrew = engine.isHomebrewInstalled()
        let hasMas = engine.isMasInstalled()

        // 0. Mark protected system apps immediately
        for item in items where item.source == .system {
            results[item.id] = .systemManaged
        }

        // Run all channels concurrently
        async let brewTask: [BrewOutdatedEntry] = hasBrew
            ? ((try? await engine.checkBrewOutdated(greedy: greedyBrew)) ?? [])
            : []

        async let masCLITask: [MasOutdatedEntry] = hasMas
            ? ((try? await engine.checkMasOutdated()) ?? [])
            : []

        let masApps = items.filter { $0.source == .appStore && $0.bundleID != nil }
        async let masLookupTask: [String: ITunesLookupItem] = fetchITunesLookup(bundleIDs: masApps.compactMap(\.bundleID))

        let sparkleApps = items.filter {
            $0.source != .system && $0.source != .appStore && $0.sparkleFeedURL != nil
        }
        async let sparkleTask: [SoftwareItem.ID: SparkleRelease] = fetchSparkleFeeds(for: sparkleApps)

        let independentApps = items.filter {
            $0.source == .appBundle && $0.installPath.hasSuffix(".app")
        }
        let needsCatalog = hasBrew
            ? !independentApps.isEmpty
            : independentApps.contains(where: { $0.sparkleFeedURL == nil })
        async let catalogTask: [String: [PublicCaskRecord]] = needsCatalog ? fetchPublicCaskCatalog() : [:]

        let (brewOutdated, masCLIOutdated, masLookup, sparkleReleases, caskCatalog) = await (
            brewTask, masCLITask, masLookupTask, sparkleTask, catalogTask
        )

        // 1. Homebrew Cask & Formula results (using safe uniquingKeysWith — never crashes on duplicate/tap keys)
        var outdatedByKey: [String: BrewOutdatedEntry] = [:]
        for entry in brewOutdated {
            let prefix = entry.isCask ? "cask" : "formula"
            let fullKey = "\(prefix):\(entry.token.lowercased())"
            outdatedByKey[fullKey] = outdatedByKey[fullKey] ?? entry
            if let shortToken = entry.token.split(separator: "/").last {
                let shortKey = "\(prefix):\(shortToken.lowercased())"
                outdatedByKey[shortKey] = outdatedByKey[shortKey] ?? entry
            }
        }

        for item in items where item.source == .homebrewCask || item.source == .homebrewFormula {
            let isCask = item.source == .homebrewCask
            let channel: UpdateCheckChannel = isCask ? .homebrewCask : .homebrewFormula
            let token = item.brewToken ?? item.name
            let key = "\(isCask ? "cask" : "formula"):\(token.lowercased())"

            if let entry = outdatedByKey[key] {
                if entry.pinned || item.isPinned {
                    results[item.id] = .pinned(
                        latestVersion: entry.currentVersion,
                        channel: channel,
                        token: token,
                        isCask: isCask
                    )
                    continue
                }
                if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: entry.currentVersion) {
                    results[item.id] = .ignored(latestVersion: entry.currentVersion, channel: channel, rule: rule)
                    continue
                }

                let installedVer = item.version ?? entry.installedVersions.last ?? ""
                if isCask && !installedVer.isEmpty && !VersionComparator.isNewer(entry.currentVersion, than: installedVer) {
                    results[item.id] = .upToDate(
                        latestVersion: installedVer,
                        channel: channel,
                        note: "本地应用版本已领先或与 Homebrew 一致"
                    )
                } else {
                    results[item.id] = .updateAvailable(
                        latestVersion: entry.currentVersion,
                        channel: channel,
                        releaseNotes: nil,
                        releaseDate: nil,
                        actionURL: nil,
                        execution: .brewUpgrade(token: token, isCask: isCask)
                    )
                }
            } else if item.isPinned {
                results[item.id] = .pinned(latestVersion: item.version, channel: channel, token: token, isCask: isCask)
            } else {
                // Keep Brew Cask managed by Homebrew unless Sparkle has a strictly newer release
                if let sparkle = sparkleReleases[item.id],
                   Self.isSparkleReleaseNewer(sparkle, than: item) {
                    if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: sparkle.displayVersion) {
                        results[item.id] = .ignored(latestVersion: sparkle.displayVersion, channel: .sparkle, rule: rule)
                    } else {
                        results[item.id] = Self.makeSparkleUpdateStatus(sparkle)
                    }
                } else {
                    results[item.id] = .upToDate(latestVersion: item.version, channel: channel)
                }
            }
        }

        // 2. Mac App Store results (`mas outdated` when available for 1-click upgrade, enriched with iTunes notes)
        let masByID: [UInt64: MasOutdatedEntry] = Dictionary(masCLIOutdated.map { ($0.appID, $0) }, uniquingKeysWith: { a, _ in a })
        let masByName: [String: MasOutdatedEntry] = Dictionary(masCLIOutdated.map { ($0.name.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })

        for item in masApps {
            let bid = item.bundleID?.lowercased() ?? ""
            let storeInfo = masLookup[bid]
            let cliEntry = item.masAppID.flatMap { masByID[$0] } ?? masByName[item.name.lowercased()]

            if let cliEntry {
                if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: cliEntry.latestVersion) {
                    results[item.id] = .ignored(latestVersion: cliEntry.latestVersion, channel: .appStore, rule: rule)
                    continue
                }
                let storeURL = URL(string: "macappstore://itunes.apple.com/app/id\(cliEntry.appID)")
                results[item.id] = .updateAvailable(
                    latestVersion: cliEntry.latestVersion,
                    channel: .appStore,
                    releaseNotes: storeInfo?.releaseNotes,
                    releaseDate: formatISODate(storeInfo?.currentVersionReleaseDate),
                    actionURL: storeURL,
                    execution: .masUpgrade(appID: cliEntry.appID)
                )
            } else if let storeInfo {
                let installed = item.version ?? ""
                if !installed.isEmpty && VersionComparator.isNewer(storeInfo.version, than: installed) {
                    if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: storeInfo.version) {
                        results[item.id] = .ignored(latestVersion: storeInfo.version, channel: .appStore, rule: rule)
                        continue
                    }
                    let resolvedTrackID = item.masAppID ?? storeInfo.trackId.map(UInt64.init)
                    let storeURL = resolvedTrackID.flatMap { URL(string: "macappstore://itunes.apple.com/app/id\($0)") }
                        ?? URL(string: "macappstore://showUpdatesPage")
                    let execution: UpdateExecutionPlan = (hasMas && resolvedTrackID != nil)
                        ? .masUpgrade(appID: resolvedTrackID!)
                        : .openExternal
                    results[item.id] = .updateAvailable(
                        latestVersion: storeInfo.version,
                        channel: .appStore,
                        releaseNotes: storeInfo.releaseNotes,
                        releaseDate: formatISODate(storeInfo.currentVersionReleaseDate),
                        actionURL: storeURL,
                        execution: execution
                    )
                } else {
                    results[item.id] = .upToDate(latestVersion: storeInfo.version, channel: .appStore)
                }
            } else if hasMas && item.masAppID != nil {
                results[item.id] = .upToDate(latestVersion: item.version, channel: .appStore)
            } else {
                results[item.id] = .unsupported(reason: "未在 App Store 公开目录检索到该应用")
            }
        }

        // 3. Independent `.app` bundles — Route A -> Route B priority (or Route B directly if Homebrew is absent)
        for item in items where results[item.id] == nil {
            guard item.source == .appBundle else {
                results[item.id] = .unsupported(reason: "暂不支持该来源的自动版本检测")
                continue
            }

            let fileName = URL(fileURLWithPath: item.installPath).lastPathComponent.lowercased()
            let caskCandidate = Self.selectVerifiedCask(
                for: item,
                candidates: caskCatalog[fileName] ?? []
            )
            let sparkleRelease = sparkleReleases[item.id]

            if hasBrew {
                // Priority 1: Route A (Homebrew Cask catalog match)
                if let record = caskCandidate {
                    let latest = record.cleanVersion
                    if Self.isCaskVersionNewer(
                        record,
                        installedShort: item.version ?? "",
                        installedBuild: item.bundleVersion
                    ) {
                        if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: latest) {
                            results[item.id] = .ignored(latestVersion: latest, channel: .caskCatalog, rule: rule)
                        } else {
                            results[item.id] = .updateAvailable(
                                latestVersion: latest,
                                channel: .caskCatalog,
                                releaseNotes: record.desc,
                                releaseDate: nil,
                                actionURL: Self.validatedHTTPSURL(record.homepage),
                                execution: .brewCaskAdopt(token: record.token, requiresAdmin: record.requiresAdmin, forceOverwrite: true)
                            )
                        }
                        continue
                    }

                    // Already up to date with Homebrew Cask — check if Sparkle has an even newer version (Route B fallback)
                    if let sparkle = sparkleRelease,
                       Self.isSparkleReleaseNewer(sparkle, than: item) {
                        if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: sparkle.displayVersion) {
                            results[item.id] = .ignored(latestVersion: sparkle.displayVersion, channel: .sparkle, rule: rule)
                        } else {
                            results[item.id] = Self.makeSparkleUpdateStatus(sparkle)
                        }
                    } else {
                        // Expose `adoptableCaskToken` so user can non-destructively adopt (`brew install --cask --adopt`)!
                        results[item.id] = .upToDate(
                            latestVersion: latest.isEmpty ? item.version : latest,
                            channel: .caskCatalog,
                            note: "与 Homebrew Cask (\(record.token)) 最新版一致，可无痛纳管",
                            adoptableCaskToken: record.token
                        )
                    }
                    continue
                }

                // Priority 2: Route B fallback when Route A finds no verified Cask match
                if let sparkle = sparkleRelease {
                    if Self.isSparkleReleaseNewer(sparkle, than: item) {
                        if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: sparkle.displayVersion) {
                            results[item.id] = .ignored(latestVersion: sparkle.displayVersion, channel: .sparkle, rule: rule)
                        } else {
                            results[item.id] = Self.makeSparkleUpdateStatus(sparkle)
                        }
                    } else {
                        results[item.id] = .upToDate(latestVersion: sparkle.displayVersion, channel: .sparkle)
                    }
                } else {
                    results[item.id] = .unsupported(reason: "未在 Homebrew Cask 收录且无公开 Sparkle 更新源，请在应用内检查")
                }
            } else {
                // No Homebrew installed on this Mac -> Go directly to Route B (Sparkle)
                if let sparkle = sparkleRelease {
                    if Self.isSparkleReleaseNewer(sparkle, than: item) {
                        if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: sparkle.displayVersion) {
                            results[item.id] = .ignored(latestVersion: sparkle.displayVersion, channel: .sparkle, rule: rule)
                        } else {
                            results[item.id] = Self.makeSparkleUpdateStatus(sparkle)
                        }
                    } else {
                        results[item.id] = .upToDate(latestVersion: sparkle.displayVersion, channel: .sparkle)
                    }
                    continue
                }

                // Non-Sparkle app when Homebrew is absent: read-only version notice via Cask catalog
                if let record = caskCandidate {
                    let latest = record.cleanVersion
                    if Self.isCaskVersionNewer(
                        record,
                        installedShort: item.version ?? "",
                        installedBuild: item.bundleVersion
                    ) {
                        if let rule = rulesStore?.matchesIgnoreRule(for: item.stableRuleKey, latestVersion: latest) {
                            results[item.id] = .ignored(latestVersion: latest, channel: .caskCatalog, rule: rule)
                        } else {
                            let note = [
                                record.desc,
                                "本机未安装 Homebrew，请前往官网下载，或安装 Homebrew 后支持一键纳管更新。",
                            ]
                            .compactMap { $0 }
                            .filter { !$0.isEmpty }
                            .joined(separator: "\n")

                            results[item.id] = .updateAvailable(
                                latestVersion: latest,
                                channel: .caskCatalog,
                                releaseNotes: note,
                                releaseDate: nil,
                                actionURL: Self.validatedHTTPSURL(record.homepage),
                                execution: .openExternal
                            )
                        }
                    } else {
                        results[item.id] = .upToDate(
                            latestVersion: latest.isEmpty ? item.version : latest,
                            channel: .caskCatalog
                        )
                    }
                } else {
                    results[item.id] = .unsupported(reason: "无公开 Sparkle 更新源，请在应用内检查")
                }
            }
        }

        return results
    }

    // MARK: - Sparkle Version & Status Helpers

    static func validatedHTTPSURL(_ raw: String?) -> URL? {
        guard let raw, let url = URL(string: raw),
              url.scheme?.lowercased() == "https"
        else { return nil }
        return url
    }

    static func makeSparkleUpdateStatus(_ sparkle: SparkleRelease) -> SoftwareUpdateStatus {
        let execution: UpdateExecutionPlan
        if let url = sparkle.downloadURL,
           Self.isSupportedSparkleDownloadURL(url) {
            execution = .sparkleDirect(
                downloadURL: url,
                edSignature: sparkle.edSignature,
                expectedLength: sparkle.expectedLength,
                minimumSystemVersion: sparkle.minimumSystemVersion,
                releaseNotesURL: sparkle.releaseNotesURL.flatMap { $0.scheme?.lowercased() == "https" ? $0 : nil }
            )
        } else {
            execution = .openExternal
        }

        // Only pass safe HTTPS actionURL (never leak file:// or custom schemes to NSWorkspace.open)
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

    static func isSupportedSparkleDownloadURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            return false
        }
        let ext = url.pathExtension.lowercased()
        if ext == "delta" { return false }
        return true
    }

    static func isSparkleReleaseNewer(_ sparkle: SparkleRelease, than item: SoftwareItem) -> Bool {
        let installedShort = item.version?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let installedBuild = item.bundleVersion?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if let short = sparkle.shortVersion, !short.isEmpty, !installedShort.isEmpty {
            let ord = VersionComparator.compare(short, installedShort)
            if ord == .orderedDescending { return true }
            if ord == .orderedAscending { return false }
            if let build = sparkle.buildVersion, !build.isEmpty, !installedBuild.isEmpty,
               build != short, installedBuild != installedShort {
                return VersionComparator.isNewer(build, than: installedBuild)
            }
            return false
        }

        let candidate = sparkle.displayVersion
        let baseline = !installedShort.isEmpty ? installedShort : installedBuild
        guard !candidate.isEmpty, !baseline.isEmpty else { return false }
        return VersionComparator.isNewer(candidate, than: baseline)
    }

    // MARK: - iTunes Lookup API (App Store)

    private struct ITunesLookupResponse: Decodable {
        let results: [ITunesLookupItem]
    }

    private struct ITunesLookupItem: Decodable, Sendable {
        let bundleId: String
        let version: String
        let trackId: Int?
        let releaseNotes: String?
        let currentVersionReleaseDate: String?
    }

    private func fetchITunesLookup(bundleIDs: [String]) async -> [String: ITunesLookupItem] {
        guard !bundleIDs.isEmpty else { return [:] }
        var found: [String: ITunesLookupItem] = [:]

        let cnMatches = await queryITunesRegion(bundleIDs: bundleIDs, country: "cn")
        for (k, v) in cnMatches { found[k] = v }

        let missing = bundleIDs.filter { found[$0.lowercased()] == nil }
        if !missing.isEmpty {
            let usMatches = await queryITunesRegion(bundleIDs: missing, country: "us")
            for (k, v) in usMatches where found[k] == nil {
                found[k] = v
            }
        }
        return found
    }

    private func queryITunesRegion(bundleIDs: [String], country: String) async -> [String: ITunesLookupItem] {
        var result: [String: ITunesLookupItem] = [:]
        for chunkStart in stride(from: 0, to: bundleIDs.count, by: 20) {
            let chunk = Array(bundleIDs[chunkStart..<min(chunkStart + 20, bundleIDs.count)])
            var components = URLComponents(string: "https://itunes.apple.com/lookup")
            components?.queryItems = [
                URLQueryItem(name: "bundleId", value: chunk.joined(separator: ",")),
                URLQueryItem(name: "country", value: country),
                URLQueryItem(name: "entity", value: "macSoftware"),
            ]
            guard let url = components?.url else { continue }
            do {
                let (data, response) = try await session.data(from: url)
                guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { continue }
                let decoded = try JSONDecoder().decode(ITunesLookupResponse.self, from: data)
                for item in decoded.results {
                    result[item.bundleId.lowercased()] = item
                }
            } catch {
                continue
            }
        }
        return result
    }

    // MARK: - Sparkle XML Appcast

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

        public var displayVersion: String {
            if let shortVersion, !shortVersion.isEmpty { return shortVersion }
            return buildVersion ?? ""
        }
    }

    private func fetchSparkleFeeds(for items: [SoftwareItem]) async -> [SoftwareItem.ID: SparkleRelease] {
        await withTaskGroup(of: (SoftwareItem.ID, SparkleRelease?).self) { group in
            for item in items {
                guard let rawURL = item.sparkleFeedURL,
                      let url = URL(string: rawURL),
                      let scheme = url.scheme?.lowercased(),
                      scheme == "https" || (scheme == "http" && item.sparklePublicEDKey != nil)
                else { continue }
                let allowPrerelease = Self.looksLikeChannelVariant(name: item.version ?? "", bundleID: item.bundleID)
                group.addTask { [session] in
                    do {
                        let (data, response) = try await session.data(from: url)
                        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                            return (item.id, nil)
                        }
                        let release = SparkleXMLParser.parseLatestRelease(
                            from: data,
                            allowPrereleaseChannels: allowPrerelease
                        )
                        return (item.id, release)
                    } catch {
                        return (item.id, nil)
                    }
                }
            }
            var map: [SoftwareItem.ID: SparkleRelease] = [:]
            for await (id, release) in group {
                if let release { map[id] = release }
            }
            return map
        }
    }

    public final class SparkleXMLParser: NSObject, XMLParserDelegate {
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
            let compatible = delegate.releases.filter { rel in
                if !allowPrereleaseChannels, let ch = rel.channel, !ch.isEmpty {
                    let lower = ch.lowercased()
                    if lower != "release" && lower != "stable" && lower != "default" {
                        return false
                    }
                }
                if let minOS = rel.minimumSystemVersion, !minOS.isEmpty {
                    return VersionComparator.compare(osVersion, minOS) != .orderedAscending
                }
                return true
            }

            // Never fall back to incompatible macOS versions that would fail at install time
            return compatible.max { lhs, rhs in
                let ord = VersionComparator.compare(lhs.displayVersion, rhs.displayVersion)
                if ord != .orderedSame { return ord == .orderedAscending }
                if let lb = lhs.buildVersion, let rb = rhs.buildVersion {
                    return VersionComparator.compare(lb, rb) == .orderedAscending
                }
                return false
            }
        }

        private static func currentHostOSVersionString() -> String {
            let v = ProcessInfo.processInfo.operatingSystemVersion
            return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        }

        public func parser(
            _ parser: XMLParser,
            didStartElement elementName: String,
            namespaceURI: String?,
            qualifiedName qName: String?,
            attributes attributeDict: [String: String] = [:]
        ) {
            currentElement = elementName
            if elementName == "item" {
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
            } else if inItem && elementName == "sparkle:deltas" {
                deltasDepth += 1
            } else if inItem && deltasDepth == 0 && elementName == "enclosure" {
                sawAnyEnclosure = true
                let osAttr = attributeDict["sparkle:os"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if let osAttr, !osAttr.isEmpty, osAttr != "macos", osAttr != "osx" {
                    // Ignore non-macOS enclosures without clobbering an already-found macOS enclosure
                    return
                }
                if let rawURL = attributeDict["url"]?.trimmingCharacters(in: .whitespacesAndNewlines),
                   let parsed = URL(string: rawURL),
                   parsed.pathExtension.lowercased() != "delta" {
                    currentDownloadURL = parsed
                    hasValidMacOSEnclosure = true
                }
                if let shortVer = attributeDict["sparkle:shortVersionString"]?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !shortVer.isEmpty {
                    currentShortVersionBuf = shortVer
                }
                if let buildVer = attributeDict["sparkle:version"]?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !buildVer.isEmpty {
                    currentBuildVersionBuf = buildVer
                }
                if let sig = attributeDict["sparkle:edSignature"]?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !sig.isEmpty {
                    currentEdSignature = sig
                }
                if let lenStr = attributeDict["length"]?.trimmingCharacters(in: .whitespacesAndNewlines),
                   let len = UInt64(lenStr) {
                    currentLength = len
                }
            }
        }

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

        public func parser(
            _ parser: XMLParser,
            didEndElement elementName: String,
            namespaceURI: String?,
            qualifiedName qName: String?
        ) {
            if inItem && elementName == "sparkle:deltas" {
                deltasDepth = max(0, deltasDepth - 1)
            } else if elementName == "item" {
                let validOS = !sawAnyEnclosure || hasValidMacOSEnclosure
                let shortClean = currentShortVersionBuf.trimmingCharacters(in: .whitespacesAndNewlines)
                let buildClean = currentBuildVersionBuf.trimmingCharacters(in: .whitespacesAndNewlines)
                let displayVer = !shortClean.isEmpty ? shortClean : buildClean
                if validOS && !displayVer.isEmpty {
                    let cleanedNotes = stripHTML(currentDescription).trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanedDate = currentPubDate.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanedMinOS = currentMinSysVer.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanedNotesLink = currentReleaseNotesLink.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanedChannel = currentChannel.trimmingCharacters(in: .whitespacesAndNewlines)
                    releases.append(
                        SparkleRelease(
                            shortVersion: shortClean.isEmpty ? nil : shortClean,
                            buildVersion: buildClean.isEmpty ? nil : buildClean,
                            pubDate: cleanedDate.isEmpty ? nil : cleanedDate,
                            releaseNotes: cleanedNotes.isEmpty ? nil : String(cleanedNotes.prefix(600)),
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
            currentElement = ""
        }

        private func stripHTML(_ html: String) -> String {
            html.replacingOccurrences(of: "<[^>]+>", with: " ", options: .regularExpression)
                .replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
        }
    }

    // MARK: - Homebrew Official Cask Catalog Cross-Match (Route A)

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

        public var cleanVersion: String {
            let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased() == "latest" { return "" }
            if let comma = trimmed.firstIndex(of: ",") {
                return String(trimmed[..<comma])
            }
            return trimmed
        }

        public var extraVersionComponents: [String] {
            let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = trimmed.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            return parts.count > 1 ? Array(parts.dropFirst()) : []
        }

        public var isPrereleaseOrVersionedToken: Bool {
            let lower = token.lowercased()
            if lower.contains("@") { return true }
            let suffixes = ["-beta", "-nightly", "-canary", "-preview", "-dev", "-eap", "-insiders", "-lts"]
            return suffixes.contains { lower.hasSuffix($0) }
        }
    }

    static func isCaskVersionNewer(
        _ record: PublicCaskRecord,
        installedShort: String,
        installedBuild: String?
    ) -> Bool {
        let latest = record.cleanVersion
        let short = installedShort.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !short.isEmpty, !latest.isEmpty else { return false }

        if let rawBuild = installedBuild?.trimmingCharacters(in: .whitespacesAndNewlines), !rawBuild.isEmpty {
            if rawBuild != short {
                let combined = "\(short).\(rawBuild)"
                if VersionComparator.compare(latest, combined) != .orderedDescending {
                    return false
                }
            }
            let isNumericBuild = rawBuild.count >= 4 && rawBuild.allSatisfy(\.isNumber)
            if isNumericBuild,
               record.extraVersionComponents.contains(rawBuild),
               latest.hasPrefix(short) {
                return false
            }
        }

        return VersionComparator.isNewer(latest, than: short)
    }

    /// Selects and strictly identity-verifies the best Homebrew Cask candidate for an installed `.app`.
    /// When `item.bundleID` is present, requires token-boundary Bundle ID match OR verified vendor/homepage match
    /// (never matches generic names alone) to prevent cross-vendor collisions.
    static func selectVerifiedCask(
        for item: SoftwareItem,
        candidates: [PublicCaskRecord]
    ) -> PublicCaskRecord? {
        guard !candidates.isEmpty else { return nil }

        let localBid = item.bundleID?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let localName = item.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let localWantsVariant = Self.looksLikeChannelVariant(name: localName, bundleID: localBid)

        var vendorPrefix: String?
        var vendorLabel: String?
        if let localBid {
            let parts = localBid.split(separator: ".").map(String.init)
            if parts.count >= 2 {
                vendorPrefix = "\(parts[0]).\(parts[1])"
                let generic = Set(["apple", "github", "electron", "google", "todesktop", "install4j", "mac", "app", "desktop"])
                if parts[1].count >= 4 && !generic.contains(parts[1]) {
                    vendorLabel = parts[1]
                }
            }
        }

        var scored: [(record: PublicCaskRecord, score: Int)] = []

        for record in candidates {
            let corpus = record.identityCorpusLowercased
            let homepageHost = record.homepage.flatMap(URL.init(string:))?.host?.lowercased() ?? ""

            let exactBidMatch: Bool = {
                guard let localBid else { return false }
                if record.identityTokensLowercased.contains(localBid) { return true }
                return Self.containsTokenBoundary(corpus, token: localBid)
            }()
            let vendorInCorpus = vendorPrefix.map { Self.containsTokenBoundary(corpus, token: $0) } ?? false
            let vendorInHost = vendorLabel.map { homepageHost.contains($0) } ?? false
            let exactNameMatch = record.names.contains { $0.lowercased() == localName }

            // Guard against cross-vendor collision when Cask declares explicit quit bundle IDs
            if let localBid, !record.quitBundleIDs.isEmpty, !exactBidMatch, !vendorInCorpus, !vendorInHost {
                let quitMatchesVendor = record.quitBundleIDs.contains { qid in
                    let ql = qid.lowercased()
                    if ql == localBid { return true }
                    if let vp = vendorPrefix, ql.hasPrefix(vp + ".") { return true }
                    return false
                }
                if !quitMatchesVendor {
                    continue
                }
            }

            // When local app has a real Bundle ID, require at least one bundle/vendor identity proof
            // (never allow generic display-name-only match to trigger Route A `--force`!).
            if localBid != nil && !exactBidMatch && !vendorInCorpus && !vendorInHost {
                continue
            }

            var score = 0
            if exactBidMatch { score += 100 }
            if vendorInCorpus { score += 60 }
            if vendorInHost { score += 45 }
            if exactNameMatch { score += 30 }

            guard score >= 45 || (localBid == nil && exactNameMatch) else { continue }

            if !localWantsVariant && !record.isPrereleaseOrVersionedToken {
                score += 40
            } else if localWantsVariant && record.isPrereleaseOrVersionedToken {
                score += 20
            }

            scored.append((record, score))
        }

        return scored.max { lhs, rhs in
            if lhs.score != rhs.score { return lhs.score < rhs.score }
            return lhs.record.token.count > rhs.record.token.count
        }?.record
    }

    private static func containsTokenBoundary(_ corpus: String, token: String) -> Bool {
        guard !token.isEmpty else { return false }
        var searchRange = corpus.startIndex..<corpus.endIndex
        while let found = corpus.range(of: token, range: searchRange) {
            let leftOK: Bool = {
                if found.lowerBound == corpus.startIndex { return true }
                let prev = corpus[corpus.index(before: found.lowerBound)]
                return !(prev.isLetter || prev.isNumber || prev == "." || prev == "-" || prev == "_")
            }()
            let rightOK: Bool = {
                if found.upperBound == corpus.endIndex { return true }
                let next = corpus[found.upperBound]
                return !(next.isLetter || next.isNumber || next == "-" || next == "_")
            }()
            if leftOK && rightOK { return true }
            searchRange = found.upperBound..<corpus.endIndex
        }
        return false
    }

    private static func looksLikeChannelVariant(name: String, bundleID: String?) -> Bool {
        let combined = "\(name) \(bundleID ?? "")".lowercased()
        let markers = ["beta", "nightly", "canary", "insiders", "preview", "eap", "lts"]
        return markers.contains { combined.contains($0) }
    }

    private func fetchPublicCaskCatalog() async -> [String: [PublicCaskRecord]] {
        if let cached = cachedCaskCatalog, Date().timeIntervalSince(cached.fetchedAt) < 1800 {
            return cached.byAppFilename
        }
        guard let url = URL(string: "https://formulae.brew.sh/api/cask.json") else {
            return cachedCaskCatalog?.byAppFilename ?? [:]
        }
        do {
            let (data, response) = try await session.data(from: url)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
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

    static func parsePublicCaskCatalogJSON(_ data: Data) -> [String: [PublicCaskRecord]] {
        guard let raw = try? JSONSerialization.jsonObject(with: data),
              let list = raw as? [[String: Any]]
        else { return [:] }

        var byApp: [String: [PublicCaskRecord]] = [:]
        for entry in list {
            if (entry["disabled"] as? Bool) == true || (entry["deprecated"] as? Bool) == true {
                continue
            }
            guard let token = entry["token"] as? String,
                  let version = entry["version"] as? String,
                  version.lowercased() != "latest",
                  let artifacts = entry["artifacts"] as? [[String: Any]]
            else { continue }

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

            for art in artifacts {
                if let apps = art["app"] as? [Any] {
                    for app in apps {
                        if let name = app as? String {
                            appFileNames.append(URL(fileURLWithPath: name).lastPathComponent.lowercased())
                        } else if let pair = app as? [Any], !pair.isEmpty {
                            if pair.count > 1,
                               let opts = pair[1] as? [String: Any],
                               let target = opts["target"] as? String {
                                appFileNames.append(URL(fileURLWithPath: target).lastPathComponent.lowercased())
                            } else if let first = pair[0] as? String {
                                appFileNames.append(URL(fileURLWithPath: first).lastPathComponent.lowercased())
                            }
                        }
                    }
                }

                if art["pkg"] != nil || art["installer"] != nil {
                    requiresAdmin = true
                }

                if let uninstall = art["uninstall"] {
                    collectStrings(from: uninstall, into: &corpusParts, tokens: &identityTokens)
                    if let uninstallEntries = uninstall as? [[String: Any]] {
                        for u in uninstallEntries {
                            if u["pkgutil"] != nil || u["script"] != nil || u["early_script"] != nil || u["kext"] != nil {
                                requiresAdmin = true
                            }
                            if let quit = u["quit"] as? String {
                                quitBundleIDs.append(quit)
                                identityTokens.insert(quit.lowercased())
                            } else if let quits = u["quit"] as? [String] {
                                quitBundleIDs.append(contentsOf: quits)
                                for q in quits { identityTokens.insert(q.lowercased()) }
                            }
                            for delKey in ["delete", "rmdir"] {
                                var paths: [String] = []
                                if let s = u[delKey] as? String { paths.append(s) }
                                if let arr = u[delKey] as? [String] { paths.append(contentsOf: arr) }
                                if paths.contains(where: { $0.hasPrefix("/Library/") || $0.hasPrefix("/usr/") || $0.hasPrefix("/etc/") }) {
                                    requiresAdmin = true
                                }
                            }
                        }
                    }
                }

                if let zap = art["zap"] {
                    collectStrings(from: zap, into: &corpusParts, tokens: &identityTokens)
                }
            }

            guard !appFileNames.isEmpty else { continue }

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

            for key in Set(appFileNames) {
                byApp[key, default: []].append(record)
            }
        }
        return byApp
    }

    private static func collectStrings(from value: Any, into out: inout [String], tokens: inout Set<String>) {
        if let s = value as? String {
            out.append(s)
            let last = URL(fileURLWithPath: s).lastPathComponent.lowercased()
            let clean = last.hasSuffix(".plist") ? String(last.dropLast(6)) : last
            if clean.contains(".") {
                tokens.insert(clean)
            }
        } else if let arr = value as? [Any] {
            for item in arr { collectStrings(from: item, into: &out, tokens: &tokens) }
        } else if let dict = value as? [String: Any] {
            for (_, v) in dict { collectStrings(from: v, into: &out, tokens: &tokens) }
        }
    }

    private func formatISODate(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        let iso = ISO8601DateFormatter()
        guard let date = iso.date(from: raw) else { return raw }
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "zh_CN")
        fmt.dateFormat = "yyyy-MM-dd"
        return fmt.string(from: date)
    }
}
