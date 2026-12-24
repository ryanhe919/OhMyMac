import Foundation

/// Persistent store for user update preferences:
/// - Per-app ignore rules (skip specific version or permanently mute an app)
/// - Post-upgrade automatic Homebrew download cache cleanup toggle
public final class UpdateRulesStore: @unchecked Sendable {
    public struct State: Codable, Equatable, Sendable {
        public var ignoredRules: [String: UserUpdateRule]
        public var autoCleanBrewCacheAfterUpgrade: Bool

        public init(
            ignoredRules: [String: UserUpdateRule] = [:],
            autoCleanBrewCacheAfterUpgrade: Bool = false
        ) {
            self.ignoredRules = ignoredRules
            self.autoCleanBrewCacheAfterUpgrade = autoCleanBrewCacheAfterUpgrade
        }
    }

    private let fileURL: URL
    private let lock = NSLock()
    private var state: State

    public static var defaultFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("dev.ohmymac.app", isDirectory: true)
            .appendingPathComponent("update-rules.json")
    }

    public init(fileURL: URL? = nil) {
        self.fileURL = fileURL ?? Self.defaultFileURL
        self.state = Self.loadState(from: self.fileURL)
    }

    public func allRules() -> [String: UserUpdateRule] {
        lock.withLock { state.ignoredRules }
    }

    public func rule(for targetKey: String) -> UserUpdateRule? {
        lock.withLock { state.ignoredRules[targetKey] }
    }

    public var autoCleanBrewCacheAfterUpgrade: Bool {
        get { lock.withLock { state.autoCleanBrewCacheAfterUpgrade } }
        set {
            lock.withLock {
                state.autoCleanBrewCacheAfterUpgrade = newValue
                saveLocked()
            }
        }
    }

    public func setRule(_ rule: UserUpdateRule) {
        lock.withLock {
            state.ignoredRules[rule.targetKey] = rule
            saveLocked()
        }
    }

    public func removeRule(for targetKey: String) {
        lock.withLock {
            state.ignoredRules.removeValue(forKey: targetKey)
            saveLocked()
        }
    }

    public func matchesIgnoreRule(for targetKey: String, latestVersion: String?) -> UserUpdateRule? {
        guard let rule = rule(for: targetKey) else { return nil }
        switch rule.kind {
        case .ignoreAll:
            return rule
        case .ignoreVersion(let ignoredVer):
            if let latestVersion, !latestVersion.isEmpty {
                return VersionComparator.compare(latestVersion, ignoredVer) != .orderedDescending ? rule : nil
            }
            return rule
        }
    }

    private func saveLocked() {
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(state) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }

    private static func loadState(from url: URL) -> State {
        guard let data = try? Data(contentsOf: url) else { return State() }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode(State.self, from: data)) ?? State()
    }
}
