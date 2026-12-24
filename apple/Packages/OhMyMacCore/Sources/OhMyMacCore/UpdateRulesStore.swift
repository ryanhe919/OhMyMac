// 持久化管理用户配置的软件更新忽略规则与升级后缓存清理开关
import Foundation

/// 用户更新忽略规则与升级偏好持久化存储
public final class UpdateRulesStore: @unchecked Sendable {
  /// 持久化存储的规则与偏好状态结构
  public struct State: Codable, Equatable, Sendable {
    public var ignoredRules: [String: UserUpdateRule]
    public var autoCleanBrewCacheAfterUpgrade: Bool

    /// 创建包含忽略规则字典与自动清理开关的状态对象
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
    let appSupport =
      FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
      ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
        "Library/Application Support", isDirectory: true)
    return
      appSupport
      .appendingPathComponent("dev.ohmymac.app", isDirectory: true)
      .appendingPathComponent("update-rules.json")
  }

  /// 初始化规则存储并从指定路径加载已有配置
  public init(fileURL: URL? = nil) {
    self.fileURL = fileURL ?? Self.defaultFileURL
    self.state = Self.loadState(from: self.fileURL)
  }

  /// 获取当前保存的全部用户更新忽略规则
  public func allRules() -> [String: UserUpdateRule] {
    lock.withLock { state.ignoredRules }
  }

  /// 查询指定目标键对应的忽略规则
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

  /// 新增或覆盖指定目标的更新忽略规则并落盘保存
  public func setRule(_ rule: UserUpdateRule) {
    lock.withLock {
      state.ignoredRules[rule.targetKey] = rule
      saveLocked()
    }
  }

  /// 移除指定目标键的更新忽略规则并落盘保存
  public func removeRule(for targetKey: String) {
    lock.withLock {
      state.ignoredRules.removeValue(forKey: targetKey)
      saveLocked()
    }
  }

  /// 判断目标应用及最新版本是否命中已保存的忽略规则
  public func matchesIgnoreRule(for targetKey: String, latestVersion: String?) -> UserUpdateRule? {
    guard let rule = rule(for: targetKey) else { return nil }
    switch rule.kind {
    case .ignoreAll:
      return rule
    case .ignoreVersion(let ignoredVer):
      if let latestVersion, !latestVersion.isEmpty {
        return VersionComparator.compare(latestVersion, ignoredVer) != .orderedDescending
          ? rule : nil
      }
      return rule
    }
  }

  /// 在持锁状态下将最新规则状态序列化写入磁盘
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

  /// 从磁盘文件加载规则状态并在缺失或损坏时回退默认状态
  private static func loadState(from url: URL) -> State {
    guard let data = try? Data(contentsOf: url) else { return State() }
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    return (try? decoder.decode(State.self, from: data)) ?? State()
  }
}
