// 提供多语言偏好管理、实时界面语言状态同步与本地化文案查询能力
import Foundation
import Observation
import Synchronization

/// 应用支持的界面语言选项
public enum AppLanguage: String, CaseIterable, Identifiable, Codable, Sendable {
  case system = "system"
  case chineseSimplified = "zh-Hans"
  case english = "en"

  public var id: String { rawValue }

  public static let supportedCodes: [String] = ["zh-Hans", "en"]  // 支持的具体本地化语言代码

  public var displayName: String {
    switch self {
    case .system: L10n.tr("language.system")
    case .chineseSimplified: "简体中文"
    case .english: "English"
    }
  }

  public var resolvedCode: String {
    switch self {
    case .system: Self.resolveSystemLanguageCode(Locale.preferredLanguages)
    case .chineseSimplified: "zh-Hans"
    case .english: "en"
    }
  }

  /// 根据系统首选语言列表解析最匹配的受支持本地化代码
  public static func resolveSystemLanguageCode(_ preferredLanguages: [String]) -> String {
    for candidate in preferredLanguages {
      let lower = candidate.lowercased()
      if lower.hasPrefix("zh") {
        return "zh-Hans"
      }
      if lower.hasPrefix("en") {
        return "en"
      }
    }
    return "en"
  }
}

/// 跨模块共享的可观测界面语言状态管理器
public final class LocalizationStore: Observable, @unchecked Sendable {
  public static let shared = LocalizationStore()  // 全局共享的语言状态实例
  public static let defaultsKey = "dev.ohmymac.app.language.v1"  // 语言偏好持久化存储键

  /// 语言状态的内部可变存储结构
  private struct State: Sendable {
    var language: AppLanguage
    var temporaryOverride: AppLanguage?
  }

  private let registrar = ObservationRegistrar()
  private let state: Mutex<State>
  private let userDefaults: UserDefaults
  private let persistenceKey: String

  /// 初始化语言状态管理器并加载持久化或指定语言偏好
  public init(
    userDefaults: UserDefaults = .standard,
    persistenceKey: String = LocalizationStore.defaultsKey,
    initialLanguage: AppLanguage? = nil
  ) {
    self.userDefaults = userDefaults
    self.persistenceKey = persistenceKey
    let stored =
      initialLanguage
      ?? userDefaults.string(forKey: persistenceKey).flatMap(AppLanguage.init(rawValue:))
      ?? .system
    self.state = Mutex(State(language: stored, temporaryOverride: nil))
  }

  public var language: AppLanguage {
    get {
      registrar.access(self, keyPath: \.language)
      return state.withLock { $0.language }
    }
    set {
      registrar.withMutation(of: self, keyPath: \.language) {
        state.withLock { $0.language = newValue }
        userDefaults.set(newValue.rawValue, forKey: persistenceKey)
      }
    }
  }

  public var resolvedLanguageCode: String {
    registrar.access(self, keyPath: \.language)
    let active = state.withLock { $0.temporaryOverride ?? $0.language }
    return active.resolvedCode
  }

  public var effectiveLocale: Locale {
    Locale(identifier: resolvedLanguageCode)
  }

  /// 在闭包执行期间临时切换生效语言且不修改持久化偏好
  public func withTemporaryLanguage<T>(_ language: AppLanguage, perform body: () throws -> T)
    rethrows -> T
  {
    let previous = state.withLock { current -> AppLanguage? in
      let old = current.temporaryOverride
      current.temporaryOverride = language
      return old
    }
    registrar.withMutation(of: self, keyPath: \.language) {}
    defer {
      state.withLock { $0.temporaryOverride = previous }
      registrar.withMutation(of: self, keyPath: \.language) {}
    }
    return try body()
  }
}

/// 统一的本地化文案查询与格式化入口
public enum L10n {
  private static let missingSentinel = "\u{0000}__OHMYMAC_MISSING_KEY__\u{0000}"  // 缺失键哨兵值
  private static let bundleCache = Mutex<[String: Bundle]>([:])  // 语言资源包缓存

  /// 按当前生效语言查询指定键对应的本地化文本
  public static func tr(_ key: String) -> String {
    lookup(key, languageCode: LocalizationStore.shared.resolvedLanguageCode)
  }

  /// 按当前生效语言查询并格式化带参数的本地化文本
  public static func tr(_ key: String, _ first: CVarArg, _ rest: CVarArg...) -> String {
    let code = LocalizationStore.shared.resolvedLanguageCode
    let format = lookup(key, languageCode: code)
    var args: [CVarArg] = [first]
    args.append(contentsOf: rest)
    return String(format: format, locale: Locale(identifier: code), arguments: args)
  }

  /// 按显式指定的语言查询对应的本地化文本
  public static func string(_ key: String, language: AppLanguage) -> String {
    lookup(key, languageCode: language.resolvedCode)
  }

  /// 按显式指定的语言查询并格式化带参数的本地化文本
  public static func string(_ key: String, language: AppLanguage, arguments: [CVarArg]) -> String {
    let code = language.resolvedCode
    let format = lookup(key, languageCode: code)
    return String(format: format, locale: Locale(identifier: code), arguments: arguments)
  }

  /// 读取指定语言代码对应的原始本地化键值字典
  public static func stringsTable(forLanguageCode code: String) -> [String: String]? {
    guard
      let lprojBundle = bundle(forCode: code),
      let tableURL = lprojBundle.url(forResource: "Localizable", withExtension: "strings"),
      let dict = NSDictionary(contentsOf: tableURL) as? [String: String]
    else {
      return nil
    }
    return dict
  }

  /// 按目标语言及回退顺序查找文案键
  private static func lookup(_ key: String, languageCode: String) -> String {
    if let resolved = resolve(key, inCode: languageCode) {
      return resolved
    }
    for fallback in AppLanguage.supportedCodes where fallback != languageCode {
      if let resolved = resolve(key, inCode: fallback) {
        return resolved
      }
    }
    return key
  }

  /// 在单个语言资源包中解析指定键的文本值
  private static func resolve(_ key: String, inCode code: String) -> String? {
    guard let bundle = bundle(forCode: code) else { return nil }
    let value = bundle.localizedString(forKey: key, value: missingSentinel, table: nil)
    return value == missingSentinel ? nil : value
  }

  /// 获取或加载指定语言代码对应的资源包
  private static func bundle(forCode code: String) -> Bundle? {
    if let cached = bundleCache.withLock({ $0[code] }) {
      return cached
    }
    guard let loaded = locateLprojBundle(forCode: code) else {
      return nil
    }
    bundleCache.withLock { $0[code] = loaded }
    return loaded
  }

  /// 在资源包内兼容大小写与扁平结构查找目标语言目录包
  private static func locateLprojBundle(forCode code: String) -> Bundle? {
    for candidate in [code, code.lowercased(), code.replacingOccurrences(of: "-", with: "_")] {
      if let tableURL = Bundle.module.url(
        forResource: "Localizable",
        withExtension: "strings",
        subdirectory: nil,
        localization: candidate
      ), let loaded = Bundle(url: tableURL.deletingLastPathComponent()) {
        return loaded
      }
      if let path = Bundle.module.path(forResource: candidate, ofType: "lproj"),
        let loaded = Bundle(path: path)
      {
        return loaded
      }
    }
    return scanLprojDirectory(matching: code)
  }

  /// 遍历资源目录按大小写不敏感方式匹配语言包目录
  private static func scanLprojDirectory(matching code: String) -> Bundle? {
    let normalized = code.replacingOccurrences(of: "_", with: "-").lowercased()
    let expected = "\(normalized).lproj"
    let roots = [
      Bundle.module.resourceURL,
      Bundle.module.bundleURL,
      Bundle.module.bundleURL.appendingPathComponent("Contents/Resources", isDirectory: true),
    ].compactMap { $0 }
    for root in roots {
      let entries =
        (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil))
        ?? []
      if let match = entries.first(where: {
        $0.lastPathComponent.replacingOccurrences(of: "_", with: "-").lowercased() == expected
      }), let loaded = Bundle(url: match) {
        return loaded
      }
    }
    return nil
  }
}
