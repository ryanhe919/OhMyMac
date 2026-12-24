import Foundation
import Observation
import Synchronization

/// User-selectable interface language for OhMyMac.
public enum AppLanguage: String, CaseIterable, Identifiable, Codable, Sendable {
  case system = "system"
  case chineseSimplified = "zh-Hans"
  case english = "en"

  public var id: String { rawValue }

  /// Supported concrete `.lproj` bundle codes.
  public static let supportedCodes: [String] = ["zh-Hans", "en"]

  /// Human-readable name displayed in Settings.
  /// Concrete languages use their native autonym so users can always recognize them.
  public var displayName: String {
    switch self {
    case .system: L10n.tr("language.system")
    case .chineseSimplified: "简体中文"
    case .english: "English"
    }
  }

  /// Resolves this option to a concrete `.lproj` code (`"zh-Hans"` or `"en"`).
  public var resolvedCode: String {
    switch self {
    case .system: Self.resolveSystemLanguageCode(Locale.preferredLanguages)
    case .chineseSimplified: "zh-Hans"
    case .english: "en"
    }
  }

  /// Maps macOS `Locale.preferredLanguages` to the best supported `.lproj` code.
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

/// Thread-safe, SwiftUI-observable language coordinator shared across all packages.
/// Reading `language` or `resolvedLanguageCode` inside any SwiftUI `View.body` (including via
/// `L10n.tr`) automatically registers observation tracking so switching language in Settings
/// updates every open window immediately without restarting the app.
public final class LocalizationStore: Observable, @unchecked Sendable {
  public static let shared = LocalizationStore()
  public static let defaultsKey = "dev.ohmymac.app.language.v1"

  private struct State: Sendable {
    var language: AppLanguage
    var temporaryOverride: AppLanguage?
  }

  private let registrar = ObservationRegistrar()
  private let state: Mutex<State>
  private let userDefaults: UserDefaults
  private let persistenceKey: String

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

  /// Persisted user preference (`.system`, `.chineseSimplified`, or `.english`).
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

  /// Effective language code (`"zh-Hans"` or `"en"`), respecting any active test override.
  public var resolvedLanguageCode: String {
    registrar.access(self, keyPath: \.language)
    let active = state.withLock { $0.temporaryOverride ?? $0.language }
    return active.resolvedCode
  }

  /// Effective `Locale` injected into SwiftUI `.environment(\.locale, ...)` and formatters.
  public var effectiveLocale: Locale {
    Locale(identifier: resolvedLanguageCode)
  }

  /// Temporarily forces a concrete language without writing to `UserDefaults` (useful in tests
  /// and multilingual snapshot rendering).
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

/// Centralized localization lookup backed by `.lproj/Localizable.strings` inside `OhMyMacCore`.
public enum L10n {
  private static let missingSentinel = "\u{0000}__OHMYMAC_MISSING_KEY__\u{0000}"
  private static let bundleCache = Mutex<[String: Bundle]>([:])

  /// Looks up a localized string for `key` using the currently active `LocalizationStore.shared`.
  public static func tr(_ key: String) -> String {
    lookup(key, languageCode: LocalizationStore.shared.resolvedLanguageCode)
  }

  /// Looks up a localized format string and formats it with the active locale.
  public static func tr(_ key: String, _ first: CVarArg, _ rest: CVarArg...) -> String {
    let code = LocalizationStore.shared.resolvedLanguageCode
    let format = lookup(key, languageCode: code)
    var args: [CVarArg] = [first]
    args.append(contentsOf: rest)
    return String(format: format, locale: Locale(identifier: code), arguments: args)
  }

  /// Looks up a localized string for an explicit language (deterministic for tests).
  public static func string(_ key: String, language: AppLanguage) -> String {
    lookup(key, languageCode: language.resolvedCode)
  }

  /// Looks up and formats a localized string for an explicit language.
  public static func string(_ key: String, language: AppLanguage, arguments: [CVarArg]) -> String {
    let code = language.resolvedCode
    let format = lookup(key, languageCode: code)
    return String(format: format, locale: Locale(identifier: code), arguments: arguments)
  }

  /// Loads the raw `.strings` dictionary for a concrete `.lproj` code (used by parity tests).
  public static func stringsTable(forLanguageCode code: String) -> [String: String]? {
    guard
      let lprojPath = Bundle.module.path(forResource: code, ofType: "lproj"),
      let lprojBundle = Bundle(path: lprojPath),
      let tableURL = lprojBundle.url(forResource: "Localizable", withExtension: "strings"),
      let dict = NSDictionary(contentsOf: tableURL) as? [String: String]
    else {
      return nil
    }
    return dict
  }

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

  private static func resolve(_ key: String, inCode code: String) -> String? {
    guard let bundle = bundle(forCode: code) else { return nil }
    let value = bundle.localizedString(forKey: key, value: missingSentinel, table: nil)
    return value == missingSentinel ? nil : value
  }

  private static func bundle(forCode code: String) -> Bundle? {
    if let cached = bundleCache.withLock({ $0[code] }) {
      return cached
    }
    guard
      let path = Bundle.module.path(forResource: code, ofType: "lproj"),
      let loaded = Bundle(path: path)
    else {
      return nil
    }
    bundleCache.withLock { $0[code] = loaded }
    return loaded
  }
}
