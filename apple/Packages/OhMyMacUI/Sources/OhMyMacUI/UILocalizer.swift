import Foundation
import Synchronization

/// Lightweight locale-aware lookup for `OhMyMacUI` so the UI package stays decoupled
/// from `OhMyMacCore` while following `@Environment(\.locale)` seamlessly.
public enum UILocalizer {
  private static let missingSentinel = "\u{0000}__OHMYMAC_UI_MISSING__\u{0000}"
  private static let bundleCache = Mutex<[String: Bundle]>([:])

  static func tr(_ key: String, locale: Locale) -> String {
    let code = resolveCode(for: locale)
    return lookup(key, code: code)
  }

  static func tr(_ key: String, locale: Locale, _ first: CVarArg, _ rest: CVarArg...) -> String {
    let code = resolveCode(for: locale)
    let format = lookup(key, code: code)
    var args: [CVarArg] = [first]
    args.append(contentsOf: rest)
    return String(format: format, locale: Locale(identifier: code), arguments: args)
  }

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

  private static func resolveCode(for locale: Locale) -> String {
    let id = locale.identifier.lowercased()
    if id.hasPrefix("zh") {
      return "zh-Hans"
    }
    if id.hasPrefix("en") {
      return "en"
    }
    if let first = Locale.preferredLanguages.first?.lowercased(), first.hasPrefix("zh") {
      return "zh-Hans"
    }
    return "en"
  }

  private static func lookup(_ key: String, code: String) -> String {
    if let value = resolve(key, inCode: code) {
      return value
    }
    let fallback = code == "zh-Hans" ? "en" : "zh-Hans"
    if let value = resolve(key, inCode: fallback) {
      return value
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
