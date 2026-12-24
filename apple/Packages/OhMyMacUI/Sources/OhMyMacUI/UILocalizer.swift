// 提供独立于核心模块的界面层多语言文本查找能力。

import Foundation
import Synchronization

/// 根据界面环境语言读取界面包内的本地化文案。
public enum UILocalizer {
  private static let missingSentinel = "\u{0000}__OHMYMAC_UI_MISSING__\u{0000}"  // 缺失键值哨兵标记
  private static let bundleCache = Mutex<[String: Bundle]>([:])  // 语言资源包缓存

  /// 按指定区域设置查找对应键名的本地化文案。
  static func tr(_ key: String, locale: Locale) -> String {
    let code = resolveCode(for: locale)
    return lookup(key, code: code)
  }

  /// 按指定区域设置查找本地化模板并格式化动态参数。
  static func tr(_ key: String, locale: Locale, _ first: CVarArg, _ rest: CVarArg...) -> String {
    let code = resolveCode(for: locale)
    let format = lookup(key, code: code)
    var args: [CVarArg] = [first]
    args.append(contentsOf: rest)
    return String(format: format, locale: Locale(identifier: code), arguments: args)
  }

  /// 读取指定语言编码对应的完整本地化键值词典。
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

  /// 将环境区域设置映射为支持的语言目录编码。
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

  /// 在目标语言与回退语言中按优先级查找文案。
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

  /// 从指定语言目录包解析单个键名对应的文案。
  private static func resolve(_ key: String, inCode code: String) -> String? {
    guard let bundle = bundle(forCode: code) else { return nil }
    let value = bundle.localizedString(forKey: key, value: missingSentinel, table: nil)
    return value == missingSentinel ? nil : value
  }

  /// 获取并缓存指定语言编码对应的资源包实例。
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

  /// 在界面资源包中兼容大小写与目录层级查找语言包。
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

  /// 遍历界面资源包目录按大小写不敏感方式查找语言目录。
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
