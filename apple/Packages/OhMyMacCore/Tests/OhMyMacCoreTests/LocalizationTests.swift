// 验证中英文本地化键值一致性、占位符对齐及语言偏好持久化逻辑。

import Foundation
import Testing

@testable import OhMyMacCore

/// 覆盖国际化字符串表完整性与语言切换持久化的测试套件。
@Suite("Internationalization & Localization", .serialized)
struct LocalizationTests {
  /// 提取本地化文案中的全部格式化占位符序列。
  private static func formatSpecifiers(in value: String) -> [String] {
    let pattern = #"%(\d+\$)?(ll|l)?[@dDuUxXoOfeEgGcCsSp]"#
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return regex.matches(in: value, range: range).compactMap { match in
      Range(match.range, in: value).map { String(value[$0]) }
    }
  }

  /// 验证简体中文与英文本地化资源表的键集合、非空值及格式化占位符完全一致。
  @Test("zh-Hans and en Localizable.strings have exact key and format-specifier parity")
  func stringsTableParity() throws {
    let zh = try #require(L10n.stringsTable(forLanguageCode: "zh-Hans"))
    let en = try #require(L10n.stringsTable(forLanguageCode: "en"))

    #expect(!zh.isEmpty)
    #expect(zh.count == en.count)

    let zhKeys = Set(zh.keys)
    let enKeys = Set(en.keys)
    let missingInEn = zhKeys.subtracting(enKeys).sorted()
    let missingInZh = enKeys.subtracting(zhKeys).sorted()
    #expect(missingInEn.isEmpty, "Missing keys in en.lproj: \(missingInEn)")
    #expect(missingInZh.isEmpty, "Missing keys in zh-Hans.lproj: \(missingInZh)")

    for key in zhKeys.sorted() {
      let zhValue = try #require(zh[key])
      let enValue = try #require(en[key])
      #expect(
        !zhValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
        "Empty zh-Hans value for \(key)")
      #expect(
        !enValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
        "Empty en value for \(key)")
      let zhSpecs = Self.formatSpecifiers(in: zhValue)
      let enSpecs = Self.formatSpecifiers(in: enValue)
      #expect(
        zhSpecs == enSpecs,
        "Format specifier mismatch for \(key): zh=\(zhSpecs) vs en=\(enSpecs)")
    }
  }

  /// 验证系统首选语言列表向受支持语言代码的映射规则。
  @Test("AppLanguage maps system preferred languages to zh-Hans or en cleanly")
  func systemLanguageResolution() {
    #expect(AppLanguage.resolveSystemLanguageCode(["zh-Hans-CN", "en-US"]) == "zh-Hans")
    #expect(AppLanguage.resolveSystemLanguageCode(["zh-Hant-TW"]) == "zh-Hans")
    #expect(AppLanguage.resolveSystemLanguageCode(["en-US", "zh-Hans-CN"]) == "en")
    #expect(AppLanguage.resolveSystemLanguageCode(["ja-JP", "fr-FR"]) == "en")
    #expect(AppLanguage.resolveSystemLanguageCode([]) == "en")
  }

  /// 验证语言偏好存储持久化、临时覆盖作用域及缺失键兜底查找。
  @Test("LocalizationStore persists preference and supports isolated temporary overrides")
  func localizationStorePersistenceAndLookup() throws {
    let suiteName = "dev.ohmymac.tests.i18n.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let store = LocalizationStore(userDefaults: defaults)
    #expect(store.language == .system)

    store.language = .english
    #expect(store.resolvedLanguageCode == "en")
    #expect(store.effectiveLocale.identifier == "en")

    let reloaded = LocalizationStore(userDefaults: defaults)
    #expect(reloaded.language == .english)

    let zhOverrideCode = reloaded.withTemporaryLanguage(.chineseSimplified) {
      reloaded.resolvedLanguageCode
    }
    #expect(zhOverrideCode == "zh-Hans")
    #expect(reloaded.language == .english)
    #expect(reloaded.resolvedLanguageCode == "en")

    #expect(L10n.string("settings.title", language: .chineseSimplified) == "设置")
    #expect(L10n.string("settings.title", language: .english) == "Settings")
    #expect(
      L10n.string("settings.badge.available", language: .english, arguments: ["0.2.0"])
        .contains("0.2.0"))
    #expect(
      L10n.string("nonexistent.key.for.test", language: .english) == "nonexistent.key.for.test")

    let sharedResult = LocalizationStore.shared.withTemporaryLanguage(.english) {
      L10n.tr("settings.language")
    }
    #expect(sharedResult == "Language")
  }
}
