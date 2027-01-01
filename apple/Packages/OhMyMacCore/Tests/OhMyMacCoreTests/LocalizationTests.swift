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

  /// 验证中英文本地化文案无内部里程碑编号或过时槽位措辞，且区分系统与受保护应用缓存副标题。
  @Test("Localization copy excludes milestone jargon and distinguishes protected non-system apps")
  func userFacingCopyHygieneAndProtectedCacheDetail() throws {
    let zh = try #require(L10n.stringsTable(forLanguageCode: "zh-Hans"))
    let en = try #require(L10n.stringsTable(forLanguageCode: "en"))
    let milestoneRegex = try NSRegularExpression(pattern: #"\bM[0-9]\b"#)

    for (key, value) in zh {
      let range = NSRange(value.startIndex..<value.endIndex, in: value)
      #expect(
        milestoneRegex.firstMatch(in: value, range: range) == nil,
        "Unexpected milestone token in zh-Hans[\(key)]: \(value)"
      )
    }
    for (key, value) in en {
      let range = NSRange(value.startIndex..<value.endIndex, in: value)
      #expect(
        milestoneRegex.firstMatch(in: value, range: range) == nil,
        "Unexpected milestone token in en[\(key)]: \(value)"
      )
    }

    let zhProtectionTitle = try #require(zh["settings.smartCare.protection"])
    let zhProtectionHint = try #require(zh["settings.smartCare.protectionHint"])
    let enProtectionTitle = try #require(en["settings.smartCare.protection"])
    let enProtectionHint = try #require(en["settings.smartCare.protectionHint"])
    #expect(!zhProtectionTitle.contains("槽位"))
    #expect(!zhProtectionHint.contains("槽位"))
    #expect(!enProtectionTitle.localizedCaseInsensitiveContains("slot"))
    #expect(!enProtectionHint.localizedCaseInsensitiveContains("slot"))

    let zhMenuSubtitle = try #require(zh["menubar.protection.honestStatusSubtitle"])
    let enMenuSubtitle = try #require(en["menubar.protection.honestStatusSubtitle"])
    #expect(!zhMenuSubtitle.contains("规划中"))
    #expect(!enMenuSubtitle.localizedCaseInsensitiveContains("planned"))

    let zhSystem = L10n.string(
      "space.caches.systemDetail", language: .chineseSimplified, arguments: [3]
    )
    let zhProtected = L10n.string(
      "space.caches.protectedAppDetail", language: .chineseSimplified, arguments: [3]
    )
    let enSystem = L10n.string("space.caches.systemDetail", language: .english, arguments: [3])
    let enProtected = L10n.string(
      "space.caches.protectedAppDetail", language: .english, arguments: [3]
    )
    #expect(zhSystem != zhProtected)
    #expect(enSystem != enProtected)
    #expect(zhProtected.contains("3") && !zhProtected.contains("系统本体"))
    #expect(
      enProtected.contains("3")
        && !enProtected.localizedCaseInsensitiveContains("system app")
    )
  }

  /// 验证高并发任务同时使用共享实例临时切换语言时相互严格隔离不串扰。
  @Test("Concurrent withTemporaryLanguage calls on shared store stay isolated")
  func concurrentTemporaryLanguageOverridesStayIsolated() async {
    let mismatches = await withTaskGroup(of: Int.self) { group in
      for worker in 0..<16 {
        let useEnglish = worker.isMultiple(of: 2)
        group.addTask {
          var errors = 0
          for _ in 0..<50 {
            let lang: AppLanguage = useEnglish ? .english : .chineseSimplified
            let expected = useEnglish ? "Daily" : "每日"
            let actual = LocalizationStore.shared.withTemporaryLanguage(lang) {
              PeriodicScanFrequency.daily.displayName
            }
            if actual != expected {
              errors += 1
            }
          }
          return errors
        }
      }
      var total = 0
      for await count in group {
        total += count
      }
      return total
    }
    #expect(mismatches == 0)
  }
}
