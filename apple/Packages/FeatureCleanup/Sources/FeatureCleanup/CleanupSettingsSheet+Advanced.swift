// 提供深度清理设置弹窗中的应用语言包与通用二进制架构瘦身高级选项卡片。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

extension CleanupSettingsSheet {
  var advancedSlimmingCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: OhMyMacTheme.brewAmber) {
      VStack(alignment: .leading, spacing: 10) {
        VStack(alignment: .leading, spacing: 2) {
          Label(
            L10n.tr("cleanup.settings.advancedTitle"),
            systemImage: "lock.shield"
          )
          .font(.system(size: 13.5, weight: .semibold))
          .foregroundStyle(OhMyMacTheme.brewAmber)

          Text(L10n.tr("cleanup.settings.advancedSubtitle"))
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
        }

        Toggle(isOn: $draft.enableBinarySlimming) {
          Text(L10n.tr("cleanup.settings.enableBinarySlimming"))
            .font(.system(size: 12, weight: .medium))
        }

        Text(L10n.tr("cleanup.settings.binarySlimmingSafetyNote"))
          .font(.system(size: 11))
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
          .padding(9)
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(
            OhMyMacTheme.brewAmber.opacity(0.08),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 5) {
          Text(L10n.tr("cleanup.settings.preservedLanguages"))
            .font(.system(size: 12, weight: .medium))

          TextField(
            L10n.tr("cleanup.settings.preservedLanguagesPlaceholder"),
            text: $preservedLanguagesInput
          )
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12, design: .monospaced))
          .onChange(of: preservedLanguagesInput) { _, newValue in
            draft.preservedLanguages = Self.parsePreservedLanguages(newValue)
          }

          Text(L10n.tr("cleanup.settings.preservedLanguagesHint"))
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
        }
      }
    }
  }

  /// 将逗号、分号或空白分隔的用户保留语言输入解析为去重有序列表。
  public static func parsePreservedLanguages(_ raw: String) -> [String] {
    let separators = CharacterSet(charactersIn: ",，;；\n\t ")
    var seen = Set<String>()
    var parsed: [String] = []
    for token in raw.components(separatedBy: separators) {
      let cleaned = token.trimmingCharacters(in: .whitespacesAndNewlines)
      let key = cleaned.lowercased()
      guard !cleaned.isEmpty, seen.insert(key).inserted else { continue }
      parsed.append(cleaned)
    }
    return parsed
  }
}
