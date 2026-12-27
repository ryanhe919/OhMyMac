// 设置窗口中的品牌图标与菜单栏图标三风格实时选择器视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 供系统设置常规分组使用的三套品牌图标与菜单栏图标即时切换器。
struct SettingsBrandIconPicker: View {
  @Bindable var store: BrandIconStore
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("settings.brandIcon.title"))
          .fontWeight(.medium)
        Text(L10n.tr("settings.brandIcon.hint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }

      HStack(spacing: 10) {
        ForEach(BrandIconStyle.allCases) { style in
          styleCard(for: style)
        }
      }
    }
    .padding(.vertical, 10)
  }

  /// 渲染单个可选品牌图标与菜单栏图标组合的交互预览卡片。
  private func styleCard(for style: BrandIconStyle) -> some View {
    let isSelected = store.selectedStyle == style
    return Button {
      if reduceMotion {
        store.selectedStyle = style
      } else {
        withAnimation(.snappy(duration: 0.2)) {
          store.selectedStyle = style
        }
      }
    } label: {
      VStack(spacing: 8) {
        ZStack(alignment: .topTrailing) {
          BrandMarkView(size: 46, style: style)
            .frame(maxWidth: .infinity)
            .padding(.top, 4)
          if isSelected {
            Image(systemName: "checkmark.circle.fill")
              .font(.system(size: 13, weight: .semibold))
              .foregroundStyle(Theme.accentBlue)
              .background(Circle().fill(Theme.paper).padding(1))
          }
        }

        VStack(spacing: 2) {
          Text(title(for: style))
            .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
          Text(subtitle(for: style))
            .font(.system(size: 10))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
        }

        HStack(spacing: 4) {
          Image(nsImage: style.menuBarTemplateImage)
            .renderingMode(.template)
            .resizable()
            .scaledToFit()
            .frame(width: 13, height: 13)
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("settings.brandIcon.menuBarBadge"))
            .font(.system(size: 9.5, weight: .medium))
            .foregroundStyle(Theme.detail)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Theme.field.opacity(colorScheme == .dark ? 0.85 : 1.0), in: Capsule())
      }
      .padding(.horizontal, 8)
      .padding(.vertical, 9)
      .frame(maxWidth: .infinity)
      .background(
        isSelected ? Theme.selection.opacity(colorScheme == .dark ? 0.55 : 0.72) : Theme.soft,
        in: RoundedRectangle(cornerRadius: 12, style: .continuous)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 12, style: .continuous)
          .strokeBorder(
            isSelected ? Theme.accentBlue : Theme.edge,
            lineWidth: isSelected ? 1.5 : 0.75
          )
      )
      .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
    .buttonStyle(.plain)
    .accessibilityAddTraits(isSelected ? .isSelected : [])
    .accessibilityLabel("\(title(for: style))，\(subtitle(for: style))")
  }

  /// 返回指定品牌图标风格的本地化展示标题。
  private func title(for style: BrandIconStyle) -> String {
    switch style {
    case .liquidRing: return L10n.tr("settings.brandIcon.liquidRing.title")
    case .precisionOM: return L10n.tr("settings.brandIcon.precisionOM.title")
    case .corePrism: return L10n.tr("settings.brandIcon.corePrism.title")
    }
  }

  /// 返回指定品牌图标风格的本地化简短说明文案。
  private func subtitle(for style: BrandIconStyle) -> String {
    switch style {
    case .liquidRing: return L10n.tr("settings.brandIcon.liquidRing.subtitle")
    case .precisionOM: return L10n.tr("settings.brandIcon.precisionOM.subtitle")
    case .corePrism: return L10n.tr("settings.brandIcon.corePrism.subtitle")
    }
  }
}
