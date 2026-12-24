// 提供杂乱整理工作区共享的筛选胶囊、选择复选框与快速预览/访达操作行按钮组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现支持选中态高亮与可选计数徽标的紧凑玻璃筛选胶囊按钮。
struct ClutterFilterChip: View {
  let title: String
  let systemImage: String?
  let count: Int?
  let isSelected: Bool
  let tint: Color
  let action: () -> Void

  /// 初始化筛选胶囊按钮的文案、图标、计数、选中态、着色与点击回调。
  init(
    _ title: String,
    systemImage: String? = nil,
    count: Int? = nil,
    isSelected: Bool,
    tint: Color = Theme.accentBlue,
    action: @escaping () -> Void
  ) {
    self.title = title
    self.systemImage = systemImage
    self.count = count
    self.isSelected = isSelected
    self.tint = tint
    self.action = action
  }

  var body: some View {
    Button(action: action) {
      HStack(spacing: 5) {
        if let systemImage {
          Image(systemName: systemImage)
            .font(.system(size: 10.5, weight: .semibold))
        }
        Text(title)
          .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
          .lineLimit(1)
        if let count {
          Text("\(count)")
            .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
            .foregroundStyle(isSelected ? tint : Theme.detail)
        }
      }
      .foregroundStyle(isSelected ? tint : Theme.ink)
      .padding(.horizontal, 10)
      .frame(height: 26)
      .background(
        isSelected ? tint.opacity(0.15) : Theme.soft.opacity(0.85),
        in: Capsule()
      )
      .overlay {
        Capsule().strokeBorder(
          isSelected ? tint.opacity(0.42) : Theme.edge,
          lineWidth: isSelected ? 0.9 : 0.65
        )
      }
      .contentShape(Capsule())
    }
    .buttonStyle(.plain)
    .fixedSize()
  }
}

/// 呈现带受保护锁定状态支持的勾选复选按钮。
struct ClutterSelectionCheckbox: View {
  let isSelected: Bool
  let isEnabled: Bool
  let lockedTooltip: String
  let action: () -> Void

  var body: some View {
    Button(action: action) {
      Image(systemName: iconName)
        .font(.system(size: 16, weight: .semibold))
        .foregroundStyle(iconColor)
        .frame(width: 24, height: 24)
        .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .help(isEnabled ? "" : lockedTooltip)
    .accessibilityLabel(isEnabled ? (isSelected ? "Selected" : "Unselected") : lockedTooltip)
  }

  private var iconName: String {
    if !isEnabled {
      return "lock.circle.fill"
    }
    return isSelected ? "checkmark.circle.fill" : "circle"
  }

  private var iconColor: Color {
    if !isEnabled {
      return Theme.safeEmerald
    }
    return isSelected ? Theme.accentBlue : Theme.detail.opacity(0.55)
  }
}

/// 呈现单条杂乱文件右侧的快速预览、访达定位与体积展示组合控件。
struct ClutterRowTrailingControls: View {
  let path: String
  let sizeBytes: UInt64
  let showQuickLook: Bool
  let onQuickLook: () -> Void
  let onRevealFinder: () -> Void

  var body: some View {
    HStack(spacing: 8) {
      Text(ClutterFormatting.formatBytes(sizeBytes))
        .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
        .foregroundStyle(Theme.ink)
        .frame(minWidth: 68, alignment: .trailing)

      if showQuickLook {
        MacIconButton(
          L10n.tr("clutter.action.quickLook"),
          symbol: "eye",
          style: .quiet,
          action: onQuickLook
        )
      }

      MacIconButton(
        L10n.tr("clutter.action.revealFinder"),
        symbol: "folder",
        style: .quiet,
        action: onRevealFinder
      )
    }
  }
}

/// 呈现当前列表顶部的快捷批量勾选与清空操作栏。
struct ClutterSelectionBar: View {
  let countText: String
  let onSelectSafe: () -> Void
  let onClearSelection: () -> Void

  var body: some View {
    HStack(spacing: 8) {
      Text(countText)
        .font(.system(size: 12, weight: .medium).monospacedDigit())
        .foregroundStyle(Theme.detail)
      Spacer(minLength: 8)
      Button(L10n.tr("clutter.action.selectSafe"), action: onSelectSafe)
        .buttonStyle(MacButtonStyle(.link))
      Button(L10n.tr("clutter.action.clearSelection"), action: onClearSelection)
        .buttonStyle(MacButtonStyle(.quiet))
    }
    .padding(.horizontal, 4)
  }
}
