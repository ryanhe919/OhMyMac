// 定义空间透镜展示模式枚举、统一字节与占比格式化、文本截断及节点语义配色辅助函数。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 标识空间透镜模块内顶层工作区切换模式（空间透镜目录分析 vs 敏感文件粉碎机）。
public enum SpaceLensWorkspaceMode: String, CaseIterable, Identifiable, Hashable, Sendable {
  case spaceLens
  case shredder

  public var id: String { rawValue }

  /// 返回顶层工作区模式的本地化标题。
  public var displayName: String {
    switch self {
    case .spaceLens: L10n.tr("spaceLens.workspace.lens")
    case .shredder: L10n.tr("spaceLens.workspace.shredder")
    }
  }

  /// 返回顶层工作区模式对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .spaceLens: "circle.hexagongrid.fill"
    case .shredder: "flame.fill"
    }
  }
}

/// 标识空间透镜主工作区支持的可视化视图切换模式。
public enum SpaceLensViewMode: String, CaseIterable, Identifiable, Hashable, Sendable {
  case bubbleMap
  case treemap
  case list

  public var id: String { rawValue }

  /// 返回可视化视图模式的本地化短标题。
  public var displayName: String {
    switch self {
    case .bubbleMap: L10n.tr("spaceLens.mode.bubbleMap")
    case .treemap: L10n.tr("spaceLens.mode.treemap")
    case .list: L10n.tr("spaceLens.mode.list")
    }
  }

  /// 返回可视化视图模式对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .bubbleMap: "circle.hexagongrid.fill"
    case .treemap: "square.grid.3x2.fill"
    case .list: "list.bullet"
    }
  }
}

/// 提供空间透镜字节大小、占比百分比、文本截断、路径精简与节点主题色彩辅助方法。
public enum SpaceLensFormatting {
  private static let directoryPaletteLight: [Color] = [  // 浅色模式下目录气泡的柔和多色梯度表
    Color(red: 0.14, green: 0.49, blue: 0.92),
    Color(red: 0.25, green: 0.42, blue: 0.88),
    Color(red: 0.08, green: 0.58, blue: 0.72),
    Color(red: 0.36, green: 0.38, blue: 0.86),
    Color(red: 0.12, green: 0.62, blue: 0.54),
  ]

  private static let directoryPaletteDark: [Color] = [  // 深色模式下目录气泡的高对比发光色板
    Color(red: 0.34, green: 0.66, blue: 0.98),
    Color(red: 0.48, green: 0.56, blue: 0.98),
    Color(red: 0.22, green: 0.76, blue: 0.86),
    Color(red: 0.60, green: 0.52, blue: 0.98),
    Color(red: 0.28, green: 0.80, blue: 0.68),
  ]

  /// 使用系统文件计数规范将字节数格式化为与全应用一致的紧凑磁盘占用文本。
  public static func formatBytes(_ bytes: UInt64) -> String {
    if bytes == 0 {
      return "0 B"
    }
    return ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }

  /// 将 0.0 至 1.0 占比数值格式化为保留一位小数的百分比文本。
  public static func formatShare(_ share: Double) -> String {
    let clamped = min(max(share, 0), 1) * 100
    if clamped > 0 && clamped < 0.1 {
      return "<0.1%"
    }
    return String(format: "%.1f%%", clamped)
  }

  /// 按最大字符预算截断节点展示名称并在超长时补全省略号。
  public static func truncateTitle(_ raw: String, maxChars: Int) -> String {
    guard raw.count > maxChars, maxChars > 2 else { return raw }
    return String(raw.prefix(maxChars - 1)) + "…"
  }

  /// 根据节点类型、受保护状态、排位序号及浅深色模式返回气泡或图块主色调。
  public static func nodeTint(
    for node: SpaceLensNode,
    rank: Int,
    colorScheme: ColorScheme
  ) -> Color {
    if node.isProtected {
      return colorScheme == .dark
        ? Color(red: 0.52, green: 0.56, blue: 0.62)
        : Color(red: 0.55, green: 0.59, blue: 0.65)
    }
    switch node.kind {
    case .directory:
      let palette = colorScheme == .dark ? directoryPaletteDark : directoryPaletteLight
      return palette[abs(rank) % palette.count]
    case .appBundle:
      return colorScheme == .dark
        ? Color(red: 0.69, green: 0.52, blue: 0.98)
        : Color(red: 0.48, green: 0.28, blue: 0.78)
    case .file:
      return colorScheme == .dark
        ? Color(red: 0.95, green: 0.66, blue: 0.34)
        : Color(red: 0.82, green: 0.46, blue: 0.12)
    case .otherAggregated:
      return colorScheme == .dark
        ? Color(red: 0.44, green: 0.50, blue: 0.60)
        : Color(red: 0.45, green: 0.51, blue: 0.60)
    }
  }

  /// 生成用于展示当前路径父级位置的精简路径摘要文本。
  public static func compactParentDisplay(path: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if path == home {
      return "~"
    }
    if path.hasPrefix(home + "/") {
      return "~" + path.dropFirst(home.count)
    }
    return path
  }
}
