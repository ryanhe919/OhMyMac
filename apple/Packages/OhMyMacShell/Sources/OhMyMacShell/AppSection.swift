// 定义主界面侧边栏的一级功能分区及其展示元数据。

import Foundation
import OhMyMacCore

/// 主界面侧边栏支持的一级功能分区标识。
public enum AppSection: String, CaseIterable, Identifiable, Hashable, Sendable {
  case software
  case deepCleanup
  case diagnostics

  public var id: String { rawValue }

  public var title: String {
    switch self {
    case .software: L10n.tr("sidebar.software")
    case .deepCleanup: L10n.tr("sidebar.deepCleanup")
    case .diagnostics: L10n.tr("sidebar.diagnostics")
    }
  }

  public var systemImage: String {
    switch self {
    case .software: "square.grid.2x2"
    case .deepCleanup: "sparkles"
    case .diagnostics: "cpu"
    }
  }
}
