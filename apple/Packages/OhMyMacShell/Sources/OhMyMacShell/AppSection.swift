// 定义主界面侧边栏的分组导航架构、一级功能分区及其展示与路由元数据。

import Foundation
import OhMyMacCore

/// 主界面侧边栏的一级分组类别。
public enum AppSectionGroup: String, CaseIterable, Identifiable, Hashable, Sendable {
  case coreCare
  case tools

  public var id: String { rawValue }

  /// 返回导航分组的本地化标题文案。
  public var title: String {
    switch self {
    case .coreCare: L10n.tr("sidebar.group.coreCare")
    case .tools: L10n.tr("sidebar.group.tools")
    }
  }

  /// 返回当前分组包含的一级工作区有序列表。
  public var sections: [AppSection] {
    switch self {
    case .coreCare:
      [
        .smartCare, .deepCleanup, .protection, .clutter, .spaceLens, .cloudCleanup, .performance,
        .software, .myActivity,
      ]
    case .tools: [.aiAssistant, .diagnostics]
    }
  }
}

/// 主界面侧边栏支持的一级功能分区标识。
public enum AppSection: String, CaseIterable, Identifiable, Hashable, Sendable {
  case smartCare
  case deepCleanup
  case protection
  case clutter
  case spaceLens
  case cloudCleanup
  case performance
  case software
  case myActivity
  case aiAssistant
  case diagnostics

  public var id: String { rawValue }

  public var title: String {
    switch self {
    case .smartCare: L10n.tr("sidebar.smartCare")
    case .deepCleanup: L10n.tr("sidebar.deepCleanup")
    case .protection: L10n.tr("sidebar.protection")
    case .clutter: L10n.tr("sidebar.clutter")
    case .spaceLens: L10n.tr("sidebar.spaceLens")
    case .cloudCleanup: L10n.tr("sidebar.cloudCleanup")
    case .performance: L10n.tr("sidebar.performance")
    case .software: L10n.tr("sidebar.software")
    case .myActivity: L10n.tr("sidebar.myActivity")
    case .aiAssistant: L10n.tr("sidebar.aiAssistant")
    case .diagnostics: L10n.tr("sidebar.diagnostics")
    }
  }

  public var systemImage: String {
    switch self {
    case .smartCare: "wand.and.stars"
    case .deepCleanup: "sparkles"
    case .protection: "shield.lefthalf.filled"
    case .clutter: "tray.2.fill"
    case .spaceLens: "circle.hexagongrid.fill"
    case .cloudCleanup: "icloud.and.arrow.up.fill"
    case .performance: "gauge.with.dots.needle.67percent"
    case .software: "square.grid.2x2"
    case .myActivity: "chart.xyaxis.line"
    case .aiAssistant: "brain.head.profile"
    case .diagnostics: "cpu"
    }
  }

  /// 将底层引擎或智能助手返回的目标路由标识映射为对应侧边栏分区。
  public static func fromTargetSectionID(_ raw: String) -> AppSection? {
    switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
    case "smart_care", "smartcare": .smartCare
    case "deep_cleanup", "cleanup": .deepCleanup
    case "protection", "protect", "malware", "quarantine", "permissions", "privacy": .protection
    case "clutter", "declutter", "my_clutter": .clutter
    case "space_lens", "spacelens": .spaceLens
    case "cloud", "cloud_cleanup", "cloudcleanup", "icloud": .cloudCleanup
    case "performance", "speed_up", "speedup", "maintenance", "browser_care", "browsercare":
      .performance
    case "software", "applications", "updates": .software
    case "my_activity", "activity": .myActivity
    case "ai_assistant", "ai", "ai_models", "ai_review": .aiAssistant
    case "diagnostics": .diagnostics
    default: nil
    }
  }
}
