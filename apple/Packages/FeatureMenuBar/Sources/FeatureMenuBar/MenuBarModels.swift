// 定义菜单栏监控伴侣使用的热状态、安全摘要、不可逆废纸篓确认快照、反馈横幅与状态栏图标指示模型。

import Foundation
import OhMyMacCore

/// 表示处理器当前的散热压力档位。
public enum MenuBarThermalLevel: String, Sendable, Equatable, CaseIterable {
  case nominal
  case warm
  case hot

  /// 返回散热压力档位对应的本地化短标签。
  public var displayName: String {
    switch self {
    case .nominal: return L10n.tr("menubar.cpu.thermal.nominal")
    case .warm: return L10n.tr("menubar.cpu.thermal.warm")
    case .hot: return L10n.tr("menubar.cpu.thermal.hot")
    }
  }
}

/// 聚合安全与隐私权限审计、隐私痕迹扫描及恶意软件规则库状态的只读摘要。
public struct MenuBarProtectionSummary: Sendable, Equatable {
  public let totalAllowedGrants: Int
  public let highRiskAppCount: Int
  public let orphanGrantCount: Int
  public let isPartiallyRestricted: Bool
  public let privacyTraceCount: UInt64
  public let privacyTraceBytes: UInt64
  public let isThreatDatabaseConfigured: Bool
  public let malwareThreatCount: Int
  public let malwareRuleDbVersion: UInt32
  public let isLoaded: Bool

  /// 初始化菜单栏安全与隐私保护卡片摘要模型。
  public init(
    totalAllowedGrants: Int = 0,
    highRiskAppCount: Int = 0,
    orphanGrantCount: Int = 0,
    isPartiallyRestricted: Bool = false,
    privacyTraceCount: UInt64 = 0,
    privacyTraceBytes: UInt64 = 0,
    isThreatDatabaseConfigured: Bool = false,
    malwareThreatCount: Int = 0,
    malwareRuleDbVersion: UInt32 = 0,
    isLoaded: Bool = false
  ) {
    self.totalAllowedGrants = totalAllowedGrants
    self.highRiskAppCount = highRiskAppCount
    self.orphanGrantCount = orphanGrantCount
    self.isPartiallyRestricted = isPartiallyRestricted
    self.privacyTraceCount = privacyTraceCount
    self.privacyTraceBytes = privacyTraceBytes
    self.isThreatDatabaseConfigured = isThreatDatabaseConfigured
    self.malwareThreatCount = malwareThreatCount
    self.malwareRuleDbVersion = malwareRuleDbVersion
    self.isLoaded = isLoaded
  }

  /// 判断是否存在高危授权应用、孤立授权或恶意软件威胁需要用户优先关注。
  public var hasAttentionItems: Bool {
    highRiskAppCount > 0 || orphanGrantCount > 0 || malwareThreatCount > 0
  }
}

/// 封装待清倒废纸篓卷路径的只读名称与绝对路径对。
public struct MenuBarTrashTarget: Identifiable, Sendable, Equatable {
  public var id: String { path }
  public let volumeLabel: String
  public let path: String

  /// 初始化单个待清倒废纸篓卷目标描述。
  public init(volumeLabel: String, path: String) {
    self.volumeLabel = volumeLabel
    self.path = path
  }
}

/// 冻结一次不可逆清倒废纸篓二次确认时的体积与目标卷快照，防止确认与执行间漂移。
public struct MenuBarTrashConfirmation: Sendable, Equatable {
  public let totalBytes: UInt64
  public let targets: [MenuBarTrashTarget]

  /// 初始化不可逆清倒废纸篓的冻结确认快照。
  public init(totalBytes: UInt64, targets: [MenuBarTrashTarget]) {
    self.totalBytes = totalBytes
    self.targets = targets
  }
}

/// 标识菜单栏面板顶部反馈横幅的语义级别（成功、提醒警告或失败错误）。
public enum MenuBarFeedbackTone: String, Sendable, Equatable, CaseIterable {
  case success
  case warning
  case error
}

/// 描述菜单栏面板顶部展示的临时执行结果反馈横幅。
public struct MenuBarFeedbackBanner: Identifiable, Sendable, Equatable {
  public let id: UUID
  public let tone: MenuBarFeedbackTone
  public let message: String

  /// 当前横幅是否代表失败错误级别。
  public var isError: Bool { tone == .error }

  /// 当前横幅是否代表部分完成或需提权提醒的警告级别。
  public var isWarning: Bool { tone == .warning }

  /// 使用语义级别与本地化提示文本初始化反馈横幅。
  public init(id: UUID = UUID(), tone: MenuBarFeedbackTone, message: String) {
    self.id = id
    self.tone = tone
    self.message = message
  }
}

/// 标识系统顶栏状态图标的健康严重等级，用于驱动正常无圆点、琥珀提醒与珊瑚危急圆点。
public enum MenuBarStatusSeverity: String, Sendable, Equatable, CaseIterable {
  case healthy
  case warning
  case critical
}

/// 描述系统顶栏菜单图标的符号选择、告警圆点严重等级与无障碍说明。
public struct MenuBarStatusBarIndicator: Sendable, Equatable {
  public let hasWarning: Bool
  public let severity: MenuBarStatusSeverity
  public let symbolName: String
  public let accessibilityLabel: String

  /// 初始化状态栏图标指示模型。
  public init(
    hasWarning: Bool,
    severity: MenuBarStatusSeverity? = nil,
    symbolName: String,
    accessibilityLabel: String
  ) {
    let resolvedSeverity = severity ?? (hasWarning ? .warning : .healthy)
    self.severity = resolvedSeverity
    self.hasWarning = resolvedSeverity != .healthy
    self.symbolName = symbolName
    self.accessibilityLabel = accessibilityLabel
  }
}
