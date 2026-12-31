// 定义安全与隐私工作区模式、双向分组切换、筛选条件、批量撤销确认请求与视觉着色工具。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 标识安全与隐私主工作区的顶部分段功能模块。
public enum ProtectionWorkspaceMode: String, CaseIterable, Identifiable, Sendable, Hashable {
  case malware = "malware"
  case quarantine = "quarantine"
  case permissions = "permissions"
  case privacy = "privacy"

  public var id: String { rawValue }

  /// 返回工作区模式面向界面展示的本地化标题。
  public var displayName: String {
    switch self {
    case .malware: return L10n.tr("protection.mode.malware")
    case .quarantine: return L10n.tr("protection.mode.quarantine")
    case .permissions: return L10n.tr("protection.mode.permissions")
    case .privacy: return L10n.tr("protection.mode.privacy")
    }
  }
}

/// 标识隐私痕迹工作区支持的顶部分类筛选模式。
public enum PrivacyFilterMode: String, CaseIterable, Identifiable, Sendable, Hashable {
  case all = "all"
  case browsers = "browsers"
  case recentItems = "recent_items"
  case wifi = "wifi"

  public var id: String { rawValue }

  /// 返回隐私筛选分类面向界面的本地化名称。
  public var displayName: String {
    switch self {
    case .all: return L10n.tr("privacy.filter.all")
    case .browsers: return L10n.tr("privacy.filter.browsers")
    case .recentItems: return L10n.tr("privacy.filter.recentItems")
    case .wifi: return L10n.tr("privacy.filter.wifi")
    }
  }

  /// 返回隐私筛选分类对应的系统符号图标名。
  public var systemImage: String {
    switch self {
    case .all: return "sparkles"
    case .browsers: return "globe"
    case .recentItems: return "clock"
    case .wifi: return "wifi"
    }
  }
}

/// 标识全局应用权限审计中心的双向分组展示模式。
public enum PermissionsGroupingMode: String, CaseIterable, Identifiable, Sendable, Hashable {
  case byPermission = "by_permission"
  case byApplication = "by_application"

  public var id: String { rawValue }

  /// 返回分组模式面向界面的本地化标题。
  public var displayName: String {
    switch self {
    case .byPermission: return L10n.tr("protection.group.byPermission")
    case .byApplication: return L10n.tr("protection.group.byApplication")
    }
  }

  /// 返回分组模式对应的系统符号图标名。
  public var systemImage: String {
    switch self {
    case .byPermission: return "shield.checkered"
    case .byApplication: return "app.badge.checkmark"
    }
  }
}

/// 标识权限审计列表支持的风险与异常快速筛选条件。
public enum PermissionsAuditFilter: String, CaseIterable, Identifiable, Sendable, Hashable {
  case all = "all"
  case highRisk = "high_risk"
  case orphans = "orphans"
  case unsigned = "unsigned"

  public var id: String { rawValue }

  /// 返回筛选条件面向界面的本地化名称。
  public var displayName: String {
    switch self {
    case .all: return L10n.tr("protection.filter.all")
    case .highRisk: return L10n.tr("protection.filter.highRisk")
    case .orphans: return L10n.tr("protection.filter.orphans")
    case .unsigned: return L10n.tr("protection.filter.unsigned")
    }
  }
}

/// 封装待二次确认执行的按应用批量撤销权限请求载荷。
public struct PermissionBatchRevokeRequest: Identifiable, Equatable, Sendable {
  public var id: String { app.id }
  public let app: TccAppPermissionSummary
  public let revokableEntries: [TccAuditEntry]
  public let settingsOnlyEntries: [TccAuditEntry]

  /// 初始化按应用批量撤销权限确认请求模型并按 tccutil 服务名去重防止重复重置。
  public init(
    app: TccAppPermissionSummary,
    revokableEntries: [TccAuditEntry],
    settingsOnlyEntries: [TccAuditEntry]
  ) {
    self.app = app
    var seenServices = Set<String>()
    var deduplicated: [TccAuditEntry] = []
    for entry in revokableEntries {
      guard let service = entry.tccutilServiceName, seenServices.insert(service).inserted else {
        continue
      }
      deduplicated.append(entry)
    }
    self.revokableEntries = deduplicated
    self.settingsOnlyEntries = settingsOnlyEntries
  }

  /// 生成确认弹窗中展示的完整 tccutil 系统命令行预览列表。
  public var commandPreviews: [String] {
    revokableEntries.compactMap { entry in
      guard let service = entry.tccutilServiceName else { return nil }
      return "/usr/bin/tccutil reset \(service) \(entry.clientBundleID)"
    }
  }
}

/// 提供权限审计工作区共享的风险等级着色、作用域着色与状态徽章工具函数。
public enum ProtectionFormatting {
  /// 返回不同隐私权限风险等级对应的语义强调色。
  public static func riskTint(_ risk: TccPermissionRiskLevel) -> Color {
    switch risk {
    case .critical: return OhMyMacTheme.dangerCoral
    case .high: return OhMyMacTheme.brewAmber
    case .standard: return OhMyMacTheme.accentBlue
    }
  }

  /// 返回恶意软件威胁风险等级对应的语义强调色。
  public static func malwareSeverityTint(_ severity: MalwareSeverity) -> Color {
    switch severity {
    case .critical: return OhMyMacTheme.dangerCoral
    case .high: return OhMyMacTheme.brewAmber
    case .medium: return OhMyMacTheme.caskViolet
    case .low: return OhMyMacTheme.accentBlue
    }
  }

  /// 将 Unix 秒级时间戳按本地时区（可注入覆盖以便单测）格式化为紧凑日期时间文本。
  public static func formatTimestamp(_ epochSecs: Int64, timeZone: TimeZone = .current) -> String {
    guard epochSecs > 0 else { return "—" }
    let style = Date.VerbatimFormatStyle(
      format:
        "\(year: .padded(4))-\(month: .twoDigits)-\(day: .twoDigits) \(hour: .twoDigits(clock: .twentyFourHour, hourCycle: .zeroBased)):\(minute: .twoDigits)",
      locale: Locale(identifier: "en_US_POSIX"),
      timeZone: timeZone,
      calendar: Calendar(identifier: .gregorian)
    )
    return style.format(Date(timeIntervalSince1970: TimeInterval(epochSecs)))
  }

  /// 返回用户级与系统级 TCC 权限作用域对应的语义胶囊着色。
  public static func scopeTint(_ scope: TccPermissionScope) -> Color {
    switch scope {
    case .system: return OhMyMacTheme.caskViolet
    case .user: return OhMyMacTheme.storeIndigo
    }
  }

  /// 将字节数格式化为稳定的可读体积文本，零字节始终输出 `0 B`。
  public static func formatBytes(_ bytes: UInt64) -> String {
    guard bytes > 0 else { return "0 B" }
    return ByteCountFormatter.string(
      fromByteCount: Int64(min(bytes, UInt64(Int64.max))),
      countStyle: .file
    )
  }
}
