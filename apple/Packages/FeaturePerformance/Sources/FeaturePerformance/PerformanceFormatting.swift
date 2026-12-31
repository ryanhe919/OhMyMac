// 提供性能维护页面的字节容量、耗时、时间戳、风险等级与执行终态格式化及语义配色工具。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 封装系统性能维护视图共享的格式化与语义色板映射工具。
public enum PerformanceFormatting {
  /// 将字节数格式化为面向用户展示的紧凑十进制文件容量字符串。
  public static func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }

  /// 将物理内存字节数格式化为与 macOS 活动监视器及菜单栏一致的二进制容量字符串（16 GiB 显示为 16 GB）。
  public static func formatMemoryBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .memory)
  }

  /// 将毫秒耗时格式化为易读的毫秒或秒级文本。
  public static func formatDurationMs(_ ms: UInt64) -> String {
    if ms >= 1_000 {
      return String(format: "%.2fs", Double(ms) / 1_000.0)
    }
    return "\(ms) ms"
  }

  @MainActor
  private static let timestampFormatter: DateFormatter = {  // 缓存维护时间格式化器
    let formatter = DateFormatter()
    formatter.dateFormat = "MM-dd HH:mm"
    return formatter
  }()

  /// 将 Unix 秒级时间戳格式化为紧凑的月日时分展示文本。
  @MainActor
  public static func formatTimestamp(_ epochSecs: Int64?) -> String {
    guard let epochSecs, epochSecs > 0 else {
      return L10n.tr("perf.metric.neverRun")
    }
    return timestampFormatter.string(from: Date(timeIntervalSince1970: TimeInterval(epochSecs)))
  }

  /// 返回维护任务风险等级对应的语义强调色。
  public static func riskTint(_ risk: MaintenanceRiskLevel) -> Color {
    switch risk {
    case .safe: return OhMyMacTheme.safeEmerald
    case .requiresAdmin: return OhMyMacTheme.brewAmber
    case .destructiveReview: return OhMyMacTheme.dangerCoral
    }
  }

  /// 返回维护任务风险等级对应的系统图标符号名称。
  public static func riskSymbol(_ risk: MaintenanceRiskLevel) -> String {
    switch risk {
    case .safe: return "checkmark.shield"
    case .requiresAdmin: return "lock.shield"
    case .destructiveReview: return "exclamationmark.triangle"
    }
  }

  /// 返回单项维护任务执行终态对应的语义强调色。
  public static func statusTint(_ status: MaintenanceTaskStatus) -> Color {
    switch status {
    case .succeeded: return OhMyMacTheme.safeEmerald
    case .partial: return OhMyMacTheme.brewAmber
    case .blocked: return OhMyMacTheme.brewAmber
    case .failed: return OhMyMacTheme.dangerCoral
    case .cancelled: return OhMyMacTheme.detail
    }
  }

  /// 返回单项维护任务执行终态对应的系统图标符号名称。
  public static func statusSymbol(_ status: MaintenanceTaskStatus) -> String {
    switch status {
    case .succeeded: return "checkmark.circle.fill"
    case .partial: return "exclamationmark.circle.fill"
    case .blocked: return "hand.raised.fill"
    case .failed: return "xmark.octagon.fill"
    case .cancelled: return "slash.circle.fill"
    }
  }

  /// 返回流式日志行来源类型对应的终端高亮文字颜色。
  public static func streamTint(_ stream: String) -> Color {
    switch stream.lowercased() {
    case "stderr": return OhMyMacTheme.dangerCoral
    case "status": return OhMyMacTheme.accentBlue
    default: return OhMyMacTheme.ink
    }
  }

  /// 将十分之一百分点 CPU 占用值格式化为一位小数百分比文本。
  public static func formatCPUTenths(_ tenths: UInt32) -> String {
    let whole = tenths / 10
    let frac = tenths % 10
    return "\(whole).\(frac)%"
  }

  /// 将累计 CPU 秒数格式化为简洁的时分秒或分秒文本。
  public static func formatCPUTime(_ secs: UInt64) -> String {
    let hours = secs / 3_600
    let mins = (secs % 3_600) / 60
    let rem = secs % 60
    if hours > 0 {
      return String(format: "%lluh %02llum", hours, mins)
    }
    return String(format: "%llum %02llus", mins, rem)
  }

  /// 返回登录与后台启动项分类对应的语义强调色。
  public static func startupKindTint(_ kind: BackgroundItemKind) -> Color {
    switch kind {
    case .loginItem: return OhMyMacTheme.accentBlue
    case .userLaunchAgent: return OhMyMacTheme.safeEmerald
    case .globalLaunchAgent: return OhMyMacTheme.brewAmber
    case .globalLaunchDaemon: return OhMyMacTheme.caskViolet
    case .embeddedHelper: return OhMyMacTheme.accentBlue
    case .btmBackgroundTask: return OhMyMacTheme.detail
    }
  }

  /// 根据十分之一百分点 CPU 占用值返回负载语义强调色。
  public static func cpuLoadTint(_ tenths: UInt32) -> Color {
    if tenths >= 250 { return OhMyMacTheme.dangerCoral }
    if tenths >= 100 { return OhMyMacTheme.brewAmber }
    return OhMyMacTheme.ink
  }

  /// 根据常驻物理内存占用字节数返回内存负载语义强调色。
  public static func memoryLoadTint(_ bytes: UInt64) -> Color {
    if bytes >= 1_073_741_824 { return OhMyMacTheme.dangerCoral }
    if bytes >= 536_870_912 { return OhMyMacTheme.brewAmber }
    return OhMyMacTheme.ink
  }
}
