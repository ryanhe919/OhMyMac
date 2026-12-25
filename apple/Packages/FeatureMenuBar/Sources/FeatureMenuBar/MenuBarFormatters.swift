// 提供菜单栏监控面板专用的字节容量、网络速率、运行时长、温度、续航与信号强度确定性格式化工具。

import Foundation
import OhMyMacCore

/// 集中封装菜单栏卡片与二级详情页所需的零漂移数值格式化辅助函数。
public enum MenuBarFormatters {
  private static let terabyte: Double = 1_000_000_000_000  // 十进制 TB 字节基准
  private static let gigabyte: Double = 1_000_000_000  // 十进制 GB 字节基准
  private static let megabyte: Double = 1_000_000  // 十进制 MB 字节基准
  private static let kilobyte: Double = 1_000  // 十进制 KB 字节基准
  private static let gibibyte: Double = 1_073_741_824  // 二进制 GiB 内存字节基准
  private static let mebibyte: Double = 1_048_576  // 二进制 MiB 内存字节基准

  /// 将磁盘或文件字节数格式化为紧凑且确定性的十进制容量文本。
  public static func formatDiskBytes(_ bytes: UInt64) -> String {
    let value = Double(bytes)
    if value >= terabyte {
      return String(format: "%.2f TB", value / terabyte)
    }
    if value >= gigabyte {
      return String(format: "%.1f GB", value / gigabyte)
    }
    if value >= megabyte {
      return String(format: "%.0f MB", value / megabyte)
    }
    if value >= kilobyte {
      return String(format: "%.0f KB", value / kilobyte)
    }
    return "\(bytes) B"
  }

  /// 将物理内存字节数格式化为 macOS 惯用的二进制 GB/MB 展示文本。
  public static func formatMemoryBytes(_ bytes: UInt64) -> String {
    let value = Double(bytes)
    if value >= gibibyte {
      return String(format: "%.1f GB", value / gibibyte)
    }
    if value >= mebibyte {
      return String(format: "%.0f MB", value / mebibyte)
    }
    if value >= 1_024 {
      return String(format: "%.0f KB", value / 1_024)
    }
    return "\(bytes) B"
  }

  /// 将每秒网络吞吐字节数格式化为紧凑速率文本（支持 B/s、KB/s、MB/s 与 GB/s）。
  public static func formatTransferRate(_ bytesPerSec: UInt64) -> String {
    let value = Double(bytesPerSec)
    if value >= gigabyte {
      return String(format: "%.2f GB/s", value / gigabyte)
    }
    if value >= megabyte {
      return String(format: "%.1f MB/s", value / megabyte)
    }
    if value >= kilobyte {
      return String(format: "%.0f KB/s", value / kilobyte)
    }
    return "\(bytesPerSec) B/s"
  }

  /// 将系统累计运行秒数格式化为本地化的天/小时/分钟简洁文案。
  public static func formatUptime(_ seconds: UInt64) -> String {
    let days = seconds / 86_400
    let hours = (seconds % 86_400) / 3_600
    let mins = (seconds % 3_600) / 60
    if days > 0 {
      return L10n.tr("menubar.format.uptimeDaysHours", Int64(days), Int64(hours))
    }
    if hours > 0 {
      return L10n.tr("menubar.format.uptimeHoursMins", Int64(hours), Int64(mins))
    }
    return L10n.tr("menubar.format.uptimeMins", Int64(max(1, mins)))
  }

  /// 将摄氏温度可选值格式化为一位小数温度字符串。
  public static func formatTemperature(_ celsius: Float?) -> String? {
    guard let celsius, celsius.isFinite else { return nil }
    return String(format: "%.1f°C", celsius)
  }

  /// 将电池剩余续航分钟数格式化为本地化小时与分钟文案。
  public static func formatTimeRemaining(_ minutes: UInt32?) -> String? {
    guard let minutes, minutes > 0 else { return nil }
    let hours = minutes / 60
    let mins = minutes % 60
    if hours > 0 {
      return L10n.tr("menubar.format.timeHoursMins", Int64(hours), Int64(mins))
    }
    return L10n.tr("menubar.format.timeMins", Int64(mins))
  }

  /// 将测速 Mbps 数值格式化为可读带宽标签。
  public static func formatMbps(_ mbps: Double) -> String {
    if mbps >= 100 {
      return String(format: "%.0f Mbps", mbps)
    }
    return String(format: "%.1f Mbps", mbps)
  }

  /// 将 Wi-Fi RSSI（dBm）归一化映射至 0.0...1.0 信号强度比例区间。
  public static func wifiSignalFraction(rssiDbm: Int32?) -> Double {
    guard let rssi = rssiDbm else { return 0 }
    let clamped = min(max(Double(rssi), -90.0), -30.0)
    return (clamped + 90.0) / 60.0
  }

  /// 根据芯片温度与负载综合判定 CPU 热压力等级（自动忽略 NaN 与非有限温度读数）。
  public static func classifyThermalLevel(
    temperatureCelsius: Float?,
    usagePercent: Float
  ) -> MenuBarThermalLevel {
    if let temp = temperatureCelsius, temp.isFinite {
      if temp >= 82.0 { return .hot }
      if temp >= 65.0 { return .warm }
      return .nominal
    }
    if usagePercent >= 85.0 { return .hot }
    if usagePercent >= 60.0 { return .warm }
    return .nominal
  }
}
