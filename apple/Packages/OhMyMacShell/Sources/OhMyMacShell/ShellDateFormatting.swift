// 提供外壳层共享的本地时区紧凑日期时间格式化工具，消除多视图重复构造 DateFormatter 与时区漂移。

import Foundation

/// 外壳层统一的日期时间格式化命名空间，默认使用系统当前本地时区。
public enum ShellDateFormatting {
  private static let timestampFormat = "yyyy-MM-dd HH:mm"  // 紧凑日期时间展示格式模板

  /// 将日期按指定时区（默认当前本地时区）格式化为可读的年月日时分文本。
  public static func formatLocalTimestamp(
    _ date: Date,
    timeZone: TimeZone = .current
  ) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = timeZone
    formatter.dateFormat = timestampFormat
    return formatter.string(from: date)
  }

  /// 将 Unix 秒级时间戳按指定时区（默认当前本地时区）格式化为可读的年月日时分文本。
  public static func formatLocalTimestamp(
    _ epochSecs: Int64,
    timeZone: TimeZone = .current
  ) -> String {
    formatLocalTimestamp(
      Date(timeIntervalSince1970: TimeInterval(epochSecs)),
      timeZone: timeZone
    )
  }
}
