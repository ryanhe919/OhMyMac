// 定义个人杂乱文件整理工作区的标签页枚举、扫描范围模型、废纸篓汇总结果与格式化工具。

import Foundation
import OhMyMacCore

/// 标识个人杂乱文件整理工作区的五个子标签页。
public enum ClutterTab: String, CaseIterable, Identifiable, Hashable, Sendable {
  case downloads
  case duplicates
  case similarImages
  case largeOld
  case aiClutter

  public var id: String { rawValue }

  /// 返回当前子标签页的本地化标题文案。
  public var displayName: String {
    switch self {
    case .downloads: L10n.tr("clutter.tab.downloads")
    case .duplicates: L10n.tr("clutter.tab.duplicates")
    case .similarImages: L10n.tr("clutter.tab.similarImages")
    case .largeOld: L10n.tr("clutter.tab.largeOld")
    case .aiClutter: L10n.tr("clutter.tab.aiClutter")
    }
  }

  /// 返回当前子标签页对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .downloads: "arrow.down.circle.fill"
    case .duplicates: "doc.on.doc.fill"
    case .similarImages: "photo.on.rectangle.angled"
    case .largeOld: "externaldrive.badge.timemachine"
    case .aiClutter: "brain.head.profile"
    }
  }
}

/// 描述杂乱整理扫描的目标范围（默认主目录、已挂载外置卷或自定义目录）。
public enum ClutterScanScope: Hashable, Sendable {
  case home
  case externalVolume(ClutterVolumeOption)
  case customFolder(path: String)

  /// 返回当前扫描范围面向界面的展示名称。
  public var displayName: String {
    switch self {
    case .home:
      return L10n.tr("clutter.scope.home")
    case .externalVolume(let volume):
      return volume.name
    case .customFolder(let path):
      let name = URL(fileURLWithPath: path).lastPathComponent
      return name.isEmpty ? path : name
    }
  }

  /// 返回传递给底层核心引擎的扫描根目录数组（默认主目录为空数组由引擎自动解析）。
  public var scanRoots: [String] {
    switch self {
    case .home: []
    case .externalVolume(let volume): [volume.path]
    case .customFolder(let path): [path]
    }
  }

  /// 返回当前范围对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .home: "house.fill"
    case .externalVolume(let volume):
      volume.isRemovable ? "externaldrive.fill.badge.eject" : "externaldrive.fill"
    case .customFolder: "folder.fill"
    }
  }
}

/// 封装同一哈希分组下的重复文件列表与冗余可回收空间统计。
public struct ClutterDuplicateGroup: Identifiable, Hashable, Sendable {
  public let id: String
  public let title: String
  public let items: [CleanupItem]
  public let redundantBytes: UInt64

  /// 初始化重复文件分组展示模型。
  public init(id: String, title: String, items: [CleanupItem], redundantBytes: UInt64) {
    self.id = id
    self.title = title
    self.items = items
    self.redundantBytes = redundantBytes
  }
}

/// 封装批量移入系统废纸篓的执行统计、已移除同步数与失败详情。
public struct ClutterTrashSummary: Equatable, Sendable {
  public let movedCount: Int
  public let failedCount: Int
  public let alreadyGoneCount: Int
  public let freedBytes: UInt64
  public let failures: [TrashFailure]

  /// 初始化批量移入废纸篓结果汇总模型。
  public init(
    movedCount: Int,
    failedCount: Int,
    alreadyGoneCount: Int = 0,
    freedBytes: UInt64,
    failures: [TrashFailure] = []
  ) {
    self.movedCount = movedCount
    self.failedCount = failedCount
    self.alreadyGoneCount = alreadyGoneCount
    self.freedBytes = freedBytes
    self.failures = failures
  }
}

/// 描述等待移入废纸篓的单条已校验本地文件目标。
struct ClutterTrashTarget: Sendable {
  let id: String
  let title: String
  let path: String
  let sizeBytes: UInt64
}

/// 提供个人杂乱整理界面专用的字节格式化与路径缩短辅助函数。
public enum ClutterFormatting {
  /// 将字节数格式化为易读的文件容量字符串。
  public static func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }

  /// 将字节数格式化为适配窄屏指标卡片的紧凑容量文本，避免 920px 断点截断。
  public static func formatMetricBytes(_ bytes: UInt64) -> String {
    let value = Double(bytes)
    if value >= 1_000_000_000_000 {
      return String(format: "%.1f TB", value / 1_000_000_000_000)
    }
    if value >= 1_000_000_000 {
      return String(format: "%.1f GB", value / 1_000_000_000)
    }
    if value >= 1_000_000 {
      return String(format: "%.0f MB", value / 1_000_000)
    }
    if value >= 1_000 {
      return String(format: "%.0f KB", value / 1_000)
    }
    return "\(bytes) B"
  }

  /// 将主目录绝对路径折叠为波浪号前缀以便紧凑展示。
  public static func compactPath(_ path: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if path == home {
      return "~"
    }
    if path.hasPrefix(home + "/") {
      return "~" + path.dropFirst(home.count)
    }
    return path
  }

  /// 将秒级 Unix 时间戳格式化为本地墙钟时区的紧凑日期时间文本（与 macOS 访达展示一致）。
  public static func formatEpochDate(
    _ epochSecs: Int64,
    timeZone: TimeZone = .current
  ) -> String {
    guard epochSecs > 0 else { return "—" }
    let date = Date(timeIntervalSince1970: TimeInterval(epochSecs))
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = timeZone
    let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute], from: date)
    let year = parts.year ?? 1970
    let month = parts.month ?? 1
    let day = parts.day ?? 1
    let hour = parts.hour ?? 0
    let minute = parts.minute ?? 0
    return String(format: "%04d-%02d-%02d %02d:%02d", year, month, day, hour, minute)
  }

  /// 将拉普拉斯清晰度评分格式化为易读紧凑数值文本。
  public static func formatSharpness(_ score: Double) -> String {
    if score >= 1_000 {
      return String(format: "%.0f", score)
    }
    return String(format: "%.1f", score)
  }
}
