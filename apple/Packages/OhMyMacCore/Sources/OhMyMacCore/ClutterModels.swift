// 定义个人杂乱文件整理模块的下载归类、重复保留策略、大旧文件分档与外置磁盘卷领域模型。

import Foundation

/// 标识重复文件分组中自动选定受保护主副本的保留策略。
public enum DuplicateRetentionPolicy: String, CaseIterable, Identifiable, Hashable, Sendable {
  case newestModified = "newest"
  case oldestCreated = "oldest"
  case shortestPath = "shortest"
  case preferDocuments = "documents"

  public var id: String { rawValue }

  /// 返回保留策略的本地化展示标题。
  public var displayName: String {
    switch self {
    case .newestModified: L10n.tr("clutter.dup.policy.newest")
    case .oldestCreated: L10n.tr("clutter.dup.policy.oldest")
    case .shortestPath: L10n.tr("clutter.dup.policy.shortest")
    case .preferDocuments: L10n.tr("clutter.dup.policy.documents")
    }
  }

  /// 返回保留策略对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .newestModified: "clock.arrow.circlepath"
    case .oldestCreated: "calendar.badge.clock"
    case .shortestPath: "folder.badge.minus"
    case .preferDocuments: "doc.text.fill"
    }
  }
}

/// 标识下载目录文件解析识别出的下载来源应用或渠道。
public enum DownloadSourceKind: String, CaseIterable, Identifiable, Hashable, Sendable {
  case safari = "safari"
  case chrome = "chrome"
  case arc = "arc"
  case edge = "edge"
  case firefox = "firefox"
  case slack = "slack"
  case wechat = "wechat"
  case mail = "mail"
  case airDrop = "airdrop"
  case appStoreOrInstaller = "app_store_or_installer"
  case directOrUnknown = "direct_or_unknown"

  public var id: String { rawValue }

  /// 返回下载来源的本地化展示名称。
  public var displayName: String {
    switch self {
    case .safari: L10n.tr("clutter.dl.source.safari")
    case .chrome: L10n.tr("clutter.dl.source.chrome")
    case .arc: L10n.tr("clutter.dl.source.arc")
    case .edge: L10n.tr("clutter.dl.source.edge")
    case .firefox: L10n.tr("clutter.dl.source.firefox")
    case .slack: L10n.tr("clutter.dl.source.slack")
    case .wechat: L10n.tr("clutter.dl.source.wechat")
    case .mail: L10n.tr("clutter.dl.source.mail")
    case .airDrop: L10n.tr("clutter.dl.source.airdrop")
    case .appStoreOrInstaller: L10n.tr("clutter.dl.source.installer")
    case .directOrUnknown: L10n.tr("clutter.dl.source.direct")
    }
  }

  /// 返回下载来源对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .safari: "safari"
    case .chrome, .arc, .edge, .firefox: "globe"
    case .slack: "bubble.left.and.bubble.right"
    case .wechat: "message.fill"
    case .mail: "envelope.fill"
    case .airDrop: "airplayaudio"
    case .appStoreOrInstaller: "shippingbox.fill"
    case .directOrUnknown: "arrow.down.circle"
    }
  }
}

/// 标识下载目录文件按扩展名划分的内容类型。
public enum DownloadItemKind: String, CaseIterable, Identifiable, Hashable, Sendable {
  case installer = "installer"
  case archive = "archive"
  case document = "document"
  case media = "media"
  case other = "other"

  public var id: String { rawValue }

  /// 返回下载文件类型的本地化名称。
  public var displayName: String {
    switch self {
    case .installer: L10n.tr("clutter.dl.kind.installer")
    case .archive: L10n.tr("clutter.dl.kind.archive")
    case .document: L10n.tr("clutter.dl.kind.document")
    case .media: L10n.tr("clutter.dl.kind.media")
    case .other: L10n.tr("clutter.dl.kind.other")
    }
  }

  /// 返回下载文件类型对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .installer: "shippingbox"
    case .archive: "doc.zipper"
    case .document: "doc.text"
    case .media: "photo.on.rectangle.angled"
    case .other: "doc"
    }
  }
}

/// 标识大旧文件按体积筛选的分档阈值。
public enum ClutterSizeBucket: String, CaseIterable, Identifiable, Hashable, Sendable {
  case over100MB = "over_100mb"
  case over500MB = "over_500mb"
  case over1GB = "over_1gb"

  public var id: String { rawValue }

  /// 返回当前体积分档对应的最小十进制字节数阈值（与 Finder 及文件大小格式一致）。
  public var minBytes: UInt64 {
    switch self {
    case .over100MB: 100_000_000
    case .over500MB: 500_000_000
    case .over1GB: 1_000_000_000
    }
  }

  /// 返回体积分档的本地化展示标签。
  public var displayName: String {
    switch self {
    case .over100MB: L10n.tr("clutter.large.size.100mb")
    case .over500MB: L10n.tr("clutter.large.size.500mb")
    case .over1GB: L10n.tr("clutter.large.size.1gb")
    }
  }
}

/// 标识大旧文件按未活跃时长筛选的时间分档。
public enum ClutterAgeBucket: String, CaseIterable, Identifiable, Hashable, Sendable {
  case over1Month = "over_1m"
  case over6Months = "over_6m"
  case over1Year = "over_1y"

  public var id: String { rawValue }

  /// 返回当前时间分档对应的最小未活跃天数阈值。
  public var minDays: UInt32 {
    switch self {
    case .over1Month: 30
    case .over6Months: 180
    case .over1Year: 365
    }
  }

  /// 返回时间分档的本地化展示标签。
  public var displayName: String {
    switch self {
    case .over1Month: L10n.tr("clutter.large.age.1m")
    case .over6Months: L10n.tr("clutter.large.age.6m")
    case .over1Year: L10n.tr("clutter.large.age.1y")
    }
  }
}

/// 标识大旧文件按内容格式划分的文件类型。
public enum ClutterFileKind: String, CaseIterable, Identifiable, Hashable, Sendable {
  case video = "video"
  case audio = "audio"
  case image = "image"
  case archive = "archive"
  case document = "document"
  case diskImage = "disk_image"
  case other = "other"

  public var id: String { rawValue }

  /// 返回文件类型的本地化名称。
  public var displayName: String {
    switch self {
    case .video: L10n.tr("clutter.large.kind.video")
    case .audio: L10n.tr("clutter.large.kind.audio")
    case .image: L10n.tr("clutter.large.kind.image")
    case .archive: L10n.tr("clutter.large.kind.archive")
    case .document: L10n.tr("clutter.large.kind.document")
    case .diskImage: L10n.tr("clutter.large.kind.diskImage")
    case .other: L10n.tr("clutter.large.kind.other")
    }
  }

  /// 返回文件类型对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .video: "film"
    case .audio: "waveform"
    case .image: "photo"
    case .archive: "doc.zipper"
    case .document: "doc.text"
    case .diskImage: "opticaldiscdrive"
    case .other: "doc"
    }
  }

  /// 结合条目元数据备注与文件扩展名归类大旧文件类型。
  public static func classify(item: CleanupItem) -> ClutterFileKind {
    for note in item.metadataNotes where note.hasPrefix("类型标识：") {
      let raw = String(note.dropFirst("类型标识：".count)).trimmingCharacters(in: .whitespaces)
      if let kind = ClutterFileKind(rawValue: raw) {
        return kind
      }
    }
    let ext = URL(fileURLWithPath: item.targetPath).pathExtension.lowercased()
    switch ext {
    case "mp4", "mov", "mkv", "avi", "webm", "m4v", "flv", "wmv", "ts", "prores":
      return .video
    case "mp3", "wav", "flac", "aac", "m4a", "ogg", "aiff", "alac", "opus":
      return .audio
    case "png", "jpg", "jpeg", "heic", "heif", "webp", "gif", "tiff", "tif", "bmp", "psd", "raw",
      "cr2", "cr3", "nef", "arw", "dng":
      return .image
    case "zip", "tar", "gz", "tgz", "bz2", "7z", "rar", "xz", "zst", "lz4", "xip":
      return .archive
    case "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "md", "txt", "csv", "rtf", "pages",
      "numbers", "key", "epub":
      return .document
    case "dmg", "iso", "img", "sparseimage", "sparsebundle", "vmdk", "qcow2", "pkg", "mpkg":
      return .diskImage
    default:
      return .other
    }
  }
}

/// 描述可供杂乱整理扫描切换的已挂载外置或本地磁盘卷选项。
public struct ClutterVolumeOption: Identifiable, Hashable, Sendable {
  public var id: String { path }
  public let path: String
  public let name: String
  public let isExternal: Bool
  public let isRemovable: Bool
  public let availableBytes: UInt64
  public let totalBytes: UInt64

  /// 初始化磁盘卷选项模型。
  public init(
    path: String,
    name: String,
    isExternal: Bool = true,
    isRemovable: Bool = false,
    availableBytes: UInt64 = 0,
    totalBytes: UInt64 = 0
  ) {
    self.path = path
    self.name = name
    self.isExternal = isExternal
    self.isRemovable = isRemovable
    self.availableBytes = availableBytes
    self.totalBytes = totalBytes
  }
}

/// 描述下载目录智能归类扫描产出的单条下载文件记录。
public struct DownloadClutterItem: Identifiable, Hashable, Sendable {
  public let id: String
  public let title: String
  public let path: String
  public let sizeBytes: UInt64
  public let sourceKind: DownloadSourceKind
  public let sourceLabel: String
  public let whereFromURL: String?
  public let itemKind: DownloadItemKind
  public let downloadedEpochSecs: Int64?
  public let inactiveDays: UInt32?
  public let isProtected: Bool

  /// 初始化单条下载目录归类条目模型。
  public init(
    id: String,
    title: String,
    path: String,
    sizeBytes: UInt64,
    sourceKind: DownloadSourceKind,
    sourceLabel: String,
    whereFromURL: String? = nil,
    itemKind: DownloadItemKind,
    downloadedEpochSecs: Int64? = nil,
    inactiveDays: UInt32? = nil,
    isProtected: Bool = false
  ) {
    self.id = id
    self.title = title
    self.path = path
    self.sizeBytes = sizeBytes
    self.sourceKind = sourceKind
    self.sourceLabel = sourceLabel
    self.whereFromURL = whereFromURL
    self.itemKind = itemKind
    self.downloadedEpochSecs = downloadedEpochSecs
    self.inactiveDays = inactiveDays
    self.isProtected = isProtected
  }
}

/// 描述发起一次个人杂乱文件四维扫描的请求参数。
public struct ClutterScanRequest: Equatable, Sendable {
  public static let defaultLargeMinBytes: UInt64 = 100_000_000  // 默认大旧文件最小十进制体积阈值（100 MB）
  public static let defaultLargeMinDays: UInt32 = 0  // 默认大旧文件最小未活跃天数阈值（全部时长）

  public var scanRoots: [String]
  public var includeDownloads: Bool
  public var includeDuplicates: Bool
  public var includeLargeOld: Bool
  public var includeAiClutter: Bool
  public var duplicatePolicy: DuplicateRetentionPolicy
  public var largeFileMinBytes: UInt64
  public var largeFileMinDays: UInt32
  public var operationID: String?

  /// 初始化个人杂乱文件整理扫描请求模型。
  public init(
    scanRoots: [String] = [],
    includeDownloads: Bool = true,
    includeDuplicates: Bool = true,
    includeLargeOld: Bool = true,
    includeAiClutter: Bool = true,
    duplicatePolicy: DuplicateRetentionPolicy = .newestModified,
    largeFileMinBytes: UInt64 = ClutterScanRequest.defaultLargeMinBytes,
    largeFileMinDays: UInt32 = ClutterScanRequest.defaultLargeMinDays,
    operationID: String? = nil
  ) {
    self.scanRoots = scanRoots
    self.includeDownloads = includeDownloads
    self.includeDuplicates = includeDuplicates
    self.includeLargeOld = includeLargeOld
    self.includeAiClutter = includeAiClutter
    self.duplicatePolicy = duplicatePolicy
    self.largeFileMinBytes = largeFileMinBytes
    self.largeFileMinDays = largeFileMinDays
    self.operationID = operationID
  }
}

/// 描述个人杂乱文件整理四维综合扫描报告。
public struct ClutterScanReport: Equatable, Sendable {
  public let scannedRoots: [String]
  public let availableVolumes: [ClutterVolumeOption]
  public let downloads: [DownloadClutterItem]
  public let duplicates: [CleanupItem]
  public let largeOldFiles: [CleanupItem]
  public let aiClutter: [CleanupItem]
  public let totalReclaimableBytes: UInt64
  public let warnings: [String]
  public let durationMs: UInt64
  public let scannedAtEpochSecs: Int64

  /// 初始化个人杂乱文件四维扫描报告模型。
  public init(
    scannedRoots: [String] = [],
    availableVolumes: [ClutterVolumeOption] = [],
    downloads: [DownloadClutterItem] = [],
    duplicates: [CleanupItem] = [],
    largeOldFiles: [CleanupItem] = [],
    aiClutter: [CleanupItem] = [],
    totalReclaimableBytes: UInt64 = 0,
    warnings: [String] = [],
    durationMs: UInt64 = 0,
    scannedAtEpochSecs: Int64 = 0
  ) {
    self.scannedRoots = scannedRoots
    self.availableVolumes = availableVolumes
    self.downloads = downloads
    self.duplicates = duplicates
    self.largeOldFiles = largeOldFiles
    self.aiClutter = aiClutter
    self.totalReclaimableBytes = totalReclaimableBytes
    self.warnings = warnings
    self.durationMs = durationMs
    self.scannedAtEpochSecs = scannedAtEpochSecs
  }
}
