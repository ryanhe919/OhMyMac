// 定义相似图片混合检测引擎的灵敏度枚举、第一阶段预筛模型与第二阶段聚类评分结果模型。

import Foundation

/// 控制相似图片混合引擎第一阶段汉明距离与第二阶段 Vision 特征距离阈值的灵敏度档位。
public enum SimilarImageSensitivity: String, CaseIterable, Identifiable, Hashable, Sendable {
  case strict
  case balanced
  case broad

  public var id: String { rawValue }

  /// 返回当前灵敏度档位对应的本地化短标题。
  public var displayName: String {
    switch self {
    case .strict: L10n.tr("clutter.similar.sensitivity.strict")
    case .balanced: L10n.tr("clutter.similar.sensitivity.balanced")
    case .broad: L10n.tr("clutter.similar.sensitivity.broad")
    }
  }

  /// 返回当前灵敏度档位对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .strict: "scope"
    case .balanced: "slider.horizontal.3"
    case .broad: "sparkles.rectangle.stack"
    }
  }

  /// 返回第一阶段 Rust 感知哈希预分桶允许的最大汉明距离阈值。
  public var maxHammingDistance: UInt32 {
    switch self {
    case .strict: 8
    case .balanced: 12
    case .broad: 15
    }
  }

  /// 返回第一阶段 Rust 拍摄时间窗口秒数（0 表示不限制时间间隔）。
  public var timeWindowSecs: UInt64 {
    switch self {
    case .strict: 86_400
    case .balanced: 86_400
    case .broad: 0
    }
  }

  /// 返回第二阶段 Apple Vision 特征向量距离的最大聚类阈值。
  public var visionMaxDistance: Float {
    switch self {
    case .strict: 0.45
    case .balanced: 0.72
    case .broad: 0.84
    }
  }
}

/// 描述第一阶段 Rust 并行预扫描提取的单张候选图片元数据与感知哈希指纹。
public struct SimilarImageCandidate: Identifiable, Hashable, Sendable {
  public let id: String
  public let path: String
  public let fileName: String
  public let sizeBytes: UInt64
  public let width: UInt32
  public let height: UInt32
  public let dhash: UInt64
  public let phash: UInt64
  public let capturedEpochSecs: Int64?
  public let modifiedEpochSecs: Int64
  public let exifScore: UInt32
  public let format: String

  /// 初始化第一阶段相似候选图片数据模型。
  public init(
    id: String,
    path: String,
    fileName: String,
    sizeBytes: UInt64,
    width: UInt32,
    height: UInt32,
    dhash: UInt64,
    phash: UInt64,
    capturedEpochSecs: Int64? = nil,
    modifiedEpochSecs: Int64 = 0,
    exifScore: UInt32 = 0,
    format: String = "JPEG"
  ) {
    self.id = id
    self.path = path
    self.fileName = fileName
    self.sizeBytes = sizeBytes
    self.width = width
    self.height = height
    self.dhash = dhash
    self.phash = phash
    self.capturedEpochSecs = capturedEpochSecs
    self.modifiedEpochSecs = modifiedEpochSecs
    self.exifScore = exifScore
    self.format = format
  }
}

/// 描述第一阶段经感知哈希与拍摄时间窗口分桶后的候选图片分组。
public struct SimilarImageBucket: Identifiable, Hashable, Sendable {
  public let id: String
  public let candidates: [SimilarImageCandidate]

  /// 初始化第一阶段相似图片候选分组模型。
  public init(id: String, candidates: [SimilarImageCandidate]) {
    self.id = id
    self.candidates = candidates
  }
}

/// 描述调用第一阶段 Rust 相似图片预扫描引擎的请求配置参数。
public struct SimilarImageScanRequest: Hashable, Sendable {
  public let scanRoots: [String]
  public let timeWindowSecs: UInt64
  public let maxHammingDistance: UInt32
  public let operationID: String?

  /// 初始化第一阶段相似图片预扫描请求模型。
  public init(
    scanRoots: [String] = [],
    timeWindowSecs: UInt64 = 86_400,
    maxHammingDistance: UInt32 = 12,
    operationID: String? = nil
  ) {
    self.scanRoots = scanRoots
    self.timeWindowSecs = timeWindowSecs
    self.maxHammingDistance = maxHammingDistance
    self.operationID = operationID
  }
}

/// 描述第一阶段 Rust 相似图片并行预扫描与分桶的综合报告。
public struct SimilarImagePreScanReport: Hashable, Sendable {
  public let scannedRoots: [String]
  public let totalImagesScanned: UInt64
  public let skippedUnreadableCount: UInt32
  public let buckets: [SimilarImageBucket]
  public let warnings: [String]
  public let durationMs: UInt64

  /// 初始化第一阶段相似图片预扫描报告模型。
  public init(
    scannedRoots: [String] = [],
    totalImagesScanned: UInt64 = 0,
    skippedUnreadableCount: UInt32 = 0,
    buckets: [SimilarImageBucket] = [],
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.scannedRoots = scannedRoots
    self.totalImagesScanned = totalImagesScanned
    self.skippedUnreadableCount = skippedUnreadableCount
    self.buckets = buckets
    self.warnings = warnings
    self.durationMs = durationMs
  }
}

/// 描述经第二阶段 Vision 聚类与清晰度评分后的单张相似照片展示与保护状态模型。
public struct SimilarPhotoItem: Identifiable, Hashable, Sendable {
  public let id: String
  public let path: String
  public let fileName: String
  public let sizeBytes: UInt64
  public let width: UInt32
  public let height: UInt32
  public let capturedEpochSecs: Int64?
  public let modifiedEpochSecs: Int64
  public let sharpnessScore: Double
  public let exifScore: Int
  public let qualityScore: Double
  public let isGroupPrimary: Bool
  public let distanceFromPrimary: Float
  public let format: String
  public let isProtected: Bool

  /// 初始化第二阶段单张相似照片完整模型。
  public init(
    id: String,
    path: String,
    fileName: String,
    sizeBytes: UInt64,
    width: UInt32,
    height: UInt32,
    capturedEpochSecs: Int64? = nil,
    modifiedEpochSecs: Int64 = 0,
    sharpnessScore: Double = 0,
    exifScore: Int = 0,
    qualityScore: Double = 0,
    isGroupPrimary: Bool = false,
    distanceFromPrimary: Float = 0,
    format: String = "JPEG",
    isProtected: Bool = false
  ) {
    self.id = id
    self.path = path
    self.fileName = fileName
    self.sizeBytes = sizeBytes
    self.width = width
    self.height = height
    self.capturedEpochSecs = capturedEpochSecs
    self.modifiedEpochSecs = modifiedEpochSecs
    self.sharpnessScore = sharpnessScore
    self.exifScore = exifScore
    self.qualityScore = qualityScore
    self.isGroupPrimary = isGroupPrimary
    self.distanceFromPrimary = distanceFromPrimary
    self.format = format
    self.isProtected = isProtected
  }

  /// 返回图片总像素数用于分辨率比较与最佳照片评分。
  public var pixelCount: UInt64 {
    UInt64(width) &* UInt64(height)
  }

  /// 返回格式化的分辨率展示文本。
  public var resolutionText: String {
    guard width > 0, height > 0 else { return "—" }
    return "\(width) × \(height)"
  }

  /// 返回该照片对应的安全风险分级（主图与受保护项锁定为 Protected，其余标记 ReviewRequired）。
  public var risk: CleanupRiskLevel {
    (isGroupPrimary || isProtected) ? .protected : .reviewRequired
  }

  /// 返回用于展示与时间排序的有效拍摄或修改时间戳。
  public var effectiveTimestamp: Int64 {
    capturedEpochSecs ?? modifiedEpochSecs
  }

  /// 返回该照片相对于推荐主图的百分比相似度估算值（0 至 100）。
  public var similarityPercent: Int {
    if isGroupPrimary { return 100 }
    let normalized = max(0.0, min(1.0, 1.0 - Double(distanceFromPrimary) / 1.5))
    return Int((normalized * 100.0).rounded())
  }
}

/// 描述经第二阶段高精度聚类与主图锁定后的单组相似照片集合。
public struct SimilarPhotoGroup: Identifiable, Hashable, Sendable {
  public let id: String
  public let photos: [SimilarPhotoItem]
  public let primaryPhotoID: String
  public let reclaimableBytes: UInt64
  public let averageSimilarity: Double

  /// 初始化相似照片分组展示模型。
  public init(
    id: String,
    photos: [SimilarPhotoItem],
    primaryPhotoID: String,
    reclaimableBytes: UInt64,
    averageSimilarity: Double
  ) {
    self.id = id
    self.photos = photos
    self.primaryPhotoID = primaryPhotoID
    self.reclaimableBytes = reclaimableBytes
    self.averageSimilarity = averageSimilarity
  }

  /// 返回当前分组唯一锁定的推荐保留主图。
  public var primaryPhoto: SimilarPhotoItem? {
    photos.first { $0.id == primaryPhotoID } ?? photos.first(where: \.isGroupPrimary)
  }

  /// 返回当前分组内除主图外的全部待复核冗余照片列表。
  public var redundantPhotos: [SimilarPhotoItem] {
    photos.filter { !$0.isGroupPrimary }
  }

  /// 返回分组平均相似度的整数百分比展示值。
  public var similarityPercent: Int {
    Int((max(0.0, min(1.0, averageSimilarity)) * 100.0).rounded())
  }
}

/// 描述相似图片混合引擎完整两阶段扫描、聚类与推荐评分的最终报告。
public struct SimilarImagesReport: Hashable, Sendable {
  public let scannedRoots: [String]
  public let totalImagesScanned: UInt64
  public let groups: [SimilarPhotoGroup]
  public let totalReclaimableBytes: UInt64
  public let warnings: [String]
  public let durationMs: UInt64

  /// 初始化相似图片两阶段综合分析报告模型。
  public init(
    scannedRoots: [String] = [],
    totalImagesScanned: UInt64 = 0,
    groups: [SimilarPhotoGroup] = [],
    totalReclaimableBytes: UInt64 = 0,
    warnings: [String] = [],
    durationMs: UInt64 = 0
  ) {
    self.scannedRoots = scannedRoots
    self.totalImagesScanned = totalImagesScanned
    self.groups = groups
    self.totalReclaimableBytes = totalReclaimableBytes
    self.warnings = warnings
    self.durationMs = durationMs
  }

  /// 返回全部相似分组中可复核移入废纸篓的冗余照片总张数。
  public var redundantPhotoCount: Int {
    groups.reduce(0) { partial, group in
      partial + group.photos.filter { !$0.isGroupPrimary && !$0.isProtected }.count
    }
  }
}
