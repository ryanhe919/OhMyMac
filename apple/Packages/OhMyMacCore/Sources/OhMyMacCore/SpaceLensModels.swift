// 定义空间透镜目录树节点、卷空间构成、会话摘要、单层视图及待清理队列 Swift 领域模型。

import Foundation

/// 标识空间透镜目录树中的节点分类。
public enum SpaceNodeKind: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
  case directory = "directory"
  case file = "file"
  case appBundle = "app_bundle"
  case otherAggregated = "other_aggregated"

  public var id: String { rawValue }

  /// 返回节点分类面向界面的本地化展示名称。
  public var displayName: String {
    switch self {
    case .directory: L10n.tr("spaceLens.kind.directory")
    case .file: L10n.tr("spaceLens.kind.file")
    case .appBundle: L10n.tr("spaceLens.kind.appBundle")
    case .otherAggregated: L10n.tr("spaceLens.kind.other")
    }
  }

  /// 返回节点分类对应的 SF Symbols 系统图标名称。
  public var systemImage: String {
    switch self {
    case .directory: "folder.fill"
    case .file: "doc.fill"
    case .appBundle: "app.badge.fill"
    case .otherAggregated: "ellipsis.circle.fill"
    }
  }
}

/// 描述空间透镜单层视图中的单个目录、文件、应用包或尾部聚合节点。
public struct SpaceLensNode: Identifiable, Hashable, Sendable {
  public let id: String
  public let name: String
  public let path: String
  public let parentPath: String?
  public let kind: SpaceNodeKind
  public let sizeBytes: UInt64
  public let apparentSizeBytes: UInt64
  public let itemCount: UInt64
  public let shareOfParent: Double
  public let isProtected: Bool
  public let protectionReason: String?
  public let isRestricted: Bool
  public let hasChildren: Bool
  public let modifiedEpochSecs: Int64?

  /// 初始化空间透镜节点元数据。
  public init(
    id: String,
    name: String,
    path: String,
    parentPath: String? = nil,
    kind: SpaceNodeKind,
    sizeBytes: UInt64,
    apparentSizeBytes: UInt64? = nil,
    itemCount: UInt64 = 1,
    shareOfParent: Double = 0,
    isProtected: Bool = false,
    protectionReason: String? = nil,
    isRestricted: Bool = false,
    hasChildren: Bool = false,
    modifiedEpochSecs: Int64? = nil
  ) {
    self.id = id
    self.name = name
    self.path = path
    self.parentPath = parentPath
    self.kind = kind
    self.sizeBytes = sizeBytes
    self.apparentSizeBytes = apparentSizeBytes ?? sizeBytes
    self.itemCount = itemCount
    self.shareOfParent = shareOfParent
    self.isProtected = isProtected
    self.protectionReason = protectionReason
    self.isRestricted = isRestricted
    self.hasChildren = hasChildren
    self.modifiedEpochSecs = modifiedEpochSecs
  }

  /// 返回节点面向界面显示的本地化名称（聚合节点自动按折叠项数渲染）。
  public var displayTitle: String {
    if kind == .otherAggregated {
      return L10n.tr("spaceLens.node.otherTitle", Int64(itemCount))
    }
    return name
  }

  /// 判断节点是否允许加入右侧待清理废纸篓队列（排除受保护、受限未读及聚合节点）。
  public var canQueueForTrash: Bool {
    !isProtected && !isRestricted && kind != .otherAggregated
  }

  /// 判断节点是否支持点击下钻查看下一层级子节点。
  public var canDrillDown: Bool {
    (kind == .directory || kind == .appBundle) && hasChildren
  }
}

/// 描述目标挂载磁盘卷的容量总量与五维空间构成统计。
public struct SpaceVolumeBreakdown: Equatable, Hashable, Sendable {
  public let volumePath: String
  public let totalBytes: UInt64
  public let usedBytes: UInt64
  public let availableBytes: UInt64
  public let purgeableBytes: UInt64
  public let userBytes: UInt64
  public let appsBytes: UInt64
  public let systemBytes: UInt64

  /// 初始化磁盘卷五维空间构成统计模型。
  public init(
    volumePath: String = "/",
    totalBytes: UInt64 = 0,
    usedBytes: UInt64 = 0,
    availableBytes: UInt64 = 0,
    purgeableBytes: UInt64 = 0,
    userBytes: UInt64 = 0,
    appsBytes: UInt64 = 0,
    systemBytes: UInt64 = 0
  ) {
    self.volumePath = volumePath
    self.totalBytes = totalBytes
    self.usedBytes = usedBytes
    self.availableBytes = availableBytes
    self.purgeableBytes = purgeableBytes
    self.userBytes = userBytes
    self.appsBytes = appsBytes
    self.systemBytes = systemBytes
  }
}

/// 描述空间透镜扫描会话完成后的全树统计摘要与磁盘卷构成。
public struct SpaceLensSessionSummary: Equatable, Hashable, Sendable {
  public let sessionID: String
  public let rootPath: String
  public let totalScannedBytes: UInt64
  public let totalFiles: UInt64
  public let totalDirectories: UInt64
  public let restrictedDirCount: UInt32
  public let hardlinkDedupCount: UInt64
  public let durationMs: UInt64
  public let volumeBreakdown: SpaceVolumeBreakdown
  public let scannedAtEpochSecs: Int64

  /// 初始化空间透镜扫描会话摘要模型。
  public init(
    sessionID: String,
    rootPath: String,
    totalScannedBytes: UInt64,
    totalFiles: UInt64,
    totalDirectories: UInt64,
    restrictedDirCount: UInt32 = 0,
    hardlinkDedupCount: UInt64 = 0,
    durationMs: UInt64 = 0,
    volumeBreakdown: SpaceVolumeBreakdown = SpaceVolumeBreakdown(),
    scannedAtEpochSecs: Int64 = 0
  ) {
    self.sessionID = sessionID
    self.rootPath = rootPath
    self.totalScannedBytes = totalScannedBytes
    self.totalFiles = totalFiles
    self.totalDirectories = totalDirectories
    self.restrictedDirCount = restrictedDirCount
    self.hardlinkDedupCount = hardlinkDedupCount
    self.durationMs = durationMs
    self.volumeBreakdown = volumeBreakdown
    self.scannedAtEpochSecs = scannedAtEpochSecs
  }
}

/// 描述空间透镜面包屑导航栏中的单个祖先目录条目。
public struct SpaceLensBreadcrumb: Identifiable, Equatable, Hashable, Sendable {
  public var id: String { path }
  public let name: String
  public let path: String

  /// 初始化单个面包屑条目。
  public init(name: String, path: String) {
    self.name = name
    self.path = path
  }
}

/// 描述空间透镜单层懒加载返回的 Top-N 节点集合与导航面包屑状态。
public struct SpaceLensLevelView: Equatable, Hashable, Sendable {
  public let sessionID: String
  public let currentPath: String
  public let parentPath: String?
  public let breadcrumbs: [SpaceLensBreadcrumb]
  public let totalBytes: UInt64
  public let nodes: [SpaceLensNode]

  /// 初始化空间透镜单层视图模型。
  public init(
    sessionID: String,
    currentPath: String,
    parentPath: String? = nil,
    breadcrumbs: [SpaceLensBreadcrumb] = [],
    totalBytes: UInt64 = 0,
    nodes: [SpaceLensNode] = []
  ) {
    self.sessionID = sessionID
    self.currentPath = currentPath
    self.parentPath = parentPath
    self.breadcrumbs = breadcrumbs
    self.totalBytes = totalBytes
    self.nodes = nodes
  }
}

/// 描述跨层级加入右侧待清理清单的单条待移入废纸篓项目。
public struct SpaceLensQueueItem: Identifiable, Hashable, Sendable {
  public var id: String { path }
  public let name: String
  public let path: String
  public let parentPath: String?
  public let kind: SpaceNodeKind
  public let sizeBytes: UInt64
  public let itemCount: UInt64

  /// 使用字段参数初始化待清理队列条目。
  public init(
    name: String,
    path: String,
    parentPath: String? = nil,
    kind: SpaceNodeKind,
    sizeBytes: UInt64,
    itemCount: UInt64 = 1
  ) {
    self.name = name
    self.path = path
    self.parentPath = parentPath
    self.kind = kind
    self.sizeBytes = sizeBytes
    self.itemCount = itemCount
  }

  /// 由可移除的空间透镜节点构造待清理队列条目。
  public init(node: SpaceLensNode) {
    self.name = node.name
    self.path = node.path
    self.parentPath = node.parentPath
    self.kind = node.kind
    self.sizeBytes = node.sizeBytes
    self.itemCount = node.itemCount
  }
}

/// 隔离托管模拟引擎的空间透镜可变会话状态与层级样本表，避免主模拟文件膨胀。
public final class MockSpaceLensState: @unchecked Sendable {
  let lock = NSLock()
  var summary: SpaceLensSessionSummary?
  var levelsByPath: [String: [SpaceLensNode]] = [:]
  var prunedPaths: Set<String> = []
  var nextSessionSeq: UInt64 = 1

  /// 初始化空的空间透镜模拟状态容器。
  public init() {}
}
