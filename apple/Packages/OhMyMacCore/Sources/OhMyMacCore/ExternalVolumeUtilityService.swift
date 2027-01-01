// 提供具备 O_NOFOLLOW 有界防环遍历、同设备隔离、MacOsSafetyGuard 校验的外置卷隐藏文件清理与安全弹出服务。

import AppKit
import Darwin
import DiskArbitration
import Foundation

/// 描述单个外置存储卷内命中的可清理隐藏服务文件条目（仅限 .DS_Store 与 ._*）。
public struct ExternalVolumeCleanupCandidate: Identifiable, Sendable, Equatable {
  public var id: String { path }
  public let path: String
  public let fileName: String
  public let sizeBytes: UInt64

  /// 初始化单个外置卷隐藏服务文件候选项。
  public init(path: String, fileName: String, sizeBytes: UInt64) {
    self.path = path
    self.fileName = fileName
    self.sizeBytes = sizeBytes
  }
}

/// 封装外置存储卷隐藏服务文件只读预检后的候选项、总字节数与跳过的符号链接统计。
public struct ExternalVolumeCleanupPreview: Sendable, Equatable {
  public let volumePath: String
  public let candidates: [ExternalVolumeCleanupCandidate]
  public let totalBytes: UInt64
  public let skippedSymlinks: Int

  /// 初始化外置卷隐藏服务文件清理预检结果。
  public init(
    volumePath: String,
    candidates: [ExternalVolumeCleanupCandidate],
    totalBytes: UInt64,
    skippedSymlinks: Int
  ) {
    self.volumePath = volumePath
    self.candidates = candidates
    self.totalBytes = totalBytes
    self.skippedSymlinks = skippedSymlinks
  }
}

/// 封装外置存储卷隐藏服务文件清理执行后的移除数量、回收字节数与失败详情。
public struct ExternalVolumeCleanupResult: Sendable, Equatable {
  public let volumePath: String
  public let removedCount: Int
  public let reclaimedBytes: UInt64
  public let failedCount: Int
  public let failureMessages: [String]

  /// 初始化外置卷隐藏服务文件清理执行结果。
  public init(
    volumePath: String,
    removedCount: Int,
    reclaimedBytes: UInt64,
    failedCount: Int,
    failureMessages: [String]
  ) {
    self.volumePath = volumePath
    self.removedCount = removedCount
    self.reclaimedBytes = reclaimedBytes
    self.failedCount = failedCount
    self.failureMessages = failureMessages
  }
}

/// 描述挂载卷的本地可写性、外置物理盘与虚拟镜像排除属性。
public struct VolumeInspectionInfo: Sendable, Equatable {
  public let isInternal: Bool
  public let isReadOnly: Bool
  public let isLocal: Bool
  public let isEjectable: Bool
  public let isRemovable: Bool
  public let isDiskImage: Bool

  /// 初始化挂载卷属性检测结果。
  public init(
    isInternal: Bool,
    isReadOnly: Bool,
    isLocal: Bool,
    isEjectable: Bool,
    isRemovable: Bool,
    isDiskImage: Bool = false
  ) {
    self.isInternal = isInternal
    self.isReadOnly = isReadOnly
    self.isLocal = isLocal
    self.isEjectable = isEjectable
    self.isRemovable = isRemovable
    self.isDiskImage = isDiskImage
  }

  /// 判断该卷是否属于允许安全推出或清理的非内置、非镜像外置本地物理存储卷（兼容 USB-C/雷雳固定外置 SSD）。
  public var isExternalMount: Bool {
    !isInternal && isLocal && !isDiskImage
  }
}

/// 外置存储卷安全清理与弹出流程可能抛出的结构化错误类型。
public enum ExternalVolumeUtilityError: LocalizedError, Equatable, Sendable {
  case unsafeVolumePath(String)
  case volumeNotExternalOrWritable(String)
  case symlinkRejected(String)
  case ejectFailed(volumePath: String, reason: String)

  public var errorDescription: String? {
    switch self {
    case .unsafeVolumePath(let path):
      return L10n.tr("menubar.devices.error.unsafeVolumePath", path)
    case .volumeNotExternalOrWritable(let path):
      return L10n.tr("menubar.devices.error.notExternalOrWritable", path)
    case .symlinkRejected(let path):
      return L10n.tr("menubar.devices.error.symlinkRejected", path)
    case .ejectFailed(_, let reason):
      return L10n.tr("menubar.devices.error.ejectFailed", reason)
    }
  }
}

/// 抽象外置存储卷属性探测与系统级卸载推出接口以便单元测试注入确定性场景。
public protocol ExternalVolumeControlling: Sendable {
  /// 读取指定挂载点对应的卷属性元数据。
  func inspectVolume(at url: URL) throws -> VolumeInspectionInfo
  /// 调用系统服务安全卸载并弹出指定外置卷。
  func unmountAndEject(at url: URL) async throws
}

/// 基于 URLResourceValues、DiskArbitration 与 NSWorkspace 的原生 macOS 外置卷控制器。
public struct MacOSExternalVolumeController: ExternalVolumeControlling, Sendable {
  private static let diskImageMarker = "disk image"  // 识别虚拟磁盘镜像并拒绝将其视为物理外置盘的关键字
  private let ejectAction: @Sendable (URL) throws -> Void

  /// 初始化原生 macOS 外置卷控制器。
  public init() {
    self.init(ejectAction: { try NSWorkspace.shared.unmountAndEjectDevice(at: $0) })
  }

  /// 供内部测试注入无副作用弹出闭包的控制器构造器。
  init(ejectAction: @escaping @Sendable (URL) throws -> Void) {
    self.ejectAction = ejectAction
  }

  /// 读取目标挂载卷的内部盘标识、只读状态、本地性与 DiskArbitration 可推出及镜像标志。
  public func inspectVolume(at url: URL) throws -> VolumeInspectionInfo {
    let keys: Set<URLResourceKey> = [
      .volumeIsInternalKey,
      .volumeIsReadOnlyKey,
      .volumeIsLocalKey,
      .volumeIsEjectableKey,
      .volumeIsRemovableKey,
    ]
    let values = try url.resourceValues(forKeys: keys)
    let daInfo = readDiskArbitrationAttributes(for: url)
    let isInternal = daInfo.isInternal ?? values.volumeIsInternal ?? true
    let isDiskImage = daInfo.isDiskImage
    let isReadOnly = values.volumeIsReadOnly ?? true
    let isLocal = values.volumeIsLocal ?? false
    let isEjectable = !isDiskImage && (daInfo.isEjectable ?? values.volumeIsEjectable ?? false)
    let isRemovable = !isDiskImage && (daInfo.isRemovable ?? values.volumeIsRemovable ?? false)
    return VolumeInspectionInfo(
      isInternal: isInternal,
      isReadOnly: isReadOnly,
      isLocal: isLocal,
      isEjectable: isEjectable,
      isRemovable: isRemovable,
      isDiskImage: isDiskImage
    )
  }

  /// 在后台线程通过 NSWorkspace 安全卸载并弹出指定外置存储卷。
  public func unmountAndEject(at url: URL) async throws {
    let action = ejectAction
    try await Task.detached(priority: .userInitiated) {
      try action(url)
    }.value
  }

  /// 查询 DiskArbitration 描述字典以识别虚拟磁盘镜像与真实物理外置属性。
  private func readDiskArbitrationAttributes(
    for url: URL
  ) -> (isInternal: Bool?, isEjectable: Bool?, isRemovable: Bool?, isDiskImage: Bool) {
    guard let session = DASessionCreate(kCFAllocatorDefault),
      let disk = DADiskCreateFromVolumePath(kCFAllocatorDefault, session, url as CFURL),
      let desc = DADiskCopyDescription(disk) as? [String: Any]
    else {
      return (nil, nil, nil, false)
    }
    let proto = (desc[kDADiskDescriptionDeviceProtocolKey as String] as? String)?.lowercased()
    let model = (desc[kDADiskDescriptionDeviceModelKey as String] as? String)?.lowercased()
    let isDiskImage =
      (proto?.contains(Self.diskImageMarker) == true)
      || (model?.contains(Self.diskImageMarker) == true)
    let isInternal = desc[kDADiskDescriptionDeviceInternalKey as String] as? Bool
    let isEjectable = desc[kDADiskDescriptionMediaEjectableKey as String] as? Bool
    let isRemovable = desc[kDADiskDescriptionMediaRemovableKey as String] as? Bool
    return (isInternal, isEjectable, isRemovable, isDiskImage)
  }
}

/// 唯一标识已访问目录的设备号与 inode 对以防止目录环与跨挂载点遍历。
private struct DirectoryIdentity: Hashable {
  let device: dev_t
  let inode: ino_t
}

/// 执行外置存储卷隐藏服务文件（.DS_Store 与 ._*）安全预检、可逆移入废纸篓与安全弹出的核心服务。
public final class ExternalVolumeUtilityService: Sendable {
  public static let defaultVolumesRoot = "/Volumes"  // macOS 外置存储卷挂载根目录路径
  public static let maxTraversalDepth = 64  // 外置卷隐藏文件遍历允许的最大目录深度
  public static let maxVisitedEntries = 16_384  // 外置卷隐藏文件单次遍历允许的最大条目上限
  private static let excludedLowercasedDirs: Set<String> = [  // 大小写无关跳过的系统元数据与版本库目录名集合
    ".trashes",
    ".fseventsd",
    ".spotlight-v100",
    ".temporaryitems",
    ".documentrevisions-v100",
    ".git",
  ]
  private static let forbiddenPathPrefixes: [String] = [  // 绝对禁止作为外置卷操作目标的系统保留路径前缀
    "/System",
    "/Applications",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
  ]

  private let engine: any OhMyMacEngineProtocol
  private let volumeController: any ExternalVolumeControlling
  private let allowedVolumesRoot: String
  private let maxDepth: Int
  private let maxEntries: Int
  private let trashItemHandler: @Sendable (URL) throws -> URL?

  /// 初始化外置存储卷实用服务并允许注入卷控制器、根挂载目录、遍历上限与废纸篓钩子。
  public init(
    engine: any OhMyMacEngineProtocol,
    volumeController: any ExternalVolumeControlling = MacOSExternalVolumeController(),
    allowedVolumesRoot: String = ExternalVolumeUtilityService.defaultVolumesRoot,
    maxDepth: Int = ExternalVolumeUtilityService.maxTraversalDepth,
    maxEntries: Int = ExternalVolumeUtilityService.maxVisitedEntries,
    trashItemHandler: (@Sendable (URL) throws -> URL?)? = nil
  ) {
    self.engine = engine
    self.volumeController = volumeController
    self.allowedVolumesRoot = Self.normalizeDirectoryPath(allowedVolumesRoot)
    self.maxDepth = max(1, maxDepth)
    self.maxEntries = max(1, maxEntries)
    self.trashItemHandler =
      trashItemHandler ?? { url in
        var resultingURL: NSURL?
        try FileManager.default.trashItem(at: url, resultingItemURL: &resultingURL)
        return resultingURL as URL?
      }
  }

  /// 只读扫描指定外置可写卷内的 .DS_Store 与 AppleDouble (._*) 常规非符号链接文件（支持结构化取消）。
  public func previewHiddenServiceFiles(
    at volumePath: String
  ) async throws -> ExternalVolumeCleanupPreview {
    try await Self.runCancellableBlocking(priority: .utility) { [self] in
      let canonicalVolume = try validateVolumeRoot(volumePath, requireWritable: true)
      return try scanHiddenServiceFilesSync(canonicalVolume: canonicalVolume)
    }
  }

  /// 校验外置卷安全性后逐项经由 MacOsSafetyGuard 验证并将 .DS_Store 与 ._* 安全移入废纸篓。
  public func cleanHiddenServiceFiles(
    at volumePath: String
  ) async throws -> ExternalVolumeCleanupResult {
    try await Self.runCancellableBlocking(priority: .userInitiated) { [self] in
      let canonicalVolume = try validateVolumeRoot(volumePath, requireWritable: true)
      let preview = try scanHiddenServiceFilesSync(canonicalVolume: canonicalVolume)
      var removedCount = 0
      var reclaimedBytes: UInt64 = 0
      var failureMessages: [String] = []

      for candidate in preview.candidates {
        try Task.checkCancellation()
        var candidateStat = stat()
        if Darwin.lstat(candidate.path, &candidateStat) != 0 && errno == ENOENT {
          continue
        }
        do {
          try validateCandidateBeforeRemoval(candidate.path, insideCanonicalRoot: canonicalVolume)
          _ = try engine.validateRemovablePath(candidate.path)
          _ = try trashItemHandler(URL(fileURLWithPath: candidate.path))
          removedCount += 1
          reclaimedBytes &+= candidate.sizeBytes
        } catch {
          if MacOSHostServices.isFileNotFoundError(error) {
            continue
          }
          failureMessages.append(error.localizedDescription)
        }
      }

      return ExternalVolumeCleanupResult(
        volumePath: canonicalVolume,
        removedCount: removedCount,
        reclaimedBytes: reclaimedBytes,
        failedCount: failureMessages.count,
        failureMessages: failureMessages
      )
    }
  }

  /// 在后台阻塞线程校验外置挂载卷合法性后调用系统服务执行安全卸载与弹出操作。
  public func safeEjectVolume(at volumePath: String) async throws {
    let canonicalVolume = try await Self.runCancellableBlocking(priority: .userInitiated) {
      [self] in
      try validateVolumeRoot(volumePath, requireWritable: false)
    }
    let volumeURL = URL(fileURLWithPath: canonicalVolume, isDirectory: true)
    do {
      try await volumeController.unmountAndEject(at: volumeURL)
    } catch {
      throw ExternalVolumeUtilityError.ejectFailed(
        volumePath: canonicalVolume,
        reason: error.localizedDescription
      )
    }
  }

  /// 判断文件名是否严格匹配待清理的 .DS_Store 或 AppleDouble (._*) 隐藏服务文件。
  public static func isTargetHiddenServiceFileName(_ name: String) -> Bool {
    if name == ".DS_Store" {
      return true
    }
    return name.hasPrefix("._") && name.count > 2
  }

  /// 严格验证目标卷路径语法、单层外置卷 containment、非符号链接性与外置可写硬件属性。
  private func validateVolumeRoot(
    _ rawPath: String,
    requireWritable: Bool
  ) throws -> String {
    let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, !trimmed.contains("\0"), trimmed.hasPrefix("/") else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
    }
    let segments = trimmed.split(separator: "/", omittingEmptySubsequences: true)
    guard !segments.isEmpty, !segments.contains("."), !segments.contains("..") else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
    }
    let normalized = Self.normalizeDirectoryPath(trimmed)
    let homePath = Self.normalizeDirectoryPath(FileManager.default.homeDirectoryForCurrentUser.path)
    if normalized == "/" || normalized == homePath || normalized.hasPrefix(homePath + "/") {
      throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
    }
    for prefix in Self.forbiddenPathPrefixes {
      if normalized == prefix || normalized.hasPrefix(prefix + "/") {
        throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
      }
    }

    let rootPrefix = allowedVolumesRoot + "/"
    guard normalized.hasPrefix(rootPrefix) else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
    }
    let relativeTail = String(normalized.dropFirst(rootPrefix.count))
    guard !relativeTail.isEmpty, !relativeTail.contains("/") else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
    }

    let statResult = try lstatMode(of: normalized)
    if (statResult & S_IFMT) == S_IFLNK {
      throw ExternalVolumeUtilityError.symlinkRejected(rawPath)
    }
    guard (statResult & S_IFMT) == S_IFDIR else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(rawPath)
    }

    let canonicalRoot = URL(fileURLWithPath: allowedVolumesRoot).resolvingSymlinksInPath().path
    let canonicalVolume = URL(fileURLWithPath: normalized).resolvingSymlinksInPath().path
    guard canonicalVolume != "/",
      canonicalVolume.hasPrefix(canonicalRoot + "/")
    else {
      throw ExternalVolumeUtilityError.symlinkRejected(rawPath)
    }

    let info: VolumeInspectionInfo
    do {
      info = try volumeController.inspectVolume(
        at: URL(fileURLWithPath: canonicalVolume, isDirectory: true)
      )
    } catch {
      throw ExternalVolumeUtilityError.volumeNotExternalOrWritable(rawPath)
    }
    guard info.isExternalMount else {
      throw ExternalVolumeUtilityError.volumeNotExternalOrWritable(rawPath)
    }
    if requireWritable && info.isReadOnly {
      throw ExternalVolumeUtilityError.volumeNotExternalOrWritable(rawPath)
    }
    return canonicalVolume
  }

  /// 使用 O_NOFOLLOW + fstat(st_dev, st_ino) 有界遍历外置卷并及时响应取消信号与释放句柄。
  private func scanHiddenServiceFilesSync(
    canonicalVolume: String
  ) throws -> ExternalVolumeCleanupPreview {
    let rootStat = try lstatInfo(of: canonicalVolume)
    let rootDevice = rootStat.st_dev
    var visitedDirs: Set<DirectoryIdentity> = []
    var stack: [(path: String, depth: Int)] = [(canonicalVolume, 0)]
    var candidates: [ExternalVolumeCleanupCandidate] = []
    var totalBytes: UInt64 = 0
    var skippedSymlinks = 0
    var visitedEntries = 0

    while let current = stack.popLast() {
      try Task.checkCancellation()
      guard current.depth <= maxDepth, visitedEntries < maxEntries else {
        continue
      }
      let names = readNoFollowDirectoryEntries(
        at: current.path,
        expectedDevice: rootDevice,
        visitedDirs: &visitedDirs
      )
      for name in names {
        try Task.checkCancellation()
        guard visitedEntries < maxEntries else { break }
        visitedEntries += 1
        let childPath = current.path == "/" ? "/\(name)" : "\(current.path)/\(name)"
        guard let statBuf = try? lstatInfo(of: childPath) else { continue }
        let fileType = statBuf.st_mode & S_IFMT
        if fileType == S_IFLNK {
          skippedSymlinks += 1
          continue
        }
        if fileType == S_IFDIR {
          if current.depth < maxDepth,
            statBuf.st_dev == rootDevice,
            !Self.excludedLowercasedDirs.contains(name.lowercased())
          {
            stack.append((childPath, current.depth + 1))
          }
          continue
        }
        guard fileType == S_IFREG, Self.isTargetHiddenServiceFileName(name) else { continue }
        let size =
          statBuf.st_blocks > 0
          ? UInt64(statBuf.st_blocks) * 512 : UInt64(max(Int64(0), statBuf.st_size))
        candidates.append(
          ExternalVolumeCleanupCandidate(path: childPath, fileName: name, sizeBytes: size)
        )
        totalBytes &+= size
      }
    }

    candidates.sort { $0.path < $1.path }
    return ExternalVolumeCleanupPreview(
      volumePath: canonicalVolume,
      candidates: candidates,
      totalBytes: totalBytes,
      skippedSymlinks: skippedSymlinks
    )
  }

  /// 以 O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC 打开目录、验证同设备与防环后读取直接子项名称。
  private func readNoFollowDirectoryEntries(
    at directoryPath: String,
    expectedDevice: dev_t,
    visitedDirs: inout Set<DirectoryIdentity>
  ) -> [String] {
    let fd = Darwin.open(directoryPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { return [] }

    var dirStat = stat()
    guard Darwin.fstat(fd, &dirStat) == 0,
      dirStat.st_dev == expectedDevice,
      visitedDirs.insert(DirectoryIdentity(device: dirStat.st_dev, inode: dirStat.st_ino)).inserted
    else {
      Darwin.close(fd)
      return []
    }

    guard let dir = Darwin.fdopendir(fd) else {
      Darwin.close(fd)
      return []
    }
    defer { Darwin.closedir(dir) }

    var names: [String] = []
    while let entry = Darwin.readdir(dir) {
      let maxBufLen = MemoryLayout.size(ofValue: entry.pointee.d_name)
      let nameLen = min(Int(entry.pointee.d_namlen), max(0, maxBufLen - 1))
      let name = withUnsafePointer(to: &entry.pointee.d_name) { ptr in
        ptr.withMemoryRebound(to: UInt8.self, capacity: maxBufLen) { bytes in
          String(decoding: UnsafeBufferPointer(start: bytes, count: nameLen), as: UTF8.self)
        }
      }
      if name.isEmpty || name == "." || name == ".." {
        continue
      }
      names.append(name)
    }
    return names
  }

  /// 在执行移除前再次使用 lstat 与规范父目录边界复验候选项以防御 TOCTOU 符号链接替换。
  private func validateCandidateBeforeRemoval(
    _ candidatePath: String,
    insideCanonicalRoot canonicalVolume: String
  ) throws {
    let mode = try lstatMode(of: candidatePath)
    if (mode & S_IFMT) == S_IFLNK {
      throw ExternalVolumeUtilityError.symlinkRejected(candidatePath)
    }
    guard (mode & S_IFMT) == S_IFREG else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(candidatePath)
    }
    let fileURL = URL(fileURLWithPath: candidatePath)
    guard Self.isTargetHiddenServiceFileName(fileURL.lastPathComponent) else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(candidatePath)
    }
    let canonicalParent = fileURL.deletingLastPathComponent().resolvingSymlinksInPath().path
    guard
      canonicalParent == canonicalVolume
        || canonicalParent.hasPrefix(canonicalVolume + "/")
    else {
      throw ExternalVolumeUtilityError.symlinkRejected(candidatePath)
    }
  }

  /// 在独立后台线程执行阻塞 POSIX/DiskArbitration 操作并将结构化取消即时传导给后台任务。
  private static func runCancellableBlocking<T: Sendable>(
    priority: TaskPriority,
    operation: @escaping @Sendable () throws -> T
  ) async throws -> T {
    let detached = Task.detached(priority: priority) {
      try Task.checkCancellation()
      return try operation()
    }
    return try await withTaskCancellationHandler {
      try await detached.value
    } onCancel: {
      detached.cancel()
    }
  }

  /// 使用 POSIX lstat 在不解析符号链接的前提下读取完整文件元数据。
  private func lstatInfo(of path: String) throws -> stat {
    var statBuf = stat()
    guard Darwin.lstat(path, &statBuf) == 0 else {
      throw ExternalVolumeUtilityError.unsafeVolumePath(path)
    }
    return statBuf
  }

  /// 使用 POSIX lstat 在不解析符号链接的前提下读取路径文件类型位。
  private func lstatMode(of path: String) throws -> mode_t {
    try lstatInfo(of: path).st_mode
  }

  /// 去除非根路径末尾多余斜杠以统一前缀比对格式。
  private static func normalizeDirectoryPath(_ raw: String) -> String {
    var trimmed = raw
    while trimmed.count > 1 && trimmed.hasSuffix("/") {
      trimmed.removeLast()
    }
    return trimmed
  }
}
