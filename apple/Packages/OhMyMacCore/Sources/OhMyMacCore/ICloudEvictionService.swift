// 提供严格分离的 iCloud Drive 零数据丢失本地驱逐服务与显式确认移入废纸篓删除服务。

import Darwin
import Foundation

/// 抽象 macOS Ubiquitous 文件状态探测、本地副本驱逐与废纸篓移除的系统能力边界。
public protocol UbiquitousFileControlling: Sendable {
  /// 查询目标文件当前的 iCloud 上传状态、同步冲突、上传错误与本地下载态。
  func ubiquitousStatus(at url: URL) throws -> UbiquitousItemStatus
  /// 仅移除目标 iCloud 文件的本地下载副本并保留云端主本。
  func evictUbiquitousItem(at url: URL) throws
  /// 将目标云盘文件移入系统废纸篓并同步触发云端删除。
  func trashItem(at url: URL) throws -> URL
}

/// 基于 Foundation 与 FileManager 的生产级 macOS Ubiquitous 文件控制器实现。
public struct FoundationUbiquitousFileController: UbiquitousFileControlling {
  private static let statusKeys: Set<URLResourceKey> = [  // iCloud 驱逐前必须核验的系统资源属性键集合
    .isUbiquitousItemKey,
    .ubiquitousItemIsUploadedKey,
    .ubiquitousItemIsUploadingKey,
    .ubiquitousItemIsDownloadingKey,
    .ubiquitousItemHasUnresolvedConflictsKey,
    .ubiquitousItemUploadingErrorKey,
    .ubiquitousItemDownloadingStatusKey,
  ]

  /// 初始化生产级 Foundation iCloud 文件控制器。
  public init() {}

  /// 读取目标路径的 macOS iCloud 同步资源属性并转换为强类型状态快照。
  public func ubiquitousStatus(at url: URL) throws -> UbiquitousItemStatus {
    let values = try url.resourceValues(forKeys: Self.statusKeys)
    let downloadState: UbiquitousDownloadState =
      switch values.ubiquitousItemDownloadingStatus {
      case .current: .current
      case .downloaded: .downloaded
      case .notDownloaded: .notDownloaded
      default: .unknown
      }
    return UbiquitousItemStatus(
      isUbiquitousItem: values.isUbiquitousItem,
      isUploaded: values.ubiquitousItemIsUploaded,
      isUploading: values.ubiquitousItemIsUploading,
      isDownloading: values.ubiquitousItemIsDownloading,
      hasUnresolvedConflicts: values.ubiquitousItemHasUnresolvedConflicts,
      uploadingErrorDescription: values.ubiquitousItemUploadingError?.localizedDescription,
      downloadState: downloadState
    )
  }

  /// 调用系统原生接口安全驱逐已上传 iCloud 文件的本地缓存副本。
  public func evictUbiquitousItem(at url: URL) throws {
    try FileManager.default.evictUbiquitousItem(at: url)
  }

  /// 调用系统原生废纸篓接口移出本地及云端同步文件。
  public func trashItem(at url: URL) throws -> URL {
    var trashedURL: NSURL?
    try FileManager.default.trashItem(at: url, resultingItemURL: &trashedURL)
    return (trashedURL as URL?) ?? url
  }
}

/// 封装 iCloud Drive 安全本地驱逐硬不变量护栏与独立云端废纸篓删除协调服务。
public struct ICloudEvictionService: Sendable {
  private static let blockSizeBytes: UInt64 = 512  // Unix 磁盘块物理字节换算基数
  private static let iCloudPlaceholderSuffix = ".icloud"  // iCloud 云端占位文件隐藏后缀

  private let engine: any OhMyMacEngineProtocol
  private let controller: any UbiquitousFileControlling
  private let iCloudRootURL: URL
  private let cloudStorageRootURL: URL

  /// 初始化 iCloud 安全驱逐与云盘废纸篓服务，允许测试环境注入控制器与沙盒根目录。
  public init(
    engine: any OhMyMacEngineProtocol,
    controller: any UbiquitousFileControlling = FoundationUbiquitousFileController(),
    iCloudRootURL: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Mobile Documents", isDirectory: true),
    cloudStorageRootURL: URL = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/CloudStorage", isDirectory: true)
  ) {
    self.engine = engine
    self.controller = controller
    self.iCloudRootURL = iCloudRootURL
    self.cloudStorageRootURL = cloudStorageRootURL
  }

  /// 在后台线程批量探测候选 iCloud 文件的实时上传与冲突状态，供确认弹窗展示准入结果。
  public func probeEvictionSafety(paths: [String]) async -> [CloudEvictionSafetyCheck] {
    await Task.detached(priority: .userInitiated) {
      paths.map { inspectEvictionSafety(path: $0) }
    }.value
  }

  /// 在后台线程逐项复验安全不变量并仅移除已上传、非上传中常规 iCloud 文件的本地副本。
  public func evictLocalCopies(paths: [String]) async throws -> CloudEvictReport {
    guard !paths.isEmpty else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("cloud.evict.error.emptySelection"))
    }
    return await Task.detached(priority: .userInitiated) {
      var outcomes: [CloudEvictItemOutcome] = []
      var evictedCount: UInt32 = 0
      var blockedCount: UInt32 = 0
      var failedCount: UInt32 = 0
      var alreadyGoneCount: UInt32 = 0
      var totalReclaimedBytes: UInt64 = 0

      for path in paths {
        let check = inspectEvictionSafety(path: path)
        guard check.canEvict else {
          if check.blockReason == .missingFile {
            alreadyGoneCount &+= 1
          } else {
            blockedCount &+= 1
          }
          outcomes.append(
            CloudEvictItemOutcome(
              path: path,
              succeeded: false,
              bytesReclaimed: 0,
              blockedReason: check.blockReason ?? .invalidPath
            )
          )
          continue
        }
        do {
          try controller.evictUbiquitousItem(at: URL(fileURLWithPath: path))
          evictedCount &+= 1
          totalReclaimedBytes = totalReclaimedBytes &+ check.physicalBytes
          outcomes.append(
            CloudEvictItemOutcome(
              path: path,
              succeeded: true,
              bytesReclaimed: check.physicalBytes
            )
          )
        } catch {
          if MacOSHostServices.isFileNotFoundError(error) {
            alreadyGoneCount &+= 1
            outcomes.append(
              CloudEvictItemOutcome(
                path: path,
                succeeded: false,
                bytesReclaimed: 0,
                blockedReason: .missingFile
              )
            )
          } else {
            failedCount &+= 1
            outcomes.append(
              CloudEvictItemOutcome(
                path: path,
                succeeded: false,
                bytesReclaimed: 0,
                error: error.localizedDescription
              )
            )
          }
        }
      }

      let report = CloudEvictReport(
        outcomes: outcomes,
        evictedCount: evictedCount,
        blockedCount: blockedCount,
        failedCount: failedCount,
        alreadyGoneCount: alreadyGoneCount,
        totalReclaimedBytes: totalReclaimedBytes
      )
      recordEvictActivity(report: report)
      return report
    }.value
  }

  /// 在具备显式云端删除二次确认且逐项通过正向云盘目录边界校验后，将选定云盘文件移入废纸篓。
  public func trashCloudItems(
    paths: [String],
    confirmedCloudDelete: Bool
  ) async throws -> CloudTrashReport {
    guard confirmedCloudDelete else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("cloud.delete.error.confirmationRequired"))
    }
    guard !paths.isEmpty else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("cloud.delete.error.emptySelection"))
    }

    return await Task.detached(priority: .userInitiated) {
      var outcomes: [CloudTrashItemOutcome] = []
      var trashedCount: UInt32 = 0
      var failedCount: UInt32 = 0
      var alreadyGoneCount: UInt32 = 0
      var totalReclaimedBytes: UInt64 = 0

      for path in paths {
        let outcome = trashSingleCloudItem(path: path)
        if outcome.succeeded {
          trashedCount &+= 1
          totalReclaimedBytes = totalReclaimedBytes &+ outcome.bytesReclaimed
        } else if outcome.alreadyGone {
          alreadyGoneCount &+= 1
        } else {
          failedCount &+= 1
        }
        outcomes.append(outcome)
      }

      let report = CloudTrashReport(
        outcomes: outcomes,
        trashedCount: trashedCount,
        failedCount: failedCount,
        alreadyGoneCount: alreadyGoneCount,
        totalReclaimedBytes: totalReclaimedBytes
      )
      recordTrashActivity(report: report)
      return report
    }.value
  }

  /// 对单条精确路径以默认拒绝原则依次核验 iCloud 本地驱逐的全部硬安全不变量。
  public func inspectEvictionSafety(path: String) -> CloudEvictionSafetyCheck {
    guard isStrictlyValidPosixPath(path) else {
      return CloudEvictionSafetyCheck(path: path, canEvict: false, blockReason: .invalidPath)
    }
    do {
      _ = try engine.validateRemovablePath(path)
    } catch {
      return CloudEvictionSafetyCheck(path: path, canEvict: false, blockReason: .protectedPath)
    }

    if let containmentBlock = verifyStrictContainment(path: path, underRoot: iCloudRootURL) {
      return CloudEvictionSafetyCheck(path: path, canEvict: false, blockReason: containmentBlock)
    }
    guard let fileStat = lstatEntry(path: path) else {
      return CloudEvictionSafetyCheck(path: path, canEvict: false, blockReason: .missingFile)
    }
    guard (fileStat.st_mode & S_IFMT) == S_IFREG else {
      return CloudEvictionSafetyCheck(path: path, canEvict: false, blockReason: .notRegularFile)
    }
    let physicalBytes = UInt64(max(fileStat.st_blocks, 0)) &* Self.blockSizeBytes

    let status: UbiquitousItemStatus
    do {
      status = try controller.ubiquitousStatus(at: URL(fileURLWithPath: path))
    } catch {
      return CloudEvictionSafetyCheck(
        path: path,
        canEvict: false,
        blockReason: .statusProbeFailed(error.localizedDescription),
        physicalBytes: physicalBytes
      )
    }

    if let statusBlock = evaluateUbiquitousStatusInvariants(status) {
      return CloudEvictionSafetyCheck(
        path: path,
        canEvict: false,
        blockReason: statusBlock,
        physicalBytes: physicalBytes
      )
    }
    return CloudEvictionSafetyCheck(
      path: path,
      canEvict: true,
      blockReason: nil,
      physicalBytes: physicalBytes
    )
  }

  /// 校验 iCloud 资源状态是否全部满足已上传、非上传中、非下载中、零冲突、零错误且本地已下载。
  private func evaluateUbiquitousStatusInvariants(
    _ status: UbiquitousItemStatus
  ) -> CloudEvictBlockReason? {
    guard status.isUbiquitousItem == true else {
      return .notUbiquitousItem
    }
    guard status.isUploaded == true else {
      return .notUploaded
    }
    guard status.isUploading == false else {
      return .currentlyUploading
    }
    guard status.isDownloading != true else {
      return .currentlyDownloading
    }
    guard status.hasUnresolvedConflicts == false else {
      return .unresolvedConflicts
    }
    if let uploadError = status.uploadingErrorDescription, !uploadError.isEmpty {
      return .uploadingError(uploadError)
    }
    guard status.downloadState == .current || status.downloadState == .downloaded else {
      return .alreadyEvicted
    }
    return nil
  }

  /// 以大小写不敏感边界与全组件 lstat 校验目标严格位于非符号链接云盘根目录深度 >= 2 处。
  private func verifyStrictContainment(
    path: String,
    underRoot rootURL: URL
  ) -> CloudEvictBlockReason? {
    guard let canonicalRoot = verifiedNonSymlinkCanonicalRoot(rootURL.path) else {
      return .outsideICloudDrive
    }
    let normalizedTarget = collapseSlashes(path)
    if normalizedTarget.caseInsensitiveCompare(canonicalRoot) == .orderedSame {
      return .protectedPath
    }
    guard
      let prefixRange = normalizedTarget.range(
        of: canonicalRoot + "/",
        options: [.anchored, .caseInsensitive]
      )
    else {
      return .outsideICloudDrive
    }

    let relative = String(normalizedTarget[prefixRange.upperBound...])
    let components = relative.split(separator: "/").map(String.init)
    guard components.count >= 2 else {
      return .protectedPath
    }

    var cursor = canonicalRoot
    for component in components {
      cursor += "/" + component
      guard let st = lstatEntry(path: cursor) else {
        return .missingFile
      }
      if (st.st_mode & S_IFMT) == S_IFLNK {
        return .symlinkDetected
      }
    }
    return nil
  }

  /// 校验目标严格位于 iCloud Drive 或 CloudStorage 合法二级子路径内且无符号链接后移入废纸篓。
  private func trashSingleCloudItem(path: String) -> CloudTrashItemOutcome {
    guard isStrictlyValidPosixPath(path) else {
      return CloudTrashItemOutcome(
        path: path, succeeded: false, error: L10n.tr("cloud.evict.block.invalidPath"))
    }
    do {
      _ = try engine.validateRemovablePath(path)
    } catch {
      return CloudTrashItemOutcome(
        path: path, succeeded: false, error: error.localizedDescription)
    }

    let iCloudCheck = verifyStrictContainment(path: path, underRoot: iCloudRootURL)
    let cloudStorageCheck = verifyStrictContainment(path: path, underRoot: cloudStorageRootURL)
    if iCloudCheck != nil && cloudStorageCheck != nil {
      let reason = selectContainmentBlockReason(
        iCloudCheck: iCloudCheck,
        cloudStorageCheck: cloudStorageCheck
      )
      if reason == .missingFile {
        return CloudTrashItemOutcome(
          path: path,
          succeeded: false,
          alreadyGone: true,
          error: reason.localizedDescription
        )
      }
      return CloudTrashItemOutcome(
        path: path,
        succeeded: false,
        error: reason.localizedDescription
      )
    }

    guard let st = lstatEntry(path: path) else {
      return CloudTrashItemOutcome(
        path: path,
        succeeded: false,
        alreadyGone: true,
        error: L10n.tr("cloud.evict.block.missing")
      )
    }
    let fileURL = URL(fileURLWithPath: path)
    let isStub = isICloudPlaceholderFilename(fileURL.lastPathComponent)
    let physicalBytes: UInt64 =
      isStub ? 0 : (UInt64(max(st.st_blocks, 0)) &* Self.blockSizeBytes)
    do {
      let trashedURL = try controller.trashItem(at: fileURL)
      return CloudTrashItemOutcome(
        path: path,
        succeeded: true,
        bytesReclaimed: physicalBytes,
        trashedURL: trashedURL
      )
    } catch {
      if MacOSHostServices.isFileNotFoundError(error) {
        return CloudTrashItemOutcome(
          path: path,
          succeeded: false,
          alreadyGone: true,
          error: L10n.tr("cloud.evict.block.missing")
        )
      }
      return CloudTrashItemOutcome(
        path: path, succeeded: false, error: error.localizedDescription)
    }
  }

  /// 从双云盘根目录 containment 判定结果中选择最具针对性的阻断原因。
  private func selectContainmentBlockReason(
    iCloudCheck: CloudEvictBlockReason?,
    cloudStorageCheck: CloudEvictBlockReason?
  ) -> CloudEvictBlockReason {
    let checks = [iCloudCheck, cloudStorageCheck].compactMap { $0 }
    if checks.contains(.symlinkDetected) {
      return .symlinkDetected
    }
    if checks.contains(.protectedPath) {
      return .protectedPath
    }
    if checks.contains(.missingFile) {
      return .missingFile
    }
    return .outsideICloudDrive
  }

  /// 校验云盘根目录自身及其直接父目录均不是符号链接并返回规范绝对目录路径。
  private func verifiedNonSymlinkCanonicalRoot(_ rootPath: String) -> String? {
    let collapsed = collapseSlashes(rootPath)
    guard let rootStat = lstatEntry(path: collapsed), (rootStat.st_mode & S_IFMT) == S_IFDIR else {
      return nil
    }
    let parentPath = URL(fileURLWithPath: collapsed).deletingLastPathComponent().path
    if !parentPath.isEmpty && parentPath != "/" {
      guard let parentStat = lstatEntry(path: parentPath),
        (parentStat.st_mode & S_IFMT) == S_IFDIR
      else {
        return nil
      }
    }
    let resolved = collapseSlashes(URL(fileURLWithPath: collapsed).resolvingSymlinksInPath().path)
    guard resolved.lowercased() == collapsed.lowercased() else {
      return nil
    }
    return resolved
  }

  /// 判断文件名是否为 iCloud Drive `.Name.icloud` 隐藏占位文件。
  private func isICloudPlaceholderFilename(_ name: String) -> Bool {
    name.hasPrefix(".")
      && name.hasSuffix(Self.iCloudPlaceholderSuffix)
      && name.count > Self.iCloudPlaceholderSuffix.count + 1
  }

  /// 将 iCloud 本地驱逐执行结果以准确释放字节数与终态写入操作历史。
  private func recordEvictActivity(report: CloudEvictReport) {
    guard report.evictedCount > 0 || report.blockedCount > 0 || report.failedCount > 0 else {
      return
    }
    let status: ActivityStatus
    if report.evictedCount == 0 && (report.failedCount > 0 || report.blockedCount > 0) {
      status = .failed
    } else if report.failedCount > 0 || report.blockedCount > 0 {
      status = .partial
    } else {
      status = .succeeded
    }
    let event = NewActivityEvent(
      module: .cloud,
      action: "evict_icloud_local",
      title: L10n.tr("cloud.activity.evictTitle", Int64(report.evictedCount)),
      detail: L10n.tr(
        "cloud.activity.evictDetail",
        Int64(report.evictedCount),
        Int64(report.blockedCount),
        Int64(report.failedCount)
      ),
      reclaimedBytes: report.totalReclaimedBytes,
      itemCount: report.evictedCount &+ report.blockedCount &+ report.failedCount,
      status: status
    )
    _ = try? engine.recordActivity(event)
  }

  /// 将云盘彻底删除（移入废纸篓）执行结果写入操作历史。
  private func recordTrashActivity(report: CloudTrashReport) {
    guard report.trashedCount > 0 || report.failedCount > 0 else { return }
    let status: ActivityStatus
    if report.trashedCount == 0 && report.failedCount > 0 {
      status = .failed
    } else if report.failedCount > 0 {
      status = .partial
    } else {
      status = .succeeded
    }
    let event = NewActivityEvent(
      module: .cloud,
      action: "trash_cloud_items",
      title: L10n.tr("cloud.activity.trashTitle", Int64(report.trashedCount)),
      detail: L10n.tr(
        "cloud.activity.trashDetail",
        Int64(report.trashedCount),
        Int64(report.failedCount)
      ),
      reclaimedBytes: report.totalReclaimedBytes,
      itemCount: report.trashedCount &+ report.failedCount,
      status: status
    )
    _ = try? engine.recordActivity(event)
  }

  /// 校验原始 POSIX 路径为精确非空绝对路径，拒绝空字节、换行、首尾空白及相对遍历段。
  private func isStrictlyValidPosixPath(_ path: String) -> Bool {
    guard !path.isEmpty,
      path.hasPrefix("/"),
      !path.contains("\0"),
      !path.contains("\n"),
      !path.contains("\r"),
      path == path.trimmingCharacters(in: .whitespacesAndNewlines)
    else {
      return false
    }
    return !path.split(separator: "/").contains { $0 == "." || $0 == ".." }
  }

  /// 折叠路径中的连续斜杠并移除非根尾部斜杠。
  private func collapseSlashes(_ path: String) -> String {
    var result = ""
    var prevSlash = false
    for ch in path {
      if ch == "/" {
        if !prevSlash { result.append("/") }
        prevSlash = true
      } else {
        result.append(ch)
        prevSlash = false
      }
    }
    while result.count > 1 && result.hasSuffix("/") {
      result.removeLast()
    }
    return result
  }

  /// 通过 `lstat` 读取路径自身元数据而不跟随符号链接或触发云端回拉。
  private func lstatEntry(path: String) -> stat? {
    var st = stat()
    guard Darwin.lstat(path, &st) == 0 else {
      return nil
    }
    return st
  }
}
