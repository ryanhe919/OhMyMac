// 提供 Sparkle 更新归档文件解压、磁盘映像安全挂载与候选应用包查找能力。

import Foundation

extension SparkleUpdaterService {
  private static let maxBundleScanDepth = 2  // 解压目录内递归查找应用包的最大目录深度

  /// 表示从更新安装包中提取出的最终载荷类型。
  enum ExtractedPayload: Sendable {
    case appBundle(URL)
    case pkgInstaller(URL)
  }

  /// 封装安装包解压与磁盘映像挂载所需的路径与目标匹配参数。
  struct ArchiveExtractionRequest: Sendable {
    let archiveURL: URL
    let extractDir: URL
    let mountRoot: URL
    let operationID: String
    let preferredAppFilename: String
    let expectedBundleID: String?
    let skipDMGVerify: Bool
  }

  /// 封装在受限目录范围内查找候选应用包的检索条件。
  private struct BundleScanCriteria {
    let canonicalRoot: String
    let fileExtension: String
  }

  /// 在后台并发任务中解包压缩归档或挂载磁盘映像并返回可用载荷。
  func extractArchive(_ request: ArchiveExtractionRequest) async throws -> ExtractedPayload {
    try await Task.detached(priority: .userInitiated) { [weak self] in
      guard let self else { throw CancellationError() }
      return try self.extractArchiveSync(request)
    }.value
  }

  /// 按归档扩展名选择对应解包策略并定位应用包或系统安装包。
  private func extractArchiveSync(_ request: ArchiveExtractionRequest) throws -> ExtractedPayload {
    let ext = request.archiveURL.pathExtension.lowercased()
    if ext == "pkg" || ext == "mpkg" {
      return .pkgInstaller(request.archiveURL)
    }
    if ext == "dmg" {
      return try extractDMG(request)
    }

    try unpackCompressedArchive(request)
    if let foundApp = Self.findCandidateBundle(
      in: request.extractDir,
      extension: "app",
      preferredFilename: request.preferredAppFilename,
      expectedBundleID: request.expectedBundleID
    ) {
      return .appBundle(foundApp)
    }
    if let foundPkg = Self.findCandidateBundle(
      in: request.extractDir,
      extension: "pkg",
      preferredFilename: "",
      expectedBundleID: nil
    ) {
      return .pkgInstaller(foundPkg)
    }

    throw NSError(
      domain: "OhMyMac.SparkleUpdater",
      code: -1,
      userInfo: [NSLocalizedDescriptionKey: "解压后的安装包中未找到 .app 或 .pkg"]
    )
  }

  /// 根据归档类型调用系统解压工具释放安装包内容到隔离目录。
  private func unpackCompressedArchive(_ request: ArchiveExtractionRequest) throws {
    let ext = request.archiveURL.pathExtension.lowercased()
    let lowerName = request.archiveURL.lastPathComponent.lowercased()

    if ext == "zip" {
      try Self.precheckZipCentralDirectory(at: request.archiveURL)
      let res = runTrackedProcessWithSizeQuota(
        operationID: request.operationID,
        executable: "/usr/bin/ditto",
        arguments: ["-x", "-k", request.archiveURL.path, request.extractDir.path],
        watchDirectory: request.extractDir
      )
      guard res.exitCode == 0 else {
        throw NSError(
          domain: "OhMyMac.SparkleUpdater",
          code: Int(res.exitCode),
          userInfo: [NSLocalizedDescriptionKey: "ditto 解压失败：\(res.stderr)"]
        )
      }
      return
    }

    if isTarArchive(lowerName: lowerName, ext: ext) {
      let res = runTrackedProcessWithSizeQuota(
        operationID: request.operationID,
        executable: "/usr/bin/tar",
        arguments: ["-xf", request.archiveURL.path, "-C", request.extractDir.path],
        watchDirectory: request.extractDir
      )
      guard res.exitCode == 0 else {
        throw NSError(
          domain: "OhMyMac.SparkleUpdater",
          code: Int(res.exitCode),
          userInfo: [NSLocalizedDescriptionKey: "tar 解压失败：\(res.stderr)"]
        )
      }
      return
    }

    try unpackFallbackArchive(request)
  }

  /// 判断文件名与扩展名是否属于受支持的归档打包格式。
  private func isTarArchive(lowerName: String, ext: String) -> Bool {
    lowerName.hasSuffix(".tar.gz") || ext == "tgz"
      || lowerName.hasSuffix(".tar.xz") || ext == "txz"
      || lowerName.hasSuffix(".tar.bz2") || ext == "tbz" || ext == "tbz2"
      || ext == "tar"
  }

  /// 对无标准后缀的归档依次尝试通用压缩格式解包。
  private func unpackFallbackArchive(_ request: ArchiveExtractionRequest) throws {
    try? Self.precheckZipCentralDirectory(at: request.archiveURL)
    let zipTry = runTrackedProcessWithSizeQuota(
      operationID: request.operationID,
      executable: "/usr/bin/ditto",
      arguments: ["-x", "-k", request.archiveURL.path, request.extractDir.path],
      watchDirectory: request.extractDir
    )
    if zipTry.exitCode == 0 { return }

    let tarTry = runTrackedProcessWithSizeQuota(
      operationID: request.operationID,
      executable: "/usr/bin/tar",
      arguments: ["-xf", request.archiveURL.path, "-C", request.extractDir.path],
      watchDirectory: request.extractDir
    )
    guard tarTry.exitCode == 0 else {
      throw NSError(
        domain: "OhMyMac.SparkleUpdater",
        code: Int(tarTry.exitCode),
        userInfo: [NSLocalizedDescriptionKey: "不支持的归档格式：\(request.archiveURL.lastPathComponent)"]
      )
    }
  }

  /// 将磁盘映像只读挂载到私有挂载根目录下并拷贝内部目标应用或安装包。
  private func extractDMG(_ request: ArchiveExtractionRequest) throws -> ExtractedPayload {
    var args = [
      "attach", "-nobrowse", "-readonly", "-noautoopen", "-plist",
      "-mountrandom", request.mountRoot.path,
    ]
    if request.skipDMGVerify {
      args.append("-noverify")
    }
    args.append(request.archiveURL.path)

    let attach = runTrackedProcess(
      operationID: request.operationID,
      executable: "/usr/bin/hdiutil",
      arguments: args
    )
    guard attach.exitCode == 0 else {
      throw NSError(
        domain: "OhMyMac.SparkleUpdater",
        code: Int(attach.exitCode),
        userInfo: [NSLocalizedDescriptionKey: "hdiutil 挂载 DMG 失败：\(attach.stderr)"]
      )
    }

    let mountPoints = Self.parseDMGMountPoints(from: attach.stdout)
    defer { Self.detachDMGMountPoints(mountPoints, mountRoot: request.mountRoot) }

    guard !mountPoints.isEmpty else {
      throw NSError(
        domain: "OhMyMac.SparkleUpdater",
        code: -2,
        userInfo: [NSLocalizedDescriptionKey: "无法解析 DMG 挂载点"]
      )
    }

    let canonicalMountRoot = request.mountRoot.resolvingSymlinksInPath().path
    for mountPoint in mountPoints {
      let resolvedMount = URL(fileURLWithPath: mountPoint, isDirectory: true)
        .resolvingSymlinksInPath().path
      guard canonicalMountRoot != "/", resolvedMount.hasPrefix(canonicalMountRoot + "/") else {
        continue
      }
      if let payload = try copyPayloadFromMountPoint(mountPoint, request: request) {
        return payload
      }
    }

    throw NSError(
      domain: "OhMyMac.SparkleUpdater",
      code: -3,
      userInfo: [NSLocalizedDescriptionKey: "DMG 镜像内未找到 .app 或 .pkg"]
    )
  }

  /// 从单个已挂载磁盘卷中检索并复制匹配的应用本体或系统安装包。
  private func copyPayloadFromMountPoint(
    _ mountPoint: String,
    request: ArchiveExtractionRequest
  ) throws -> ExtractedPayload? {
    let mountURL = URL(fileURLWithPath: mountPoint, isDirectory: true)
    if let appOnDMG = Self.findCandidateBundle(
      in: mountURL,
      extension: "app",
      preferredFilename: request.preferredAppFilename,
      expectedBundleID: request.expectedBundleID
    ) {
      let copiedApp = request.extractDir.appendingPathComponent(appOnDMG.lastPathComponent)
      let res = runTrackedProcessWithSizeQuota(
        operationID: request.operationID,
        executable: "/usr/bin/ditto",
        arguments: [appOnDMG.path, copiedApp.path],
        watchDirectory: request.extractDir
      )
      guard res.exitCode == 0 else {
        throw NSError(
          domain: "OhMyMac.SparkleUpdater",
          code: Int(res.exitCode),
          userInfo: [NSLocalizedDescriptionKey: "从 DMG 拷贝应用失败：\(res.stderr)"]
        )
      }
      return .appBundle(copiedApp)
    }

    if let pkgOnDMG = Self.findCandidateBundle(
      in: mountURL,
      extension: "pkg",
      preferredFilename: "",
      expectedBundleID: nil
    ) {
      let copiedPkg = request.extractDir.appendingPathComponent(pkgOnDMG.lastPathComponent)
      try FileManager.default.copyItem(at: pkgOnDMG, to: copiedPkg)
      return .pkgInstaller(copiedPkg)
    }
    return nil
  }

  /// 从挂载命令输出的属性列表文本中提取全部有效挂载点路径。
  private static func parseDMGMountPoints(from stdout: String) -> [String] {
    let plistStr = stdout.range(of: "<?xml").map { String(stdout[$0.lowerBound...]) } ?? stdout
    guard let plistData = plistStr.data(using: .utf8),
      let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil)
        as? [String: Any],
      let entities = plist["system-entities"] as? [[String: Any]]
    else { return [] }
    return entities.compactMap { $0["mount-point"] as? String }
  }

  /// 强制卸载所有已知挂载点及私有挂载根目录下的残留卷。
  private static func detachDMGMountPoints(_ mountPoints: [String], mountRoot: URL) {
    var toDetach = Set(mountPoints)
    if let kids = try? FileManager.default.contentsOfDirectory(atPath: mountRoot.path) {
      for child in kids {
        toDetach.insert(mountRoot.appendingPathComponent(child).path)
      }
    }
    for mountPoint in toDetach {
      _ = Self.runProcess("/usr/bin/hdiutil", arguments: ["detach", "-force", mountPoint])
    }
  }

  /// 在指定根目录内按文件名与标识优先级查找目标类型安装包。
  private static func findCandidateBundle(
    in root: URL,
    extension ext: String,
    preferredFilename: String,
    expectedBundleID: String?
  ) -> URL? {
    let criteria = BundleScanCriteria(
      canonicalRoot: root.resolvingSymlinksInPath().path,
      fileExtension: ext
    )
    var candidates: [URL] = []
    collectCandidateBundles(in: root, criteria: criteria, depth: 0, into: &candidates)

    guard !candidates.isEmpty else { return nil }
    if !preferredFilename.isEmpty,
      let exactName = candidates.first(where: {
        $0.lastPathComponent.caseInsensitiveCompare(preferredFilename) == .orderedSame
      })
    {
      return exactName
    }
    if ext == "app", let expectedBundleID, !expectedBundleID.isEmpty,
      let exactBid = candidates.first(where: {
        readInfoPlistString(at: $0, key: "CFBundleIdentifier")?.caseInsensitiveCompare(
          expectedBundleID
        ) == .orderedSame
      })
    {
      return exactBid
    }
    return candidates.first
  }

  /// 递归扫描目录树并在阻止符号链接逃逸的前提下收集匹配扩展名的候选条目。
  private static func collectCandidateBundles(
    in dir: URL,
    criteria: BundleScanCriteria,
    depth: Int,
    into candidates: inout [URL]
  ) {
    guard depth <= maxBundleScanDepth,
      let entries = try? FileManager.default.contentsOfDirectory(
        at: dir,
        includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
        options: [.skipsHiddenFiles]
      )
    else { return }

    for entry in entries {
      if entry.lastPathComponent == "__MACOSX" { continue }
      let vals = try? entry.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
      if vals?.isSymbolicLink == true { continue }
      let resolvedPath = entry.resolvingSymlinksInPath().path
      guard
        resolvedPath == criteria.canonicalRoot
          || resolvedPath.hasPrefix(criteria.canonicalRoot + "/")
      else {
        continue
      }
      if entry.pathExtension.lowercased() == criteria.fileExtension {
        candidates.append(entry)
      } else if depth < maxBundleScanDepth, vals?.isDirectory == true, entry.pathExtension.isEmpty {
        collectCandidateBundles(in: entry, criteria: criteria, depth: depth + 1, into: &candidates)
      }
    }
  }
}
