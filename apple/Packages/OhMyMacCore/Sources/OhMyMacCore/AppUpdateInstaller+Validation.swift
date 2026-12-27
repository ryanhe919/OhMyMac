// 提供应用自更新暂存包身份校验、防降级校验、代码签名核验与磁盘映像解析辅助逻辑。

import Darwin
import Foundation

extension MacOSAppUpdateInstaller {
  /// 封装系统子进程执行的退出码、标准输出与标准错误快照。
  struct CommandResult: Sendable {
    let exitCode: Int32
    let stdout: String
    let stderr: String
  }

  static let maxStagedAppBytes: UInt64 = 2 * 1024 * 1024 * 1024  // 自更新解压应用包体积安全上限（2 GiB）
  private static let maxInfoPlistBytes = 1_048_576  // 应用包 Info.plist 最大安全读取上限（1 MiB）
  private static let appleGenericAnchorRequirement = "anchor apple generic"  // Apple 根锚点约束表达式
  private static let developerIDAnchorRequirement =  // Apple Developer ID 中间证书链约束表达式
    "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */"

  /// 记录应用包的代码签名存在状态、Apple 信任链锚定、Developer ID 锚定与开发者团队标识。
  struct SignatureSummary: Sendable, Equatable {
    let isSigned: Bool
    let hasAppleGenericAnchor: Bool
    let hasDeveloperIDAnchor: Bool
    let teamID: String?
  }

  /// 校验暂存新版应用包的结构完整性、包标识、防降级版本号与代码签名策略。
  func validateStagedAppBundle(
    _ stagedAppURL: URL,
    request: AppUpdatePrepareRequest
  ) throws {
    guard !Self.isSymbolicLink(atPath: stagedAppURL.path) else {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.symlinkStagedApp"))
    }

    let bundleID = Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleIdentifier")
    guard let bundleID,
      bundleID.caseInsensitiveCompare(request.expectedBundleID) == .orderedSame
    else {
      throw AppUpdateError.installIntegrityFailed(
        L10n.tr("updater.error.bundleIdMismatch", request.expectedBundleID, bundleID ?? "nil")
      )
    }

    try validateStagedExecutable(at: stagedAppURL)
    try Self.validateNoEscapingSymlinks(inside: stagedAppURL)
    try validateStagedVersion(at: stagedAppURL, request: request)
    try validateStagedCodeSignature(at: stagedAppURL, request: request)
  }

  /// 校验待安装应用包位于私有暂存目录内部且不存在符号链接逃逸。
  func validateStagedContainment(prepared: PreparedAppUpdate) throws {
    let fm = FileManager.default
    let stagedPath = prepared.stagedAppURL.path
    var isDir: ObjCBool = false
    guard fm.fileExists(atPath: stagedPath, isDirectory: &isDir), isDir.boolValue,
      !Self.isSymbolicLink(atPath: stagedPath)
    else {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.stagedMissing"))
    }
    let resolvedRoot = prepared.stagingDirectoryURL.resolvingSymlinksInPath().path
    let resolvedStaged = prepared.stagedAppURL.resolvingSymlinksInPath().path
    guard resolvedRoot != "/", resolvedStaged.hasPrefix(resolvedRoot + "/") else {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.stagedEscape"))
    }
  }

  /// 校验暂存应用包声明的主可执行文件真实存在且位于包目录内部。
  private func validateStagedExecutable(at stagedAppURL: URL) throws {
    guard let executableName = Self.readInfoPlistString(at: stagedAppURL, key: "CFBundleExecutable")
    else {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.executableMissing"))
    }
    let executableURL =
      stagedAppURL
      .appendingPathComponent("Contents/MacOS", isDirectory: true)
      .appendingPathComponent(executableName)
    let resolvedApp = stagedAppURL.resolvingSymlinksInPath().path
    let resolvedExec = executableURL.resolvingSymlinksInPath().path
    guard FileManager.default.isExecutableFile(atPath: executableURL.path),
      resolvedExec.hasPrefix(resolvedApp + "/")
    else {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.executableMissing"))
    }
  }

  /// 校验暂存应用包的语义化版本号既不低于当前版本也与目标发布版本一致。
  private func validateStagedVersion(
    at stagedAppURL: URL,
    request: AppUpdatePrepareRequest
  ) throws {
    guard
      let rawVersion = Self.readInfoPlistString(
        at: stagedAppURL, key: "CFBundleShortVersionString"),
      let stagedVersion = SemanticVersion(rawVersion)
    else {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.versionInvalid"))
    }
    if stagedVersion < request.currentVersion {
      throw AppUpdateError.installIntegrityFailed(
        L10n.tr(
          "updater.error.downgradeBlocked",
          stagedVersion.description,
          request.currentVersion.description
        )
      )
    }
    if stagedVersion != request.release.version {
      throw AppUpdateError.installIntegrityFailed(
        L10n.tr(
          "updater.error.versionMismatch",
          stagedVersion.description,
          request.release.version.description
        )
      )
    }
  }

  /// 根据当前应用签名模式构造新版应用与内嵌二进制必须满足的严格代码签名约束表达式。
  static func buildUpdateVerificationRequirement(
    for currentSignature: SignatureSummary
  ) -> String? {
    guard currentSignature.hasAppleGenericAnchor,
      let expectedTeam = currentSignature.teamID,
      PrivilegedHelperAuditValidator.isValidTeamIdentifier(expectedTeam)
    else {
      return nil
    }
    if currentSignature.hasDeveloperIDAnchor {
      return
        "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeam)\" and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */"
    }
    return "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeam)\""
  }

  /// 按当前应用签名模式校验新版应用（含内嵌助手与 CLI）的 Apple 信任锚、团队一致性及摘要约束。
  private func validateStagedCodeSignature(
    at stagedAppURL: URL,
    request: AppUpdatePrepareRequest
  ) throws {
    guard verifyCodeSignature else { return }

    let currentSig = Self.inspectCodeSignature(at: request.targetAppURL)
    if let requirement = Self.buildUpdateVerificationRequirement(for: currentSig) {
      try Self.verifyCodesignTarget(stagedAppURL, requirement: requirement)
      let nestedPaths = [
        stagedAppURL.appendingPathComponent("Contents/Library/HelperTools/OhMyMacPrivilegedHelper"),
        stagedAppURL.appendingPathComponent("Contents/Helpers/omm"),
      ]
      for nested in nestedPaths where FileManager.default.fileExists(atPath: nested.path) {
        try Self.verifyCodesignTarget(nested, requirement: requirement)
      }
      if !currentSig.hasDeveloperIDAnchor && requireVerifiedChecksumForAdHoc
        && !request.sha256Verified
      {
        throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.sha256Required"))
      }
      return
    }

    let verify = Self.runCommand(
      "/usr/bin/codesign",
      arguments: ["--verify", "--strict", stagedAppURL.path]
    )
    guard verify.exitCode == 0 else {
      throw AppUpdateError.installIntegrityFailed(
        L10n.tr(
          "updater.error.signatureInvalid",
          verify.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        )
      )
    }

    if let expectedTeam = currentSig.teamID, !expectedTeam.isEmpty {
      let stagedSig = Self.inspectCodeSignature(at: stagedAppURL)
      guard stagedSig.teamID == expectedTeam else {
        throw AppUpdateError.installIntegrityFailed(
          L10n.tr("updater.error.teamIdMismatch", expectedTeam, stagedSig.teamID ?? "none")
        )
      }
      return
    }
    if requireVerifiedChecksumForAdHoc && !request.sha256Verified {
      throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.sha256Required"))
    }
  }

  /// 对单个应用包或内嵌二进制执行带指定信任链约束表达式的严格代码签名验证。
  static func verifyCodesignTarget(_ targetURL: URL, requirement: String) throws {
    let verify = runCommand(
      "/usr/bin/codesign",
      arguments: ["--verify", "--strict", "-R", "=\(requirement)", targetURL.path]
    )
    guard verify.exitCode == 0 else {
      throw AppUpdateError.installIntegrityFailed(
        L10n.tr(
          "updater.error.signatureInvalid",
          verify.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        )
      )
    }
  }

  /// 检查应用包是否具备有效代码签名、Apple 信任链锚定、Developer ID 锚定及开发者团队标识。
  static func inspectCodeSignature(at appURL: URL) -> SignatureSummary {
    guard FileManager.default.fileExists(atPath: appURL.path) else {
      return SignatureSummary(
        isSigned: false,
        hasAppleGenericAnchor: false,
        hasDeveloperIDAnchor: false,
        teamID: nil
      )
    }
    let res = runCommand("/usr/bin/codesign", arguments: ["-dvv", appURL.path])
    guard res.exitCode == 0 else {
      return SignatureSummary(
        isSigned: false,
        hasAppleGenericAnchor: false,
        hasDeveloperIDAnchor: false,
        teamID: nil
      )
    }
    let anchorCheck = runCommand(
      "/usr/bin/codesign",
      arguments: ["--verify", "--strict", "-R", "=\(appleGenericAnchorRequirement)", appURL.path]
    )
    let hasAnchor = anchorCheck.exitCode == 0
    let devIDCheck =
      hasAnchor
      ? runCommand(
        "/usr/bin/codesign",
        arguments: ["--verify", "--strict", "-R", "=\(developerIDAnchorRequirement)", appURL.path]
      ).exitCode == 0
      : false
    let combined = res.stderr + "\n" + res.stdout
    for line in combined.split(whereSeparator: \.isNewline) {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if trimmed.hasPrefix("TeamIdentifier=") {
        let value = String(trimmed.dropFirst("TeamIdentifier=".count))
          .trimmingCharacters(in: .whitespaces)
        if !value.isEmpty && value.lowercased() != "not set" {
          return SignatureSummary(
            isSigned: true,
            hasAppleGenericAnchor: hasAnchor,
            hasDeveloperIDAnchor: devIDCheck,
            teamID: value
          )
        }
        break
      }
    }
    return SignatureSummary(
      isSigned: true,
      hasAppleGenericAnchor: hasAnchor,
      hasDeveloperIDAnchor: devIDCheck,
      teamID: nil
    )
  }

  /// 校验暂存应用包内部全部符号链接均指向包目录边界内，放行合法相对框架链接并拦截越界逃逸。
  static func validateNoEscapingSymlinks(inside rootURL: URL) throws {
    let canonicalRoot = rootURL.resolvingSymlinksInPath().path
    guard canonicalRoot != "/",
      let enumerator = FileManager.default.enumerator(
        at: rootURL,
        includingPropertiesForKeys: [.isSymbolicLinkKey],
        options: []
      )
    else {
      return
    }
    for case let entry as URL in enumerator {
      guard isSymbolicLink(atPath: entry.path) else { continue }
      let resolved = entry.resolvingSymlinksInPath().path
      guard resolved == canonicalRoot || resolved.hasPrefix(canonicalRoot + "/") else {
        throw AppUpdateError.installIntegrityFailed(L10n.tr("updater.error.symlinkStagedApp"))
      }
    }
  }

  /// 从磁盘映像挂载输出的属性列表文本中提取全部挂载点路径。
  static func parseDMGMountPoints(from stdout: String) -> [String] {
    let plistText = stdout.range(of: "<?xml").map { String(stdout[$0.lowerBound...]) } ?? stdout
    guard let data = plistText.data(using: .utf8),
      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any],
      let entities = plist["system-entities"] as? [[String: Any]]
    else {
      return []
    }
    return entities.compactMap { $0["mount-point"] as? String }
  }

  /// 强制卸载全部已解析挂载点及私有挂载根目录下的残留卷。
  static func detachDMGMountPoints(_ mountPoints: [String], mountRoot: URL) {
    var targets = Set(mountPoints)
    if let children = try? FileManager.default.contentsOfDirectory(atPath: mountRoot.path) {
      for child in children {
        targets.insert(mountRoot.appendingPathComponent(child).path)
      }
    }
    for mountPoint in targets {
      _ = runCommand("/usr/bin/hdiutil", arguments: ["detach", "-force", mountPoint])
    }
  }

  /// 在挂载目录内按包名和包标识优先级安全查找候选应用包。
  static func findCandidateAppBundle(in root: URL, expectedBundleID: String) -> URL? {
    let canonicalRoot = root.resolvingSymlinksInPath().path
    var candidates: [URL] = []
    collectCandidateApps(in: root, canonicalRoot: canonicalRoot, depth: 0, into: &candidates)
    guard !candidates.isEmpty else { return nil }

    if let matchedID = candidates.first(where: {
      readInfoPlistString(at: $0, key: "CFBundleIdentifier")?.caseInsensitiveCompare(
        expectedBundleID
      ) == .orderedSame
    }) {
      return matchedID
    }
    if let exactName = candidates.first(where: {
      $0.lastPathComponent.caseInsensitiveCompare(preferredAppName) == .orderedSame
    }) {
      return exactName
    }
    return candidates.first
  }

  /// 递归扫描挂载目录树并跳过符号链接或越界路径收集候选应用包。
  private static func collectCandidateApps(
    in dir: URL,
    canonicalRoot: String,
    depth: Int,
    into candidates: inout [URL]
  ) {
    guard depth <= maxScanDepth,
      let entries = try? FileManager.default.contentsOfDirectory(
        at: dir,
        includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
        options: [.skipsHiddenFiles]
      )
    else {
      return
    }
    for entry in entries {
      if entry.lastPathComponent == "__MACOSX" { continue }
      let vals = try? entry.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
      if vals?.isSymbolicLink == true { continue }
      let resolved = entry.resolvingSymlinksInPath().path
      guard resolved == canonicalRoot || resolved.hasPrefix(canonicalRoot + "/") else { continue }
      if entry.pathExtension.lowercased() == "app" {
        candidates.append(entry)
      } else if depth < maxScanDepth, vals?.isDirectory == true, entry.pathExtension.isEmpty {
        collectCandidateApps(
          in: entry,
          canonicalRoot: canonicalRoot,
          depth: depth + 1,
          into: &candidates
        )
      }
    }
  }

  /// 以 O_NOFOLLOW 与 1 MiB 字节上限安全读取应用包 Info.plist 中指定键的非空字符串值。
  static func readInfoPlistString(at appURL: URL, key: String) -> String? {
    guard
      let payload = POSIXPrivilegedPathInspector.readBoundedRegularFile(
        relativePath: "Contents/Info.plist",
        insideDirectory: appURL.path,
        maxBytes: maxInfoPlistBytes
      ),
      let dict = try? PropertyListSerialization.propertyList(from: payload.data, format: nil)
        as? [String: Any],
      let value = dict[key] as? String
    else {
      return nil
    }
    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
  }

  /// 运行受控解压或复制子进程并在执行期间周期监控目标目录体积，超限时立即终止子进程。
  static func runCommandWithSizeQuota(
    _ executable: String,
    arguments: [String],
    watchDirectory: URL,
    maxBytes: UInt64
  ) -> CommandResult {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    let stdoutPipe = Pipe()
    let stderrPipe = Pipe()
    proc.standardInput = FileHandle.nullDevice
    proc.standardOutput = stdoutPipe
    proc.standardError = stderrPipe
    do {
      try proc.run()
    } catch {
      return CommandResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
    }

    let group = DispatchGroup()
    nonisolated(unsafe) var outData = Data()
    nonisolated(unsafe) var errData = Data()
    nonisolated(unsafe) var exceededQuota = false
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    while proc.isRunning {
      if directoryAllocatedBytes(at: watchDirectory, stopThreshold: maxBytes) > maxBytes {
        exceededQuota = true
        proc.terminate()
        break
      }
      Thread.sleep(forTimeInterval: 0.25)
    }
    proc.waitUntilExit()
    group.wait()

    if exceededQuota {
      return CommandResult(
        exitCode: -2,
        stdout: "",
        stderr: "Extracted payload exceeded safety size quota (\(maxBytes) bytes)"
      )
    }
    return CommandResult(
      exitCode: proc.terminationStatus,
      stdout: String(decoding: outData, as: UTF8.self),
      stderr: String(decoding: errData, as: UTF8.self)
    )
  }

  /// 快速累计目录下常规文件占用体积并在超过警戒阈值时提前返回。
  static func directoryAllocatedBytes(at directory: URL, stopThreshold: UInt64) -> UInt64 {
    guard
      let enumerator = FileManager.default.enumerator(
        at: directory,
        includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey],
        options: []
      )
    else {
      return 0
    }
    var total: UInt64 = 0
    for case let entry as URL in enumerator {
      let vals = try? entry.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
      guard vals?.isRegularFile == true, let size = vals?.fileSize, size > 0 else { continue }
      total &+= UInt64(size)
      if total > stopThreshold {
        return total
      }
    }
    return total
  }

  /// 判断指定文件系统路径条目本身是否为符号链接。
  static func isSymbolicLink(atPath path: String) -> Bool {
    var statBuf = stat()
    guard Darwin.lstat(path, &statBuf) == 0 else { return false }
    return (statBuf.st_mode & S_IFMT) == S_IFLNK
  }

  /// 判断指定路径所在挂载文件系统是否处于只读状态。
  static func isReadOnlyFilesystem(atPath path: String) -> Bool {
    let url = URL(fileURLWithPath: path)
    return (try? url.resourceValues(forKeys: [.volumeIsReadOnlyKey]).volumeIsReadOnly) == true
  }

  /// 同步运行受控系统可执行文件并安全读取标准输出与错误输出。
  static func runCommand(_ executable: String, arguments: [String]) -> CommandResult {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    let stdoutPipe = Pipe()
    let stderrPipe = Pipe()
    proc.standardInput = FileHandle.nullDevice
    proc.standardOutput = stdoutPipe
    proc.standardError = stderrPipe
    do {
      try proc.run()
    } catch {
      return CommandResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
    }

    let group = DispatchGroup()
    nonisolated(unsafe) var outData = Data()
    nonisolated(unsafe) var errData = Data()
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    proc.waitUntilExit()
    group.wait()

    return CommandResult(
      exitCode: proc.terminationStatus,
      stdout: String(decoding: outData, as: UTF8.self),
      stderr: String(decoding: errData, as: UTF8.self)
    )
  }
}
