// 实现特权 XPC 助手客户端与服务端共享的强闭环参数、标签、root 归属、FD 边界读取与逐级符号链接安全校验器。

import Darwin
import Foundation

/// 描述对单个文件系统路径执行 lstat 检测后的元信息、属主 UID、权限位与文件标志快照。
public struct PrivilegedPathStat: Sendable, Equatable {
  public let exists: Bool
  public let isSymlink: Bool
  public let isRegularFile: Bool
  public let isDirectory: Bool
  public let uid: uid_t
  public let mode: mode_t
  public let flags: UInt32
  public let size: Int64

  /// 初始化路径元数据快照，默认模拟 root 属主且无组或其他用户写权限。
  public init(
    exists: Bool,
    isSymlink: Bool = false,
    isRegularFile: Bool = false,
    isDirectory: Bool = false,
    uid: uid_t = 0,
    mode: mode_t = 0o755,
    flags: UInt32 = 0,
    size: Int64 = 0
  ) {
    self.exists = exists
    self.isSymlink = isSymlink
    self.isRegularFile = isRegularFile
    self.isDirectory = isDirectory
    self.uid = uid
    self.mode = mode
    self.flags = flags
    self.size = size
  }

  /// 判断路径权限位是否对用户组或其他用户开放写入权限。
  public var isGroupOrWorldWritable: Bool {
    (mode & 0o022) != 0
  }

  /// 判断路径是否带有 macOS 系统完整性保护（SF_RESTRICTED）标记。
  public var isSIPRestricted: Bool {
    (flags & UInt32(SF_RESTRICTED)) != 0
  }
}

/// 描述经有界读取并反序列化后的 LaunchDaemon plist 内部关键审计字段。
public struct PrivilegedDaemonPlistMetadata: Sendable, Equatable {
  public let label: String?
  public let programPaths: [String]
  public let fileSize: Int64
  public let isValidFormat: Bool

  /// 初始化 LaunchDaemon plist 审计元数据模型。
  public init(
    label: String?,
    programPaths: [String] = [],
    fileSize: Int64 = 128,
    isValidFormat: Bool = true
  ) {
    self.label = label
    self.programPaths = programPaths
    self.fileSize = fileSize
    self.isValidFormat = isValidFormat
  }
}

/// 抽象文件系统不跟随符号链接的 lstat 与有界 plist 探测协议以便安全测试注入确定性夹具。
public protocol PrivilegedPathInspecting: Sendable {
  /// 对指定路径执行不跟随符号链接的元数据探测。
  func lstatPath(_ path: String) -> PrivilegedPathStat
  /// 读取指定应用程序包 Info.plist 中的 CFBundleIdentifier（若存在）。
  func appBundleIdentifier(at appPath: String) -> String?
  /// 读取并解析指定 LaunchDaemon plist 的内部 Label 与 Program 路径元数据。
  func inspectDaemonPlist(at plistPath: String) -> PrivilegedDaemonPlistMetadata?
}

/// 基于 POSIX lstat 与 openat(O_NOFOLLOW) 有界文件描述符读取的生产级路径元数据探测器。
public struct POSIXPrivilegedPathInspector: PrivilegedPathInspecting, Sendable {
  public static let maxPlistBytes = 1_048_576  // 允许读取的 plist 最大字节数（1 MiB）

  /// 初始化基于 POSIX 系统调用的真实路径探测器。
  public init() {}

  /// 调用 Darwin.lstat 检查路径存在性、符号链接、文件类型、属主 UID、权限位与 SIP 标志。
  public func lstatPath(_ path: String) -> PrivilegedPathStat {
    var statBuffer = stat()
    let status = path.withCString { pointer in
      Darwin.lstat(pointer, &statBuffer)
    }
    guard status == 0 else {
      return PrivilegedPathStat(exists: false)
    }
    let fileType = statBuffer.st_mode & S_IFMT
    return PrivilegedPathStat(
      exists: true,
      isSymlink: fileType == S_IFLNK,
      isRegularFile: fileType == S_IFREG,
      isDirectory: fileType == S_IFDIR,
      uid: statBuffer.st_uid,
      mode: statBuffer.st_mode,
      flags: statBuffer.st_flags,
      size: statBuffer.st_size
    )
  }

  /// 以 O_NOFOLLOW 有界方式读取目标 .app 包内 Contents/Info.plist 的 CFBundleIdentifier。
  public func appBundleIdentifier(at appPath: String) -> String? {
    let infoPlistPath = "\(appPath)/Contents/Info.plist"
    guard
      let payload = Self.readBoundedRegularFile(at: infoPlistPath, maxBytes: Self.maxPlistBytes),
      let plist = try? PropertyListSerialization.propertyList(
        from: payload.data,
        options: [],
        format: nil
      ) as? [String: Any],
      let bundleID = plist["CFBundleIdentifier"] as? String
    else {
      return nil
    }
    return bundleID
  }

  /// 以 O_NOFOLLOW 有界方式读取并解析 LaunchDaemon plist 内的 Label 与 Program 目标路径。
  public func inspectDaemonPlist(at plistPath: String) -> PrivilegedDaemonPlistMetadata? {
    guard let payload = Self.readBoundedRegularFile(at: plistPath, maxBytes: Self.maxPlistBytes)
    else {
      return nil
    }
    guard
      let plist = try? PropertyListSerialization.propertyList(
        from: payload.data,
        options: [],
        format: nil
      ) as? [String: Any]
    else {
      return PrivilegedDaemonPlistMetadata(
        label: nil,
        programPaths: [],
        fileSize: payload.fileSize,
        isValidFormat: false
      )
    }
    var programs: [String] = []
    if let program = plist["Program"] as? String, !program.isEmpty {
      programs.append(program)
    }
    if let bundleProgram = plist["BundleProgram"] as? String, !bundleProgram.isEmpty {
      programs.append(bundleProgram)
    }
    if let programArgs = plist["ProgramArguments"] as? [String],
      let firstArg = programArgs.first,
      !firstArg.isEmpty
    {
      programs.append(firstArg)
    }
    return PrivilegedDaemonPlistMetadata(
      label: plist["Label"] as? String,
      programPaths: programs,
      fileSize: payload.fileSize,
      isValidFormat: true
    )
  }

  /// 逐级以 openat(O_NOFOLLOW | O_CLOEXEC) 锚定打开常规文件并读取受字节上限保护的内容。
  static func readBoundedRegularFile(
    at path: String,
    maxBytes: Int
  ) -> (data: Data, fileSize: Int64)? {
    let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
    guard path.hasPrefix("/"), let leaf = components.last else {
      return nil
    }
    var dirFD = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard dirFD >= 0 else { return nil }
    for component in components.dropLast() {
      let nextFD = component.withCString { pointer in
        Darwin.openat(dirFD, pointer, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      }
      Darwin.close(dirFD)
      guard nextFD >= 0 else { return nil }
      dirFD = nextFD
    }
    let fileFD = leaf.withCString { pointer in
      Darwin.openat(dirFD, pointer, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    }
    Darwin.close(dirFD)
    guard fileFD >= 0 else { return nil }
    defer { Darwin.close(fileFD) }

    var st = stat()
    guard Darwin.fstat(fileFD, &st) == 0,
      (st.st_mode & S_IFMT) == S_IFREG,
      st.st_size >= 0,
      st.st_size <= Int64(maxBytes)
    else {
      return nil
    }
    return readAllBytesBounded(fd: fileFD, maxBytes: maxBytes, declaredSize: st.st_size)
  }

  /// 在已锚定的非符号链接基目录内逐级以 openat(O_NOFOLLOW | O_CLOEXEC) 读取受字节上限保护的常规文件。
  static func readBoundedRegularFile(
    relativePath: String,
    insideDirectory baseDirPath: String,
    maxBytes: Int
  ) -> (data: Data, fileSize: Int64)? {
    let components = relativePath.split(separator: "/", omittingEmptySubsequences: true)
      .map(String.init)
    guard !relativePath.hasPrefix("/"),
      let leaf = components.last,
      !components.contains("."),
      !components.contains("..")
    else {
      return nil
    }
    var dirFD = baseDirPath.withCString { pointer in
      Darwin.open(pointer, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    }
    guard dirFD >= 0 else { return nil }
    for component in components.dropLast() {
      let nextFD = component.withCString { pointer in
        Darwin.openat(dirFD, pointer, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      }
      Darwin.close(dirFD)
      guard nextFD >= 0 else { return nil }
      dirFD = nextFD
    }
    let fileFD = leaf.withCString { pointer in
      Darwin.openat(dirFD, pointer, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    }
    Darwin.close(dirFD)
    guard fileFD >= 0 else { return nil }
    defer { Darwin.close(fileFD) }

    var st = stat()
    guard Darwin.fstat(fileFD, &st) == 0,
      (st.st_mode & S_IFMT) == S_IFREG,
      st.st_size >= 0,
      st.st_size <= Int64(maxBytes)
    else {
      return nil
    }
    return readAllBytesBounded(fd: fileFD, maxBytes: maxBytes, declaredSize: st.st_size)
  }

  /// 从已校验文件描述符按固定缓冲区上限读取完整字节流并在超限时中止。
  private static func readAllBytesBounded(
    fd: Int32,
    maxBytes: Int,
    declaredSize: Int64
  ) -> (data: Data, fileSize: Int64)? {
    var result = Data()
    result.reserveCapacity(min(Int(declaredSize), maxBytes))
    var buffer = [UInt8](repeating: 0, count: 16_384)
    while true {
      let count = buffer.withUnsafeMutableBytes { raw -> ssize_t in
        guard let base = raw.baseAddress else { return -1 }
        return Darwin.read(fd, base, raw.count)
      }
      if count < 0 {
        if errno == EINTR { continue }
        return nil
      }
      if count == 0 { break }
      if result.count + count > maxBytes {
        return nil
      }
      result.append(contentsOf: buffer.prefix(count))
    }
    return (result, max(declaredSize, Int64(result.count)))
  }
}

/// 客户端预检与特权助手服务端共同执行的默认拒绝（fail-closed）命令参数校验器。
public struct PrivilegedHelperRequestValidator: Sendable {
  static let maxLabelLength = 128  // LaunchDaemon 标签允许的最大字符长度
  static let minLabelLength = 3  // LaunchDaemon 标签允许的最小字符长度
  static let maxPathLength = 1_024  // 单条文件路径允许的最大字符长度
  static let maxPlistSize: Int64 = 1_048_576  // 允许校验的 LaunchDaemon plist 最大字节数（1 MiB）

  let inspector: any PrivilegedPathInspecting
  let requireTargetExists: Bool
  let filesystemRootPrefix: String
  let protectedBundlePaths: [String]
  let enforceRootOwnership: Bool
  let expectedOwnerUID: uid_t

  /// 使用可注入路径探测器、存在性约束、root 归属检查与自保护路径集合初始化校验器。
  public init(
    inspector: any PrivilegedPathInspecting = POSIXPrivilegedPathInspector(),
    requireTargetExists: Bool = false,
    filesystemRootPrefix: String = "",
    protectedBundlePaths: [String] = [],
    enforceRootOwnership: Bool = true,
    expectedOwnerUID: uid_t = 0
  ) {
    self.inspector = inspector
    self.requireTargetExists = requireTargetExists
    self.filesystemRootPrefix = Self.normalizeRootPrefix(filesystemRootPrefix)
    self.protectedBundlePaths = Self.buildProtectedBundlePaths(extra: protectedBundlePaths)
    self.enforceRootOwnership = enforceRootOwnership
    self.expectedOwnerUID = expectedOwnerUID
  }

  /// 对单条白名单特权命令执行完整闭环校验并在违例时抛出明确安全拒绝错误。
  public func validate(
    _ command: PrivilegedWhitelistedCommand,
    externalPathValidator: (@Sendable (String) throws -> Bool)? = nil
  ) throws {
    switch command {
    case .flushDNS, .purgeRAM:
      return
    case .thinSnapshots(let bytesToFree, let urgency):
      try validateThinSnapshots(bytesToFree: bytesToFree, urgency: urgency)
    case .launchctlDaemon(let action, let label, let plistPath):
      try validateLaunchctlDaemon(action: action, label: label, plistPath: plistPath)
    case .trashRootOwnedPath(let path):
      try validateTrashRootOwnedPath(path, externalPathValidator: externalPathValidator)
    }
  }

  /// 校验 Time Machine 本地快照瘦身请求的字节数区间与紧急度级别。
  public func validateThinSnapshots(bytesToFree: UInt64, urgency: Int) throws {
    guard
      bytesToFree >= PrivilegedHelperConstants.minThinSnapshotBytes,
      bytesToFree <= PrivilegedHelperConstants.maxThinSnapshotBytes
    else {
      throw PrivilegedHelperValidationFailure.thinSnapshotsBytesOutOfRange
    }
    guard
      urgency >= PrivilegedHelperConstants.minThinSnapshotUrgency,
      urgency <= PrivilegedHelperConstants.maxThinSnapshotUrgency
    else {
      throw PrivilegedHelperValidationFailure.thinSnapshotsUrgencyOutOfRange
    }
  }

  /// 校验 launchctl 守护进程控制的标签、root 归属、权限位、内部 Label 一致性与可执行目标安全性。
  public func validateLaunchctlDaemon(
    action: PrivilegedLaunchctlAction,
    label: String,
    plistPath: String
  ) throws {
    _ = action
    try validateDaemonLabel(label)
    let components = try parseStrictAbsoluteComponents(plistPath)
    guard components.count == 3, components[0] == "Library", components[1] == "LaunchDaemons" else {
      throw PrivilegedHelperValidationFailure.daemonPlistDepthInvalid
    }
    try validateThirdPartyPlistFilename(components[2], isLaunchDaemon: true)
    let targetStat = try walkComponentsForDaemon(components)
    if targetStat.exists {
      guard targetStat.isRegularFile && !targetStat.isSymlink else {
        throw PrivilegedHelperValidationFailure.daemonPlistNotRegularFile
      }
      guard targetStat.size <= Self.maxPlistSize else {
        throw PrivilegedHelperValidationFailure.daemonPlistTooLarge
      }
      let normalized = "/" + components.joined(separator: "/")
      try validateDaemonPlistContent(at: prefixedFilesystemPath(normalized), expectedLabel: label)
    } else if requireTargetExists {
      throw PrivilegedHelperValidationFailure.targetPathNotFound
    }
  }

  /// 校验 root 属主废纸篓清理路径：先完成阻断列表与逐级符号链接/归属校验，再校验白名单与外部守卫。
  public func validateTrashRootOwnedPath(
    _ path: String,
    externalPathValidator: (@Sendable (String) throws -> Bool)? = nil
  ) throws {
    let components = try parseStrictAbsoluteComponents(path)
    let normalized = "/" + components.joined(separator: "/")
    let lower = normalized.lowercased()
    try enforceHardBlocklistAndSelfProtection(lowercased: lower)
    let targetStat = try walkComponentsForTrash(components)
    try enforcePositiveTrashAllowlist(
      components: components,
      normalized: normalized,
      inspectBundleInfo: false
    )
    if requireTargetExists && !targetStat.exists {
      throw PrivilegedHelperValidationFailure.targetPathNotFound
    }
    if targetStat.exists && components[0] == "Applications" {
      try verifyApplicationBundleIdentifier(normalized: normalized)
    }
    if targetStat.exists && components.count == 3 && components[0] == "Library"
      && components[1] == "LaunchDaemons"
    {
      try verifyLaunchDaemonTrashPlistSafety(normalized: normalized)
    }
    if let externalPathValidator {
      try invokeExternalPathValidator(externalPathValidator, path: normalized)
    }
  }

  /// 执行外部安全守卫闭包并将任何 false 返回或错误统一转换为安全拒绝错误。
  private func invokeExternalPathValidator(
    _ validator: @Sendable (String) throws -> Bool,
    path: String
  ) throws {
    do {
      guard try validator(path) else {
        throw PrivilegedHelperValidationFailure.externalSafetyGuardRejected
      }
    } catch let failure as PrivilegedHelperValidationFailure {
      throw failure
    } catch {
      throw PrivilegedHelperValidationFailure.externalSafetyGuardRejected
    }
  }
}
