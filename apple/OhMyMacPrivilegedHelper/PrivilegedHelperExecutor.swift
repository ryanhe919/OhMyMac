// 实现特权 XPC 助手的五项审计白名单离散操作执行器，采用 FD 锚定原子隔离与有界超时子进程控制且零 Shell 执行。

import Darwin
import Dispatch
import Foundation
import Synchronization

/// 承载单次受控子进程执行的退出码与有界精简输出摘要。
private struct ProcessExecutionOutcome: Sendable {
  let exitCode: Int32
  let detail: String
}

/// 标识 FD 锚定隔离迁移步骤中检测到的底层 POSIX 安全或系统错误。
private struct RootQuarantineError: Error, Sendable {
  let exitCode: Int32
  let detail: String
}

/// 严格按白名单执行五项离散系统特权动作的 XPC 服务端导出对象。
final class PrivilegedHelperExecutor: NSObject, PrivilegedHelperXPCProtocol, @unchecked Sendable {
  private static let dscacheutilPath = "/usr/bin/dscacheutil"  // 系统 DNS 缓存刷新工具固定绝对路径
  private static let killallPath = "/usr/bin/killall"  // 系统信号发送工具固定绝对路径
  private static let purgePath = "/usr/sbin/purge"  // 系统磁盘缓存内存回收工具固定绝对路径
  private static let tmutilPath = "/usr/bin/tmutil"  // Time Machine 本地快照管理工具固定绝对路径
  private static let launchctlPath = "/bin/launchctl"  // launchd 守护进程控制工具固定绝对路径
  private static let standardTimeoutSeconds: Double = 20.0  // 常规特权维护子进程的硬超时秒数
  private static let tmutilTimeoutSeconds: Double = 60.0  // Time Machine 快照瘦身子进程的硬超时秒数
  private static let killGraceSeconds: Double = 2.0  // 发送 SIGTERM 后升级至 SIGKILL 前的宽限秒数
  private static let maxCapturedOutputBytes = 65_536  // 单次子进程输出捕获的内存上限（64 KiB）
  private static let quarantinePathComponents = [  // root 隔离回收目录的绝对路径逐级分段
    "private", "var", "root", ".Trash", "OhMyMacQuarantine",
  ]
  private static let quarantinePathPrefix =  // root 隔离回收目录规范前缀路径
    "/private/var/root/.Trash/OhMyMacQuarantine"

  private let validator: PrivilegedHelperRequestValidator

  /// 使用强制目标存在性与 root 归属校验器初始化特权白名单执行器。
  init(
    validator: PrivilegedHelperRequestValidator = PrivilegedHelperRequestValidator(
      requireTargetExists: true,
      enforceRootOwnership: true,
      expectedOwnerUID: 0
    )
  ) {
    self.validator = validator
    super.init()
  }

  /// 返回当前特权助手协议版本、动态读取的构建版本与五项白名单能力标识符列表。
  func queryHealth(reply: @escaping @Sendable (Int, String, [String]) -> Void) {
    reply(
      PrivilegedHelperConstants.protocolVersion,
      PrivilegedHelperConstants.helperVersion,
      PrivilegedCapability.allCases.map(\.rawValue)
    )
  }

  /// 依次执行 /usr/bin/dscacheutil -flushcache 与限定 _mdnsresponder 用户的 mDNSResponder 重载信号。
  func flushDNS(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void) {
    let flushResult = runFixedProcess(
      executablePath: Self.dscacheutilPath,
      arguments: ["-flushcache"],
      timeoutSeconds: Self.standardTimeoutSeconds
    )
    guard flushResult.exitCode == 0 else {
      reply(
        PrivilegedHelperReply(
          succeeded: false,
          exitCode: flushResult.exitCode,
          detail: flushResult.detail
        )
      )
      return
    }
    let reloadResult = runFixedProcess(
      executablePath: Self.killallPath,
      arguments: ["-u", "_mdnsresponder", "-HUP", "mDNSResponder"],
      timeoutSeconds: Self.standardTimeoutSeconds
    )
    reply(
      PrivilegedHelperReply(
        succeeded: reloadResult.exitCode == 0,
        exitCode: reloadResult.exitCode,
        detail: reloadResult.detail
      )
    )
  }

  /// 执行 /usr/sbin/purge 回收系统非活跃缓存页。
  func purgeRAM(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void) {
    let outcome = runFixedProcess(
      executablePath: Self.purgePath,
      arguments: [],
      timeoutSeconds: Self.standardTimeoutSeconds
    )
    reply(
      PrivilegedHelperReply(
        succeeded: outcome.exitCode == 0,
        exitCode: outcome.exitCode,
        detail: outcome.detail
      )
    )
  }

  /// 校验参数区间后以定长 argv 与 60 秒有界超时执行 /usr/bin/tmutil thinlocalsnapshots。
  func thinSnapshots(
    bytesToFree: UInt64,
    urgency: Int,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    do {
      try validator.validate(.thinSnapshots(bytesToFree: bytesToFree, urgency: urgency))
    } catch let failure as PrivilegedHelperValidationFailure {
      reply(PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: failure.rawValue))
      return
    } catch {
      reply(
        PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: error.localizedDescription)
      )
      return
    }
    let outcome = runFixedProcess(
      executablePath: Self.tmutilPath,
      arguments: ["thinlocalsnapshots", "/", String(bytesToFree), String(urgency)],
      timeoutSeconds: Self.tmutilTimeoutSeconds
    )
    reply(
      PrivilegedHelperReply(
        succeeded: outcome.exitCode == 0,
        exitCode: outcome.exitCode,
        detail: outcome.detail
      )
    )
  }

  /// 校验第三方守护进程标签、root 属主与内部 Label 一致性后按已校验服务目标执行 /bin/launchctl。
  func launchctlDaemon(
    action: String,
    label: String,
    plistPath: String,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    guard let parsedAction = PrivilegedLaunchctlAction(rawValue: action) else {
      reply(
        PrivilegedHelperReply(
          succeeded: false,
          exitCode: EINVAL,
          detail: PrivilegedHelperValidationFailure.invalidLaunchctlAction.rawValue
        )
      )
      return
    }
    do {
      try validator.validate(
        .launchctlDaemon(action: parsedAction, label: label, plistPath: plistPath)
      )
    } catch let failure as PrivilegedHelperValidationFailure {
      reply(PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: failure.rawValue))
      return
    } catch {
      reply(
        PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: error.localizedDescription)
      )
      return
    }

    let arguments = buildLaunchctlArguments(action: parsedAction, label: label)
    let outcome = runFixedProcess(
      executablePath: Self.launchctlPath,
      arguments: arguments,
      timeoutSeconds: Self.standardTimeoutSeconds
    )
    reply(
      PrivilegedHelperReply(
        succeeded: outcome.exitCode == 0,
        exitCode: outcome.exitCode,
        detail: outcome.detail
      )
    )
  }

  /// 通过逐级 FD 锚定打开与 renameat 将已校验 root 属主目标原子移入 0700 隔离回收目录（零 TOCTOU）。
  func trashRootOwnedPath(
    _ path: String,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    do {
      try validator.validate(.trashRootOwnedPath(path: path))
    } catch let failure as PrivilegedHelperValidationFailure {
      reply(PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: failure.rawValue))
      return
    } catch {
      reply(
        PrivilegedHelperReply(succeeded: false, exitCode: EPERM, detail: error.localizedDescription)
      )
      return
    }

    do {
      let destination = try quarantineRootOwnedPathPinned(path)
      reply(
        PrivilegedHelperReply(
          succeeded: true,
          exitCode: 0,
          detail: "Quarantined atomically via renameat",
          trashedPath: destination
        )
      )
    } catch let quarantineError as RootQuarantineError {
      reply(
        PrivilegedHelperReply(
          succeeded: false,
          exitCode: quarantineError.exitCode,
          detail: quarantineError.detail
        )
      )
    } catch {
      reply(
        PrivilegedHelperReply(succeeded: false, exitCode: EIO, detail: error.localizedDescription)
      )
    }
  }

  /// 逐级 openat(O_NOFOLLOW) 锚定源父目录与隔离回收目录后执行原子 renameat 迁移。
  private func quarantineRootOwnedPathPinned(_ path: String) throws -> String {
    let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
    guard let leafName = components.last, components.count >= 2 else {
      throw RootQuarantineError(
        exitCode: EINVAL,
        detail: PrivilegedHelperValidationFailure.invalidPathSyntax.rawValue
      )
    }
    let parentFD = try openPinnedSourceParent(components: Array(components.dropLast()))
    defer { Darwin.close(parentFD) }
    try verifyPinnedLeaf(parentFD: parentFD, leafName: leafName)

    let quarantineFD = try openPinnedQuarantineDirectory()
    defer { Darwin.close(quarantineFD) }

    let uniqueName = "\(UUID().uuidString)-\(leafName)"
    let renameStatus = leafName.withCString { srcPtr in
      uniqueName.withCString { dstPtr in
        Darwin.renameat(parentFD, srcPtr, quarantineFD, dstPtr)
      }
    }
    guard renameStatus == 0 else {
      let code = errno
      throw RootQuarantineError(
        exitCode: code,
        detail: "renameat failed with errno \(code)"
      )
    }
    return "\(Self.quarantinePathPrefix)/\(uniqueName)"
  }

  /// 自根目录逐级 openat(O_DIRECTORY | O_NOFOLLOW) 锚定父目录并对 /Library 子目录强制 root 不可写约束。
  private func openPinnedSourceParent(components: [String]) throws -> Int32 {
    var currentFD = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard currentFD >= 0 else {
      throw RootQuarantineError(exitCode: errno, detail: "Failed to open root directory")
    }
    let isLibraryDomain = components.first == "Library"
    for (index, component) in components.enumerated() {
      let nextFD = component.withCString { pointer in
        Darwin.openat(currentFD, pointer, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      }
      Darwin.close(currentFD)
      guard nextFD >= 0 else {
        throw mapOpenAtError(errno)
      }
      var dirStat = stat()
      guard Darwin.fstat(nextFD, &dirStat) == 0 else {
        let code = errno
        Darwin.close(nextFD)
        throw RootQuarantineError(exitCode: code, detail: "fstat failed on parent directory")
      }
      do {
        try verifyPinnedParentStat(
          dirStat,
          enforceStrictOwnership: isLibraryDomain && index >= 2
        )
      } catch {
        Darwin.close(nextFD)
        throw error
      }
      currentFD = nextFD
    }
    return currentFD
  }

  /// 校验已锚定父目录文件描述符的目录类型、SIP 标记与中间目录 root 属主及不可写约束。
  private func verifyPinnedParentStat(_ dirStat: stat, enforceStrictOwnership: Bool) throws {
    guard (dirStat.st_mode & S_IFMT) == S_IFDIR else {
      throw RootQuarantineError(
        exitCode: ENOTDIR,
        detail: PrivilegedHelperValidationFailure.symlinkDetected.rawValue
      )
    }
    guard (dirStat.st_flags & UInt32(SF_RESTRICTED)) == 0 else {
      throw RootQuarantineError(
        exitCode: EPERM,
        detail: PrivilegedHelperValidationFailure.sipRestrictedPath.rawValue
      )
    }
    if enforceStrictOwnership {
      guard dirStat.st_uid == 0 else {
        throw RootQuarantineError(
          exitCode: EPERM,
          detail: PrivilegedHelperValidationFailure.nonRootOwnedPath.rawValue
        )
      }
      guard (dirStat.st_mode & 0o022) == 0 else {
        throw RootQuarantineError(
          exitCode: EPERM,
          detail: PrivilegedHelperValidationFailure.writableParentDirectory.rawValue
        )
      }
    }
  }

  /// 在已锚定父目录 FD 上执行 fstatat(AT_SYMLINK_NOFOLLOW) 校验叶子目标非符号链接、非 SIP 且归属 root。
  private func verifyPinnedLeaf(parentFD: Int32, leafName: String) throws {
    var leafStat = stat()
    let status = leafName.withCString { pointer in
      Darwin.fstatat(parentFD, pointer, &leafStat, AT_SYMLINK_NOFOLLOW)
    }
    guard status == 0 else {
      throw RootQuarantineError(
        exitCode: errno,
        detail: PrivilegedHelperValidationFailure.targetPathNotFound.rawValue
      )
    }
    guard (leafStat.st_mode & S_IFMT) != S_IFLNK else {
      throw RootQuarantineError(
        exitCode: EPERM,
        detail: PrivilegedHelperValidationFailure.symlinkDetected.rawValue
      )
    }
    guard (leafStat.st_flags & UInt32(SF_RESTRICTED)) == 0 else {
      throw RootQuarantineError(
        exitCode: EPERM,
        detail: PrivilegedHelperValidationFailure.sipRestrictedPath.rawValue
      )
    }
    guard leafStat.st_uid == 0 else {
      throw RootQuarantineError(
        exitCode: EPERM,
        detail: PrivilegedHelperValidationFailure.nonRootOwnedPath.rawValue
      )
    }
  }

  /// 逐级 O_NOFOLLOW 打开或按 0700 创建 root 隔离回收目录并断言 st_uid == 0 且权限无组/其他位。
  private func openPinnedQuarantineDirectory() throws -> Int32 {
    var currentFD = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard currentFD >= 0 else {
      throw RootQuarantineError(exitCode: errno, detail: "Failed to open root for quarantine")
    }
    for (index, component) in Self.quarantinePathComponents.enumerated() {
      let mayCreate = index >= 3
      let nextFD = try openOrCreatePinnedDirectory(
        parentFD: currentFD,
        name: component,
        createIfMissing: mayCreate
      )
      Darwin.close(currentFD)
      currentFD = nextFD
    }
    var qStat = stat()
    guard Darwin.fstat(currentFD, &qStat) == 0 else {
      let code = errno
      Darwin.close(currentFD)
      throw RootQuarantineError(exitCode: code, detail: "fstat failed on quarantine directory")
    }
    guard qStat.st_uid == 0, (qStat.st_mode & 0o077) == 0 else {
      Darwin.close(currentFD)
      throw RootQuarantineError(
        exitCode: EPERM,
        detail: PrivilegedHelperValidationFailure.writableParentDirectory.rawValue
      )
    }
    return currentFD
  }

  /// 在已锚定父 FD 下以 O_NOFOLLOW 打开子目录，必要时使用 mkdirat(0700) 原子创建后再打开。
  private func openOrCreatePinnedDirectory(
    parentFD: Int32,
    name: String,
    createIfMissing: Bool
  ) throws -> Int32 {
    var fd = name.withCString { pointer in
      Darwin.openat(parentFD, pointer, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    }
    if fd < 0 && errno == ENOENT && createIfMissing {
      let mkStatus = name.withCString { pointer in
        Darwin.mkdirat(parentFD, pointer, 0o700)
      }
      guard mkStatus == 0 || errno == EEXIST else {
        throw RootQuarantineError(exitCode: errno, detail: "mkdirat failed for quarantine dir")
      }
      fd = name.withCString { pointer in
        Darwin.openat(parentFD, pointer, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      }
    }
    guard fd >= 0 else {
      throw mapOpenAtError(errno)
    }
    return fd
  }

  /// 将 openat 失败的 POSIX 错误码映射为符号链接拦截或通用隔离错误。
  private func mapOpenAtError(_ code: Int32) -> RootQuarantineError {
    if code == ELOOP || code == ENOTDIR {
      return RootQuarantineError(
        exitCode: EPERM,
        detail: PrivilegedHelperValidationFailure.symlinkDetected.rawValue
      )
    }
    return RootQuarantineError(exitCode: code, detail: "openat failed with errno \(code)")
  }

  /// 按允许的 launchctl 动作枚举构造严格无 Shell 拼接且基于已校验服务标签的参数数组。
  private func buildLaunchctlArguments(
    action: PrivilegedLaunchctlAction,
    label: String
  ) -> [String] {
    switch action {
    case .enable:
      return ["enable", "system/\(label)"]
    case .disable:
      return ["disable", "system/\(label)"]
    case .bootout:
      return ["bootout", "system/\(label)"]
    }
  }

  /// 以固定绝对路径、异步 64 KiB 有界输出吸收与硬超时 SIGTERM/SIGKILL 机制运行受控子进程。
  private func runFixedProcess(
    executablePath: String,
    arguments: [String],
    timeoutSeconds: Double
  ) -> ProcessExecutionOutcome {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executablePath)
    process.arguments = arguments
    process.environment = [
      "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
      "LC_ALL": "C",
    ]
    let outputPipe = Pipe()
    process.standardOutput = outputPipe
    process.standardError = outputPipe
    process.standardInput = FileHandle.nullDevice

    let captured = Mutex(Data())
    let readHandle = outputPipe.fileHandleForReading
    readHandle.readabilityHandler = { handle in
      let chunk = handle.availableData
      if chunk.isEmpty {
        handle.readabilityHandler = nil
        return
      }
      captured.withLock { buffer in
        let remaining = Self.maxCapturedOutputBytes - buffer.count
        if remaining > 0 {
          buffer.append(chunk.prefix(remaining))
        }
      }
    }

    let finished = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in
      finished.signal()
    }

    do {
      try process.run()
    } catch {
      readHandle.readabilityHandler = nil
      try? outputPipe.fileHandleForWriting.close()
      try? readHandle.close()
      return ProcessExecutionOutcome(exitCode: ENOENT, detail: error.localizedDescription)
    }
    try? outputPipe.fileHandleForWriting.close()

    let waitResult = finished.wait(timeout: .now() + timeoutSeconds)
    if waitResult == .timedOut {
      process.terminate()
      if finished.wait(timeout: .now() + Self.killGraceSeconds) == .timedOut {
        _ = Darwin.kill(process.processIdentifier, SIGKILL)
        _ = finished.wait(timeout: .now() + 1.0)
      }
      readHandle.readabilityHandler = nil
      try? readHandle.close()
      return ProcessExecutionOutcome(exitCode: ETIMEDOUT, detail: "Privileged subprocess timed out")
    }

    readHandle.readabilityHandler = nil
    try? readHandle.close()
    let data = captured.withLock { $0 }
    let rawText =
      String(data: data, encoding: .utf8)?
      .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    return ProcessExecutionOutcome(exitCode: process.terminationStatus, detail: rawText)
  }
}
