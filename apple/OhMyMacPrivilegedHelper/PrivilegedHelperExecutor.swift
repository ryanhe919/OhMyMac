// 实现特权 XPC 助手的五项审计白名单离散操作执行器，全程固定绝对路径 argv 调用且零 Shell 执行。

import Darwin
import Foundation

/// 承载单次子进程受控执行的退出码与精简输出摘要。
private struct ProcessExecutionOutcome: Sendable {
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
  private static let rootQuarantineTrashPath =  // root 无桌面废纸篓时的隔离回收目录绝对路径
    "/var/root/.Trash/OhMyMacQuarantine"

  private let validator: PrivilegedHelperRequestValidator
  private let pathInspector: any PrivilegedPathInspecting

  /// 使用强制目标存在性校验器与路径探测器初始化特权白名单执行器。
  init(
    validator: PrivilegedHelperRequestValidator = PrivilegedHelperRequestValidator(
      requireTargetExists: true
    ),
    pathInspector: any PrivilegedPathInspecting = POSIXPrivilegedPathInspector()
  ) {
    self.validator = validator
    self.pathInspector = pathInspector
    super.init()
  }

  /// 返回当前特权助手协议版本、构建版本与五项白名单能力标识符列表。
  func queryHealth(reply: @escaping @Sendable (Int, String, [String]) -> Void) {
    reply(
      PrivilegedHelperConstants.protocolVersion,
      PrivilegedHelperConstants.helperVersion,
      PrivilegedCapability.allCases.map(\.rawValue)
    )
  }

  /// 依次执行 /usr/bin/dscacheutil -flushcache 与 /usr/bin/killall -HUP mDNSResponder。
  func flushDNS(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void) {
    let flushResult = runFixedProcess(
      executablePath: Self.dscacheutilPath,
      arguments: ["-flushcache"]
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
      arguments: ["-HUP", "mDNSResponder"]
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
    let outcome = runFixedProcess(executablePath: Self.purgePath, arguments: [])
    reply(
      PrivilegedHelperReply(
        succeeded: outcome.exitCode == 0,
        exitCode: outcome.exitCode,
        detail: outcome.detail
      )
    )
  }

  /// 校验参数区间后以定长 argv 执行 /usr/bin/tmutil thinlocalsnapshots。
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
      arguments: ["thinlocalsnapshots", "/", String(bytesToFree), String(urgency)]
    )
    reply(
      PrivilegedHelperReply(
        succeeded: outcome.exitCode == 0,
        exitCode: outcome.exitCode,
        detail: outcome.detail
      )
    )
  }

  /// 校验第三方守护进程标签与非符号链接清单文件后执行白名单 /bin/launchctl 子动作。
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

    let arguments = buildLaunchctlArguments(
      action: parsedAction,
      label: label,
      plistPath: plistPath
    )
    let outcome = runFixedProcess(executablePath: Self.launchctlPath, arguments: arguments)
    reply(
      PrivilegedHelperReply(
        succeeded: outcome.exitCode == 0,
        exitCode: outcome.exitCode,
        detail: outcome.detail
      )
    )
  }

  /// 校验 root 属主路径后安全移入系统废纸篓或 root 隔离回收目录（严禁 rm -rf）。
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

    let sourceURL = URL(fileURLWithPath: path)
    var trashedURL: NSURL?
    do {
      try FileManager.default.trashItem(at: sourceURL, resultingItemURL: &trashedURL)
      let destination = (trashedURL as URL?)?.path ?? sourceURL.path
      reply(
        PrivilegedHelperReply(
          succeeded: true,
          exitCode: 0,
          detail: "Trashed safely",
          trashedPath: destination
        )
      )
      return
    } catch {
      moveToRootQuarantineTrash(sourceURL: sourceURL, reply: reply)
    }
  }

  /// 当 root 会话无桌面废纸篓时将已校验目标安全移动至 0700 隔离回收目录。
  private func moveToRootQuarantineTrash(
    sourceURL: URL,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  ) {
    let quarantineDir = URL(fileURLWithPath: Self.rootQuarantineTrashPath, isDirectory: true)
    let dirStat = pathInspector.lstatPath(quarantineDir.path)
    guard !dirStat.isSymlink else {
      reply(
        PrivilegedHelperReply(
          succeeded: false,
          exitCode: EPERM,
          detail: PrivilegedHelperValidationFailure.symlinkDetected.rawValue
        )
      )
      return
    }
    do {
      try FileManager.default.createDirectory(
        at: quarantineDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let uniqueName = "\(UUID().uuidString)-\(sourceURL.lastPathComponent)"
      let destinationURL = quarantineDir.appendingPathComponent(uniqueName)
      try FileManager.default.moveItem(at: sourceURL, to: destinationURL)
      reply(
        PrivilegedHelperReply(
          succeeded: true,
          exitCode: 0,
          detail: "Moved to root quarantine trash",
          trashedPath: destinationURL.path
        )
      )
    } catch {
      reply(
        PrivilegedHelperReply(
          succeeded: false,
          exitCode: EIO,
          detail: error.localizedDescription
        )
      )
    }
  }

  /// 按允许的 launchctl 动作枚举构造严格无 Shell 拼接的参数数组。
  private func buildLaunchctlArguments(
    action: PrivilegedLaunchctlAction,
    label: String,
    plistPath: String
  ) -> [String] {
    switch action {
    case .enable:
      return ["enable", "system/\(label)"]
    case .disable:
      return ["disable", "system/\(label)"]
    case .bootout:
      return ["bootout", "system", plistPath]
    }
  }

  /// 以固定绝对路径可执行文件与最小清洁环境变量直接启动子进程并收集退出状态。
  private func runFixedProcess(
    executablePath: String,
    arguments: [String]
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

    do {
      try process.run()
    } catch {
      return ProcessExecutionOutcome(exitCode: ENOENT, detail: error.localizedDescription)
    }
    let data = outputPipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    let rawText =
      String(data: data, encoding: .utf8)?
      .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    return ProcessExecutionOutcome(exitCode: process.terminationStatus, detail: rawText)
  }
}
