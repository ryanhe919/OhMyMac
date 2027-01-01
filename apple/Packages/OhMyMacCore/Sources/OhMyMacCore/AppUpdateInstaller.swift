// 提供应用自更新磁盘映像静默解包、应用包完整性核验及脱离主进程原子替换与重启执行能力。

import Darwin
import Foundation

/// 封装解包与验证已下载磁盘映像安装包所需的输入参数。
public struct AppUpdatePrepareRequest: Sendable {
  public let release: UpdateReleaseInfo
  public let localDMGURL: URL
  public let sha256Verified: Bool
  public let currentVersion: SemanticVersion
  public let expectedBundleID: String
  public let targetAppURL: URL
  public let stagingRootURL: URL

  /// 初始化磁盘映像解包与预检请求上下文。
  public init(
    release: UpdateReleaseInfo,
    localDMGURL: URL,
    sha256Verified: Bool,
    currentVersion: SemanticVersion,
    expectedBundleID: String,
    targetAppURL: URL,
    stagingRootURL: URL
  ) {
    self.release = release
    self.localDMGURL = localDMGURL
    self.sha256Verified = sha256Verified
    self.currentVersion = currentVersion
    self.expectedBundleID = expectedBundleID
    self.targetAppURL = targetAppURL
    self.stagingRootURL = stagingRootURL
  }
}

/// 封装启动独立替换与重启辅助进程所需的路径及进程上下文。
public struct AppUpdateInstallRequest: Sendable {
  public let release: UpdateReleaseInfo
  public let prepared: PreparedAppUpdate
  public let currentPID: pid_t
  public let errorLogURL: URL
  public let scriptDirectoryURL: URL
  public let relaunchAfterInstall: Bool

  /// 初始化脱离主进程执行原子替换与重启的请求上下文。
  public init(
    release: UpdateReleaseInfo,
    prepared: PreparedAppUpdate,
    currentPID: pid_t,
    errorLogURL: URL,
    scriptDirectoryURL: URL,
    relaunchAfterInstall: Bool = true
  ) {
    self.release = release
    self.prepared = prepared
    self.currentPID = currentPID
    self.errorLogURL = errorLogURL
    self.scriptDirectoryURL = scriptDirectoryURL
    self.relaunchAfterInstall = relaunchAfterInstall
  }
}

/// 抽象应用自更新解包预检、目标路径资格校验与独立替换重启执行接口。
public protocol AppUpdateInstalling: Sendable {
  /// 静默挂载磁盘映像、提取并校验新版应用包后返回待安装载荷描述。
  func prepareUpdate(_ request: AppUpdatePrepareRequest) async throws -> PreparedAppUpdate
  /// 校验当前运行目标应用路径是否支持就地自动替换，不可用时返回本地化原因。
  func validateTargetEligibility(targetAppURL: URL) -> String?
  /// 启动脱离当前进程的原子替换与自动重启辅助脚本进程。
  func launchDetachedInstall(_ request: AppUpdateInstallRequest) throws
}

/// 基于系统磁盘映像工具、代码签名校验与独立原子换包脚本的原生自更新安装器。
public final class MacOSAppUpdateInstaller: AppUpdateInstalling, Sendable {
  static let preferredAppName = "OhMyMac.app"  // 磁盘映像中优先匹配的主应用包文件名
  static let maxScanDepth = 2  // 磁盘映像卷内递归检索应用包的最大目录层级
  static let detachedUpdaterScript =  // 零字符串插值的 POSIX 独立等待退出、原子替换、回滚保护与自动重启脚本模板
    """
    #!/bin/sh
    trap '' HUP
    set -eu

    OLD_PID="$1"
    STAGED_APP="$2"
    TARGET_APP="$3"
    STAGING_DIR="$4"
    DMG_PATH="$5"
    ERROR_LOG="$6"
    SELF_SCRIPT="$7"
    RELAUNCH_ENABLED="$8"

    cleanup_script() {
      /bin/rm -f "$SELF_SCRIPT" 2>/dev/null || true
    }
    trap cleanup_script EXIT

    fail_and_recover() {
      MSG="$1"
      printf '%s\\n' "$MSG" > "$ERROR_LOG" 2>/dev/null || true
      if [ "$RELAUNCH_ENABLED" = "1" ] && [ -d "$TARGET_APP" ]; then
        if ! /bin/kill -0 "$OLD_PID" 2>/dev/null; then
          /usr/bin/open -n "$TARGET_APP" >/dev/null 2>&1 || /usr/bin/open "$TARGET_APP" >/dev/null 2>&1 || true
        fi
      fi
      exit 1
    }

    WAIT_COUNT=0
    while /bin/kill -0 "$OLD_PID" 2>/dev/null; do
      WAIT_COUNT=$((WAIT_COUNT + 1))
      if [ "$WAIT_COUNT" -ge 300 ]; then
        fail_and_recover "Timed out waiting for OhMyMac to quit."
      fi
      /bin/sleep 0.1
    done

    /bin/sleep 0.2

    if [ ! -d "$STAGED_APP" ] || [ -L "$STAGED_APP" ]; then
      fail_and_recover "Staged application bundle is missing or invalid."
    fi
    if [ ! -d "$TARGET_APP" ] || [ -L "$TARGET_APP" ]; then
      fail_and_recover "Target application bundle is missing or a symbolic link."
    fi

    PARENT_DIR="$(/usr/bin/dirname "$TARGET_APP")"
    APP_NAME="$(/usr/bin/basename "$TARGET_APP")"
    TOKEN="$$-$(/bin/date +%s)"
    SIBLING_NEW="$PARENT_DIR/.OhMyMac-update-new-$TOKEN-$APP_NAME"
    SIBLING_BACKUP="$PARENT_DIR/.OhMyMac-update-backup-$TOKEN-$APP_NAME"

    DITTO_ERR="$(/usr/bin/ditto "$STAGED_APP" "$SIBLING_NEW" 2>&1)" || {
      /bin/rm -rf "$SIBLING_NEW" 2>/dev/null || true
      fail_and_recover "Failed to copy new version: $DITTO_ERR"
    }

    /usr/bin/xattr -dr com.apple.quarantine "$SIBLING_NEW" >/dev/null 2>&1 || true

    BACKUP_ERR="$(/bin/mv "$TARGET_APP" "$SIBLING_BACKUP" 2>&1)" || {
      /bin/rm -rf "$SIBLING_NEW" 2>/dev/null || true
      fail_and_recover "Failed to back up existing application: $BACKUP_ERR"
    }

    MOVE_ERR="$(/bin/mv "$SIBLING_NEW" "$TARGET_APP" 2>&1)" || {
      /bin/mv "$SIBLING_BACKUP" "$TARGET_APP" >/dev/null 2>&1 || true
      /bin/rm -rf "$SIBLING_NEW" 2>/dev/null || true
      fail_and_recover "Failed to replace application bundle: $MOVE_ERR"
    }

    /usr/bin/touch "$TARGET_APP" >/dev/null 2>&1 || true

    /bin/rm -rf "$SIBLING_BACKUP" 2>/dev/null || true
    if [ -n "$STAGING_DIR" ] && [ "$STAGING_DIR" != "/" ]; then
      /bin/rm -rf "$STAGING_DIR" 2>/dev/null || true
    fi
    if [ -n "$DMG_PATH" ] && [ -f "$DMG_PATH" ]; then
      /bin/rm -f "$DMG_PATH" 2>/dev/null || true
    fi
    /bin/rm -f "$ERROR_LOG" 2>/dev/null || true

    if [ "$RELAUNCH_ENABLED" = "1" ]; then
      /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$TARGET_APP" >/dev/null 2>&1 || true
      if ! /usr/bin/open -n "$TARGET_APP" >/dev/null 2>&1; then
        /bin/sleep 0.5
        /usr/bin/open "$TARGET_APP" >/dev/null 2>&1 || true
      fi
    fi
    """

  let requireVerifiedChecksumForAdHoc: Bool
  let verifyCodeSignature: Bool

  /// 创建原生应用自更新安装器并支持按需配置校验严格度。
  public init(
    requireVerifiedChecksumForAdHoc: Bool = true,
    verifyCodeSignature: Bool = true
  ) {
    self.requireVerifiedChecksumForAdHoc = requireVerifiedChecksumForAdHoc
    self.verifyCodeSignature = verifyCodeSignature
  }

  /// 在后台并发任务中完成磁盘映像挂载、应用提取、完整性核验与目标资格检测。
  public func prepareUpdate(_ request: AppUpdatePrepareRequest) async throws -> PreparedAppUpdate {
    try await Task.detached(priority: .userInitiated) {
      try self.prepareUpdateSync(request)
    }.value
  }

  /// 校验当前安装路径是否存在、非符号链接、非只读或转位卷且父目录可写。
  public func validateTargetEligibility(targetAppURL: URL) -> String? {
    let fm = FileManager.default
    let path = targetAppURL.path
    guard targetAppURL.pathExtension.lowercased() == "app" else {
      return L10n.tr("updater.unavailable.notAppBundle")
    }
    var isDir: ObjCBool = false
    guard fm.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue else {
      return L10n.tr("updater.unavailable.targetMissing")
    }
    if Self.isSymbolicLink(atPath: path) {
      return L10n.tr("updater.unavailable.symlinkTarget")
    }
    let resolvedPath = targetAppURL.resolvingSymlinksInPath().path
    if resolvedPath.contains("/AppTranslocation/") {
      return L10n.tr("updater.unavailable.translocated")
    }
    if resolvedPath == "/System" || resolvedPath.hasPrefix("/System/") {
      return L10n.tr("updater.unavailable.protectedPath")
    }
    if Self.isReadOnlyFilesystem(atPath: resolvedPath) {
      return L10n.tr("updater.unavailable.readOnlyVolume")
    }
    let parentDir = targetAppURL.deletingLastPathComponent()
    guard fm.isWritableFile(atPath: parentDir.path) else {
      return L10n.tr("updater.unavailable.notWritable", parentDir.path)
    }
    return nil
  }

  /// 复核暂存包与目标路径边界后以受限权限写出静态脚本并启动独立替换进程。
  public func launchDetachedInstall(_ request: AppUpdateInstallRequest) throws {
    guard request.currentPID > 0 else {
      throw AppUpdateError.installLaunchFailed(L10n.tr("updater.error.invalidPid"))
    }
    if let reason = validateTargetEligibility(targetAppURL: request.prepared.targetAppURL) {
      throw AppUpdateError.installUnsupportedLocation(reason)
    }
    try validateStagedContainment(prepared: request.prepared)

    let fm = FileManager.default
    try fm.createDirectory(
      at: request.scriptDirectoryURL,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    try fm.createDirectory(
      at: request.errorLogURL.deletingLastPathComponent(),
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    if fm.fileExists(atPath: request.errorLogURL.path) {
      try? fm.removeItem(at: request.errorLogURL)
    }

    let scriptURL = request.scriptDirectoryURL.appendingPathComponent(
      "apply-update-\(UUID().uuidString).sh"
    )
    try writeExclusiveExecutableScript(at: scriptURL)

    let arguments = [
      "/bin/sh",
      scriptURL.path,
      String(request.currentPID),
      request.prepared.stagedAppURL.path,
      request.prepared.targetAppURL.path,
      request.prepared.stagingDirectoryURL.path,
      request.prepared.localDMGURL.path,
      request.errorLogURL.path,
      scriptURL.path,
      request.relaunchAfterInstall ? "1" : "0",
    ]
    do {
      try Self.spawnDetachedShell(arguments: arguments)
    } catch {
      try? fm.removeItem(at: scriptURL)
      throw error
    }
  }

  /// 以独立 POSIX 会话与默认关闭继承描述符标志启动脱离主进程的更新辅助脚本进程。
  private static func spawnDetachedShell(arguments: [String]) throws {
    var attr: posix_spawnattr_t?
    guard Darwin.posix_spawnattr_init(&attr) == 0 else {
      throw AppUpdateError.installLaunchFailed(String(cString: strerror(errno)))
    }
    defer { Darwin.posix_spawnattr_destroy(&attr) }

    let flags = Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT)
    guard Darwin.posix_spawnattr_setflags(&attr, flags) == 0 else {
      throw AppUpdateError.installLaunchFailed(String(cString: strerror(errno)))
    }

    var fileActions: posix_spawn_file_actions_t?
    guard Darwin.posix_spawn_file_actions_init(&fileActions) == 0 else {
      throw AppUpdateError.installLaunchFailed(String(cString: strerror(errno)))
    }
    defer { Darwin.posix_spawn_file_actions_destroy(&fileActions) }

    _ = Darwin.posix_spawn_file_actions_addopen(
      &fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
    _ = Darwin.posix_spawn_file_actions_addopen(
      &fileActions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
    _ = Darwin.posix_spawn_file_actions_addopen(
      &fileActions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)

    var cArgs: [UnsafeMutablePointer<CChar>?] = arguments.map { Darwin.strdup($0) } + [nil]
    defer { freeCStringArray(cArgs) }

    var cEnv: [UnsafeMutablePointer<CChar>?] =
      buildSanitizedEnvironment().map { Darwin.strdup($0) }
      + [nil]
    defer { freeCStringArray(cEnv) }

    var childPID: pid_t = 0
    let spawnResult = Darwin.posix_spawn(&childPID, "/bin/sh", &fileActions, &attr, &cArgs, &cEnv)
    guard spawnResult == 0, childPID > 0 else {
      throw AppUpdateError.installLaunchFailed(String(cString: strerror(spawnResult)))
    }
    let spawnedPID = childPID
    DispatchQueue.global(qos: .utility).async {
      var exitStatus: Int32 = 0
      _ = Darwin.waitpid(spawnedPID, &exitStatus, 0)
    }
  }

  /// 构造供独立更新替换脚本使用的最小安全环境变量集合。
  private static func buildSanitizedEnvironment() -> [String] {
    let sourceEnv = ProcessInfo.processInfo.environment
    var env = ["PATH=/usr/bin:/bin:/usr/sbin:/sbin"]
    for key in ["HOME", "TMPDIR", "USER", "LOGNAME"] {
      if let value = sourceEnv[key], !value.isEmpty {
        env.append("\(key)=\(value)")
      }
    }
    return env
  }

  /// 释放调用 `strdup` 分配的以空指针结尾的 C 字符串数组内存。
  private static func freeCStringArray(_ array: [UnsafeMutablePointer<CChar>?]) {
    for ptr in array where ptr != nil {
      Darwin.free(ptr)
    }
  }

  /// 同步执行磁盘映像提取、去隔离属性、签名与版本核验及失败清理。
  private func prepareUpdateSync(_ request: AppUpdatePrepareRequest) throws -> PreparedAppUpdate {
    let fm = FileManager.default
    try fm.createDirectory(
      at: request.stagingRootURL,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    let stagingDir = request.stagingRootURL.appendingPathComponent(
      "staging-\(UUID().uuidString)",
      isDirectory: true
    )
    let mountRoot = stagingDir.appendingPathComponent("mnt", isDirectory: true)
    try fm.createDirectory(
      at: mountRoot,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )

    var succeeded = false
    defer {
      if !succeeded {
        try? fm.removeItem(at: stagingDir)
      }
    }

    let stagedAppURL = try extractAppFromDMG(
      dmgURL: request.localDMGURL,
      mountRoot: mountRoot,
      stagingDir: stagingDir,
      expectedBundleID: request.expectedBundleID
    )
    try? fm.removeItem(at: mountRoot)

    do {
      try validateStagedAppBundle(stagedAppURL, request: request)
    } catch let error as AppUpdateError {
      if case .installIntegrityFailed = error {
        try? fm.removeItem(at: request.localDMGURL)
      }
      throw error
    }

    _ = Self.runCommand(
      "/usr/bin/xattr",
      arguments: ["-dr", "com.apple.quarantine", stagedAppURL.path]
    )

    let unavailableReason = validateTargetEligibility(targetAppURL: request.targetAppURL)
    succeeded = true
    return PreparedAppUpdate(
      localDMGURL: request.localDMGURL,
      stagedAppURL: stagedAppURL,
      stagingDirectoryURL: stagingDir,
      targetAppURL: request.targetAppURL,
      sha256Verified: request.sha256Verified,
      canAutoInstall: unavailableReason == nil,
      autoInstallUnavailableReason: unavailableReason
    )
  }

  /// 静默只读挂载磁盘映像、复制内部目标应用包至私有暂存目录并保证卸载清理。
  private func extractAppFromDMG(
    dmgURL: URL,
    mountRoot: URL,
    stagingDir: URL,
    expectedBundleID: String
  ) throws -> URL {
    let attach = Self.runCommand(
      "/usr/bin/hdiutil",
      arguments: [
        "attach", "-nobrowse", "-readonly", "-noautoopen", "-plist",
        "-mountrandom", mountRoot.path, dmgURL.path,
      ]
    )
    guard attach.exitCode == 0 else {
      throw AppUpdateError.installPreparationFailed(
        attach.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
      )
    }

    let mountPoints = Self.parseDMGMountPoints(from: attach.stdout)
    defer { Self.detachDMGMountPoints(mountPoints, mountRoot: mountRoot) }

    guard !mountPoints.isEmpty else {
      throw AppUpdateError.installPreparationFailed(L10n.tr("updater.error.mountPointMissing"))
    }

    let canonicalMountRoot = mountRoot.resolvingSymlinksInPath().path
    for mountPoint in mountPoints {
      let mountURL = URL(fileURLWithPath: mountPoint, isDirectory: true)
      let resolvedMount = mountURL.resolvingSymlinksInPath().path
      guard canonicalMountRoot != "/", resolvedMount.hasPrefix(canonicalMountRoot + "/") else {
        continue
      }
      guard
        let appOnDMG = Self.findCandidateAppBundle(
          in: mountURL,
          expectedBundleID: expectedBundleID
        )
      else {
        continue
      }
      let destination = stagingDir.appendingPathComponent(appOnDMG.lastPathComponent)
      let copyResult = Self.runCommandWithSizeQuota(
        "/usr/bin/ditto",
        arguments: [appOnDMG.path, destination.path],
        watchDirectory: stagingDir,
        maxBytes: Self.maxStagedAppBytes
      )
      guard copyResult.exitCode == 0 else {
        throw AppUpdateError.installPreparationFailed(
          copyResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        )
      }
      return destination
    }

    throw AppUpdateError.installPreparationFailed(L10n.tr("updater.error.appNotFoundInDmg"))
  }

  /// 以独占创建权限写出仅当前用户可执行的静态更新替换脚本文件。
  private func writeExclusiveExecutableScript(at scriptURL: URL) throws {
    let fd = Darwin.open(scriptURL.path, O_CREAT | O_EXCL | O_WRONLY, 0o700)
    guard fd >= 0 else {
      throw AppUpdateError.installLaunchFailed(
        String(cString: strerror(errno))
      )
    }
    defer { Darwin.close(fd) }
    let bytes = Array(Self.detachedUpdaterScript.utf8)
    let written = bytes.withUnsafeBytes { buffer in
      Darwin.write(fd, buffer.baseAddress, buffer.count)
    }
    guard written == bytes.count else {
      try? FileManager.default.removeItem(at: scriptURL)
      throw AppUpdateError.installLaunchFailed(L10n.tr("updater.error.scriptWriteFailed"))
    }
  }
}
