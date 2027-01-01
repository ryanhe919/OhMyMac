// 提供访达交互、废纸篓迁移、进程管理、管理员密码校验、终端升级与应用图标缓存等宿主服务
import AppKit
import Darwin
import Foundation
import UniformTypeIdentifiers

/// 原生 macOS 宿主环境辅助服务集合
public enum MacOSHostServices {
  /// 管理员密码校验结果状态
  public enum AdminPasswordValidationResult: Equatable, Sendable {
    case valid
    case incorrectPassword
    case notAdminAccount
    case failed(String)
  }

  /// 单项文件移入废纸篓时区分成功移除与目标已不存在的结果状态
  public enum TrashMoveOutcome: Equatable, Sendable {
    case moved(URL)
    case alreadyGone
  }

  /// 在访达中定位并选中指定文件路径
  @MainActor
  public static func revealInFinder(path: String) {
    let url = URL(fileURLWithPath: path)
    if let activator = testHooks.activateFileViewerSelecting {
      activator([url])
      return
    }
    NSWorkspace.shared.activateFileViewerSelecting([url])
  }

  public static var currentAppBundleURL: URL {
    testHooks.currentAppBundleURL?() ?? Bundle.main.bundleURL
  }

  /// 在访达中显示当前运行的应用包位置
  @MainActor
  public static func revealCurrentAppInFinder() {
    if let activator = testHooks.activateFileViewerSelecting {
      activator([currentAppBundleURL])
      return
    }
    NSWorkspace.shared.activateFileViewerSelecting([currentAppBundleURL])
  }

  /// 将当前运行应用包的绝对路径复制到系统剪贴板
  @MainActor
  public static func copyCurrentAppPathToClipboard() {
    if let copyHandler = testHooks.copyStringToPasteboard {
      copyHandler(currentAppBundleURL.path)
      return
    }
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(currentAppBundleURL.path, forType: .string)
  }

  /// 判断底层文件操作或引擎错误是否表示目标文件或目录在磁盘上已不存在
  public static func isFileNotFoundError(_ error: any Error) -> Bool {
    if case OhMyMacEngineError.invalidArgument(let reason) = error {
      return reason.contains("已不存在")
        || reason.contains("已被移除")
        || reason.localizedCaseInsensitiveContains("no such file")
        || reason.localizedCaseInsensitiveContains("not found")
    }
    let nsError = error as NSError
    if nsError.domain == NSCocoaErrorDomain
      && (nsError.code == NSFileNoSuchFileError || nsError.code == NSFileReadNoSuchFileError)
    {
      return true
    }
    if nsError.domain == NSPOSIXErrorDomain && nsError.code == Int(ENOENT) {
      return true
    }
    if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? any Error,
      isFileNotFoundError(underlying)
    {
      return true
    }
    if let multiple = nsError.userInfo[NSMultipleUnderlyingErrorsKey] as? [any Error],
      multiple.contains(where: isFileNotFoundError)
    {
      return true
    }
    return false
  }

  /// 校验路径安全性后将单个文件或目录移入废纸篓，若目标在磁盘上已不存在则平静返回已移除状态
  public static func moveToTrashReconcilingMissing(
    path: String,
    validatedBy engine: any OhMyMacEngineProtocol
  ) throws -> TrashMoveOutcome {
    _ = try engine.validateRemovablePath(path)
    var statBuf = stat()
    if Darwin.lstat(path, &statBuf) != 0 && errno == ENOENT {
      return .alreadyGone
    }
    let sourceURL = URL(fileURLWithPath: path)
    do {
      if let trashHook = testHooks.trashItem {
        let trashed = try trashHook(sourceURL)
        return .moved(trashed ?? sourceURL)
      }
      var trashedURL: NSURL?
      try FileManager.default.trashItem(at: sourceURL, resultingItemURL: &trashedURL)
      return .moved((trashedURL as URL?) ?? sourceURL)
    } catch {
      if isFileNotFoundError(error) {
        return .alreadyGone
      }
      throw error
    }
  }

  /// 校验路径安全性后将单个文件或目录移入系统废纸篓
  public static func moveToTrash(
    path: String,
    validatedBy engine: any OhMyMacEngineProtocol
  ) throws -> URL {
    _ = try engine.validateRemovablePath(path)
    let sourceURL = URL(fileURLWithPath: path)
    if let trashHook = testHooks.trashItem {
      return (try trashHook(sourceURL)) ?? sourceURL
    }
    var trashedURL: NSURL?
    try FileManager.default.trashItem(at: sourceURL, resultingItemURL: &trashedURL)
    return (trashedURL as URL?) ?? sourceURL
  }

  /// 批量校验并将关联文件移入系统废纸篓后返回统计报告，目标已不存在时单独归类为已同步项
  public static func moveArtifactsToTrash(
    _ artifacts: [AssociatedArtifact],
    validatedBy engine: any OhMyMacEngineProtocol
  ) async -> TrashExecutionReport {
    let hooks = testHooks
    return await Task.detached(priority: .userInitiated) {
      $testHooks.withValue(hooks) {
        var movedPaths: [String] = []
        var alreadyGonePaths: [String] = []
        var freedBytes: UInt64 = 0
        var failures: [TrashFailure] = []

        for artifact in artifacts {
          do {
            switch try moveToTrashReconcilingMissing(path: artifact.path, validatedBy: engine) {
            case .moved:
              movedPaths.append(artifact.path)
              freedBytes = freedBytes &+ (artifact.sizeBytes ?? 0)
            case .alreadyGone:
              alreadyGonePaths.append(artifact.path)
            }
          } catch {
            failures.append(TrashFailure(path: artifact.path, reason: error.localizedDescription))
          }
        }
        return TrashExecutionReport(
          movedCount: movedPaths.count,
          freedBytes: freedBytes,
          movedPaths: movedPaths,
          failures: failures,
          alreadyGoneCount: alreadyGonePaths.count,
          alreadyGonePaths: alreadyGonePaths
        )
      }
    }.value
  }

  /// 在访达中打开当前用户的系统废纸篓目录
  @MainActor
  public static func openTrashInFinder() {
    let trashURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash")
    _ = openWorkspaceURL(trashURL)
  }

  /// 仅允许安全协议地打开外部链接
  @MainActor
  @discardableResult
  public static func openExternalURL(_ url: URL) -> Bool {
    guard let scheme = url.scheme?.lowercased(),
      scheme == "https" || scheme == "macappstore" || scheme == "x-apple.systempreferences"
    else {
      return false
    }
    return openWorkspaceURL(url)
  }

  /// 路由至注入钩子或原生 NSWorkspace 打开指定 URL。
  @MainActor
  static func openWorkspaceURL(_ url: URL) -> Bool {
    if let opener = testHooks.openURL {
      return opener(url)
    }
    return NSWorkspace.shared.open(url)
  }

  /// 获取当前运行中应用句柄列表（支持测试注入零副作用运行态）。
  @MainActor
  static func currentRunningApplications() -> [MacOSRunningAppHandle] {
    if let provider = testHooks.runningAppsProvider {
      return provider()
    }
    return NSWorkspace.shared.runningApplications.map(MacOSRunningAppHandle.init(app:))
  }

  /// 获取当前运行中应用的包标识符与安装路径快照
  @MainActor
  public static func runningApplicationSnapshot() -> (bundleIDs: Set<String>, paths: Set<String>) {
    var ids = Set<String>()
    var paths = Set<String>()
    for app in currentRunningApplications() where !app.isTerminatedCheck() {
      if let bid = app.bundleIdentifier?.lowercased() {
        ids.insert(bid)
      }
      if let url = app.bundleURL {
        paths.insert(url.standardizedFileURL.path)
      }
    }
    return (ids, paths)
  }

  /// 检测指定应用当前是否正在运行
  @MainActor
  public static func isApplicationRunning(bundleID: String?, installPath: String) -> Bool {
    let snapshot = runningApplicationSnapshot()
    if let bid = bundleID?.lowercased(), snapshot.bundleIDs.contains(bid) {
      return true
    }
    return snapshot.paths.contains(URL(fileURLWithPath: installPath).standardizedFileURL.path)
  }

  /// 请求平滑退出指定运行中应用并等待退出完成
  @MainActor
  public static func terminateApplication(bundleID: String?, installPath: String) async -> Bool {
    let normalizedPath = URL(fileURLWithPath: installPath).standardizedFileURL.path
    let matches = currentRunningApplications().filter { app in
      if app.isTerminatedCheck() { return false }
      if let bid = bundleID, app.bundleIdentifier?.caseInsensitiveCompare(bid) == .orderedSame {
        return true
      }
      return app.bundleURL?.standardizedFileURL.path == normalizedPath
    }
    guard !matches.isEmpty else { return true }

    for app in matches {
      _ = app.terminateAction()
    }

    let pollMs = testHooks.pollIntervalMs ?? 100
    for _ in 0..<80 {
      if matches.allSatisfy({ $0.isTerminatedCheck() }) {
        return true
      }
      try? await Task.sleep(for: .milliseconds(pollMs))
    }
    return matches.allSatisfy { $0.isTerminatedCheck() }
  }

  /// 检测本机是否安装了 mas 命令行工具
  public static func isMasCLIInstalled() -> Bool {
    let check = testHooks.isExecutableFile ?? { FileManager.default.isExecutableFile(atPath: $0) }
    return check("/opt/homebrew/bin/mas") || check("/usr/local/bin/mas")
  }

  /// 同步检测系统当前是否存在正在执行的 Homebrew 进程
  public static func isHomebrewProcessRunning() -> Bool {
    if let runner = testHooks.runProcess {
      let result = try? runner("/usr/bin/pgrep", ["-f", "Homebrew/brew\\.rb"], nil)
      return result?.exitCode == 0
    }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
    proc.arguments = ["-f", "Homebrew/brew\\.rb"]
    proc.standardOutput = FileHandle.nullDevice
    proc.standardError = FileHandle.nullDevice
    do {
      try proc.run()
      proc.waitUntilExit()
      return proc.terminationStatus == 0
    } catch {
      return false
    }
  }

  /// 异步检测系统当前是否存在正在执行的 Homebrew 进程
  public static func isHomebrewProcessRunningAsync() async -> Bool {
    let hooks = testHooks
    return await Task.detached(priority: .utility) {
      $testHooks.withValue(hooks) {
        isHomebrewProcessRunning()
      }
    }.value
  }

  /// 校验当前用户的 macOS 管理员密码是否有效
  public static func validateAdminPassword(_ password: String) async
    -> AdminPasswordValidationResult
  {
    guard !password.isEmpty else { return .incorrectPassword }
    let hooks = testHooks
    return await Task.detached(priority: .userInitiated) {
      $testHooks.withValue(hooks) {
        var payload = Array((password + "\n").utf8)
        let payloadData = Data(payload)
        for idx in payload.indices { payload[idx] = 0 }
        let outcome: (exitCode: Int32, stderr: Data)
        do {
          outcome = try runSudoValidation(stdinData: payloadData)
        } catch {
          return .failed(L10n.tr("host.sudo.launchFailed", error.localizedDescription))
        }
        if outcome.exitCode == 0 {
          clearSudoTimestamp()
          return .valid
        }
        return classifySudoFailure(stderrData: outcome.stderr, exitCode: outcome.exitCode)
      }
    }.value
  }

  /// 校验 Homebrew 包标识是否符合安全格式要求
  public static func isValidBrewToken(_ token: String) -> Bool {
    guard !token.isEmpty,
      !token.hasPrefix("-"),
      !token.hasPrefix("/"),
      !token.hasPrefix("."),
      !token.contains(".."),
      !token.lowercased().hasSuffix(".rb")
    else { return false }
    let segments = token.split(separator: "/", omittingEmptySubsequences: false)
    guard segments.count == 1 || segments.count == 3 else { return false }
    let allowed = CharacterSet(
      charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-")
    let alnum = CharacterSet.alphanumerics
    return segments.allSatisfy { seg in
      guard let first = seg.unicodeScalars.first, alnum.contains(first) else { return false }
      return seg.unicodeScalars.allSatisfy { allowed.contains($0) }
    }
  }

  /// 生成可安全预览的 Homebrew 命令行字符串
  public static func formatBrewCommandPreview(
    token: String,
    isCask: Bool,
    isAdoptCask: Bool = false,
    forceOverwrite: Bool = true,
    appdir: String? = nil
  ) -> String {
    let brewPath = resolveBrewExecutablePath()
    let argv = buildBrewCommandArguments(
      token: token,
      isCask: isCask,
      isAdoptCask: isAdoptCask,
      forceOverwrite: forceOverwrite,
      appdir: appdir
    )
    return ([brewPath] + argv).map(posixSingleQuote).joined(separator: " ")
  }

  /// 在交互式终端窗口中启动安全的 Homebrew 升级或纳管命令
  @MainActor
  @discardableResult
  public static func openBrewUpgradeInTerminal(
    token: String,
    isCask: Bool,
    isAdoptCask: Bool = false,
    forceOverwrite: Bool = true,
    appdir: String? = nil
  ) -> Bool {
    guard isValidBrewToken(token), isAllowedAppdir(appdir) else { return false }

    let brewPath = resolveBrewExecutablePath()
    let argv = buildBrewCommandArguments(
      token: token,
      isCask: isCask,
      isAdoptCask: isAdoptCask,
      forceOverwrite: forceOverwrite,
      appdir: appdir
    )
    let script = buildTerminalUpgradeScript(brewPath: brewPath, arguments: argv)

    let opDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-term-\(UUID().uuidString)", isDirectory: true)
    let safeFileToken = token.replacingOccurrences(of: "/", with: "_")
    let scriptURL = opDir.appendingPathComponent("ohmymac-upgrade-\(safeFileToken).command")

    do {
      try FileManager.default.createDirectory(
        at: opDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let fd = Darwin.open(scriptURL.path, O_CREAT | O_EXCL | O_WRONLY, 0o700)
      guard fd >= 0 else { return false }
      defer { Darwin.close(fd) }
      let bytes = Array(script.utf8)
      let written = bytes.withUnsafeBytes { buf in
        Darwin.write(fd, buf.baseAddress, buf.count)
      }
      guard written == bytes.count else { return false }
      return openWorkspaceURL(scriptURL)
    } catch {
      return false
    }
  }

  /// 执行 sudo 密码验证子进程并返回退出码与错误输出。
  private static func runSudoValidation(
    stdinData: Data
  ) throws -> (exitCode: Int32, stderr: Data) {
    if let runner = testHooks.runProcess {
      return try runner("/usr/bin/sudo", ["-S", "-k", "-v"], stdinData)
    }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
    proc.arguments = ["-S", "-k", "-v"]
    var env = ProcessInfo.processInfo.environment
    env["LC_ALL"] = "C"
    proc.environment = env
    let stdinPipe = Pipe()
    let stderrPipe = Pipe()
    proc.standardInput = stdinPipe
    proc.standardOutput = FileHandle.nullDevice
    proc.standardError = stderrPipe
    try proc.run()
    stdinPipe.fileHandleForWriting.write(stdinData)
    try? stdinPipe.fileHandleForWriting.close()
    let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
    proc.waitUntilExit()
    return (proc.terminationStatus, stderrData)
  }

  /// 清除当前进程关联的管理员验证凭据缓存
  private static func clearSudoTimestamp() {
    if let runner = testHooks.runProcess {
      _ = try? runner("/usr/bin/sudo", ["-k"], nil)
      return
    }
    let clearProc = Process()
    clearProc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
    clearProc.arguments = ["-k"]
    clearProc.standardOutput = FileHandle.nullDevice
    clearProc.standardError = FileHandle.nullDevice
    try? clearProc.run()
    clearProc.waitUntilExit()
  }

  /// 根据校验子进程错误输出区分密码错误、非管理员或未知失败
  private static func classifySudoFailure(
    stderrData: Data,
    exitCode: Int32
  ) -> AdminPasswordValidationResult {
    let stderrText = String(data: stderrData, encoding: .utf8)?.lowercased() ?? ""
    if stderrText.contains("not in the sudoers") || stderrText.contains("may not run sudo") {
      return .notAdminAccount
    }
    if stderrText.contains("incorrect password") || stderrText.contains("sorry, try again")
      || stderrText.contains("password")
    {
      return .incorrectPassword
    }
    return .failed(L10n.tr("host.sudo.verifyFailed", Int(exitCode)))
  }

  /// 解析当前宿主机可用的 Homebrew 可执行文件路径
  private static func resolveBrewExecutablePath() -> String {
    let check = testHooks.isExecutableFile ?? { FileManager.default.isExecutableFile(atPath: $0) }
    return check("/opt/homebrew/bin/brew")
      ? "/opt/homebrew/bin/brew"
      : "/usr/local/bin/brew"
  }

  /// 校验可选的自定义应用安装目录是否位于受允许目录内
  private static func isAllowedAppdir(_ appdir: String?) -> Bool {
    guard let appdir, !appdir.isEmpty else { return true }
    let norm = URL(fileURLWithPath: appdir).standardizedFileURL.path
    let homeApps = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
      "Applications"
    ).path
    return norm == "/Applications" || norm.hasPrefix("/Applications/") || norm == homeApps
      || norm.hasPrefix(homeApps + "/")
  }

  /// 构造 Homebrew 升级或纳管命令的参数列表
  private static func buildBrewCommandArguments(
    token: String,
    isCask: Bool,
    isAdoptCask: Bool,
    forceOverwrite: Bool,
    appdir: String?
  ) -> [String] {
    var argv: [String] = []
    if isAdoptCask {
      argv.append(contentsOf: ["install", "--cask", forceOverwrite ? "--force" : "--adopt"])
      if let appdir, !appdir.isEmpty, appdir != "/Applications" {
        argv.append("--appdir=\(appdir)")
      }
    } else {
      argv.append("upgrade")
      if isCask { argv.append("--cask") }
    }
    argv.append(token)
    return argv
  }

  /// 生成供终端窗口执行的自清理升级脚本文本
  private static func buildTerminalUpgradeScript(
    brewPath: String,
    arguments: [String]
  ) -> String {
    let quotedDisplay = ([brewPath] + arguments).map(posixSingleQuote).joined(separator: " ")
    let safeDisplayLiteral = posixSingleQuote("$ " + quotedDisplay)
    let quotedArgs = arguments.map(posixSingleQuote).joined(separator: " ")
    let quotedBrew = posixSingleQuote(brewPath)
    let safeTitle = posixSingleQuote(L10n.tr("host.terminal.title"))
    let safeSuccess = posixSingleQuote(L10n.tr("host.terminal.success"))
    let safeFailedFormat = posixSingleQuote(L10n.tr("host.terminal.failedFormat") + "\n")

    return """
      #!/bin/sh
      clear
      printf '%s\\n' \(safeTitle)
      printf '%s\\n\\n' \(safeDisplayLiteral)
      \(quotedBrew) \(quotedArgs)
      STATUS=$?
      printf '\\n'
      if [ $STATUS -eq 0 ]; then
        printf '%s\\n' \(safeSuccess)
      else
        printf \(safeFailedFormat) "$STATUS"
      fi
      rm -f "$0"
      rmdir "$(dirname "$0")" 2>/dev/null || true
      """
  }

  /// 对命令行参数执行 POSIX 安全单引号转义
  private static func posixSingleQuote(_ s: String) -> String {
    if !s.isEmpty
      && s.unicodeScalars.allSatisfy({
        CharacterSet(
          charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-/:="
        ).contains($0)
      })
    {
      return s
    }
    return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }
}

/// 按需缓存本地文件与应用程序图标的内存缓存器
@MainActor
public final class AppIconCache {
  public static let shared = AppIconCache()  // 全局共享应用图标缓存实例
  private let cache = NSCache<NSString, NSImage>()

  /// 初始化图标缓存并配置最大缓存条目数
  private init() {
    cache.countLimit = 400
  }

  /// 获取指定路径对应的应用或文件图标
  public func icon(forPath path: String) -> NSImage {
    let key = path as NSString
    if let existing = cache.object(forKey: key) {
      return existing
    }
    if path.lowercased().hasSuffix(".app"), !FileManager.default.fileExists(atPath: path) {
      return NSWorkspace.shared.icon(for: .applicationBundle)
    }
    let icon = NSWorkspace.shared.icon(forFile: path)
    cache.setObject(icon, forKey: key)
    return icon
  }
}
