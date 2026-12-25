// 实现特权 XPC 助手客户端与服务端共享的强闭环参数、标签、路径与逐级符号链接安全校验器。

import Darwin
import Foundation

/// 描述对单个文件系统路径执行 lstat 检测后的元信息快照。
public struct PrivilegedPathStat: Sendable, Equatable {
  public let exists: Bool
  public let isSymlink: Bool
  public let isRegularFile: Bool
  public let isDirectory: Bool

  /// 初始化路径元数据快照。
  public init(
    exists: Bool,
    isSymlink: Bool = false,
    isRegularFile: Bool = false,
    isDirectory: Bool = false
  ) {
    self.exists = exists
    self.isSymlink = isSymlink
    self.isRegularFile = isRegularFile
    self.isDirectory = isDirectory
  }
}

/// 抽象文件系统不跟随符号链接的 lstat 探测协议以便安全测试注入确定性夹具。
public protocol PrivilegedPathInspecting: Sendable {
  /// 对指定路径执行不跟随符号链接的元数据探测。
  func lstatPath(_ path: String) -> PrivilegedPathStat
  /// 读取指定应用程序包 Info.plist 中的 CFBundleIdentifier（若存在）。
  func appBundleIdentifier(at appPath: String) -> String?
}

/// 基于 POSIX lstat 系统调用的生产级路径元数据探测器。
public struct POSIXPrivilegedPathInspector: PrivilegedPathInspecting, Sendable {
  /// 初始化基于 POSIX lstat 的真实路径探测器。
  public init() {}

  /// 调用 Darwin.lstat 检查路径存在性、符号链接标记、常规文件及目录类型。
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
      isDirectory: fileType == S_IFDIR
    )
  }

  /// 读取目标 .app 包内 Info.plist 的 CFBundleIdentifier 字段以识别受保护系统应用。
  public func appBundleIdentifier(at appPath: String) -> String? {
    let infoPlistPath = "\(appPath)/Contents/Info.plist"
    guard lstatPath(infoPlistPath).isRegularFile,
      let dict = NSDictionary(contentsOfFile: infoPlistPath) as? [String: Any],
      let bundleID = dict["CFBundleIdentifier"] as? String
    else {
      return nil
    }
    return bundleID
  }
}

/// 客户端预检与特权助手服务端共同执行的默认拒绝（fail-closed）命令参数校验器。
public struct PrivilegedHelperRequestValidator: Sendable {
  private static let maxLabelLength = 128  // LaunchDaemon 标签允许的最大字符长度
  private static let minLabelLength = 3  // LaunchDaemon 标签允许的最小字符长度
  private static let maxPathLength = 1_024  // 单条文件路径允许的最大字符长度
  private static let labelAllowedCharacters = CharacterSet(  // LaunchDaemon 标签白名单字符集
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
  )
  private static let blockedExactPaths: Set<String> = [  // 绝对禁止触碰的系统关键根路径集合
    "/",
    "/applications",
    "/library",
    "/library/caches",
    "/library/logs",
    "/library/application support",
    "/library/preferences",
    "/library/launchdaemons",
    "/library/launchagents",
  ]
  private static let blockedPrefixes: [String] = [  // 绝对禁止进入的系统与内核受保护前缀列表
    "/system",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/private",
    "/dev",
    "/cores",
    "/volumes",
    "/library/apple",
    "/library/extensions",
    "/library/privilegedhelpertools",
    "/library/systemextensions",
  ]
  private static let protectedAppleApps: Set<String> = [  // 禁止移入废纸篓的 Apple 内置应用名称集合
    "app store.app",
    "automator.app",
    "books.app",
    "calculator.app",
    "calendar.app",
    "chess.app",
    "clock.app",
    "contacts.app",
    "dictionary.app",
    "facetime.app",
    "finder.app",
    "findmy.app",
    "font book.app",
    "freeform.app",
    "home.app",
    "image capture.app",
    "iphone mirroring.app",
    "journal.app",
    "launchpad.app",
    "mail.app",
    "maps.app",
    "messages.app",
    "mission control.app",
    "music.app",
    "news.app",
    "notes.app",
    "passwords.app",
    "photo booth.app",
    "photos.app",
    "podcasts.app",
    "preview.app",
    "quicktime player.app",
    "reminders.app",
    "safari.app",
    "shortcuts.app",
    "siri.app",
    "stickies.app",
    "stocks.app",
    "system preferences.app",
    "system settings.app",
    "textedit.app",
    "time machine.app",
    "tips.app",
    "tv.app",
    "utilities",
    "voicememos.app",
    "weather.app",
  ]
  private static let protectedSupportEntries: Set<String> = [  // 禁止移除的系统级 Application Support 一级目录名
    "apple",
    "crashreporter",
    "ohmymac",
  ]

  private let inspector: any PrivilegedPathInspecting
  private let requireTargetExists: Bool
  private let filesystemRootPrefix: String
  private let protectedBundlePaths: [String]

  /// 使用可注入的路径探测器、目标存在性约束与自保护路径集合初始化校验器。
  public init(
    inspector: any PrivilegedPathInspecting = POSIXPrivilegedPathInspector(),
    requireTargetExists: Bool = false,
    filesystemRootPrefix: String = "",
    protectedBundlePaths: [String] = []
  ) {
    self.inspector = inspector
    self.requireTargetExists = requireTargetExists
    self.filesystemRootPrefix = Self.normalizeRootPrefix(filesystemRootPrefix)
    self.protectedBundlePaths = Self.buildProtectedBundlePaths(extra: protectedBundlePaths)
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

  /// 校验 launchctl 守护进程控制的标签格式、受保护前缀与清单文件深度和符号链接状态。
  public func validateLaunchctlDaemon(
    action: PrivilegedLaunchctlAction,
    label: String,
    plistPath: String
  ) throws {
    _ = action
    try validateDaemonLabel(label)
    let components = try parseStrictAbsoluteComponents(plistPath)
    guard
      components.count == 3,
      components[0] == "Library",
      components[1] == "LaunchDaemons"
    else {
      throw PrivilegedHelperValidationFailure.daemonPlistDepthInvalid
    }
    let filename = components[2]
    try validateThirdPartyPlistFilename(filename, isLaunchDaemon: true)
    let targetStat = try walkComponentsRejectingSymlinks(components)
    if targetStat.exists {
      guard targetStat.isRegularFile && !targetStat.isSymlink else {
        throw PrivilegedHelperValidationFailure.daemonPlistNotRegularFile
      }
    } else if requireTargetExists {
      throw PrivilegedHelperValidationFailure.targetPathNotFound
    }
  }

  /// 校验 root 属主废纸篓清理目标路径是否满足语法、无符号链接、黑名单与正向白名单不变量。
  public func validateTrashRootOwnedPath(
    _ path: String,
    externalPathValidator: (@Sendable (String) throws -> Bool)? = nil
  ) throws {
    let components = try parseStrictAbsoluteComponents(path)
    let normalized = "/" + components.joined(separator: "/")
    let lower = normalized.lowercased()
    try enforceHardBlocklistAndSelfProtection(normalized: normalized, lowercased: lower)
    try enforcePositiveTrashAllowlist(components: components, normalized: normalized)
    let targetStat = try walkComponentsRejectingSymlinks(components)
    if requireTargetExists && !targetStat.exists {
      throw PrivilegedHelperValidationFailure.targetPathNotFound
    }
    if let externalPathValidator {
      do {
        guard try externalPathValidator(normalized) else {
          throw PrivilegedHelperValidationFailure.externalSafetyGuardRejected
        }
      } catch let failure as PrivilegedHelperValidationFailure {
        throw failure
      } catch {
        throw PrivilegedHelperValidationFailure.externalSafetyGuardRejected
      }
    }
  }

  /// 校验 LaunchDaemon 标签字符集、长度并拦截 Apple 系统与 OhMyMac 自身守护进程标签。
  private func validateDaemonLabel(_ label: String) throws {
    guard
      label.count >= Self.minLabelLength,
      label.count <= Self.maxLabelLength,
      !label.hasPrefix("-"),
      !label.hasPrefix("."),
      !label.contains(".."),
      label.unicodeScalars.allSatisfy({ Self.labelAllowedCharacters.contains($0) })
    else {
      throw PrivilegedHelperValidationFailure.invalidDaemonLabel
    }
    let lower = label.lowercased()
    if lower == "com.apple" || lower.hasPrefix("com.apple.")
      || lower == PrivilegedHelperConstants.helperBundleIdentifier
    {
      throw PrivilegedHelperValidationFailure.protectedDaemonLabel
    }
  }

  /// 解析并严格校验绝对路径语法，拒绝控制字符、空字节、重复斜杠与点号穿越段。
  private func parseStrictAbsoluteComponents(_ path: String) throws -> [String] {
    guard !path.isEmpty, path.count <= Self.maxPathLength else {
      throw PrivilegedHelperValidationFailure.invalidPathSyntax
    }
    for scalar in path.unicodeScalars where scalar.value < 0x20 || scalar.value == 0x7F {
      throw PrivilegedHelperValidationFailure.invalidPathSyntax
    }
    guard path.hasPrefix("/") else {
      throw PrivilegedHelperValidationFailure.nonAbsolutePath
    }
    if path == "/" {
      throw PrivilegedHelperValidationFailure.blockedSystemPath
    }
    if path.hasSuffix("/") || path.contains("//") {
      throw PrivilegedHelperValidationFailure.invalidPathSyntax
    }
    let rawSegments = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
    var components: [String] = []
    components.reserveCapacity(rawSegments.count)
    for segment in rawSegments {
      let value = String(segment)
      if value.isEmpty {
        throw PrivilegedHelperValidationFailure.invalidPathSyntax
      }
      if value == "." || value == ".." {
        throw PrivilegedHelperValidationFailure.pathTraversalDetected
      }
      components.append(value)
    }
    guard !components.isEmpty else {
      throw PrivilegedHelperValidationFailure.blockedSystemPath
    }
    return components
  }

  /// 执行硬阻断前缀黑名单与 OhMyMac 自身程序包及助手资源防误删检查。
  private func enforceHardBlocklistAndSelfProtection(
    normalized: String,
    lowercased: String
  ) throws {
    if Self.blockedExactPaths.contains(lowercased) {
      throw PrivilegedHelperValidationFailure.blockedSystemPath
    }
    for prefix in Self.blockedPrefixes {
      if lowercased == prefix || lowercased.hasPrefix(prefix + "/") {
        throw PrivilegedHelperValidationFailure.blockedSystemPath
      }
    }
    if isSelfProtectedPath(lowercased: lowercased) {
      throw PrivilegedHelperValidationFailure.protectedSelfResource
    }
    _ = normalized
  }

  /// 判断给定小写绝对路径是否命中 OhMyMac 主应用包、特权助手或守护进程清单。
  private func isSelfProtectedPath(lowercased: String) -> Bool {
    if lowercased.contains("ohmymacprivilegedhelper")
      || lowercased == "/library/launchdaemons/\(PrivilegedHelperConstants.daemonPlistName)"
    {
      return true
    }
    for protectedPath in protectedBundlePaths {
      if lowercased == protectedPath || lowercased.hasPrefix(protectedPath + "/") {
        return true
      }
    }
    return false
  }

  /// 按正向白名单规则校验废纸篓清理路径所属目录前缀、层级深度及系统组件豁免。
  private func enforcePositiveTrashAllowlist(
    components: [String],
    normalized: String
  ) throws {
    if components[0] == "Applications" {
      try validateAllowlistedApplication(components: components, normalized: normalized)
      return
    }
    guard components[0] == "Library", components.count >= 3 else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    try validateAllowlistedLibrarySubpath(components: components)
  }

  /// 校验 /Applications 下的第三方应用包路径并拦截 Apple 系统应用与自身应用包。
  private func validateAllowlistedApplication(
    components: [String],
    normalized: String
  ) throws {
    guard components.count == 2 else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    let appName = components[1]
    let lowerName = appName.lowercased()
    guard lowerName.hasSuffix(".app"), appName.count > 4, !appName.hasPrefix(".") else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    if lowerName == "ohmymac.app" {
      throw PrivilegedHelperValidationFailure.protectedSelfResource
    }
    if Self.protectedAppleApps.contains(lowerName) {
      throw PrivilegedHelperValidationFailure.protectedAppleApplication
    }
    let inspectedPath = prefixedFilesystemPath(normalized)
    if let bundleID = inspector.appBundleIdentifier(at: inspectedPath)?.lowercased(),
      bundleID.hasPrefix("com.apple.")
    {
      throw PrivilegedHelperValidationFailure.protectedAppleApplication
    }
  }

  /// 校验 /Library 旗下白名单二级目录的子路径深度、命名规范与第三方归属约束。
  private func validateAllowlistedLibrarySubpath(components: [String]) throws {
    let domain = components[1]
    let entry = components[2]
    let lowerEntry = entry.lowercased()
    switch domain {
    case "Caches", "Logs":
      if lowerEntry.hasPrefix("com.apple.") || lowerEntry == "apple" {
        throw PrivilegedHelperValidationFailure.blockedSystemPath
      }
    case "Application Support":
      if lowerEntry.hasPrefix("com.apple.") || Self.protectedSupportEntries.contains(lowerEntry) {
        throw PrivilegedHelperValidationFailure.blockedSystemPath
      }
    case "Preferences":
      guard components.count == 3 else {
        throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
      }
      try validateThirdPartyPlistFilename(entry, isLaunchDaemon: false)
    case "LaunchDaemons":
      guard components.count == 3 else {
        throw PrivilegedHelperValidationFailure.daemonPlistDepthInvalid
      }
      try validateThirdPartyPlistFilename(entry, isLaunchDaemon: true)
    case "LaunchAgents":
      guard components.count == 3 else {
        throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
      }
      try validateThirdPartyPlistFilename(entry, isLaunchDaemon: false)
    default:
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
  }

  /// 校验 plist 文件名格式并拦截 Apple 系统前缀与 OhMyMac 自身配置或守护进程清单。
  private func validateThirdPartyPlistFilename(
    _ filename: String,
    isLaunchDaemon: Bool
  ) throws {
    let lower = filename.lowercased()
    guard filename.hasSuffix(".plist"), filename.count > 6, !filename.hasPrefix(".") else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    if lower == PrivilegedHelperConstants.daemonPlistName
      || lower.hasPrefix("dev.ohmymac.")
    {
      throw PrivilegedHelperValidationFailure.protectedSelfResource
    }
    if lower.hasPrefix("com.apple.") || lower == ".globalpreferences.plist" {
      throw isLaunchDaemon
        ? PrivilegedHelperValidationFailure.protectedDaemonLabel
        : PrivilegedHelperValidationFailure.blockedSystemPath
    }
  }

  /// 自根目录逐级执行 lstat 探测，任一父目录或目标路径为符号链接时立即拒绝。
  private func walkComponentsRejectingSymlinks(_ components: [String]) throws -> PrivilegedPathStat
  {
    var current = ""
    var finalStat = PrivilegedPathStat(exists: false)
    for component in components {
      current += "/\(component)"
      let inspected = inspector.lstatPath(prefixedFilesystemPath(current))
      if inspected.isSymlink {
        throw PrivilegedHelperValidationFailure.symlinkDetected
      }
      finalStat = inspected
    }
    return finalStat
  }

  /// 将逻辑绝对路径映射到可选沙盒根目录前缀下的真实探测路径。
  private func prefixedFilesystemPath(_ logicalPath: String) -> String {
    filesystemRootPrefix.isEmpty ? logicalPath : filesystemRootPrefix + logicalPath
  }

  /// 规范化可选测试沙盒根目录前缀，去除末尾多余斜杠。
  private static func normalizeRootPrefix(_ prefix: String) -> String {
    guard !prefix.isEmpty, prefix != "/" else { return "" }
    var cleaned = prefix
    while cleaned.hasSuffix("/") {
      cleaned.removeLast()
    }
    return cleaned
  }

  /// 组装默认与应用运行时自保护的小写绝对路径集合。
  private static func buildProtectedBundlePaths(extra: [String]) -> [String] {
    var paths: [String] = [
      "/applications/ohmymac.app",
      Bundle.main.bundleURL.standardizedFileURL.path.lowercased(),
    ]
    for item in extra where !item.isEmpty {
      paths.append(item.lowercased())
    }
    return paths
  }
}
