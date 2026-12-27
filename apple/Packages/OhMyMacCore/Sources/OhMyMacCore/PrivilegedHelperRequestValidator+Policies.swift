// 定义特权请求校验器的路径语法解析、逐级符号链接与 root 归属遍历、自保护祖先解析及白名单策略规则。

import Darwin
import Foundation

extension PrivilegedHelperRequestValidator {
  private static let labelAllowedCharacters = CharacterSet(  // LaunchDaemon 标签白名单字符集
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
  )
  private static let blockedExactPaths: Set<String> = [  // 绝对禁止触碰的系统与白名单根目录集合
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
  private static let protectedAppleApps: Set<String> = [  // 禁止移入隔离回收的 Apple 内置应用名称集合
    "app store.app", "automator.app", "books.app", "calculator.app", "calendar.app",
    "chess.app", "clock.app", "contacts.app", "dictionary.app", "facetime.app",
    "finder.app", "findmy.app", "font book.app", "freeform.app", "home.app",
    "image capture.app", "iphone mirroring.app", "journal.app", "launchpad.app", "mail.app",
    "maps.app", "messages.app", "mission control.app", "music.app", "news.app",
    "notes.app", "passwords.app", "photo booth.app", "photos.app", "podcasts.app",
    "preview.app", "quicktime player.app", "reminders.app", "safari.app", "shortcuts.app",
    "siri.app", "stickies.app", "stocks.app", "system preferences.app", "system settings.app",
    "textedit.app", "time machine.app", "tips.app", "tv.app", "utilities",
    "voicememos.app", "weather.app",
  ]
  private static let protectedLibraryEntries: Set<String> = [  // 禁止移除的系统级与 Apple / OhMyMac 受保护目录名
    "apple",
    "app store",
    "btserver",
    "colorsync",
    "crashreporter",
    "desktop pictures",
    "diagnosticreports",
    "ilifemediabrowser",
    "livefsd",
    "ohmymac",
    "proapps",
    "script editor",
  ]

  /// 校验 LaunchDaemon 标签字符集、长度并拦截 Apple 系统与 OhMyMac 自身守护进程标签。
  func validateDaemonLabel(_ label: String) throws {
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
      || lower.hasPrefix("dev.ohmymac.")
    {
      throw PrivilegedHelperValidationFailure.protectedDaemonLabel
    }
  }

  /// 解析并严格校验绝对路径语法，拒绝控制字符、空字节、重复斜杠与点号穿越段。
  func parseStrictAbsoluteComponents(_ path: String) throws -> [String] {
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

  /// 执行硬阻断前缀黑名单与 OhMyMac 自身程序包（含重命名应用包祖先与子路径）防误删检查。
  func enforceHardBlocklistAndSelfProtection(lowercased: String) throws {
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
  }

  /// 判断给定小写绝对路径是否命中或包裹 OhMyMac 主应用包、特权助手或守护进程清单。
  func isSelfProtectedPath(lowercased: String) -> Bool {
    if lowercased.contains("ohmymacprivilegedhelper")
      || lowercased == "/library/launchdaemons/\(PrivilegedHelperConstants.daemonPlistName)"
    {
      return true
    }
    for protectedPath in protectedBundlePaths {
      if lowercased == protectedPath
        || lowercased.hasPrefix(protectedPath + "/")
        || protectedPath.hasPrefix(lowercased + "/")
      {
        return true
      }
    }
    return false
  }

  /// 逐级校验 LaunchDaemon 路径的符号链接、SIP 标记、root 属主与非组/全局可写权限位。
  func walkComponentsForDaemon(_ components: [String]) throws -> PrivilegedPathStat {
    var current = ""
    var finalStat = PrivilegedPathStat(exists: false)
    for component in components {
      current += "/\(component)"
      let inspected = inspector.lstatPath(prefixedFilesystemPath(current))
      if inspected.isSymlink {
        throw PrivilegedHelperValidationFailure.symlinkDetected
      }
      if inspected.isSIPRestricted {
        throw PrivilegedHelperValidationFailure.sipRestrictedPath
      }
      if inspected.exists && enforceRootOwnership {
        guard inspected.uid == expectedOwnerUID else {
          throw PrivilegedHelperValidationFailure.nonRootOwnedPath
        }
        guard !inspected.isGroupOrWorldWritable else {
          throw PrivilegedHelperValidationFailure.writableParentDirectory
        }
      }
      finalStat = inspected
    }
    return finalStat
  }

  /// 逐级校验废纸篓清理路径的符号链接、SIP 标记、中间目录不可写约束与目标 root 归属。
  func walkComponentsForTrash(_ components: [String]) throws -> PrivilegedPathStat {
    var current = ""
    var finalStat = PrivilegedPathStat(exists: false)
    let lastIndex = components.count - 1
    let isLibraryDomain = components.first?.lowercased() == "library"
    for (index, component) in components.enumerated() {
      current += "/\(component)"
      let inspected = inspector.lstatPath(prefixedFilesystemPath(current))
      if inspected.isSymlink {
        throw PrivilegedHelperValidationFailure.symlinkDetected
      }
      if inspected.isSIPRestricted {
        throw PrivilegedHelperValidationFailure.sipRestrictedPath
      }
      if inspected.exists && enforceRootOwnership {
        try enforceTrashOwnershipAtDepth(
          inspected: inspected,
          index: index,
          lastIndex: lastIndex,
          isLibraryDomain: isLibraryDomain
        )
      }
      finalStat = inspected
    }
    return finalStat
  }

  /// 在逐级遍历中对 /Library 子目录中间父级与目标叶子节点执行 root 归属与非可写校验。
  private func enforceTrashOwnershipAtDepth(
    inspected: PrivilegedPathStat,
    index: Int,
    lastIndex: Int,
    isLibraryDomain: Bool
  ) throws {
    if isLibraryDomain && index >= 2 && index < lastIndex {
      guard inspected.uid == expectedOwnerUID else {
        throw PrivilegedHelperValidationFailure.nonRootOwnedPath
      }
      guard !inspected.isGroupOrWorldWritable else {
        throw PrivilegedHelperValidationFailure.writableParentDirectory
      }
    }
    if index == lastIndex {
      guard inspected.uid == expectedOwnerUID else {
        throw PrivilegedHelperValidationFailure.nonRootOwnedPath
      }
    }
  }

  /// 校验 LaunchDaemon plist 内部 Label 与请求标签完全一致且 Program 目标不涉及 Apple 或自身。
  func validateDaemonPlistContent(at filesystemPath: String, expectedLabel: String) throws {
    guard let metadata = inspector.inspectDaemonPlist(at: filesystemPath), metadata.isValidFormat
    else {
      throw PrivilegedHelperValidationFailure.daemonPlistInvalidFormat
    }
    guard metadata.fileSize <= Self.maxPlistSize else {
      throw PrivilegedHelperValidationFailure.daemonPlistTooLarge
    }
    guard let internalLabel = metadata.label, internalLabel == expectedLabel else {
      throw PrivilegedHelperValidationFailure.daemonPlistLabelMismatch
    }
    try validateDaemonLabel(internalLabel)
    for programPath in metadata.programPaths {
      try validateDaemonProgramPath(programPath)
    }
  }

  /// 拦截指向 Apple 系统目录或 OhMyMac 自身二进制的 LaunchDaemon Program 配置项。
  private func validateDaemonProgramPath(_ programPath: String) throws {
    let lower = programPath.lowercased()
    if !programPath.hasPrefix("/") || programPath.contains("/../") || programPath.hasSuffix("/..") {
      throw PrivilegedHelperValidationFailure.daemonPlistProgramProtected
    }
    for prefix in ["/system/", "/usr/", "/bin/", "/sbin/", "/library/apple/"] {
      if lower.hasPrefix(prefix) {
        throw PrivilegedHelperValidationFailure.daemonPlistProgramProtected
      }
    }
    if isSelfProtectedPath(lowercased: lower) || lower.contains("dev.ohmymac.app") {
      throw PrivilegedHelperValidationFailure.daemonPlistProgramProtected
    }
  }

  /// 按正向白名单规则校验废纸篓清理路径所属目录前缀、层级深度及系统组件豁免。
  func enforcePositiveTrashAllowlist(
    components: [String],
    normalized: String,
    inspectBundleInfo: Bool = true
  ) throws {
    let rootLower = components[0].lowercased()
    if rootLower == "applications" {
      try validateAllowlistedApplication(
        components: components,
        normalized: normalized,
        inspectBundleInfo: inspectBundleInfo
      )
      return
    }
    guard rootLower == "library", components.count >= 3 else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    try validateAllowlistedLibrarySubpath(
      components: components,
      normalized: normalized,
      inspectBundleInfo: inspectBundleInfo
    )
  }

  /// 校验 /Applications 下的第三方应用包路径并拦截 Apple 系统应用、大小写绕过与自身应用包。
  func validateAllowlistedApplication(
    components: [String],
    normalized: String,
    inspectBundleInfo: Bool = true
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
    if inspectBundleInfo {
      try verifyApplicationBundleIdentifier(normalized: normalized)
    }
    guard components[0] == "Applications" else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
  }

  /// 在符号链接校验通过后读取应用包 Info.plist 的 CFBundleIdentifier；已存在应用缺少有效标识时默认拒绝。
  func verifyApplicationBundleIdentifier(normalized: String) throws {
    let inspectedPath = prefixedFilesystemPath(normalized)
    let targetStat = inspector.lstatPath(inspectedPath)
    guard let bundleID = inspector.appBundleIdentifier(at: inspectedPath)?.lowercased() else {
      if targetStat.exists {
        throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
      }
      return
    }
    if bundleID == PrivilegedHelperConstants.appBundleIdentifier
      || bundleID.hasPrefix("dev.ohmymac.")
    {
      throw PrivilegedHelperValidationFailure.protectedSelfResource
    }
    if bundleID.hasPrefix("com.apple.") {
      throw PrivilegedHelperValidationFailure.protectedAppleApplication
    }
  }

  /// 校验 /Library 旗下白名单二级目录的子路径深度、受保护系统目录与第三方归属约束。
  func validateAllowlistedLibrarySubpath(
    components: [String],
    normalized: String,
    inspectBundleInfo: Bool
  ) throws {
    guard components[0] == "Library" else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    let domain = components[1]
    let entry = components[2]
    let lowerEntry = entry.lowercased()
    switch domain {
    case "Caches", "Logs", "Application Support":
      if lowerEntry.hasPrefix("com.apple.") || lowerEntry.hasPrefix("dev.ohmymac.")
        || Self.protectedLibraryEntries.contains(lowerEntry)
      {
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
      if inspectBundleInfo {
        try verifyLaunchDaemonTrashPlistSafety(normalized: normalized)
      }
    case "LaunchAgents":
      guard components.count == 3 else {
        throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
      }
      try validateThirdPartyPlistFilename(entry, isLaunchDaemon: false)
    default:
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
  }

  /// 在移入废纸篓前解析 LaunchDaemon plist 内部 Label 与 Program/BundleProgram，拦截重命名伪装的系统守护项。
  func verifyLaunchDaemonTrashPlistSafety(normalized: String) throws {
    let inspectedPath = prefixedFilesystemPath(normalized)
    guard inspector.lstatPath(inspectedPath).exists else { return }
    guard let metadata = inspector.inspectDaemonPlist(at: inspectedPath), metadata.isValidFormat
    else {
      throw PrivilegedHelperValidationFailure.daemonPlistInvalidFormat
    }
    if let internalLabel = metadata.label, !internalLabel.isEmpty {
      try validateDaemonLabel(internalLabel)
    }
    for programPath in metadata.programPaths {
      try validateDaemonProgramPath(programPath)
    }
  }

  /// 校验 plist 文件名格式并拦截 Apple 系统前缀与 OhMyMac 自身配置或守护进程清单。
  func validateThirdPartyPlistFilename(_ filename: String, isLaunchDaemon: Bool) throws {
    let lower = filename.lowercased()
    guard filename.hasSuffix(".plist"), filename.count > 6, !filename.hasPrefix(".") else {
      throw PrivilegedHelperValidationFailure.pathOutsideAllowlist
    }
    if lower == PrivilegedHelperConstants.daemonPlistName || lower.hasPrefix("dev.ohmymac.") {
      throw PrivilegedHelperValidationFailure.protectedSelfResource
    }
    if lower.hasPrefix("com.apple.") || lower == ".globalpreferences.plist" {
      throw isLaunchDaemon
        ? PrivilegedHelperValidationFailure.protectedDaemonLabel
        : PrivilegedHelperValidationFailure.blockedSystemPath
    }
  }

  /// 将逻辑绝对路径映射到可选沙盒根目录前缀下的真实探测路径。
  func prefixedFilesystemPath(_ logicalPath: String) -> String {
    filesystemRootPrefix.isEmpty ? logicalPath : filesystemRootPrefix + logicalPath
  }

  /// 规范化可选测试沙盒根目录前缀，去除末尾多余斜杠。
  static func normalizeRootPrefix(_ prefix: String) -> String {
    guard !prefix.isEmpty, prefix != "/" else { return "" }
    var cleaned = prefix
    while cleaned.hasSuffix("/") {
      cleaned.removeLast()
    }
    return cleaned
  }

  /// 组装默认与应用运行时自保护的小写绝对路径集合，并自动追溯内嵌助手所属的 .app 包祖先路径。
  static func buildProtectedBundlePaths(extra: [String]) -> [String] {
    var paths: [String] = [
      "/applications/ohmymac.app",
      Bundle.main.bundleURL.standardizedFileURL.path.lowercased(),
    ]
    if let enclosingApp = resolveEnclosingAppBundlePath(from: Bundle.main.bundleURL) {
      paths.append(enclosingApp.lowercased())
    }
    for item in extra where !item.isEmpty {
      paths.append(item.lowercased())
      if let enclosingExtra = resolveEnclosingAppBundlePath(from: URL(fileURLWithPath: item)) {
        paths.append(enclosingExtra.lowercased())
      }
    }
    return Array(Set(paths))
  }

  /// 从内嵌工具目录（如 Contents/Library/HelperTools）向上回溯定位宿主 .app 应用包路径。
  static func resolveEnclosingAppBundlePath(from url: URL) -> String? {
    var cursor = url.standardizedFileURL
    while cursor.path != "/" && !cursor.path.isEmpty {
      if cursor.pathExtension.lowercased() == "app" {
        return cursor.path
      }
      let parent = cursor.deletingLastPathComponent()
      if parent.path == cursor.path { break }
      cursor = parent
    }
    return nil
  }
}
