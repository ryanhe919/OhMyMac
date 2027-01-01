// 提供完全磁盘访问权限检测、系统设置跳转、应用重启与引导浮窗停靠定位服务
import AppKit
import Darwin
import Foundation

/// 完全磁盘访问权限的检测结果与宿主上下文信息
public struct FullDiskAccessStatus: Equatable, Sendable {
  public let isGranted: Bool
  public let checkedProbePath: String
  public let appBundleURL: URL
  public let isInApplicationsFolder: Bool

  /// 创建完全磁盘访问权限检测状态实例
  public init(
    isGranted: Bool,
    checkedProbePath: String,
    appBundleURL: URL,
    isInApplicationsFolder: Bool
  ) {
    self.isGranted = isGranted
    self.checkedProbePath = checkedProbePath
    self.appBundleURL = appBundleURL
    self.isInApplicationsFolder = isInApplicationsFolder
  }

  public var appDisplayName: String {
    let raw = appBundleURL.deletingPathExtension().lastPathComponent
    return raw.isEmpty ? "OhMyMac" : raw
  }

  public var appPath: String {
    appBundleURL.path
  }
}

extension MacOSHostServices {
  /// 系统设置窗口当前在屏幕上的位置与前台激活状态快照
  public struct SystemSettingsWindowInfo: Equatable, Sendable {
    public let frame: CGRect
    public let isFrontmost: Bool

    /// 创建系统设置窗口位置快照
    public init(frame: CGRect, isFrontmost: Bool) {
      self.frame = frame
      self.isFrontmost = isFrontmost
    }
  }

  /// 引导浮窗相对于目标窗口的停靠侧边方向
  public enum DockEdge: Equatable, Sendable {
    case trailingOfTarget
    case leadingOfTarget
  }

  /// 引导浮窗计算后的屏幕坐标与停靠侧边结果
  public struct CoachDockPlacement: Equatable, Sendable {
    public let frame: CGRect
    public let edge: DockEdge

    /// 创建引导浮窗停靠位置结果
    public init(frame: CGRect, edge: DockEdge) {
      self.frame = frame
      self.edge = edge
    }
  }

  /// 检测当前应用的完全磁盘访问权限授权状态及探测路径上下文
  public static func fullDiskAccessStatus() -> FullDiskAccessStatus {
    let bundleURL = currentAppBundleURL
    let path = bundleURL.path
    let inApplications =
      path.hasPrefix("/Applications/")
      || path.hasPrefix(
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/").path
      )

    let hooks = testHooks
    let existsCheck = hooks.fileExists ?? { FileManager.default.fileExists(atPath: $0) }
    let systemTCC = hooks.systemTCCPath ?? "/Library/Application Support/com.apple.TCC/TCC.db"
    if existsCheck(systemTCC) {
      let granted = (hooks.canReadTCCFile ?? Self.canReadFileUnderTCC(path:))(systemTCC)
      return FullDiskAccessStatus(
        isGranted: granted,
        checkedProbePath: systemTCC,
        appBundleURL: bundleURL,
        isInApplicationsFolder: inApplications
      )
    }

    let home = FileManager.default.homeDirectoryForCurrentUser
    let fallbackDirs =
      hooks.fallbackTCCDirs
      ?? [
        home.appendingPathComponent("Library/Safari").path,
        home.appendingPathComponent("Library/Mail").path,
      ]
    for dir in fallbackDirs where existsCheck(dir) {
      let granted = (hooks.canReadTCCDirectory ?? Self.canReadDirectoryUnderTCC(path:))(dir)
      return FullDiskAccessStatus(
        isGranted: granted,
        checkedProbePath: dir,
        appBundleURL: bundleURL,
        isInApplicationsFolder: inApplications
      )
    }

    return FullDiskAccessStatus(
      isGranted: false,
      checkedProbePath: systemTCC,
      appBundleURL: bundleURL,
      isInApplicationsFolder: inApplications
    )
  }

  /// 判断当前应用是否已具备完全磁盘访问权限
  public static func hasFullDiskAccess() -> Bool {
    fullDiskAccessStatus().isGranted
  }

  public static var requiresManualFullDiskAccessDrillDown: Bool {
    if let override = testHooks.forceManualFDADrillDown {
      return override
    }
    return ProcessInfo.processInfo.isOperatingSystemAtLeast(
      OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 0)
    )
  }

  /// 打开系统设置的隐私与安全性完全磁盘访问权限界面
  @MainActor
  public static func openFullDiskAccessSettings() {
    _ = fullDiskAccessStatus()

    let modernURL = URL(
      string:
        "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles")
    let legacyURL = URL(
      string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")

    if let modernURL, openWorkspaceURL(modernURL) {
      if !requiresManualFullDiskAccessDrillDown {
        let retryMs = testHooks.fdaRetryDelayMs ?? 450
        Task { @MainActor in
          try? await Task.sleep(for: .milliseconds(retryMs))
          _ = openWorkspaceURL(modernURL)
        }
      }
      return
    }
    if let legacyURL {
      _ = openWorkspaceURL(legacyURL)
    }
  }

  /// 打开系统设置的通用登录项与后台扩展管理界面。
  @MainActor
  @discardableResult
  public static func openLoginItemsSettings() -> Bool {
    let modernURL = URL(
      string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
    )
    if let modernURL, openWorkspaceURL(modernURL) {
      return true
    }
    let fallbackURL = URL(string: "x-apple.systempreferences:com.apple.preference.users")
    if let fallbackURL {
      return openWorkspaceURL(fallbackURL)
    }
    return false
  }

  /// 采集当前桌面端存活运行应用的名称、包标识与安全无响应启发式状态叠加表，自动过滤已被系统自动终止的幽灵条目。
  @MainActor
  public static func runningApplicationProcessOverlays(
    referenceDate: Date = Date(),
    isLiveProcess: ((pid_t, URL?) -> Bool)? = nil
  ) -> [UInt32: RunningAppProcessOverlay] {
    let hangLaunchThresholdSecs: TimeInterval = 15
    let livenessCheck =
      isLiveProcess ?? testHooks.liveKernelProcessChecker
      ?? Self.isLiveKernelProcess(pid:expectedExecutableURL:)
    var overlays: [UInt32: RunningAppProcessOverlay] = [:]
    for app in currentRunningApplications() where !app.isTerminatedCheck() {
      let rawPID = app.pid
      guard rawPID > 0 else { continue }
      guard livenessCheck(rawPID, app.executableURL) else { continue }
      let pid = UInt32(rawPID)
      let isRegular = app.isRegularActivation
      let stalledLaunch =
        isRegular && !app.isFinishedLaunching
        && (app.launchDate.map { referenceDate.timeIntervalSince($0) > hangLaunchThresholdSecs }
          ?? false)
      overlays[pid] = RunningAppProcessOverlay(
        pid: pid,
        localizedName: app.localizedName,
        bundleID: app.bundleIdentifier,
        isRegularGuiApp: isRegular,
        isUnresponsive: stalledLaunch
      )
    }
    return overlays
  }

  /// 依据 PID 与预期本地化显示名查询存活桌面应用的真实可执行路径与进程名，避免中文/多语言显示名触发 PID 复用误报。
  @MainActor
  public static func resolveLiveGuiAppTerminationIdentity(
    pid: UInt32,
    expectedLocalizedName: String
  ) -> (expectedName: String, expectedExecutablePath: String)? {
    let livenessCheck =
      testHooks.liveKernelProcessChecker ?? Self.isLiveKernelProcess(pid:expectedExecutableURL:)
    guard pid > 1, pid <= UInt32(Int32.max),
      let app = runningAppHandle(forPID: pid_t(pid)),
      !app.isTerminatedCheck(),
      let executableURL = app.executableURL,
      livenessCheck(pid_t(pid), executableURL)
    else {
      return nil
    }
    let normalizedTarget = expectedLocalizedName.trimmingCharacters(in: .whitespacesAndNewlines)
    let appLocalized = (app.localizedName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let execLeaf = executableURL.lastPathComponent
    guard
      !normalizedTarget.isEmpty,
      appLocalized.caseInsensitiveCompare(normalizedTarget) == .orderedSame
        || execLeaf.caseInsensitiveCompare(normalizedTarget) == .orderedSame
    else {
      return nil
    }
    return (expectedName: execLeaf, expectedExecutablePath: executableURL.path)
  }

  private static let gracefulExitPollIntervalMs: Int = 50  // 优雅退出后轮询目标进程存活状态的间隔毫秒数
  private static let gracefulSigtermPollAttempts: Int = 5  // 发送 SIGTERM 后等待进程自行退出的轮询次数
  private static let gracefulAppTerminatePollAttempts: Int = 8  // 补发标准应用退出事件后等待退出的轮询次数

  /// 核验指定 PID 在内核进程表中真实存活、非僵尸态且可执行路径匹配预期应用，排除自动终止幽灵条目与 PID 复用。
  public static func isLiveKernelProcess(pid: pid_t, expectedExecutableURL: URL?) -> Bool {
    guard pid > 0 else { return false }
    var bsdInfo = proc_bsdinfo()
    let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
    let fetched = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, bsdSize)
    if fetched <= 0 {
      errno = 0
      return Darwin.kill(pid, 0) == 0 || errno == EPERM
    }
    if bsdInfo.pbi_status == UInt32(SZOMB) {
      return false
    }
    guard let expectedURL = expectedExecutableURL else {
      return true
    }
    var pathBuffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let pathLength = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
    guard pathLength > 0 else {
      return true
    }
    let liveBytes = pathBuffer.prefix(Int(pathLength)).map { UInt8(bitPattern: $0) }
    let livePath = String(decoding: liveBytes, as: UTF8.self)
    return executablePathMatches(livePath, expectedURL: expectedURL)
  }

  /// 在已通过护栏发送优雅退出信号后短暂等待目标退出，若图形应用仍存活则复验路径并补发标准退出事件。
  @MainActor
  public static func waitForGracefulExitIfLive(
    pid: UInt32,
    expectedExecutablePath: String?,
    isGuiApp: Bool
  ) async -> Bool {
    guard pid > 1, pid <= UInt32(Int32.max) else { return false }
    let rawPID = pid_t(pid)
    let expectedURL = expectedExecutablePath.map { URL(fileURLWithPath: $0) }
    if await pollUntilProcessExits(
      pid: rawPID,
      expectedURL: expectedURL,
      maxAttempts: gracefulSigtermPollAttempts
    ) {
      return true
    }
    guard isGuiApp, let expectedURL,
      let app = runningAppHandle(forPID: rawPID),
      !app.isTerminatedCheck(),
      let appExecPath = app.executableURL?.path,
      executablePathMatches(appExecPath, expectedURL: expectedURL)
    else {
      let livenessCheck =
        testHooks.liveKernelProcessChecker ?? Self.isLiveKernelProcess(pid:expectedExecutableURL:)
      return !livenessCheck(rawPID, expectedURL)
    }
    _ = app.terminateAction()
    return await pollUntilProcessExits(
      pid: rawPID,
      expectedURL: expectedURL,
      maxAttempts: gracefulAppTerminatePollAttempts
    )
  }

  /// 在有界轮询次数内检查目标进程是否已退出或不再匹配原可执行路径。
  private static func pollUntilProcessExits(
    pid: pid_t,
    expectedURL: URL?,
    maxAttempts: Int
  ) async -> Bool {
    let livenessCheck =
      testHooks.liveKernelProcessChecker ?? Self.isLiveKernelProcess(pid:expectedExecutableURL:)
    let intervalMs = testHooks.pollIntervalMs ?? gracefulExitPollIntervalMs
    for attempt in 0...maxAttempts {
      if !livenessCheck(pid, expectedURL) {
        return true
      }
      if attempt < maxAttempts {
        try? await Task.sleep(for: .milliseconds(intervalMs))
      }
    }
    return false
  }

  /// 根据进程号查询受注入钩子或系统运行时托管的运行应用句柄。
  @MainActor
  private static func runningAppHandle(forPID pid: pid_t) -> MacOSRunningAppHandle? {
    if let lookup = testHooks.runningAppByPID {
      return lookup(pid)
    }
    return NSRunningApplication(processIdentifier: pid).map(MacOSRunningAppHandle.init(app:))
  }

  /// 规范化并比对实时可执行文件路径与预期路径是否指向同一二进制文件。
  private static func executablePathMatches(_ livePath: String, expectedURL: URL) -> Bool {
    if livePath == expectedURL.path {
      return true
    }
    let resolvedLive = URL(fileURLWithPath: livePath).resolvingSymlinksInPath().path
    let resolvedExpected = expectedURL.resolvingSymlinksInPath().path
    return resolvedLive == resolvedExpected
  }

  /// 重新启动当前运行的应用实例并在新实例拉起成功后退出旧进程
  @MainActor
  public static func relaunchCurrentApp() {
    let bundleURL = currentAppBundleURL
    guard bundleURL.pathExtension == "app" else { return }

    let terminateHandler = testHooks.terminateCurrentApp ?? { NSApp.terminate(nil) }
    if let openHandler = testHooks.openApplication {
      openHandler(bundleURL) { error in
        guard error == nil else { return }
        Task { @MainActor in
          terminateHandler()
        }
      }
      return
    }
    let config = NSWorkspace.OpenConfiguration()
    config.createsNewApplicationInstance = true
    NSWorkspace.shared.openApplication(at: bundleURL, configuration: config) { _, error in
      guard error == nil else { return }
      Task { @MainActor in
        terminateHandler()
      }
    }
  }

  /// 读取当前屏幕上系统设置窗口的坐标区域与前台状态
  @MainActor
  public static func systemSettingsWindowInfo() -> SystemSettingsWindowInfo? {
    let bundleID = "com.apple.systempreferences"
    let matchingApp: MacOSRunningAppHandle?
    if let provider = testHooks.runningAppsProvider {
      matchingApp = provider().first { $0.bundleIdentifier == bundleID }
    } else {
      matchingApp = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first
        .map(MacOSRunningAppHandle.init(app:))
    }
    guard let app = matchingApp, !app.isTerminatedCheck(), !app.isHidden else {
      return nil
    }

    let targetPID = app.pid
    guard let windowSnapshot = currentOnScreenWindows() else {
      return nil
    }

    let mainScreenHeight = windowSnapshot.screenHeight
    var bestFrame: CGRect?
    var bestArea: CGFloat = 0

    for entry in windowSnapshot.entries {
      guard entry.ownerPID == targetPID,
        entry.layer == 0,
        entry.bounds.width >= 380,
        entry.bounds.height >= 260
      else {
        continue
      }

      let area = entry.bounds.width * entry.bounds.height
      if area > bestArea {
        bestArea = area
        let appKitY = mainScreenHeight - entry.bounds.origin.y - entry.bounds.height
        bestFrame = CGRect(
          x: entry.bounds.origin.x,
          y: appKitY,
          width: entry.bounds.width,
          height: entry.bounds.height
        )
      }
    }

    guard let frame = bestFrame else { return nil }
    let frontBundle =
      testHooks.frontmostBundleID?() ?? NSWorkspace.shared.frontmostApplication?.bundleIdentifier
    let isFrontmost = (frontBundle == bundleID || frontBundle == Bundle.main.bundleIdentifier)
    return SystemSettingsWindowInfo(frame: frame, isFrontmost: isFrontmost)
  }

  /// 读取屏幕可见窗口列表与主屏高度（支持测试注入零窗口服务器依赖）。
  private static func currentOnScreenWindows() -> (
    entries: [MacOSWindowEntry], screenHeight: CGFloat
  )? {
    if let provider = testHooks.windowListProvider {
      return provider()
    }
    let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
    guard let rawList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]]
    else {
      return nil
    }
    let entries: [MacOSWindowEntry] = rawList.compactMap { entry in
      guard let pid = entry[kCGWindowOwnerPID as String] as? Int32,
        let layer = entry[kCGWindowLayer as String] as? Int,
        let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
        let cgRect = CGRect(dictionaryRepresentation: boundsDict)
      else {
        return nil
      }
      return MacOSWindowEntry(ownerPID: pid, layer: layer, bounds: cgRect)
    }
    return (entries, CGDisplayBounds(CGMainDisplayID()).height)
  }

  /// 计算紧邻目标窗口停靠且受限于可见屏幕边界的引导浮窗位置
  public static func computeCoachDockPlacement(
    targetFrame: CGRect,
    panelSize: CGSize,
    visibleScreenFrame: CGRect,
    gap: CGFloat = 14
  ) -> CoachDockPlacement {
    let margin: CGFloat = 12
    let rightX = targetFrame.maxX + gap
    let leftX = targetFrame.minX - gap - panelSize.width

    let fitsRight = rightX + panelSize.width <= visibleScreenFrame.maxX - margin
    let fitsLeft = leftX >= visibleScreenFrame.minX + margin

    let chosenX: CGFloat
    let edge: DockEdge
    if fitsRight {
      chosenX = rightX
      edge = .trailingOfTarget
    } else if fitsLeft {
      chosenX = leftX
      edge = .leadingOfTarget
    } else {
      let spaceRight = visibleScreenFrame.maxX - targetFrame.maxX
      let spaceLeft = targetFrame.minX - visibleScreenFrame.minX
      if spaceRight >= spaceLeft {
        chosenX = max(
          visibleScreenFrame.minX + margin, visibleScreenFrame.maxX - panelSize.width - margin)
        edge = .trailingOfTarget
      } else {
        chosenX = min(
          visibleScreenFrame.maxX - panelSize.width - margin, visibleScreenFrame.minX + margin)
        edge = .leadingOfTarget
      }
    }

    let idealY = targetFrame.maxY - panelSize.height - 8
    let minY = visibleScreenFrame.minY + margin
    let maxY = max(minY, visibleScreenFrame.maxY - panelSize.height - margin)
    let clampedY = min(max(idealY, minY), maxY)

    return CoachDockPlacement(
      frame: CGRect(x: chosenX, y: clampedY, width: panelSize.width, height: panelSize.height),
      edge: edge
    )
  }

  /// 探测当前进程是否具备受隐私保护文件的只读访问权限
  private static func canReadFileUnderTCC(path: String) -> Bool {
    let fd = Darwin.open(path, O_RDONLY)
    if fd >= 0 {
      Darwin.close(fd)
      return true
    }
    return false
  }

  /// 探测当前进程是否具备受隐私保护目录的读取访问权限
  private static func canReadDirectoryUnderTCC(path: String) -> Bool {
    (try? FileManager.default.contentsOfDirectory(atPath: path)) != nil
  }
}
