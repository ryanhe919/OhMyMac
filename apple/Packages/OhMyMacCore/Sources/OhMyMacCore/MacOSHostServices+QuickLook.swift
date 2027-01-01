// 提供原生 macOS Quick Look 空格快速预览（含响应链生命周期协调）、文件夹选择对话框及宿主测试注入钩子。

import AppKit
import Foundation
@preconcurrency import QuickLookUI
import Synchronization

/// 抽象可供 Quick Look 协调器绑定、解绑并置前刷新的预览面板控制协议。
@MainActor
protocol QuickLookPanelControlling: AnyObject {
  var isPanelVisible: Bool { get }
  /// 绑定数据源与代理并触发面板刷新。
  func bind(dataSource: any QLPreviewPanelDataSource, delegate: AnyObject)
  /// 若当前面板仍指向指定数据源或代理则解除绑定。
  func unbind(dataSource: any QLPreviewPanelDataSource, delegate: AnyObject)
  /// 将预览面板置前并设为关键窗口。
  func showPanelFront()
}

extension QLPreviewPanel: QuickLookPanelControlling {
  var isPanelVisible: Bool { isVisible }
  /// 绑定数据源与代理并刷新原生面板。
  func bind(dataSource: any QLPreviewPanelDataSource, delegate: AnyObject) {
    self.dataSource = dataSource
    self.delegate = delegate
    reloadData()
  }
  /// 解绑匹配的原生面板数据源与代理。
  func unbind(dataSource: any QLPreviewPanelDataSource, delegate: AnyObject) {
    if self.dataSource === dataSource { self.dataSource = nil }
    if self.delegate === delegate { self.delegate = nil }
  }
  /// 将原生面板置前。
  func showPanelFront() { makeKeyAndOrderFront(nil) }
}

/// 封装运行中应用的只读快照与优雅退出钩子以支持零宿主机副作用测试。
struct MacOSRunningAppHandle: Sendable {
  let pid: pid_t
  let bundleIdentifier: String?
  let bundleURL: URL?
  let executableURL: URL?
  let localizedName: String?
  let isHidden: Bool
  let isRegularActivation: Bool
  let isFinishedLaunching: Bool
  let launchDate: Date?
  let isTerminatedCheck: @MainActor @Sendable () -> Bool
  let terminateAction: @MainActor @Sendable () -> Bool

  /// 从原生 NSRunningApplication 构造运行中应用句柄。
  @MainActor
  init(app: NSRunningApplication) {
    self.pid = app.processIdentifier
    self.bundleIdentifier = app.bundleIdentifier
    self.bundleURL = app.bundleURL
    self.executableURL = app.executableURL
    self.localizedName = app.localizedName
    self.isHidden = app.isHidden
    self.isRegularActivation = app.activationPolicy == .regular
    self.isFinishedLaunching = app.isFinishedLaunching
    self.launchDate = app.launchDate
    self.isTerminatedCheck = { app.isTerminated }
    self.terminateAction = { app.terminate() }
  }

  /// 使用确定性测试字段构造运行中应用句柄。
  init(
    pid: pid_t,
    bundleIdentifier: String?,
    bundleURL: URL?,
    executableURL: URL? = nil,
    localizedName: String? = nil,
    isHidden: Bool = false,
    isRegularActivation: Bool = true,
    isFinishedLaunching: Bool = true,
    launchDate: Date? = nil,
    isTerminatedCheck: @escaping @MainActor @Sendable () -> Bool = { false },
    terminateAction: @escaping @MainActor @Sendable () -> Bool = { true }
  ) {
    self.pid = pid
    self.bundleIdentifier = bundleIdentifier
    self.bundleURL = bundleURL
    self.executableURL = executableURL
    self.localizedName = localizedName
    self.isHidden = isHidden
    self.isRegularActivation = isRegularActivation
    self.isFinishedLaunching = isFinishedLaunching
    self.launchDate = launchDate
    self.isTerminatedCheck = isTerminatedCheck
    self.terminateAction = terminateAction
  }
}

/// 描述用于定位系统设置窗口的轻量化屏幕窗口几何条目。
struct MacOSWindowEntry: Sendable {
  let ownerPID: Int32
  let layer: Int
  let bounds: CGRect
}

/// 封装供内部单元测试按需替换原生 AppKit、POSIX 与子进程副作用的可变宿主钩子集合。
struct MacOSHostHooks: Sendable {
  var currentAppBundleURL: (@Sendable () -> URL)?
  var activateFileViewerSelecting: (@MainActor @Sendable ([URL]) -> Void)?
  var copyStringToPasteboard: (@MainActor @Sendable (String) -> Void)?
  var openURL: (@MainActor @Sendable (URL) -> Bool)?
  var trashItem: (@Sendable (URL) throws -> URL?)?
  var runningAppsProvider: (@MainActor @Sendable () -> [MacOSRunningAppHandle])?
  var runningAppByPID: (@MainActor @Sendable (pid_t) -> MacOSRunningAppHandle?)?
  var frontmostBundleID: (@MainActor @Sendable () -> String?)?
  var windowListProvider: (@Sendable () -> (entries: [MacOSWindowEntry], screenHeight: CGFloat)?)?
  var openApplication: (@MainActor @Sendable (URL, @escaping @Sendable (Error?) -> Void) -> Void)?
  var terminateCurrentApp: (@MainActor @Sendable () -> Void)?
  var isExecutableFile: (@Sendable (String) -> Bool)?
  var fileExists: (@Sendable (String) -> Bool)?
  var canReadTCCFile: (@Sendable (String) -> Bool)?
  var canReadTCCDirectory: (@Sendable (String) -> Bool)?
  var systemTCCPath: String?
  var fallbackTCCDirs: [String]?
  var runProcess: (@Sendable (String, [String], Data?) throws -> (exitCode: Int32, stderr: Data))?
  var openPanelRunner:
    (@MainActor @Sendable (NSOpenPanel) -> (response: NSApplication.ModalResponse, urls: [URL]))?
  var quickLookPanelProvider: (@MainActor @Sendable () -> (any QuickLookPanelControlling)?)?
  var liveKernelProcessChecker: (@Sendable (pid_t, URL?) -> Bool)?
  var pollIntervalMs: Int?
  var fdaRetryDelayMs: Int?
  var forceManualFDADrillDown: Bool?

  /// 初始化全部字段为空（全部回退至原生生产实现）的默认宿主钩子集合。
  init() {}
}

extension MacOSHostServices {
  /// 任务局部隔离的内部宿主测试注入钩子。
  @TaskLocal static var testHooks = MacOSHostHooks()

  /// 在闭包执行期间临时应用任务局部自定义宿主钩子并在退出时自动复位，杜绝并发套件串扰。
  @MainActor
  static func withTestHooks<T>(
    _ hooks: MacOSHostHooks,
    perform body: @MainActor () async throws -> T
  ) async rethrows -> T {
    try await $testHooks.withValue(hooks) {
      try await body()
    }
  }

  /// 为指定绝对路径的文件或目录拉起系统原生 Quick Look 预览面板。
  @MainActor
  @discardableResult
  public static func previewInQuickLook(path: String) -> Bool {
    let existsCheck = testHooks.fileExists ?? { FileManager.default.fileExists(atPath: $0) }
    guard !path.isEmpty, existsCheck(path) else {
      return false
    }
    return QuickLookPreviewCoordinator.shared.preview(url: URL(fileURLWithPath: path))
  }

  /// 打开系统目录选择面板并返回用户确认选取的文件夹绝对路径。
  @MainActor
  public static func chooseFolderPanel(
    title: String,
    initialDirectory: String? = nil
  ) -> String? {
    let panel = NSOpenPanel()
    panel.title = title
    panel.canChooseDirectories = true
    panel.canChooseFiles = false
    panel.allowsMultipleSelection = false
    panel.canCreateDirectories = false
    if let initialDirectory, !initialDirectory.isEmpty {
      panel.directoryURL = URL(fileURLWithPath: initialDirectory, isDirectory: true)
    }
    let result = runOpenPanel(panel)
    guard result.response == .OK, let url = result.urls.first else {
      return nil
    }
    return url.standardizedFileURL.path
  }

  /// 打开支持多选的文件与文件夹选择面板并返回用户选取的原始绝对路径列表。
  @MainActor
  public static func chooseFilesAndFoldersPanel(
    title: String,
    initialDirectory: String? = nil
  ) -> [String] {
    let panel = NSOpenPanel()
    panel.title = title
    panel.canChooseDirectories = true
    panel.canChooseFiles = true
    panel.allowsMultipleSelection = true
    panel.canCreateDirectories = false
    panel.resolvesAliases = false
    if let initialDirectory, !initialDirectory.isEmpty {
      panel.directoryURL = URL(fileURLWithPath: initialDirectory, isDirectory: true)
    }
    let result = runOpenPanel(panel)
    guard result.response == .OK else {
      return []
    }
    return result.urls.map(\.path)
  }

  /// 执行开放面板模态交互并支持测试钩子拦截以免阻塞无头测试进程。
  @MainActor
  private static func runOpenPanel(
    _ panel: NSOpenPanel
  ) -> (response: NSApplication.ModalResponse, urls: [URL]) {
    if let runner = testHooks.openPanelRunner {
      return runner(panel)
    }
    let response = panel.runModal()
    let urls = panel.allowsMultipleSelection ? panel.urls : (panel.url.map { [$0] } ?? [])
    return (response, urls)
  }
}

/// 协调原生 QLPreviewPanel 数据源、代理与响应链重新绑定的主线程单例控制器。
@MainActor
final class QuickLookPreviewCoordinator: NSResponder, QLPreviewPanelDataSource,
  QLPreviewPanelDelegate
{
  static let shared = QuickLookPreviewCoordinator()  // 全局共享的 Quick Look 预览协调器实例
  private var currentURL: URL?

  /// 更新当前待预览文件并在窗口前置及响应链刷新后稳健绑定数据源与代理。
  func preview(url: URL) -> Bool {
    currentURL = url
    let panelProvider: @MainActor () -> (any QuickLookPanelControlling)? =
      MacOSHostServices.testHooks.quickLookPanelProvider ?? { QLPreviewPanel.shared() }
    guard let panel = panelProvider() else {
      return false
    }
    panel.bind(dataSource: self, delegate: self)
    panel.showPanelFront()
    panel.bind(dataSource: self, delegate: self)
    Task { @MainActor [weak self] in
      guard let self, let activePanel = panelProvider(), activePanel.isPanelVisible else {
        return
      }
      activePanel.bind(dataSource: self, delegate: self)
    }
    return true
  }

  /// 声明当前协调器支持接管 Quick Look 预览面板控制权。
  nonisolated override func acceptsPreviewPanelControl(_ panel: QLPreviewPanel?) -> Bool {
    true
  }

  /// 在 Quick Look 面板开始受控时绑定数据源与代理。
  nonisolated override func beginPreviewPanelControl(_ panel: QLPreviewPanel?) {
    guard let panel else { return }
    MainActor.assumeIsolated { beginControl(panel) }
  }

  /// 在受控协议面板开始受控时执行数据源与代理绑定（便于无弹窗测试）。
  func beginControl(_ panel: any QuickLookPanelControlling) {
    panel.bind(dataSource: self, delegate: self)
  }

  /// 在 Quick Look 面板结束受控时安全解除自身绑定。
  nonisolated override func endPreviewPanelControl(_ panel: QLPreviewPanel?) {
    guard let panel else { return }
    MainActor.assumeIsolated { endControl(panel) }
  }

  /// 在受控协议面板结束受控时安全解除自身绑定（便于无弹窗测试）。
  func endControl(_ panel: any QuickLookPanelControlling) {
    panel.unbind(dataSource: self, delegate: self)
  }

  /// 返回当前提交给 Quick Look 预览面板的文件条目数量。
  nonisolated func numberOfPreviewItems(in panel: QLPreviewPanel?) -> Int {
    MainActor.assumeIsolated {
      currentURL == nil ? 0 : 1
    }
  }

  /// 按索引向 Quick Look 面板返回对应的待预览本地文件对象。
  nonisolated func previewPanel(_ panel: QLPreviewPanel?, previewItemAt index: Int)
    -> (any QLPreviewItem)?
  {
    let url: URL? = MainActor.assumeIsolated {
      guard index == 0 else { return nil }
      return currentURL
    }
    return url as NSURL?
  }

  /// 清除当前暂存的预览文件 URL 以便测试验证空状态行为。
  func clearCurrentURL() {
    currentURL = nil
  }
}
