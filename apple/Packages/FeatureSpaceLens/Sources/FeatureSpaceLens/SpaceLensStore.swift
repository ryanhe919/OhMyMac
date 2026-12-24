// 管理空间透镜目录扫描会话、代际取消控制、单层懒加载导航与跨层级待清理队列的主线程状态容器。

import Foundation
import Observation
import OhMyMacCore

/// 统筹空间透镜扫描、层级浏览、视图切换、Quick Look 与可逆废纸篓清理的可观测状态容器。
@MainActor
@Observable
public final class SpaceLensStore {
  public static let defaultLevelLimit: UInt32 = 40  // 单层懒加载默认请求的 Top-N 节点数量

  public let engine: any OhMyMacEngineProtocol
  internal let quickLookHandler: @MainActor (String) -> Bool
  internal let revealInFinderHandler: @MainActor (String) -> Void
  internal let folderPickerHandler: @MainActor (String, String?) -> String?
  internal let trashMover: @Sendable (String, any OhMyMacEngineProtocol) throws -> URL

  internal var scanGeneration: UInt64 = 0
  internal var activeOperationID: String?
  internal var scanTask: Task<Void, Never>?

  public var selectedRootPath: String
  public var summary: SpaceLensSessionSummary?
  public var currentLevel: SpaceLensLevelView?
  public var viewMode: SpaceLensViewMode
  public var hoveredNodeID: String?
  public var selectedNodeID: String?
  public var cleanQueue: [SpaceLensQueueItem]
  public var isScanning = false
  public var isMovingToTrash = false
  public var scanProgress: ScanProgressEvent?
  public var isConfirmingTrash = false
  public var noticeMessage: String?
  public var errorMessage: String?

  /// 初始化空间透镜状态容器并支持为预览与测试注入初始会话和宿主回调。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialRootPath: String? = nil,
    initialSummary: SpaceLensSessionSummary? = nil,
    initialLevel: SpaceLensLevelView? = nil,
    initialViewMode: SpaceLensViewMode = .bubbleMap,
    initialQueue: [SpaceLensQueueItem] = [],
    quickLookHandler: (@MainActor (String) -> Bool)? = nil,
    revealInFinderHandler: (@MainActor (String) -> Void)? = nil,
    folderPickerHandler: (@MainActor (String, String?) -> String?)? = nil,
    trashMover: (@Sendable (String, any OhMyMacEngineProtocol) throws -> URL)? = nil
  ) {
    self.engine = engine
    let fallbackHome = FileManager.default.homeDirectoryForCurrentUser.path
    self.selectedRootPath = initialRootPath ?? initialSummary?.rootPath ?? fallbackHome
    self.summary = initialSummary
    self.currentLevel = initialLevel
    self.viewMode = initialViewMode
    self.cleanQueue = initialQueue
    self.quickLookHandler =
      quickLookHandler ?? { path in MacOSHostServices.previewInQuickLook(path: path) }
    self.revealInFinderHandler =
      revealInFinderHandler ?? { path in MacOSHostServices.revealInFinder(path: path) }
    self.folderPickerHandler =
      folderPickerHandler
      ?? { title, initial in
        MacOSHostServices.chooseFolderPanel(title: title, initialDirectory: initial)
      }
    self.trashMover =
      trashMover
      ?? { path, coreEngine in
        try MacOSHostServices.moveToTrash(path: path, validatedBy: coreEngine)
      }
  }

  /// 返回当前是否存在正在执行中的扫描或移入废纸篓异步任务。
  public var hasActiveOperations: Bool {
    isScanning || isMovingToTrash
  }

  /// 返回当前层处于悬停或选中状态的焦点节点（优先展示悬停节点）。
  public var focusedNode: SpaceLensNode? {
    guard let nodes = currentLevel?.nodes else { return nil }
    if let hoveredNodeID, let hovered = nodes.first(where: { $0.id == hoveredNodeID }) {
      return hovered
    }
    if let selectedNodeID, let selected = nodes.first(where: { $0.id == selectedNodeID }) {
      return selected
    }
    return nil
  }

  /// 返回右侧待清理清单中全部待移入废纸篓项目的总预计释放字节数。
  public var queuedTotalBytes: UInt64 {
    cleanQueue.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回当前扫描进度条所需的归一化进度比例（0.0 至 1.0）。
  public var scanProgressFraction: Double {
    guard let progress = scanProgress, progress.totalSteps > 0 else {
      return 0.12
    }
    return min(max(Double(progress.completedSteps) / Double(progress.totalSteps), 0.04), 1.0)
  }

  /// 返回当前根目录按钮展示的紧凑文件夹名称。
  public var selectedRootDisplayName: String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if selectedRootPath == home {
      return L10n.tr("spaceLens.folder.home")
    }
    if selectedRootPath == "/" {
      return L10n.tr("spaceLens.folder.startupDisk")
    }
    let leaf = URL(fileURLWithPath: selectedRootPath).lastPathComponent
    return leaf.isEmpty ? selectedRootPath : leaf
  }

  /// 判断指定绝对路径（或其任意祖先目录）当前是否已进入待清理清单。
  public func isPathQueued(_ path: String) -> Bool {
    let norm = Self.normalizePath(path)
    return cleanQueue.contains { item in
      let queued = Self.normalizePath(item.path)
      return queued == norm || Self.isAncestor(queued, of: norm)
    }
  }

  /// 首次挂载工作区且尚未扫描过任何目录时触发一次默认主目录扫描。
  public func loadInitialScanIfNeeded() {
    guard summary == nil, !isScanning else { return }
    startScan()
  }

  /// 启动或重启指定根目录的异步空间透镜扫描任务并托管取消句柄。
  public func startScan(rootPath: String? = nil) {
    if let rootPath {
      selectedRootPath = Self.normalizePath(rootPath)
    }
    cancelScan()
    let targetRoot = selectedRootPath
    scanTask = Task { @MainActor [weak self] in
      guard let self else { return }
      await self.performScan(rootPath: targetRoot)
    }
  }

  /// 异步执行单次空间透镜扫描，使用单调代际号拦截过期回调并懒加载根层级视图。
  public func performScan(rootPath: String? = nil) async {
    let targetRoot = Self.normalizePath(rootPath ?? selectedRootPath)
    selectedRootPath = targetRoot

    scanGeneration &+= 1
    let currentGen = scanGeneration
    let opID = "spacelens-ui-\(currentGen)-\(UUID().uuidString.prefix(6))"
    activeOperationID = opID
    isScanning = true
    errorMessage = nil
    noticeMessage = nil
    scanProgress = ScanProgressEvent(
      stage: "starting",
      message: L10n.tr("spaceLens.status.scanning", Int64(0)),
      completedSteps: 0,
      totalSteps: 100,
      discoveredCount: 0
    )

    let coreEngine = engine
    let (stream, continuation) = AsyncStream.makeStream(of: ScanProgressEvent.self)
    let progressConsumer = Task { @MainActor [weak self] in
      for await event in stream {
        guard let self, self.scanGeneration == currentGen else { continue }
        self.scanProgress = event
      }
    }

    let result: Result<SpaceLensSessionSummary, Error>
    do {
      let scanned = try await withTaskCancellationHandler {
        try await coreEngine.scanSpaceLens(rootPath: targetRoot, operationID: opID) { event in
          continuation.yield(event)
        }
      } onCancel: {
        _ = coreEngine.cancelOperation(operationID: opID)
      }
      result = .success(scanned)
    } catch {
      result = .failure(error)
    }

    continuation.finish()
    await progressConsumer.value

    guard scanGeneration == currentGen else { return }
    isScanning = false
    activeOperationID = nil
    scanTask = nil

    switch result {
    case .success(let scannedSummary):
      applyCompletedScan(scannedSummary)
    case .failure(let error):
      if Task.isCancelled || error is CancellationError {
        return
      }
      errorMessage = error.localizedDescription
    }
  }

  /// 立即取消当前运行中的空间透镜扫描并通知底层 Rust 停止遍历。
  public func cancelScan() {
    if let opID = activeOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    scanTask?.cancel()
    scanTask = nil
    if isScanning {
      scanGeneration &+= 1
      isScanning = false
      activeOperationID = nil
    }
  }

  /// 等待当前托管的后台扫描任务完成，供单元测试确定性同步状态。
  internal func awaitActiveScanTask() async {
    await scanTask?.value
  }

  /// 提交最新完成的扫描摘要、清理跨根目录过期队列并加载首层 Top-N 视图。
  private func applyCompletedScan(_ scannedSummary: SpaceLensSessionSummary) {
    let previousRoot = summary?.rootPath
    summary = scannedSummary
    selectedRootPath = scannedSummary.rootPath
    if previousRoot != scannedSummary.rootPath {
      cleanQueue.removeAll()
    }
    hoveredNodeID = nil
    selectedNodeID = nil
    loadLevel(at: scannedSummary.rootPath)
  }

  /// 按规范化目录路径从底层索引懒加载单层 Top-N 视图并刷新界面状态。
  internal func loadLevel(at path: String) {
    guard let sessionID = summary?.sessionID else { return }
    do {
      let level = try engine.querySpaceLensLevel(
        sessionID: sessionID,
        path: path,
        limit: Self.defaultLevelLimit
      )
      currentLevel = level
      hoveredNodeID = nil
      selectedNodeID = nil
      errorMessage = nil
    } catch {
      errorMessage = error.localizedDescription
    }
  }

  /// 规整绝对路径末尾多余斜杠以保证路径比较一致。
  internal static func normalizePath(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.count > 1, trimmed.hasSuffix("/") else { return trimmed }
    return String(trimmed.dropLast())
  }

  /// 判断候选路径是否为目标路径的严格祖先目录。
  internal static func isAncestor(_ ancestor: String, of candidate: String) -> Bool {
    guard ancestor != candidate else { return false }
    let prefix = ancestor == "/" ? "/" : "\(ancestor)/"
    return candidate.hasPrefix(prefix)
  }
}
