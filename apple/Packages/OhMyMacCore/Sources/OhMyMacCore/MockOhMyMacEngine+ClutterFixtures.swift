// 为模拟引擎提供个人杂乱文件整理模块的预置样本、策略模拟切换与线程安全状态容器。

import Foundation

/// 维护模拟引擎杂乱整理样本数据、外置卷列表与扫描请求的线程安全状态对象。
public final class MockClutterState: @unchecked Sendable {
  private let lock = NSLock()
  private var volumes: [ClutterVolumeOption]
  private var report: ClutterScanReport
  private var recordedRequests: [ClutterScanRequest] = []

  /// 使用预置填充样本初始化模拟杂乱整理状态。
  public init() {
    self.volumes = MockOhMyMacEngine.sampleClutterVolumes
    self.report = MockOhMyMacEngine.makeSampleClutterReport(policy: .newestModified)
  }

  /// 将模拟状态重置为空场景样本。
  public func configureEmpty() {
    lock.withLock {
      volumes = []
      report = MockOhMyMacEngine.emptyClutterReport
    }
  }

  /// 覆盖模拟外置磁盘卷列表。
  public func setVolumes(_ next: [ClutterVolumeOption]) {
    lock.withLock { volumes = next }
  }

  /// 覆盖模拟杂乱整理扫描报告。
  public func setReport(_ next: ClutterScanReport) {
    lock.withLock { report = next }
  }

  /// 读取当前模拟外置磁盘卷列表快照。
  public func currentVolumes() -> [ClutterVolumeOption] {
    lock.withLock { volumes }
  }

  /// 读取当前模拟杂乱整理报告快照。
  public func currentReport() -> ClutterScanReport {
    lock.withLock { report }
  }

  /// 记录一次扫描请求并返回全部历史请求列表副本。
  public func record(request: ClutterScanRequest) {
    lock.withLock { recordedRequests.append(request) }
  }

  /// 返回已记录的全部杂乱整理扫描请求快照。
  public func capturedRequests() -> [ClutterScanRequest] {
    lock.withLock { recordedRequests }
  }
}

extension MockOhMyMacEngine {
  public static let emptyClutterReport = ClutterScanReport(  // 空场景的个人杂乱文件扫描报告样本
    scannedRoots: [],
    availableVolumes: [],
    downloads: [],
    duplicates: [],
    largeOldFiles: [],
    aiClutter: [],
    totalReclaimableBytes: 0,
    warnings: [],
    durationMs: 14,
    scannedAtEpochSecs: 1_766_550_000
  )

  public static let sampleClutterVolumes: [ClutterVolumeOption] = [  // 预置的已挂载外置磁盘卷样本
    ClutterVolumeOption(
      path: "/Volumes/StudioSSD",
      name: "StudioSSD",
      isExternal: true,
      isRemovable: true,
      availableBytes: 412_000_000_000,
      totalBytes: 1_000_000_000_000
    ),
    ClutterVolumeOption(
      path: "/Volumes/ArchiveDrive",
      name: "ArchiveDrive",
      isExternal: true,
      isRemovable: false,
      availableBytes: 1_240_000_000_000,
      totalBytes: 2_000_000_000_000
    ),
  ]

  public static let sampleClutterReport = makeSampleClutterReport(  // 预置的默认个人杂乱整理综合样本报告
    policy: .newestModified
  )

  /// 按指定重复文件保留策略与扫描范围构造确定性的模拟杂乱整理综合报告。
  public static func makeSampleClutterReport(
    policy: DuplicateRetentionPolicy,
    scanRoots: [String] = []
  ) -> ClutterScanReport {
    let basePath = scanRoots.first ?? "/Users/demo"
    let downloads = makeSampleDownloads(basePath: basePath)
    let duplicates = makeSampleDuplicates(basePath: basePath, policy: policy)
    let largeOld = makeSampleLargeOldFiles(basePath: basePath)
    let aiClutter = scanRoots.isEmpty ? makeSampleAiClutter() : []

    let totalBytes = computeMockClutterReclaimableBytes(
      downloads: downloads,
      duplicates: duplicates,
      largeOldFiles: largeOld,
      aiClutter: aiClutter
    )

    return ClutterScanReport(
      scannedRoots: scanRoots.isEmpty
        ? ["/Users/demo/Downloads", "/Users/demo/Documents"] : scanRoots,
      availableVolumes: sampleClutterVolumes,
      downloads: downloads,
      duplicates: duplicates,
      largeOldFiles: largeOld,
      aiClutter: aiClutter,
      totalReclaimableBytes: totalBytes,
      warnings: [],
      durationMs: 128,
      scannedAtEpochSecs: 1_766_550_000
    )
  }

  /// 返回内存模拟引擎中当前已挂载的外置磁盘卷样本列表。
  public func listClutterVolumes() async -> [ClutterVolumeOption] {
    if smartCareSimulatedDelayMs > 0 {
      try? await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 40)))
    }
    return clutterMock.currentVolumes()
  }

  /// 模拟执行个人杂乱文件四维扫描、推送进度事件并响应保留策略与取消状态。
  public func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport {
    clutterMock.record(request: request)
    if let opID = request.operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw OhMyMacEngineError.operationFailed("clutter scan cancelled")
    }
    onProgress?(
      ScanProgressEvent(
        stage: "downloads",
        message: "正在归类下载目录来源与类型…",
        completedSteps: 1,
        totalSteps: 5,
        discoveredCount: 4
      )
    )
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 60)))
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    if let opID = request.operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw OhMyMacEngineError.operationFailed("clutter scan cancelled")
    }

    let base = clutterMock.currentReport()
    let generated: ClutterScanReport
    if base.downloads.isEmpty && base.duplicates.isEmpty && base.largeOldFiles.isEmpty
      && base.aiClutter.isEmpty
    {
      generated = Self.emptyClutterReport
    } else {
      let rebuilt = Self.makeSampleClutterReport(
        policy: request.duplicatePolicy,
        scanRoots: request.scanRoots
      )
      let downloads = request.includeDownloads ? rebuilt.downloads : []
      let duplicates = request.includeDuplicates ? rebuilt.duplicates : []
      let largeOld =
        request.includeLargeOld
        ? rebuilt.largeOldFiles.filter {
          $0.sizeBytes >= request.largeFileMinBytes
            && ($0.inactiveDays ?? 0) >= request.largeFileMinDays
        }
        : []
      let aiClutter = request.includeAiClutter ? rebuilt.aiClutter : []
      let totalBytes = Self.computeMockClutterReclaimableBytes(
        downloads: downloads,
        duplicates: duplicates,
        largeOldFiles: largeOld,
        aiClutter: aiClutter
      )
      generated = ClutterScanReport(
        scannedRoots: rebuilt.scannedRoots,
        availableVolumes: clutterMock.currentVolumes(),
        downloads: downloads,
        duplicates: duplicates,
        largeOldFiles: largeOld,
        aiClutter: aiClutter,
        totalReclaimableBytes: totalBytes,
        warnings: rebuilt.warnings,
        durationMs: rebuilt.durationMs,
        scannedAtEpochSecs: rebuilt.scannedAtEpochSecs
      )
    }

    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "杂乱整理扫描完成",
        completedSteps: 5,
        totalSteps: 5,
        discoveredCount: UInt32(
          generated.downloads.count + generated.duplicates.count + generated.largeOldFiles.count
            + generated.aiClutter.count
        )
      )
    )
    return generated
  }

  /// 构造覆盖多来源与多内容类型的下载目录样本条目。
  private static func makeSampleDownloads(basePath: String) -> [DownloadClutterItem] {
    [
      DownloadClutterItem(
        id: "dl:dmg-chrome",
        title: "Docker-4.38.0-arm64.dmg",
        path: "\(basePath)/Downloads/Docker-4.38.0-arm64.dmg",
        sizeBytes: 682_000_000,
        sourceKind: .chrome,
        sourceLabel: "Chrome",
        whereFromURL: "https://desktop.docker.com/mac/main/arm64/Docker.dmg",
        itemKind: .installer,
        downloadedEpochSecs: 1_762_000_000,
        inactiveDays: 52,
        isProtected: false
      ),
      DownloadClutterItem(
        id: "dl:zip-slack",
        title: "Q4-Design-Assets.zip",
        path: "\(basePath)/Downloads/Q4-Design-Assets.zip",
        sizeBytes: 245_000_000,
        sourceKind: .slack,
        sourceLabel: "Slack",
        whereFromURL: "https://files.slack.com/files-pri/T01/Q4-Design-Assets.zip",
        itemKind: .archive,
        downloadedEpochSecs: 1_764_200_000,
        inactiveDays: 27,
        isProtected: false
      ),
      DownloadClutterItem(
        id: "dl:pdf-wechat",
        title: "2026-Architecture-Review.pdf",
        path: "\(basePath)/Downloads/2026-Architecture-Review.pdf",
        sizeBytes: 48_500_000,
        sourceKind: .wechat,
        sourceLabel: "微信",
        whereFromURL: nil,
        itemKind: .document,
        downloadedEpochSecs: 1_765_400_000,
        inactiveDays: 13,
        isProtected: false
      ),
      DownloadClutterItem(
        id: "dl:mov-airdrop",
        title: "Keynote-Demo-Capture.mov",
        path: "\(basePath)/Downloads/Keynote-Demo-Capture.mov",
        sizeBytes: 412_000_000,
        sourceKind: .airDrop,
        sourceLabel: "隔空投送",
        whereFromURL: "airdrop://iPhone-16-Pro",
        itemKind: .media,
        downloadedEpochSecs: 1_761_000_000,
        inactiveDays: 64,
        isProtected: false
      ),
      DownloadClutterItem(
        id: "dl:pkg-safari",
        title: "Xcode-Command-Line-Tools.pkg",
        path: "\(basePath)/Downloads/Xcode-Command-Line-Tools.pkg",
        sizeBytes: 518_000_000,
        sourceKind: .safari,
        sourceLabel: "Safari",
        whereFromURL: "https://developer.apple.com/download/Xcode-CLI.pkg",
        itemKind: .installer,
        downloadedEpochSecs: 1_758_000_000,
        inactiveDays: 98,
        isProtected: false
      ),
    ]
  }

  /// 根据指定重复文件保留策略动态确定主副本并构造模拟重复文件分组样本。
  private static func makeSampleDuplicates(
    basePath: String,
    policy: DuplicateRetentionPolicy
  ) -> [CleanupItem] {
    let primaryIndex: Int =
      switch policy {
      case .newestModified: 2
      case .oldestCreated: 0
      case .shortestPath: 0
      case .preferDocuments: 1
      }
    let specs: [(id: String, title: String, path: String, mtime: Int64, days: UInt32)] = [
      ("dup:clutter:1", "deck.pdf", "\(basePath)/a/deck.pdf", 1_750_000_000, 191),
      (
        "dup:clutter:2", "Product-Deck.pdf", "\(basePath)/Documents/Reports/Product-Deck.pdf",
        1_758_000_000, 98
      ),
      (
        "dup:clutter:3", "Product-Deck (1).pdf", "\(basePath)/Downloads/Product-Deck (1).pdf",
        1_766_000_000, 6
      ),
    ]
    return specs.enumerated().map { idx, spec in
      let isPrimary = idx == primaryIndex
      return CleanupItem(
        id: spec.id,
        category: .duplicateFiles,
        subcategory: isPrimary ? "受保护主副本" : "完全重复副本",
        title: spec.title,
        targetPath: spec.path,
        resourceID: spec.path,
        sizeBytes: 186_000_000,
        lastModifiedEpochSecs: spec.mtime,
        inactiveDays: spec.days,
        risk: isPrimary ? .protected : .safe,
        action: isPrimary ? .advisoryOnly : .moveToTrash,
        recommendedSelected: !isPrimary,
        reason: isPrimary
          ? "按「\(policy.displayName)」策略自动保留的唯一主副本"
          : "与主副本 BLAKE3 校验 100% 一致，可安全移入废纸篓",
        rebuildHint: "移入废纸篓可随时还原",
        groupID: "dup:abc123def456:186000000",
        groupTitle: "完全一致文件 · Product-Deck.pdf（共 3 份）",
        isGroupPrimary: isPrimary,
        protectionReason: isPrimary ? "策略保留主副本" : nil,
        metadataNotes: ["BLAKE3：abc123def456…", "保留策略：\(policy.displayName)"]
      )
    }
  }

  /// 构造覆盖多体积分档、多时间分档与多文件类型的大旧文件样本。
  private static func makeSampleLargeOldFiles(basePath: String) -> [CleanupItem] {
    [
      CleanupItem(
        id: "large:video-4k",
        category: .largeOldFiles,
        subcategory: "视频 (.mov)",
        title: "WWDC-Raw-Footage-4K.mov",
        targetPath: "\(basePath)/Movies/WWDC-Raw-Footage-4K.mov",
        resourceID: "\(basePath)/Movies/WWDC-Raw-Footage-4K.mov",
        sizeBytes: 2_480_000_000,
        lastModifiedEpochSecs: 1_730_000_000,
        inactiveDays: 422,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "单个视频文件超过 1 GB 且已超过 1 年未修改",
        rebuildHint: "建议快速预览确认后再移入废纸篓",
        metadataNotes: ["类型标识：video", "体积分档：>1GB", "时间分档：超过 1 年"]
      ),
      CleanupItem(
        id: "large:iso-ubuntu",
        category: .largeOldFiles,
        subcategory: "磁盘镜像 (.iso)",
        title: "ubuntu-24.04-arm64.iso",
        targetPath: "\(basePath)/Downloads/ubuntu-24.04-arm64.iso",
        resourceID: "\(basePath)/Downloads/ubuntu-24.04-arm64.iso",
        sizeBytes: 720_000_000,
        lastModifiedEpochSecs: 1_748_000_000,
        inactiveDays: 214,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "单个磁盘镜像超过 500 MB 且已超过 6 个月未修改",
        rebuildHint: "需要时可从官网重新下载",
        metadataNotes: ["类型标识：disk_image", "体积分档：>500MB", "时间分档：超过 6 个月"]
      ),
      CleanupItem(
        id: "large:archive-backup",
        category: .largeOldFiles,
        subcategory: "压缩包 (.zip)",
        title: "Old-Prototype-Export.zip",
        targetPath: "\(basePath)/Documents/Old-Prototype-Export.zip",
        resourceID: "\(basePath)/Documents/Old-Prototype-Export.zip",
        sizeBytes: 185_000_000,
        lastModifiedEpochSecs: 1_762_500_000,
        inactiveDays: 46,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "单个压缩包超过 100 MB 且已超过 1 个月未修改",
        rebuildHint: "移入废纸篓可随时还原",
        metadataNotes: ["类型标识：archive", "体积分档：>100MB", "时间分档：超过 1 个月"]
      ),
    ]
  }

  /// 构造覆盖 LM Studio、MLX、ComfyUI 与 AI 编程工具可重建缓存的模拟 AI 杂乱样本。
  private static func makeSampleAiClutter() -> [CleanupItem] {
    [
      CleanupItem(
        id: "ai:ext:lmstudio_models",
        category: .aiModelsAndCaches,
        subcategory: "LM Studio",
        title: "LM Studio 本地大模型权重",
        targetPath: "/Users/demo/.lmstudio/models",
        resourceID: "/Users/demo/.lmstudio/models",
        sizeBytes: 4_850_000_000,
        lastModifiedEpochSecs: 1_760_000_000,
        inactiveDays: 75,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "LM Studio 本地 GGUF / MLX 权重目录，请审阅确认后移入废纸篓",
        rebuildHint: "可在 LM Studio 中重新下载",
        metadataNotes: ["分类：LM Studio", "本地下载模型权重（需用户手动审阅）"]
      ),
      CleanupItem(
        id: "ai:ext:mlx_dot_cache",
        category: .aiModelsAndCaches,
        subcategory: "MLX",
        title: "Apple MLX 本地推理缓存",
        targetPath: "/Users/demo/.cache/mlx",
        resourceID: "/Users/demo/.cache/mlx",
        sizeBytes: 1_920_000_000,
        lastModifiedEpochSecs: 1_763_000_000,
        inactiveDays: 41,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Apple Silicon MLX 推理与量化权重缓存目录",
        rebuildHint: "再次运行 MLX 任务时自动重新拉取",
        metadataNotes: ["分类：MLX"]
      ),
      CleanupItem(
        id: "ai:ext:comfyui_temp",
        category: .aiModelsAndCaches,
        subcategory: "ComfyUI",
        title: "ComfyUI 临时预览缓存",
        targetPath: "/Users/demo/ComfyUI/temp",
        resourceID: "/Users/demo/ComfyUI/temp",
        sizeBytes: 340_000_000,
        lastModifiedEpochSecs: 1_765_800_000,
        inactiveDays: 8,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "ComfyUI 节点运行生成的临时预览图像缓存，可安全清理",
        rebuildHint: "重新运行工作流时自动生成",
        metadataNotes: ["分类：ComfyUI", "严格可重建缓存（已排除用户配置与会话）"]
      ),
      CleanupItem(
        id: "ai:ext:cursor_gpu_cache",
        category: .aiModelsAndCaches,
        subcategory: "AI 编程缓存",
        title: "Cursor GPU 着色器缓存 (GPUCache)",
        targetPath: "/Users/demo/Library/Application Support/Cursor/GPUCache",
        resourceID: "/Users/demo/Library/Application Support/Cursor/GPUCache",
        sizeBytes: 218_000_000,
        lastModifiedEpochSecs: 1_766_200_000,
        inactiveDays: 4,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Cursor 可重建 GPU 渲染缓存，绝不触碰对话记录、扩展配置或密钥",
        rebuildHint: "下次启动自动重建",
        metadataNotes: ["分类：AI 编程缓存", "严格可重建缓存（已排除用户配置与会话）"]
      ),
    ]
  }

  /// 按规范路径去重并排除重复主副本与非废纸篓项地计算模拟杂乱报告可回收字节总数。
  private static func computeMockClutterReclaimableBytes(
    downloads: [DownloadClutterItem],
    duplicates: [CleanupItem],
    largeOldFiles: [CleanupItem],
    aiClutter: [CleanupItem]
  ) -> UInt64 {
    let lockedPrimaries = Set(
      duplicates
        .filter(\.isGroupPrimary)
        .map { URL(fileURLWithPath: $0.targetPath).standardizedFileURL.path }
    )
    var candidates: [(path: String, size: UInt64)] = []
    for item in downloads where !item.isProtected {
      let norm = URL(fileURLWithPath: item.path).standardizedFileURL.path
      if !lockedPrimaries.contains(norm) {
        candidates.append((norm, item.sizeBytes))
      }
    }
    for item in duplicates + largeOldFiles + aiClutter {
      guard !item.isGroupPrimary, item.isSelectable, item.action == .moveToTrash else {
        continue
      }
      let norm = URL(fileURLWithPath: item.targetPath).standardizedFileURL.path
      if !lockedPrimaries.contains(norm) {
        candidates.append((norm, item.sizeBytes))
      }
    }
    candidates.sort { lhs, rhs in
      let lhsDepth = lhs.path.split(separator: "/").count
      let rhsDepth = rhs.path.split(separator: "/").count
      if lhsDepth != rhsDepth { return lhsDepth < rhsDepth }
      return lhs.path < rhs.path
    }
    var counted: [String] = []
    var total: UInt64 = 0
    for entry in candidates {
      let covered = counted.contains { existing in
        entry.path == existing || entry.path.hasPrefix(existing + "/")
      }
      if !covered {
        total = total &+ entry.size
        counted.append(entry.path)
      }
    }
    return total
  }
}
