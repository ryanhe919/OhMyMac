// 为模拟引擎提供多层级空间透镜样本目录树、卷空间构成、单层 Top-N 查询与废纸篓剪枝实现。

import Foundation

extension MockOhMyMacEngine {
  public static let sampleSpaceLensRootPath = "/Users/demo"  // 空间透镜默认模拟扫描根目录路径

  public static let sampleSpaceVolumeBreakdown = SpaceVolumeBreakdown(  // 模拟 1 TB 磁盘五维空间构成样本
    volumePath: "/",
    totalBytes: 1_000_000_000_000,
    usedBytes: 540_000_000_000,
    availableBytes: 460_000_000_000,
    purgeableBytes: 54_000_000_000,
    userBytes: 248_000_000_000,
    appsBytes: 96_000_000_000,
    systemBytes: 142_000_000_000
  )

  public static let sampleSpaceLensSummary = SpaceLensSessionSummary(  // 空间透镜确定性扫描会话摘要样本
    sessionID: "mock-spacelens-1",
    rootPath: sampleSpaceLensRootPath,
    totalScannedBytes: 248_400_000_000,
    totalFiles: 142_860,
    totalDirectories: 18_420,
    restrictedDirCount: 2,
    hardlinkDedupCount: 384,
    durationMs: 420,
    volumeBreakdown: sampleSpaceVolumeBreakdown,
    scannedAtEpochSecs: 1_766_550_000
  )

  /// 构造包含多层级目录、应用包、受保护系统目录与尾部聚合项的模拟空间透镜层级映射表。
  public static func makeSampleSpaceLensTree(
    rootPath: String = sampleSpaceLensRootPath
  ) -> [String: [SpaceLensNode]] {
    let base = rootPath.hasSuffix("/") && rootPath != "/" ? String(rootPath.dropLast()) : rootPath
    let childPrefix = base == "/" ? "" : base
    var tree = makeSampleSpaceLensSublevels(childPrefix: childPrefix)
    tree[base] = makeSampleSpaceLensRootNodes(base: base, childPrefix: childPrefix)
    return tree
  }

  /// 构造模拟空间透镜根层级节点列表（含常规目录、应用包、受保护目录与聚合节点）。
  private static func makeSampleSpaceLensRootNodes(
    base: String,
    childPrefix: String
  ) -> [SpaceLensNode] {
    let projects = "\(childPrefix)/Projects"
    let movies = "\(childPrefix)/Movies"
    let downloads = "\(childPrefix)/Downloads"
    let library = "\(childPrefix)/Library"
    let apps = "\(childPrefix)/Applications"
    let ssh = "\(childPrefix)/.ssh"
    let archiveFile = "\(childPrefix)/2025-Raw-Backup.tar.zst"
    return [
      SpaceLensNode(
        id: "node:\(projects)", name: "Projects", path: projects, parentPath: base,
        kind: .directory, sizeBytes: 86_400_000_000, itemCount: 58_200,
        shareOfParent: 86_400_000_000.0 / 248_400_000_000.0,
        hasChildren: true, modifiedEpochSecs: 1_766_540_000),
      SpaceLensNode(
        id: "node:\(movies)", name: "Movies", path: movies, parentPath: base,
        kind: .directory, sizeBytes: 62_800_000_000, itemCount: 412,
        shareOfParent: 62_800_000_000.0 / 248_400_000_000.0,
        hasChildren: true, modifiedEpochSecs: 1_766_520_000),
      SpaceLensNode(
        id: "node:\(library)", name: "Library", path: library, parentPath: base,
        kind: .directory, sizeBytes: 44_200_000_000, itemCount: 74_100,
        shareOfParent: 44_200_000_000.0 / 248_400_000_000.0,
        isProtected: true, protectionReason: "protected user root or top-level Library directory",
        isRestricted: true, hasChildren: true, modifiedEpochSecs: 1_766_548_000),
      SpaceLensNode(
        id: "node:\(downloads)", name: "Downloads", path: downloads, parentPath: base,
        kind: .directory, sizeBytes: 28_600_000_000, itemCount: 1_840,
        shareOfParent: 28_600_000_000.0 / 248_400_000_000.0,
        hasChildren: true, modifiedEpochSecs: 1_766_530_000),
      SpaceLensNode(
        id: "node:\(apps)", name: "XcodePreview.app", path: "\(apps)/XcodePreview.app",
        parentPath: base, kind: .appBundle, sizeBytes: 14_200_000_000, itemCount: 6_400,
        shareOfParent: 14_200_000_000.0 / 248_400_000_000.0,
        hasChildren: false, modifiedEpochSecs: 1_766_400_000),
      SpaceLensNode(
        id: "node:\(archiveFile)", name: "2025-Raw-Backup.tar.zst", path: archiveFile,
        parentPath: base, kind: .file, sizeBytes: 9_800_000_000, itemCount: 1,
        shareOfParent: 9_800_000_000.0 / 248_400_000_000.0,
        hasChildren: false, modifiedEpochSecs: 1_766_100_000),
      SpaceLensNode(
        id: "node:\(ssh)", name: ".ssh", path: ssh, parentPath: base,
        kind: .directory, sizeBytes: 1_400_000_000, itemCount: 12,
        shareOfParent: 1_400_000_000.0 / 248_400_000_000.0,
        isProtected: true, protectionReason: "protected sensitive user directory (.ssh/)",
        hasChildren: false, modifiedEpochSecs: 1_766_500_000),
      SpaceLensNode(
        id: "other:\(base)", name: "Other (18 items)", path: base, parentPath: base,
        kind: .otherAggregated, sizeBytes: 1_000_000_000, itemCount: 18,
        shareOfParent: 1_000_000_000.0 / 248_400_000_000.0,
        hasChildren: false),
    ]
  }

  /// 构造模拟空间透镜二级与三级子目录节点映射表。
  private static func makeSampleSpaceLensSublevels(
    childPrefix: String
  ) -> [String: [SpaceLensNode]] {
    let projects = "\(childPrefix)/Projects"
    let movies = "\(childPrefix)/Movies"
    let downloads = "\(childPrefix)/Downloads"
    let library = "\(childPrefix)/Library"
    return [
      projects: [
        SpaceLensNode(
          id: "node:\(projects)/OhMyMac", name: "OhMyMac", path: "\(projects)/OhMyMac",
          parentPath: projects, kind: .directory, sizeBytes: 38_400_000_000, itemCount: 24_000,
          shareOfParent: 38_400_000_000.0 / 86_400_000_000.0, hasChildren: true),
        SpaceLensNode(
          id: "node:\(projects)/ML-Datasets", name: "ML-Datasets", path: "\(projects)/ML-Datasets",
          parentPath: projects, kind: .directory, sizeBytes: 29_200_000_000, itemCount: 18_200,
          shareOfParent: 29_200_000_000.0 / 86_400_000_000.0, hasChildren: false),
        SpaceLensNode(
          id: "node:\(projects)/DerivedCache.xcarchive", name: "DerivedCache.xcarchive",
          path: "\(projects)/DerivedCache.xcarchive", parentPath: projects,
          kind: .file, sizeBytes: 14_800_000_000, itemCount: 1,
          shareOfParent: 14_800_000_000.0 / 86_400_000_000.0, hasChildren: false),
        SpaceLensNode(
          id: "node:\(projects)/.git", name: ".git", path: "\(projects)/.git",
          parentPath: projects, kind: .directory, sizeBytes: 4_000_000_000, itemCount: 4_200,
          shareOfParent: 4_000_000_000.0 / 86_400_000_000.0,
          isProtected: true, protectionReason: "git repository metadata (.git) is protected",
          hasChildren: false),
      ],
      movies: [
        SpaceLensNode(
          id: "node:\(movies)/Keynote-4K-Master.mov", name: "Keynote-4K-Master.mov",
          path: "\(movies)/Keynote-4K-Master.mov", parentPath: movies,
          kind: .file, sizeBytes: 34_600_000_000, itemCount: 1,
          shareOfParent: 34_600_000_000.0 / 62_800_000_000.0),
        SpaceLensNode(
          id: "node:\(movies)/ScreenCapture-2026.mp4", name: "ScreenCapture-2026.mp4",
          path: "\(movies)/ScreenCapture-2026.mp4", parentPath: movies,
          kind: .file, sizeBytes: 18_200_000_000, itemCount: 1,
          shareOfParent: 18_200_000_000.0 / 62_800_000_000.0),
        SpaceLensNode(
          id: "node:\(movies)/ProxyClips", name: "ProxyClips",
          path: "\(movies)/ProxyClips", parentPath: movies,
          kind: .directory, sizeBytes: 10_000_000_000, itemCount: 410,
          shareOfParent: 10_000_000_000.0 / 62_800_000_000.0),
      ],
      downloads: [
        SpaceLensNode(
          id: "node:\(downloads)/Xcode_26_Beta.xip", name: "Xcode_26_Beta.xip",
          path: "\(downloads)/Xcode_26_Beta.xip", parentPath: downloads,
          kind: .file, sizeBytes: 16_400_000_000, itemCount: 1,
          shareOfParent: 16_400_000_000.0 / 28_600_000_000.0),
        SpaceLensNode(
          id: "node:\(downloads)/Ubuntu-24.04-arm64.iso", name: "Ubuntu-24.04-arm64.iso",
          path: "\(downloads)/Ubuntu-24.04-arm64.iso", parentPath: downloads,
          kind: .file, sizeBytes: 7_200_000_000, itemCount: 1,
          shareOfParent: 7_200_000_000.0 / 28_600_000_000.0),
        SpaceLensNode(
          id: "node:\(downloads)/Ollama-Llama3.gguf", name: "Ollama-Llama3.gguf",
          path: "\(downloads)/Ollama-Llama3.gguf", parentPath: downloads,
          kind: .file, sizeBytes: 5_000_000_000, itemCount: 1,
          shareOfParent: 5_000_000_000.0 / 28_600_000_000.0),
      ],
      library: [],
      "\(projects)/OhMyMac": [
        SpaceLensNode(
          id: "node:\(projects)/OhMyMac/target", name: "target",
          path: "\(projects)/OhMyMac/target", parentPath: "\(projects)/OhMyMac",
          kind: .directory, sizeBytes: 28_400_000_000, itemCount: 14_000,
          shareOfParent: 28_400_000_000.0 / 38_400_000_000.0),
        SpaceLensNode(
          id: "node:\(projects)/OhMyMac/DerivedData", name: "DerivedData",
          path: "\(projects)/OhMyMac/DerivedData", parentPath: "\(projects)/OhMyMac",
          kind: .directory, sizeBytes: 10_000_000_000, itemCount: 10_000,
          shareOfParent: 10_000_000_000.0 / 38_400_000_000.0),
      ],
    ]
  }

  /// 构造空间透镜确定性单层视图样本用于预览与零漂移视觉回归测试。
  public static func sampleSpaceLensRootLevel(
    rootPath: String = sampleSpaceLensRootPath
  ) -> SpaceLensLevelView {
    let nodes = makeSampleSpaceLensTree(rootPath: rootPath)[rootPath] ?? []
    let total = nodes.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let rootName = URL(fileURLWithPath: rootPath).lastPathComponent
    return SpaceLensLevelView(
      sessionID: sampleSpaceLensSummary.sessionID,
      currentPath: rootPath,
      parentPath: nil,
      breadcrumbs: [SpaceLensBreadcrumb(name: rootName.isEmpty ? "/" : rootName, path: rootPath)],
      totalBytes: total,
      nodes: nodes
    )
  }

  /// 模拟异步执行空间透镜并行扫描并流式回调进度，支持预取消与自定义错误注入。
  public func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary {
    let normalizedRoot = normalizeSpacePath(rootPath)
    if normalizedRoot.isEmpty || normalizedRoot.contains("..") {
      throw OhMyMacEngineError.protectedPath("非法空间透镜扫描路径：\(rootPath)")
    }
    onProgress?(
      ScanProgressEvent(
        stage: "starting",
        message: "正在准备扫描 \(normalizedRoot)...",
        completedSteps: 0,
        totalSteps: 100,
        discoveredCount: 0
      )
    )
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 60)))
    }
    if let opID = operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw CancellationError()
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }

    let summary = spaceLensMock.lock.withLock { () -> SpaceLensSessionSummary in
      let seq = spaceLensMock.nextSessionSeq
      spaceLensMock.nextSessionSeq &+= 1
      let tree = Self.makeSampleSpaceLensTree(rootPath: normalizedRoot)
      let totalBytes = (tree[normalizedRoot] ?? []).reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let built = SpaceLensSessionSummary(
        sessionID: "mock-spacelens-\(seq)",
        rootPath: normalizedRoot,
        totalScannedBytes: totalBytes,
        totalFiles: Self.sampleSpaceLensSummary.totalFiles,
        totalDirectories: Self.sampleSpaceLensSummary.totalDirectories,
        restrictedDirCount: Self.sampleSpaceLensSummary.restrictedDirCount,
        hardlinkDedupCount: Self.sampleSpaceLensSummary.hardlinkDedupCount,
        durationMs: 120,
        volumeBreakdown: Self.sampleSpaceVolumeBreakdown,
        scannedAtEpochSecs: Self.sampleSpaceLensSummary.scannedAtEpochSecs
      )
      spaceLensMock.summary = built
      spaceLensMock.levelsByPath = tree
      spaceLensMock.prunedPaths = []
      return built
    }

    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "扫描完成",
        completedSteps: 100,
        totalSteps: 100,
        discoveredCount: UInt32(min(summary.totalFiles, UInt64(UInt32.max)))
      )
    )
    return summary
  }

  /// 从模拟空间透镜会话中按目录路径懒加载单层 Top-N 节点及面包屑视图。
  public func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView {
    let normalized = normalizeSpacePath(path)
    if normalized.contains("..") || !normalized.hasPrefix("/") {
      throw OhMyMacEngineError.protectedPath("非法空间透镜查询路径：\(path)")
    }
    return try spaceLensMock.lock.withLock {
      guard let active = spaceLensMock.summary, active.sessionID == sessionID else {
        throw OhMyMacEngineError.invalidArgument("无效或过期的空间透镜会话：\(sessionID)")
      }
      let rawNodes = (spaceLensMock.levelsByPath[normalized] ?? []).filter { node in
        !spaceLensMock.prunedPaths.contains(node.path)
      }
      let effectiveLimit = Int(limit == 0 ? 40 : min(limit, 200))
      let total = rawNodes.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let nodes = applyMockLimit(
        rawNodes, currentPath: normalized, total: total, limit: effectiveLimit)
      let breadcrumbs = buildMockBreadcrumbs(rootPath: active.rootPath, currentPath: normalized)
      let parentPath: String? =
        normalized == active.rootPath
        ? nil
        : URL(fileURLWithPath: normalized).deletingLastPathComponent().path
      return SpaceLensLevelView(
        sessionID: sessionID,
        currentPath: normalized,
        parentPath: parentPath,
        breadcrumbs: breadcrumbs,
        totalBytes: total,
        nodes: nodes
      )
    }
  }

  /// 在模拟空间透镜会话中剪枝已移入废纸篓的路径（祖先与子孙去重）并按失败数写入操作历史事件。
  public func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String],
    failedCount: UInt32
  ) throws -> SpaceLensSessionSummary {
    let (updatedSummary, freedBytes, prunedCount) = try spaceLensMock.lock.withLock {
      () -> (SpaceLensSessionSummary, UInt64, UInt32) in
      guard let active = spaceLensMock.summary, active.sessionID == sessionID else {
        throw OhMyMacEngineError.invalidArgument("无效或过期的空间透镜会话：\(sessionID)")
      }
      let dedupedTargets = deduplicateMockPrunePaths(removedPaths)
      var freed: UInt64 = 0
      var count: UInt32 = 0
      for target in dedupedTargets {
        guard !isAlreadyPrunedOrUnderPruned(target) else { continue }
        if let matched = findMockNode(path: target, in: spaceLensMock.levelsByPath) {
          spaceLensMock.prunedPaths.insert(target)
          freed = freed &+ matched.sizeBytes
          count &+= 1
          subtractMockAncestors(from: target, delta: matched.sizeBytes)
        }
      }
      let vb = active.volumeBreakdown
      let reclaimed = min(freed, vb.usedBytes)
      let updatedBreakdown = SpaceVolumeBreakdown(
        volumePath: vb.volumePath,
        totalBytes: vb.totalBytes,
        usedBytes: vb.usedBytes &- reclaimed,
        availableBytes: min(vb.totalBytes, vb.availableBytes &+ reclaimed),
        purgeableBytes: vb.purgeableBytes,
        userBytes: vb.userBytes &- min(reclaimed, vb.userBytes),
        appsBytes: vb.appsBytes,
        systemBytes: vb.systemBytes
      )
      let next = SpaceLensSessionSummary(
        sessionID: active.sessionID,
        rootPath: active.rootPath,
        totalScannedBytes: active.totalScannedBytes &- min(freed, active.totalScannedBytes),
        totalFiles: active.totalFiles &- min(UInt64(count), active.totalFiles),
        totalDirectories: active.totalDirectories,
        restrictedDirCount: active.restrictedDirCount,
        hardlinkDedupCount: active.hardlinkDedupCount,
        durationMs: active.durationMs,
        volumeBreakdown: updatedBreakdown,
        scannedAtEpochSecs: active.scannedAtEpochSecs
      )
      spaceLensMock.summary = next
      return (next, freed, count)
    }

    if prunedCount > 0 || failedCount > 0 {
      let status: ActivityStatus =
        failedCount == 0 ? .succeeded : (prunedCount > 0 ? .partial : .failed)
      _ = try? recordActivity(
        NewActivityEvent(
          module: .spaceLens,
          action: "space_lens_trash",
          title: "空间透镜安全清理（\(prunedCount) 项）",
          detail: "根目录：\(updatedSummary.rootPath)",
          reclaimedBytes: freedBytes,
          itemCount: prunedCount &+ failedCount,
          status: status
        )
      )
    }
    return updatedSummary
  }

  /// 返回模拟空间透镜当前活跃会话的最新统计摘要。
  public func spaceLensSessionSummary() -> SpaceLensSessionSummary? {
    spaceLensMock.lock.withLock { spaceLensMock.summary }
  }

  /// 在跨模块文件移除或云盘驱逐时静默裁剪模拟空间透镜目录树与会话摘要而不写活动日志。
  func pruneMockSpaceLensSilently(removedPaths: [String]) {
    spaceLensMock.lock.withLock {
      guard let active = spaceLensMock.summary else { return }
      let dedupedTargets = deduplicateMockPrunePaths(removedPaths)
      var freed: UInt64 = 0
      var count: UInt32 = 0
      for target in dedupedTargets {
        guard !isAlreadyPrunedOrUnderPruned(target) else { continue }
        if let matched = findMockNode(path: target, in: spaceLensMock.levelsByPath) {
          spaceLensMock.prunedPaths.insert(target)
          freed = freed &+ matched.sizeBytes
          count &+= 1
          subtractMockAncestors(from: target, delta: matched.sizeBytes)
        }
      }
      guard count > 0 else { return }
      let vb = active.volumeBreakdown
      let reclaimed = min(freed, vb.usedBytes)
      let updatedBreakdown = SpaceVolumeBreakdown(
        volumePath: vb.volumePath,
        totalBytes: vb.totalBytes,
        usedBytes: vb.usedBytes &- reclaimed,
        availableBytes: min(vb.totalBytes, vb.availableBytes &+ reclaimed),
        purgeableBytes: vb.purgeableBytes,
        userBytes: vb.userBytes &- min(reclaimed, vb.userBytes),
        appsBytes: vb.appsBytes,
        systemBytes: vb.systemBytes
      )
      spaceLensMock.summary = SpaceLensSessionSummary(
        sessionID: active.sessionID,
        rootPath: active.rootPath,
        totalScannedBytes: active.totalScannedBytes &- min(freed, active.totalScannedBytes),
        totalFiles: active.totalFiles &- min(UInt64(count), active.totalFiles),
        totalDirectories: active.totalDirectories,
        restrictedDirCount: active.restrictedDirCount,
        hardlinkDedupCount: active.hardlinkDedupCount,
        durationMs: active.durationMs,
        volumeBreakdown: updatedBreakdown,
        scannedAtEpochSecs: active.scannedAtEpochSecs
      )
    }
  }

  /// 折叠路径尾部的全部多余斜杠以便于模拟层级表查找。
  private func normalizeSpacePath(_ raw: String) -> String {
    var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    while trimmed.count > 1 && trimmed.hasSuffix("/") {
      trimmed.removeLast()
    }
    return trimmed
  }

  /// 剔除待剪枝路径集合中已被其他待剪枝祖先覆盖的重复子孙路径。
  private func deduplicateMockPrunePaths(_ rawPaths: [String]) -> [String] {
    let unique = Array(Set(rawPaths.map(normalizeSpacePath))).sorted()
    return unique.filter { candidate in
      !unique.contains { other in
        other != candidate && isMockAncestor(other, of: candidate)
      }
    }
  }

  /// 判断目标路径本身或其任一祖先目录是否已处于模拟已剪枝集合中。
  private func isAlreadyPrunedOrUnderPruned(_ target: String) -> Bool {
    spaceLensMock.prunedPaths.contains { existing in
      existing == target || isMockAncestor(existing, of: target)
    }
  }

  /// 判断路径是否为候选路径的严格祖先目录。
  private func isMockAncestor(_ ancestor: String, of candidate: String) -> Bool {
    let prefix = ancestor == "/" ? "/" : "\(ancestor)/"
    return candidate.hasPrefix(prefix)
  }

  /// 在模拟层级表中查找指定绝对路径对应的节点。
  private func findMockNode(
    path: String,
    in levels: [String: [SpaceLensNode]]
  ) -> SpaceLensNode? {
    for nodes in levels.values {
      if let found = nodes.first(where: { $0.path == path && $0.kind != .otherAggregated }) {
        return found
      }
    }
    return nil
  }

  /// 将剪枝扣减量向上同步至模拟层级表中所有祖先目录节点的大小字段。
  private func subtractMockAncestors(from targetPath: String, delta: UInt64) {
    guard delta > 0 else { return }
    var cursor = URL(fileURLWithPath: targetPath).deletingLastPathComponent().path
    while !cursor.isEmpty && cursor != "/" {
      let parentDir = URL(fileURLWithPath: cursor).deletingLastPathComponent().path
      if var siblings = spaceLensMock.levelsByPath[parentDir],
        let idx = siblings.firstIndex(where: { $0.path == cursor })
      {
        let old = siblings[idx]
        siblings[idx] = SpaceLensNode(
          id: old.id, name: old.name, path: old.path, parentPath: old.parentPath,
          kind: old.kind, sizeBytes: old.sizeBytes &- min(delta, old.sizeBytes),
          apparentSizeBytes: old.apparentSizeBytes &- min(delta, old.apparentSizeBytes),
          itemCount: old.itemCount, shareOfParent: old.shareOfParent,
          isProtected: old.isProtected, protectionReason: old.protectionReason,
          isRestricted: old.isRestricted, hasChildren: old.hasChildren,
          modifiedEpochSecs: old.modifiedEpochSecs
        )
        spaceLensMock.levelsByPath[parentDir] = siblings
      }
      if parentDir == cursor { break }
      cursor = parentDir
    }
  }

  /// 按单层上限排序裁剪模拟节点并按需合并生成尾部聚合节点。
  private func applyMockLimit(
    _ rawNodes: [SpaceLensNode],
    currentPath: String,
    total: UInt64,
    limit: Int
  ) -> [SpaceLensNode] {
    let sorted = rawNodes.sorted { lhs, rhs in
      if lhs.kind == .otherAggregated { return false }
      if rhs.kind == .otherAggregated { return true }
      return lhs.sizeBytes != rhs.sizeBytes ? lhs.sizeBytes > rhs.sizeBytes : lhs.name < rhs.name
    }
    let recalcShare: (SpaceLensNode) -> SpaceLensNode = { node in
      let share = total > 0 ? Double(node.sizeBytes) / Double(total) : 0
      return SpaceLensNode(
        id: node.id, name: node.name, path: node.path, parentPath: node.parentPath,
        kind: node.kind, sizeBytes: node.sizeBytes, apparentSizeBytes: node.apparentSizeBytes,
        itemCount: node.itemCount, shareOfParent: share, isProtected: node.isProtected,
        protectionReason: node.protectionReason, isRestricted: node.isRestricted,
        hasChildren: node.hasChildren, modifiedEpochSecs: node.modifiedEpochSecs
      )
    }
    guard sorted.count > limit else {
      return sorted.map(recalcShare)
    }
    let top = sorted.prefix(limit).map(recalcShare)
    let tail = sorted.dropFirst(limit)
    let tailSize = tail.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let tailCount = tail.reduce(UInt64(0)) {
      $0 &+ ($1.kind == .otherAggregated ? $1.itemCount : 1)
    }
    let other = SpaceLensNode(
      id: "other:\(currentPath)",
      name: "Other (\(tailCount) items)",
      path: currentPath,
      parentPath: currentPath,
      kind: .otherAggregated,
      sizeBytes: tailSize,
      itemCount: tailCount,
      shareOfParent: total > 0 ? Double(tailSize) / Double(total) : 0
    )
    return top + [other]
  }

  /// 构造从模拟会话根目录延伸至目标目录的有序面包屑链。
  private func buildMockBreadcrumbs(
    rootPath: String,
    currentPath: String
  ) -> [SpaceLensBreadcrumb] {
    let rootName = URL(fileURLWithPath: rootPath).lastPathComponent
    var crumbs = [SpaceLensBreadcrumb(name: rootName.isEmpty ? "/" : rootName, path: rootPath)]
    guard currentPath != rootPath else { return crumbs }
    let prefix = rootPath == "/" ? "/" : "\(rootPath)/"
    guard currentPath.hasPrefix(prefix) else { return crumbs }
    let relative = String(currentPath.dropFirst(prefix.count))
    var cursor = rootPath
    for segment in relative.split(separator: "/") {
      let part = String(segment)
      cursor = cursor == "/" ? "/\(part)" : "\(cursor)/\(part)"
      crumbs.append(SpaceLensBreadcrumb(name: part, path: cursor))
    }
    return crumbs
  }
}
