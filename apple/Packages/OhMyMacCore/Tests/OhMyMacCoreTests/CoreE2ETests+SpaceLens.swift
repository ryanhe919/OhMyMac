// 验证 Swift 经由 UniFFI 调用真实 Rust 空间透镜引擎完成扫描、懒加载查询与剪枝活动落盘闭环。

import Darwin
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证真实 RustOhMyMacEngine 在隔离临时目录上完成空间透镜扫描、下钻查询与剪枝闭环。
  @Test("UniFFI Space Lens E2E scans temp tree, queries Top-N levels, prunes, and logs activity")
  func uniffiSpaceLensScanQueryPruneRoundTrip() async throws {
    let fm = FileManager.default
    let rawSandbox = fm.temporaryDirectory
      .appendingPathComponent("omm-e2e-spacelens-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: rawSandbox, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: rawSandbox) }

    let canonicalPath: String = rawSandbox.path.withCString { cPath in
      guard let resolved = Darwin.realpath(cPath, nil) else {
        return rawSandbox.path
      }
      defer { free(resolved) }
      return String(cString: resolved)
    }
    let sandboxURL = URL(fileURLWithPath: canonicalPath, isDirectory: true)
    let mediaDir = sandboxURL.appendingPathComponent("Media", isDirectory: true)
    let gitDir = sandboxURL.appendingPathComponent(".git", isDirectory: true)
    try fm.createDirectory(at: mediaDir, withIntermediateDirectories: true)
    try fm.createDirectory(at: gitDir, withIntermediateDirectories: true)
    try Data("ref: refs/heads/main\n".utf8).write(to: gitDir.appendingPathComponent("HEAD"))

    for idx in 1...6 {
      let payload = Data(repeating: UInt8(idx), count: idx * 4_096)
      try payload.write(to: mediaDir.appendingPathComponent("clip_\(idx).bin"))
    }
    let bigArchive = sandboxURL.appendingPathComponent("archive.bin")
    try Data(repeating: 0x42, count: 65_536).write(to: bigArchive)

    let engine = try RustOhMyMacEngine(inMemory: true)
    let eventsBox = Mutex<[ScanProgressEvent]>([])
    let summary = try await engine.scanSpaceLens(
      rootPath: sandboxURL.path,
      operationID: "swift-e2e-spacelens"
    ) { event in
      eventsBox.withLock { $0.append(event) }
    }

    #expect(summary.rootPath == sandboxURL.path)
    #expect(summary.totalScannedBytes >= 65_536)
    #expect(summary.totalFiles >= 8)
    #expect(!eventsBox.withLock { $0 }.isEmpty)

    let rootLevel = try engine.querySpaceLensLevel(
      sessionID: summary.sessionID,
      path: sandboxURL.path,
      limit: 20
    )
    #expect(rootLevel.breadcrumbs.count == 1)
    let gitNode = try #require(rootLevel.nodes.first { $0.name == ".git" })
    #expect(gitNode.isProtected)
    #expect(!gitNode.canQueueForTrash)

    let mediaLevel = try engine.querySpaceLensLevel(
      sessionID: summary.sessionID,
      path: mediaDir.path,
      limit: 3
    )
    #expect(mediaLevel.breadcrumbs.count == 2)
    #expect(mediaLevel.nodes.count == 4)
    #expect(mediaLevel.nodes.last?.kind == .otherAggregated)

    let afterPrune = try engine.pruneSpaceLensPaths(
      sessionID: summary.sessionID,
      removedPaths: [bigArchive.path],
      failedCount: 1
    )
    #expect(afterPrune.totalScannedBytes < summary.totalScannedBytes)

    let activities = try engine.listActivities(limit: 10, module: .spaceLens)
    #expect(activities.count == 1)
    #expect(activities.first?.status == .partial)
    #expect((activities.first?.reclaimedBytes ?? 0) >= 65_536)
  }
}
