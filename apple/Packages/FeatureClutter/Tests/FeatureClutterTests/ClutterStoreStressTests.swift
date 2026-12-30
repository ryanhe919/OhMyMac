// 个人杂乱文件整理工作区高容量下载、重复分组与大旧文件筛选选择性能压测套件。

import FeatureClutter
import Foundation
import OhMyMacCore
import Testing

/// 高容量杂乱整理筛选、分组与批量勾选性能压测套件。
@MainActor
@Suite("Stress: FeatureClutter High-Volume Filtering & Selection")
struct ClutterStoreStressTests {
  private static let downloadItemCount = 2_000  // 压测合成下载条目总数
  private static let duplicateGroupCount = 600  // 压测合成重复文件分组总数
  private static let largeFileItemCount = 1_500  // 压测合成大旧文件条目总数
  private static let maxElapsedSeconds = 2.0  // 全部高容量筛选与选择操作的最大允许耗时上限（秒）

  /// 验证在数千级下载、重复与大旧文件条目下多维筛选、分组与全量安全勾选均在有界耗时内完成。
  @Test("High-volume Downloads, Duplicates, and Large&Old filtering stays bounded under 2s")
  func highVolumeFilteringAndSelectionPerformance() {
    let report = Self.makeStressReport()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    let started = ContinuousClock.now
    store.downloadSourceFilter = .chrome
    store.downloadKindFilter = .installer
    let dlFiltered = store.filteredDownloads

    let dupGroups = store.filteredDuplicateGroups
    store.largeSizeFilter = .over500MB
    store.largeAgeFilter = .over6Months
    store.largeKindFilter = .video
    let largeFiltered = store.filteredLargeOldFiles

    store.activeTab = .duplicates
    store.clearSelection()
    store.selectSafeInCurrentTab()
    let selectedAfterSafe = store.selectedCount
    let elapsed = started.duration(to: .now)
    let elapsedSecs =
      Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18

    #expect(!dlFiltered.isEmpty)
    #expect(dupGroups.count == Self.duplicateGroupCount)
    #expect(!largeFiltered.isEmpty)
    #expect(selectedAfterSafe == Self.duplicateGroupCount * 2)
    #expect(elapsedSecs < Self.maxElapsedSeconds)
  }

  /// 生成包含数千条下载、重复分组与大旧文件的合成高容量杂乱整理扫描报告。
  private static func makeStressReport() -> ClutterScanReport {
    let sources = DownloadSourceKind.allCases
    let dlKinds = DownloadItemKind.allCases
    let downloads = (0..<Self.downloadItemCount).map { idx in
      DownloadClutterItem(
        id: "stress:dl:\(idx)",
        title: "Download-\(idx)-\(dlKinds[idx % dlKinds.count].rawValue).dmg",
        path: "/Users/demo/Downloads/Download-\(idx).dmg",
        sizeBytes: UInt64((idx % 200 + 1) * 1_048_576),
        sourceKind: sources[idx % sources.count],
        sourceLabel: sources[idx % sources.count].rawValue,
        itemKind: dlKinds[idx % dlKinds.count],
        downloadedEpochSecs: 1_760_000_000 - Int64(idx * 60),
        inactiveDays: UInt32(idx % 400),
        isProtected: false
      )
    }

    var duplicates: [CleanupItem] = []
    duplicates.reserveCapacity(Self.duplicateGroupCount * 3)
    for group in 0..<Self.duplicateGroupCount {
      let gid = "dup:stress:\(group)"
      for copy in 0..<3 {
        let isPrimary = copy == 0
        duplicates.append(
          CleanupItem(
            id: "\(gid):\(copy)",
            category: .duplicateFiles,
            subcategory: isPrimary ? "受保护主副本" : "完全重复副本",
            title: "Asset-\(group)-copy\(copy).bin",
            targetPath: "/Users/demo/Data/g\(group)/copy\(copy).bin",
            resourceID: "/Users/demo/Data/g\(group)/copy\(copy).bin",
            sizeBytes: UInt64((group % 50 + 2) * 1_048_576),
            risk: isPrimary ? .protected : .safe,
            action: isPrimary ? .advisoryOnly : .moveToTrash,
            recommendedSelected: !isPrimary,
            reason: "stress test duplicate",
            groupID: gid,
            groupTitle: "Group \(group)",
            isGroupPrimary: isPrimary
          )
        )
      }
    }

    let exts = ["mov", "iso", "zip", "pdf", "wav", "png"]
    let largeOld = (0..<Self.largeFileItemCount).map { idx in
      let ext = exts[idx % exts.count]
      return CleanupItem(
        id: "stress:large:\(idx)",
        category: .largeOldFiles,
        subcategory: "Large (.\(ext))",
        title: "LargeAsset-\(idx).\(ext)",
        targetPath: "/Users/demo/Archive/LargeAsset-\(idx).\(ext)",
        resourceID: "/Users/demo/Archive/LargeAsset-\(idx).\(ext)",
        sizeBytes: UInt64((120 + (idx % 1200)) * 1_048_576),
        inactiveDays: UInt32(30 + (idx % 500)),
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "stress test large old"
      )
    }

    return ClutterScanReport(
      scannedRoots: ["/Users/demo/Downloads", "/Users/demo/Archive"],
      availableVolumes: MockOhMyMacEngine.sampleClutterVolumes,
      downloads: downloads,
      duplicates: duplicates,
      largeOldFiles: largeOld,
      aiClutter: [],
      totalReclaimableBytes: 99_000_000_000,
      warnings: [],
      durationMs: 120,
      scannedAtEpochSecs: 1_766_550_000
    )
  }
}
