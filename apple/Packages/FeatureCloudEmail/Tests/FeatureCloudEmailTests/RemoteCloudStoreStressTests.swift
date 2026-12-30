// 验证 RemoteCloudStore 在 5,000+ 云端文件与大规模重复分组下的过滤、搜索与智能勾选性能预算。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖高容量云端直连报告过滤、搜索与重复保留最新批量勾选的压力与性能测试套件。
@MainActor
@Suite("Stress: RemoteCloudStore High-Volume Filtering & Selection")
struct RemoteCloudStoreStressTests {
  private static let stressFileCount = 5_000  // 压力测试生成的合成云端文件总数
  private static let maxAllowedDurationSeconds: Double = 3.0  // 高容量过滤与批量选择允许的最大耗时预算（秒）

  /// 验证加载 5,000 条大旧文件与 1,000 组重复文件并执行搜索、提供方切换与保留最新勾选的有界耗时。
  @Test("5,000 remote cloud items filter, search, and keep-newest select within budget")
  func highVolumeFilteringAndDuplicateSelection() async {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let service = MockRemoteCloudService(engine: engine, initiallyConnected: true)
    let baseEpoch: Int64 = 1_766_550_000

    var largeFiles: [RemoteCloudFile] = []
    largeFiles.reserveCapacity(Self.stressFileCount)
    var duplicateGroups: [RemoteCloudDuplicateGroup] = []
    duplicateGroups.reserveCapacity(1_000)

    for idx in 0..<Self.stressFileCount {
      let file = RemoteCloudFile(
        remoteID: "stress_gd_\(idx)",
        provider: .googleDrive,
        name: "Archive_Asset_\(idx).mov",
        pathDisplay: "My Drive/Media/Batch_\(idx / 100)/Archive_Asset_\(idx).mov",
        sizeBytes: 120_000_000 &+ UInt64(idx) &* 1_024,
        modifiedEpochSecs: baseEpoch - Int64((idx % 365) * 86_400),
        ageDays: UInt32(idx % 365),
        contentHash: "hash_\(idx / 5)"
      )
      largeFiles.append(file)
      if idx < 2_000 && idx % 2 == 1 {
        let newer = largeFiles[idx]
        let older = largeFiles[idx - 1]
        let ordered =
          newer.modifiedEpochSecs >= older.modifiedEpochSecs ? [newer, older] : [older, newer]
        duplicateGroups.append(
          RemoteCloudDuplicateGroup(
            groupID: "rdup:stress:\(idx)",
            provider: .googleDrive,
            matchKind: .contentHash,
            matchKey: "hash_\(idx)",
            sizeBytes: ordered[0].sizeBytes,
            reclaimableBytes: ordered[0].sizeBytes,
            files: ordered
          )
        )
      }
    }

    let report = RemoteCloudAnalysisReport(
      provider: .googleDrive,
      quota: RemoteCloudQuota(
        provider: .googleDrive,
        accountEmail: "stress@example.com",
        usedBytes: 800_000_000_000,
        totalBytes: 2_000_000_000_000
      ),
      totalScannedFiles: UInt64(Self.stressFileCount),
      totalScannedBytes: largeFiles.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      largeFiles: largeFiles,
      staleFiles: largeFiles.filter { $0.ageDays >= 180 },
      duplicateGroups: duplicateGroups,
      trashedFiles: [],
      reclaimableLargeBytes: largeFiles.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      reclaimableStaleBytes: 0,
      reclaimableDuplicateBytes: duplicateGroups.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    )
    service.setReport(report, for: .googleDrive)

    let store = RemoteCloudStore(
      engine: engine, service: service, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    await store.refreshAccounts()

    let started = ContinuousClock.now
    store.providerFilter = .googleDrive
    #expect(store.filteredLargeFiles.count == Self.stressFileCount)

    store.searchText = "Batch_12"
    let matchedCount = store.filteredLargeFiles.count
    #expect(matchedCount == 100)

    store.searchText = ""
    store.selectedTab = .duplicates
    store.selectRedundantDuplicatesKeepNewest()
    #expect(store.selectedFileIDs.count == 1_000)

    let elapsed = started.duration(to: .now)
    let elapsedSeconds =
      Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
    #expect(elapsedSeconds < Self.maxAllowedDurationSeconds)
  }
}
