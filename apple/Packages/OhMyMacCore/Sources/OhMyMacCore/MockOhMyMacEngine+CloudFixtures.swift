// 为模拟引擎提供 iCloud Drive 与第三方 FileProvider 云盘的确定性扫描夹具与可控状态。

import Foundation

/// 维护模拟引擎中云盘扫描报告、受限目录模拟与同步延迟配置的可变状态容器。
public final class MockCloudState: @unchecked Sendable {
  let lock = NSLock()
  var customReport: CloudScanReport?
  var isEmptyScenario = false
  var restrictedDirCount: UInt32 = 0
  var scanCallCount = 0

  /// 初始化默认模拟云盘状态容器。
  public init() {}

  /// 将模拟云盘状态切换为空数据场景。
  public func configureEmpty() {
    lock.withLock {
      isEmptyScenario = true
      customReport = CloudScanReport()
      restrictedDirCount = 0
    }
  }

  /// 覆写模拟云盘扫描返回的完整报告数据。
  public func configure(report: CloudScanReport?, restrictedDirCount: UInt32 = 0) {
    lock.withLock {
      isEmptyScenario = false
      customReport = report
      self.restrictedDirCount = restrictedDirCount
    }
  }

  /// 返回模拟云盘扫描接口累计被调用的次数。
  public func scanCalls() -> Int {
    lock.withLock { scanCallCount }
  }
}

extension MockOhMyMacEngine {
  private static let fixedCloudEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单测使用的确定性云盘时间戳

  /// 构造覆盖 iCloud Drive、Google Drive、OneDrive 与 Dropbox 混合本地及占位文件的确定性样本报告。
  public static func makeSampleCloudReport(restrictedDirCount: UInt32 = 0) -> CloudScanReport {
    let items = makeSampleCloudItems()
    let providers = makeSampleCloudProviders()
    let totalLocal = providers.reduce(UInt64(0)) { $0 &+ $1.localPhysicalBytes }
    let totalCloudOnly = providers.reduce(UInt64(0)) { $0 &+ $1.cloudOnlyLogicalBytes }
    let totalDownloaded = providers.reduce(UInt64(0)) { $0 &+ $1.downloadedFileCount }
    let totalDataless = providers.reduce(UInt64(0)) { $0 &+ $1.datalessFileCount }
    var warnings: [String] = []
    if restrictedDirCount > 0 {
      warnings.append(
        "Skipped \(restrictedDirCount) restricted cloud directory(s) without Full Disk Access")
    }
    return CloudScanReport(
      providers: providers,
      items: items,
      totalLocalPhysicalBytes: totalLocal,
      totalCloudOnlyLogicalBytes: totalCloudOnly,
      totalDownloadedFiles: totalDownloaded,
      totalDatalessFiles: totalDataless,
      restrictedDirCount: restrictedDirCount,
      warnings: warnings,
      durationMs: 34
    )
  }

  /// 模拟异步执行零回拉云盘只读元数据扫描并应用请求过滤参数。
  public func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(simulatedDelayMs, 60)))
    }
    if let opID = operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw CancellationError()
    }
    if let scanError {
      throw OhMyMacEngineError.operationFailed(scanError)
    }

    let snapshot = cloudMock.lock.withLock { () -> (CloudScanReport?, Bool, UInt32) in
      cloudMock.scanCallCount += 1
      return (cloudMock.customReport, cloudMock.isEmptyScenario, cloudMock.restrictedDirCount)
    }

    let baseReport: CloudScanReport
    if snapshot.1 {
      baseReport = CloudScanReport()
    } else if let custom = snapshot.0 {
      baseReport = custom
    } else {
      baseReport = Self.makeSampleCloudReport(restrictedDirCount: snapshot.2)
    }

    return Self.filterMockCloudReport(baseReport, request: request)
  }

  /// 对模拟云盘报告应用提供方、体积、闲置天数与占位态过滤并重算汇总。
  private static func filterMockCloudReport(
    _ report: CloudScanReport,
    request: CloudScanRequest
  ) -> CloudScanReport {
    let providers = report.providers.filter { summary in
      request.providerFilter == nil || request.providerFilter == summary.provider
    }
    let filteredItems = report.items.filter { item in
      if let filter = request.providerFilter, item.provider != filter {
        return false
      }
      if item.isDataless && !request.includeDataless {
        return false
      }
      let effectiveSize = item.isDataless ? item.logicalBytes : item.physicalBytes
      if effectiveSize < request.minSizeBytes {
        return false
      }
      if request.minAgeDays > 0 && item.ageDays < request.minAgeDays {
        return false
      }
      return true
    }
    let limit = request.maxItems == 0 ? 500 : Int(min(request.maxItems, 5_000))
    let bounded = Array(filteredItems.prefix(limit))
    return CloudScanReport(
      providers: providers,
      items: bounded,
      totalLocalPhysicalBytes: providers.reduce(UInt64(0)) { $0 &+ $1.localPhysicalBytes },
      totalCloudOnlyLogicalBytes: providers.reduce(UInt64(0)) { $0 &+ $1.cloudOnlyLogicalBytes },
      totalDownloadedFiles: providers.reduce(UInt64(0)) { $0 &+ $1.downloadedFileCount },
      totalDatalessFiles: providers.reduce(UInt64(0)) { $0 &+ $1.datalessFileCount },
      restrictedDirCount: report.restrictedDirCount,
      warnings: report.warnings,
      durationMs: report.durationMs
    )
  }

  /// 构造四个主流云盘提供方的确定性挂载卷统计样本。
  private static func makeSampleCloudProviders() -> [CloudProviderSummary] {
    [
      CloudProviderSummary(
        provider: .iCloudDrive,
        displayName: "iCloud Drive",
        mountPath: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs",
        downloadedFileCount: 18,
        datalessFileCount: 42,
        localPhysicalBytes: 6_840_000_000,
        cloudOnlyLogicalBytes: 14_200_000_000,
        totalLogicalBytes: 21_040_000_000,
        supportsSafeEviction: true
      ),
      CloudProviderSummary(
        provider: .googleDrive,
        displayName: "Google Drive (work@example.com)",
        mountPath: "/Users/demo/Library/CloudStorage/GoogleDrive-work@example.com",
        downloadedFileCount: 12,
        datalessFileCount: 86,
        localPhysicalBytes: 4_120_000_000,
        cloudOnlyLogicalBytes: 38_500_000_000,
        totalLogicalBytes: 42_620_000_000,
        supportsSafeEviction: false
      ),
      CloudProviderSummary(
        provider: .oneDrive,
        displayName: "OneDrive (Personal)",
        mountPath: "/Users/demo/Library/CloudStorage/OneDrive-Personal",
        downloadedFileCount: 7,
        datalessFileCount: 29,
        localPhysicalBytes: 1_960_000_000,
        cloudOnlyLogicalBytes: 9_400_000_000,
        totalLogicalBytes: 11_360_000_000,
        supportsSafeEviction: false
      ),
      CloudProviderSummary(
        provider: .dropbox,
        displayName: "Dropbox",
        mountPath: "/Users/demo/Library/CloudStorage/Dropbox",
        downloadedFileCount: 5,
        datalessFileCount: 31,
        localPhysicalBytes: 1_280_000_000,
        cloudOnlyLogicalBytes: 18_700_000_000,
        totalLogicalBytes: 19_980_000_000,
        supportsSafeEviction: false
      ),
    ]
  }

  /// 构造包含本地已下载大文件与零本地占用云端占位符的确定性文件列表样本。
  private static func makeSampleCloudItems() -> [CloudStorageItem] {
    makeSampleLocalCloudItems() + makeSampleDatalessCloudItems()
  }

  /// 构造本地已下载的 iCloud Drive、Google Drive、OneDrive 与 Dropbox 大文件样本。
  private static func makeSampleLocalCloudItems() -> [CloudStorageItem] {
    [
      CloudStorageItem(
        id: "cloud:icloud_drive:sample01",
        provider: .iCloudDrive,
        displayName: "Keynote_ProductLaunch_4K.mov",
        path:
          "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Videos/Keynote_ProductLaunch_4K.mov",
        relativePath: "Videos/Keynote_ProductLaunch_4K.mov",
        logicalBytes: 3_420_000_000,
        physicalBytes: 3_420_000_000,
        isDataless: false,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 110 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 120 * 86_400,
        ageDays: 110,
        supportsSafeEviction: true
      ),
      CloudStorageItem(
        id: "cloud:google_drive:sample02",
        provider: .googleDrive,
        displayName: "DesignSystem_Assets_Archive.zip",
        path:
          "/Users/demo/Library/CloudStorage/GoogleDrive-work@example.com/My Drive/Design/DesignSystem_Assets_Archive.zip",
        relativePath: "My Drive/Design/DesignSystem_Assets_Archive.zip",
        logicalBytes: 2_680_000_000,
        physicalBytes: 2_680_000_000,
        isDataless: false,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 75 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 80 * 86_400,
        ageDays: 75,
        supportsSafeEviction: false
      ),
      CloudStorageItem(
        id: "cloud:icloud_drive:sample03",
        provider: .iCloudDrive,
        displayName: "Annual_Review_2025_Final.key",
        path:
          "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Presentations/Annual_Review_2025_Final.key",
        relativePath: "Presentations/Annual_Review_2025_Final.key",
        logicalBytes: 1_850_000_000,
        physicalBytes: 1_850_000_000,
        isDataless: false,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 64 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 65 * 86_400,
        ageDays: 64,
        supportsSafeEviction: true
      ),
      CloudStorageItem(
        id: "cloud:onedrive:sample04",
        provider: .oneDrive,
        displayName: "Q4_Financial_Models_Backup.xlsx",
        path:
          "/Users/demo/Library/CloudStorage/OneDrive-Personal/Finance/Q4_Financial_Models_Backup.xlsx",
        relativePath: "Finance/Q4_Financial_Models_Backup.xlsx",
        logicalBytes: 1_120_000_000,
        physicalBytes: 1_120_000_000,
        isDataless: false,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 48 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 50 * 86_400,
        ageDays: 48,
        supportsSafeEviction: false
      ),
      CloudStorageItem(
        id: "cloud:dropbox:sample05",
        provider: .dropbox,
        displayName: "Podcast_Studio_Raw_Tracks.tar",
        path: "/Users/demo/Library/CloudStorage/Dropbox/Media/Podcast_Studio_Raw_Tracks.tar",
        relativePath: "Media/Podcast_Studio_Raw_Tracks.tar",
        logicalBytes: 940_000_000,
        physicalBytes: 940_000_000,
        isDataless: false,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 92 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 95 * 86_400,
        ageDays: 92,
        supportsSafeEviction: false
      ),
      CloudStorageItem(
        id: "cloud:icloud_drive:sample06",
        provider: .iCloudDrive,
        displayName: "Draft_Spec_PendingUpload.pages",
        path:
          "/Users/demo/Library/Mobile Documents/com~apple~Pages/Documents/Draft_Spec_PendingUpload.pages",
        relativePath: "Pages/Documents/Draft_Spec_PendingUpload.pages",
        logicalBytes: 620_000_000,
        physicalBytes: 620_000_000,
        isDataless: false,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 2 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 2 * 86_400,
        ageDays: 2,
        supportsSafeEviction: true
      ),
    ]
  }

  /// 构造零本地物理占用的云端 dataless 占位文件样本。
  private static func makeSampleDatalessCloudItems() -> [CloudStorageItem] {
    [
      CloudStorageItem(
        id: "cloud:google_drive:sample07",
        provider: .googleDrive,
        displayName: "Training_Video_Master_8K.prores",
        path:
          "/Users/demo/Library/CloudStorage/GoogleDrive-work@example.com/Shared drives/Video/Training_Video_Master_8K.prores",
        relativePath: "Shared drives/Video/Training_Video_Master_8K.prores",
        logicalBytes: 18_400_000_000,
        physicalBytes: 0,
        isDataless: true,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 140 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 145 * 86_400,
        ageDays: 140,
        supportsSafeEviction: false
      ),
      CloudStorageItem(
        id: "cloud:icloud_drive:sample08",
        provider: .iCloudDrive,
        displayName: "Archive_Photos_2023.zip",
        path:
          "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Archive/.Archive_Photos_2023.zip.icloud",
        relativePath: "Archive/Archive_Photos_2023.zip",
        logicalBytes: 6_800_000_000,
        physicalBytes: 0,
        isDataless: true,
        lastAccessedEpochSecs: fixedCloudEpochSecs - 210 * 86_400,
        modifiedEpochSecs: fixedCloudEpochSecs - 210 * 86_400,
        ageDays: 210,
        supportsSafeEviction: false
      ),
    ]
  }
}
