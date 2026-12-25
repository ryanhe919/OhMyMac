// 提供第三方云盘 OAuth 2.0 直连清理的确定性模拟服务与三大云盘测试/视觉回归夹具。

import Foundation

/// 面向界面预览、单元测试与视觉回归快照的确定性内存态第三方云盘直连服务。
public final class MockRemoteCloudService: RemoteCloudServicing, @unchecked Sendable {
  public static let fixedEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单测使用的固定云端基准时间戳
  private static let oneDaySecs: Int64 = 86_400  // 单日秒数换算常量

  private let engine: any OhMyMacEngineProtocol
  private let lock = NSLock()
  private var connectedProviders: Set<RemoteCloudProvider>
  private var authModes: [RemoteCloudProvider: RemoteCloudAuthMode]
  private var officialClientIDs: [RemoteCloudProvider: String]
  private var byoClientIDs: [RemoteCloudProvider: String]
  private var reports: [RemoteCloudProvider: RemoteCloudAnalysisReport]
  private var scanErrorByProvider: [RemoteCloudProvider: String] = [:]
  private var trashFailureIDs: Set<String> = []
  private var failDisconnect = false
  private var simulatedDelayMs: UInt64

  /// 初始化支持预设已连接或全部断连状态的模拟第三方云盘直连服务。
  public init(
    engine: any OhMyMacEngineProtocol = MockOhMyMacEngine(simulatedDelayMs: 0),
    initiallyConnected: Bool = true,
    simulatedDelayMs: UInt64 = 0
  ) {
    self.engine = engine
    self.simulatedDelayMs = simulatedDelayMs
    self.officialClientIDs = [
      .googleDrive: "official-gdrive-client.apps.googleusercontent.com"
    ]
    self.byoClientIDs = [
      .oneDrive: "12345678-1234-1234-1234-1234567890ab",
      .dropbox: "dbxbyoappkey12345",
    ]
    if initiallyConnected {
      self.connectedProviders = Set(RemoteCloudProvider.allCases)
      self.authModes = [
        .googleDrive: .official,
        .oneDrive: .byo,
        .dropbox: .byo,
      ]
      self.reports = Self.makeAllSampleReports()
    } else {
      self.connectedProviders = []
      self.authModes = [:]
      self.reports = [:]
    }
  }

  /// 配置指定提供方扫描失败时的错误消息用于异常分支单测。
  public func setScanError(_ message: String?, for provider: RemoteCloudProvider) {
    lock.withLock {
      if let message {
        scanErrorByProvider[provider] = message
      } else {
        scanErrorByProvider.removeValue(forKey: provider)
      }
    }
  }

  /// 配置在移入回收站时强制失败的远端文件标识集合用于部分失败单测。
  public func setTrashFailureIDs(_ ids: Set<String>) {
    lock.withLock { trashFailureIDs = ids }
  }

  /// 覆写指定提供方的模拟分析报告用于压测与定制场景单测。
  public func setReport(_ report: RemoteCloudAnalysisReport?, for provider: RemoteCloudProvider) {
    lock.withLock {
      if let report {
        reports[provider] = report
        connectedProviders.insert(provider)
      } else {
        reports.removeValue(forKey: provider)
      }
    }
  }

  /// 返回三大第三方云盘的实时连接快照列表。
  public func accountSnapshots() async -> [RemoteCloudAccountSnapshot] {
    lock.withLock {
      RemoteCloudProvider.allCases.map { snapshotLocked(for: $0) }
    }
  }

  /// 查询指定提供方的官方槽位与 BYO Client ID 配置状态。
  public func oauthClientStatus(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    lock.withLock { clientStatusLocked(for: provider) }
  }

  /// 校验并保存模拟服务中指定提供方的公开 BYO Client ID。
  public func saveBYOClientID(
    _ clientID: String,
    for provider: RemoteCloudProvider
  ) throws -> RemoteCloudClientConfigStatus {
    let validated: String
    do {
      validated = try engine.validateRemoteCloudClientID(provider: provider, clientID: clientID)
    } catch {
      throw RemoteCloudError.invalidClientID(CloudTokenRedactor.redactedError(error))
    }
    return lock.withLock {
      byoClientIDs[provider] = validated
      return clientStatusLocked(for: provider)
    }
  }

  /// 清除模拟服务中指定提供方的用户 BYO Client ID。
  public func clearBYOClientID(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    lock.withLock {
      byoClientIDs.removeValue(forKey: provider)
      return clientStatusLocked(for: provider)
    }
  }

  /// 模拟完成指定提供方的 OAuth 2.0 PKCE 授权连接并返回最新账号快照。
  public func connect(provider: RemoteCloudProvider) async throws -> RemoteCloudAccountSnapshot {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(simulatedDelayMs))
    }
    return try lock.withLock {
      let status = clientStatusLocked(for: provider)
      guard status.effectiveMode != .unconfigured else {
        throw RemoteCloudError.clientIDNotConfigured(provider)
      }
      connectedProviders.insert(provider)
      authModes[provider] = status.effectiveMode
      if reports[provider] == nil {
        reports[provider] = Self.makeSampleReport(for: provider)
      }
      return snapshotLocked(for: provider)
    }
  }

  /// 模拟吊销令牌并立即清空该提供方的连接状态与内存分析报告缓存。
  public func disconnectAndRevoke(
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudAccountSnapshot {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(simulatedDelayMs))
    }
    return try lock.withLock {
      connectedProviders.remove(provider)
      authModes.removeValue(forKey: provider)
      reports.removeValue(forKey: provider)
      if failDisconnect {
        throw RemoteCloudError.networkFailure("Simulated revoke failure")
      }
      return snapshotLocked(for: provider)
    }
  }

  /// 模拟分页扫描并返回指定提供方的确定性分析报告。
  public func scanProvider(
    _ provider: RemoteCloudProvider,
    config: RemoteCloudScanConfig
  ) async throws -> RemoteCloudAnalysisReport {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(simulatedDelayMs))
    }
    return try lock.withLock {
      guard connectedProviders.contains(provider) else {
        throw RemoteCloudError.notConnected(provider)
      }
      if let err = scanErrorByProvider[provider] {
        throw RemoteCloudError.networkFailure(err)
      }
      let report = reports[provider] ?? Self.makeSampleReport(for: provider)
      reports[provider] = report
      return report
    }
  }

  /// 模拟将选定远端文件移入云端可逆回收站、同步更新内存报告并记录脱敏操作审计事件。
  public func trashItems(
    _ items: [RemoteCloudFile],
    provider: RemoteCloudProvider
  ) async throws -> RemoteCloudTrashReport {
    if simulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(simulatedDelayMs))
    }
    let result = try lock.withLock { () -> RemoteCloudTrashReport in
      guard connectedProviders.contains(provider) else {
        throw RemoteCloudError.notConnected(provider)
      }
      var outcomes: [RemoteCloudTrashItemOutcome] = []
      var trashedIDs: Set<String> = []
      var trashedCount: UInt32 = 0
      var failedCount: UInt32 = 0
      var reclaimedBytes: UInt64 = 0

      for item in items {
        if trashFailureIDs.contains(item.remoteID) {
          failedCount &+= 1
          outcomes.append(
            RemoteCloudTrashItemOutcome(
              remoteID: item.remoteID,
              name: item.name,
              succeeded: false,
              reclaimedBytes: 0,
              error: "Simulated provider trash error"
            )
          )
        } else {
          trashedCount &+= 1
          reclaimedBytes = reclaimedBytes &+ item.sizeBytes
          trashedIDs.insert(item.remoteID)
          outcomes.append(
            RemoteCloudTrashItemOutcome(
              remoteID: item.remoteID,
              name: item.name,
              succeeded: true,
              reclaimedBytes: item.sizeBytes
            )
          )
        }
      }
      if !trashedIDs.isEmpty, let existing = reports[provider] {
        reports[provider] = Self.applyTrashedIDs(trashedIDs, to: existing)
      }
      return RemoteCloudTrashReport(
        provider: provider,
        outcomes: outcomes,
        trashedCount: trashedCount,
        failedCount: failedCount,
        totalReclaimedBytes: reclaimedBytes
      )
    }

    let status: ActivityStatus =
      result.failedCount == 0
      ? .succeeded : (result.trashedCount > 0 ? .partial : .failed)
    let event = NewActivityEvent(
      module: .cloud,
      action: "remote_cloud_trash",
      title: L10n.tr(
        "cloud.direct.activity.trashTitle",
        provider.displayName,
        Int64(result.trashedCount)
      ),
      detail: L10n.tr(
        "cloud.direct.activity.trashDetail",
        provider.displayName,
        Int64(result.trashedCount),
        Int64(result.failedCount)
      ),
      reclaimedBytes: result.totalReclaimedBytes,
      itemCount: result.trashedCount &+ result.failedCount,
      status: status
    )
    _ = try? engine.recordActivity(event)
    return result
  }

  /// 返回内存中缓存的模拟分析报告。
  public func cachedReport(for provider: RemoteCloudProvider) -> RemoteCloudAnalysisReport? {
    lock.withLock { reports[provider] }
  }

  /// 构造全部三大云盘的确定性样本报告字典。
  public static func makeAllSampleReports() -> [RemoteCloudProvider: RemoteCloudAnalysisReport] {
    [
      .googleDrive: makeSampleReport(for: .googleDrive),
      .oneDrive: makeSampleReport(for: .oneDrive),
      .dropbox: makeSampleReport(for: .dropbox),
    ]
  }

  /// 构造单个第三方云盘包含配额、大文件、陈旧文件、双模重复分组与回收站的样本报告。
  public static func makeSampleReport(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudAnalysisReport {
    switch provider {
    case .googleDrive: makeGoogleDriveSampleReport()
    case .oneDrive: makeOneDriveSampleReport()
    case .dropbox: makeDropboxSampleReport()
    }
  }

  /// 在持锁状态下构造指定提供方的 OAuth Client ID 状态。
  private func clientStatusLocked(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    let desc = engine.remoteCloudOAuthDescriptor(provider: provider)
    return RemoteCloudClientConfigStatus(
      provider: provider,
      officialClientID: officialClientIDs[provider],
      byoClientID: byoClientIDs[provider],
      redirectURI: desc.redirectURI
    )
  }

  /// 在持锁状态下构造指定提供方的账号状态快照。
  private func snapshotLocked(for provider: RemoteCloudProvider) -> RemoteCloudAccountSnapshot {
    let config = clientStatusLocked(for: provider)
    let connected = connectedProviders.contains(provider)
    let report = connected ? reports[provider] : nil
    let mode = connected ? (authModes[provider] ?? config.effectiveMode) : config.effectiveMode
    return RemoteCloudAccountSnapshot(
      provider: provider,
      isConnected: connected,
      authMode: mode,
      accountEmail: report?.quota.accountEmail ?? "",
      accountDisplayName: report?.quota.accountDisplayName ?? "",
      quota: report?.quota,
      clientConfig: config,
      lastScannedEpochSecs: report != nil ? Self.fixedEpochSecs : nil
    )
  }

  /// 将已移入云端回收站的条目从活跃大旧与重复分组中移至回收站列表并重算统计。
  private static func applyTrashedIDs(
    _ trashedIDs: Set<String>,
    to report: RemoteCloudAnalysisReport
  ) -> RemoteCloudAnalysisReport {
    var movedFiles: [RemoteCloudFile] = []
    var seenMoved: Set<String> = []
    let allActive =
      report.largeFiles
      + report.staleFiles
      + report.duplicateGroups.flatMap(\.files)
    for file in allActive
    where trashedIDs.contains(file.remoteID) && seenMoved.insert(file.remoteID).inserted {
      movedFiles.append(
        RemoteCloudFile(
          remoteID: file.remoteID,
          provider: file.provider,
          name: file.name,
          pathDisplay: file.pathDisplay,
          sizeBytes: file.sizeBytes,
          modifiedEpochSecs: file.modifiedEpochSecs,
          ageDays: file.ageDays,
          contentHash: file.contentHash,
          mimeType: file.mimeType,
          isTrashed: true,
          webURL: file.webURL
        )
      )
    }
    let nextLarge = report.largeFiles.filter { !trashedIDs.contains($0.remoteID) }
    let nextStale = report.staleFiles.filter { !trashedIDs.contains($0.remoteID) }
    let nextGroups: [RemoteCloudDuplicateGroup] = report.duplicateGroups.compactMap { group in
      let remaining = group.files.filter { !trashedIDs.contains($0.remoteID) }
      guard remaining.count >= 2 else { return nil }
      let reclaimable = group.sizeBytes &* UInt64(remaining.count - 1)
      return RemoteCloudDuplicateGroup(
        groupID: group.groupID,
        provider: group.provider,
        matchKind: group.matchKind,
        matchKey: group.matchKey,
        sizeBytes: group.sizeBytes,
        reclaimableBytes: reclaimable,
        files: remaining
      )
    }
    let nextTrashed = movedFiles + report.trashedFiles
    let addedTrashBytes = movedFiles.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    return RemoteCloudAnalysisReport(
      provider: report.provider,
      quota: RemoteCloudQuota(
        provider: report.quota.provider,
        accountEmail: report.quota.accountEmail,
        accountDisplayName: report.quota.accountDisplayName,
        usedBytes: report.quota.usedBytes,
        totalBytes: report.quota.totalBytes,
        trashBytes: report.quota.trashBytes &+ addedTrashBytes
      ),
      totalScannedFiles: report.totalScannedFiles,
      totalScannedBytes: report.totalScannedBytes,
      largeFiles: nextLarge,
      staleFiles: nextStale,
      duplicateGroups: nextGroups,
      trashedFiles: nextTrashed,
      reclaimableLargeBytes: nextLarge.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      reclaimableStaleBytes: nextStale.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
      reclaimableDuplicateBytes: nextGroups.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes },
      trashBytes: report.trashBytes &+ addedTrashBytes,
      truncated: report.truncated,
      warnings: report.warnings,
      durationMs: report.durationMs
    )
  }

  /// 描述单条模拟云端文件夹具的紧凑构造规格。
  private struct SampleFileSpec {
    let id: String
    let provider: RemoteCloudProvider
    let name: String
    let path: String
    let size: UInt64
    let ageDays: UInt32
    let hash: String?
    let trashed: Bool

    /// 初始化模拟云端文件夹具构造规格。
    init(
      id: String,
      provider: RemoteCloudProvider,
      name: String,
      path: String,
      size: UInt64,
      ageDays: UInt32,
      hash: String? = nil,
      trashed: Bool = false
    ) {
      self.id = id
      self.provider = provider
      self.name = name
      self.path = path
      self.size = size
      self.ageDays = ageDays
      self.hash = hash
      self.trashed = trashed
    }
  }

  /// 按紧凑构造规格生成单条模拟云端文件记录。
  private static func sampleFile(_ spec: SampleFileSpec) -> RemoteCloudFile {
    RemoteCloudFile(
      remoteID: spec.id,
      provider: spec.provider,
      name: spec.name,
      pathDisplay: spec.path,
      sizeBytes: spec.size,
      modifiedEpochSecs: fixedEpochSecs - Int64(spec.ageDays) * oneDaySecs,
      ageDays: spec.ageDays,
      contentHash: spec.hash,
      isTrashed: spec.trashed
    )
  }

  /// 构造 Google Drive 确定性样本报告。
  private static func makeGoogleDriveSampleReport() -> RemoteCloudAnalysisReport {
    let quota = RemoteCloudQuota(
      provider: .googleDrive,
      accountEmail: "studio.lead@gmail.com",
      accountDisplayName: "Studio Workspace",
      usedBytes: 78_400_000_000,
      totalBytes: 100_000_000_000,
      trashBytes: 3_450_000_000
    )
    let f1 = sampleFile(
      SampleFileSpec(
        id: "gd_001", provider: .googleDrive, name: "Launch_Film_Master_4K.mov",
        path: "My Drive/Video/Launch_Film_Master_4K.mov", size: 4_820_000_000,
        ageDays: 245, hash: "a1b2c3d4e5f60001"
      )
    )
    let f2New = sampleFile(
      SampleFileSpec(
        id: "gd_002", provider: .googleDrive, name: "BrandKit_2025_Final.zip",
        path: "My Drive/Brand/BrandKit_2025_Final.zip", size: 1_240_000_000,
        ageDays: 18, hash: "hash_brandkit_2025"
      )
    )
    let f2Old = sampleFile(
      SampleFileSpec(
        id: "gd_003", provider: .googleDrive, name: "BrandKit_2025_Copy.zip",
        path: "My Drive/Shared/BrandKit_2025_Copy.zip", size: 1_240_000_000,
        ageDays: 210, hash: "hash_brandkit_2025"
      )
    )
    let trash1 = sampleFile(
      SampleFileSpec(
        id: "gd_trash_01", provider: .googleDrive, name: "Old_Prototype_Render.mp4",
        path: "Trash/Old_Prototype_Render.mp4", size: 3_450_000_000, ageDays: 310, trashed: true
      )
    )
    let dupGroup = RemoteCloudDuplicateGroup(
      groupID: "rdup:google_drive:hash:0001", provider: .googleDrive, matchKind: .contentHash,
      matchKey: "hash_brandkit_2025", sizeBytes: 1_240_000_000, reclaimableBytes: 1_240_000_000,
      files: [f2New, f2Old]
    )
    return RemoteCloudAnalysisReport(
      provider: .googleDrive, quota: quota, totalScannedFiles: 642,
      totalScannedBytes: 78_400_000_000, largeFiles: [f1, f2New, f2Old], staleFiles: [f1, f2Old],
      duplicateGroups: [dupGroup], trashedFiles: [trash1],
      reclaimableLargeBytes: f1.sizeBytes + f2New.sizeBytes + f2Old.sizeBytes,
      reclaimableStaleBytes: f1.sizeBytes + f2Old.sizeBytes,
      reclaimableDuplicateBytes: dupGroup.reclaimableBytes, trashBytes: trash1.sizeBytes,
      durationMs: 142
    )
  }

  /// 构造 Microsoft OneDrive 确定性样本报告。
  private static func makeOneDriveSampleReport() -> RemoteCloudAnalysisReport {
    let quota = RemoteCloudQuota(
      provider: .oneDrive,
      accountEmail: "product@outlook.com",
      accountDisplayName: "OneDrive Personal",
      usedBytes: 412_000_000_000,
      totalBytes: 1_000_000_000_000,
      trashBytes: 1_180_000_000
    )
    let f1 = sampleFile(
      SampleFileSpec(
        id: "od_001", provider: .oneDrive, name: "Annual_Board_Archive_2024.pptx",
        path: "/Finance/Board/Annual_Board_Archive_2024.pptx", size: 860_000_000,
        ageDays: 390, hash: "qxh_board_2024"
      )
    )
    let f2New = sampleFile(
      SampleFileSpec(
        id: "od_002", provider: .oneDrive, name: "Quarterly_Forecast.xlsx",
        path: "/Finance/2025/Quarterly_Forecast.xlsx", size: 320_000_000, ageDays: 12
      )
    )
    let f2Old = sampleFile(
      SampleFileSpec(
        id: "od_003", provider: .oneDrive, name: "Quarterly_Forecast.xlsx",
        path: "/Desktop Backup/Quarterly_Forecast.xlsx", size: 320_000_000, ageDays: 260
      )
    )
    let trash1 = sampleFile(
      SampleFileSpec(
        id: "od_trash_01", provider: .oneDrive, name: "Legacy_VM_Snapshot.vhdx",
        path: "/Recycle Bin/Legacy_VM_Snapshot.vhdx", size: 1_180_000_000, ageDays: 420,
        trashed: true
      )
    )
    let dupGroup = RemoteCloudDuplicateGroup(
      groupID: "rdup:onedrive:name_size:0002", provider: .oneDrive, matchKind: .nameAndSize,
      matchKey: "quarterly_forecast.xlsx", sizeBytes: 320_000_000, reclaimableBytes: 320_000_000,
      files: [f2New, f2Old]
    )
    return RemoteCloudAnalysisReport(
      provider: .oneDrive, quota: quota, totalScannedFiles: 418,
      totalScannedBytes: 412_000_000_000, largeFiles: [f1, f2New, f2Old], staleFiles: [f1, f2Old],
      duplicateGroups: [dupGroup], trashedFiles: [trash1],
      reclaimableLargeBytes: f1.sizeBytes + f2New.sizeBytes + f2Old.sizeBytes,
      reclaimableStaleBytes: f1.sizeBytes + f2Old.sizeBytes,
      reclaimableDuplicateBytes: dupGroup.reclaimableBytes, trashBytes: trash1.sizeBytes,
      durationMs: 118
    )
  }

  /// 构造 Dropbox 确定性样本报告。
  private static func makeDropboxSampleReport() -> RemoteCloudAnalysisReport {
    let quota = RemoteCloudQuota(
      provider: .dropbox,
      accountEmail: "audio.ops@dropbox.test",
      accountDisplayName: "Dropbox Pro",
      usedBytes: 625_000_000_000,
      totalBytes: 2_000_000_000_000,
      trashBytes: 890_000_000
    )
    let f1 = sampleFile(
      SampleFileSpec(
        id: "id:dbx_001", provider: .dropbox, name: "Podcast_Multitrack_Session_Ep42.tar",
        path: "/Audio/Masters/Podcast_Multitrack_Session_Ep42.tar", size: 2_350_000_000,
        ageDays: 295, hash: "dbx_hash_ep42"
      )
    )
    let f2New = sampleFile(
      SampleFileSpec(
        id: "id:dbx_002", provider: .dropbox, name: "RAW_Camera_Roll_SetB.dmg",
        path: "/Camera Uploads/RAW_Camera_Roll_SetB.dmg", size: 740_000_000,
        ageDays: 30, hash: "dbx_hash_raw_setb"
      )
    )
    let f2Old = sampleFile(
      SampleFileSpec(
        id: "id:dbx_003", provider: .dropbox, name: "RAW_Camera_Roll_SetB_Mirror.dmg",
        path: "/Archive/Mirror/RAW_Camera_Roll_SetB_Mirror.dmg", size: 740_000_000,
        ageDays: 335, hash: "dbx_hash_raw_setb"
      )
    )
    let trash1 = sampleFile(
      SampleFileSpec(
        id: "id:dbx_trash_01", provider: .dropbox, name: "Export_Draft_Audio.wav",
        path: "/Deleted/Export_Draft_Audio.wav", size: 890_000_000, ageDays: 220, trashed: true
      )
    )
    let dupGroup = RemoteCloudDuplicateGroup(
      groupID: "rdup:dropbox:hash:0003", provider: .dropbox, matchKind: .contentHash,
      matchKey: "dbx_hash_raw_setb", sizeBytes: 740_000_000, reclaimableBytes: 740_000_000,
      files: [f2New, f2Old]
    )
    return RemoteCloudAnalysisReport(
      provider: .dropbox, quota: quota, totalScannedFiles: 529,
      totalScannedBytes: 625_000_000_000, largeFiles: [f1, f2New, f2Old], staleFiles: [f1, f2Old],
      duplicateGroups: [dupGroup], trashedFiles: [trash1],
      reclaimableLargeBytes: f1.sizeBytes + f2New.sizeBytes + f2Old.sizeBytes,
      reclaimableStaleBytes: f1.sizeBytes + f2Old.sizeBytes,
      reclaimableDuplicateBytes: dupGroup.reclaimableBytes, trashBytes: trash1.sizeBytes,
      durationMs: 96
    )
  }
}
