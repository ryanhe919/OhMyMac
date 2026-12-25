// 提供第三方云盘饱和算术工具与云端回收站变更后的纯函数分析报告投影扩展。

import Foundation

/// 提供第三方云盘字节与条目计数的防溢出饱和算术工具函数。
public enum RemoteCloudMath {
  /// 执行防回绕的 64 位无符号整数饱和加法。
  public static func saturatingAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
    let (sum, overflow) = lhs.addingReportingOverflow(rhs)
    return overflow ? UInt64.max : sum
  }

  /// 执行防回绕的 32 位无符号整数饱和加法。
  public static func saturatingAdd(_ lhs: UInt32, _ rhs: UInt32) -> UInt32 {
    let (sum, overflow) = lhs.addingReportingOverflow(rhs)
    return overflow ? UInt32.max : sum
  }

  /// 执行防回绕的 64 位无符号整数饱和乘法。
  public static func saturatingMultiply(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
    let (product, overflow) = lhs.multipliedReportingOverflow(by: rhs)
    return overflow ? UInt64.max : product
  }
}

extension RemoteCloudAnalysisReport {
  /// 将已成功移入云端回收站的远端文件标识纯函数投影至当前分析报告并同步更新配额与统计。
  public func applyingTrashedRemoteIDs(
    _ trashedIDs: Set<String>
  ) -> RemoteCloudAnalysisReport {
    guard !trashedIDs.isEmpty else { return self }

    let existingTrashIDs = Set(trashedFiles.map(\.remoteID))
    var movedFiles: [RemoteCloudFile] = []
    var seenMoved: Set<String> = existingTrashIDs
    let allActive = largeFiles + staleFiles + duplicateGroups.flatMap(\.files)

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

    let nextLarge = largeFiles.filter { !trashedIDs.contains($0.remoteID) }
    let nextStale = staleFiles.filter { !trashedIDs.contains($0.remoteID) }
    let nextGroups: [RemoteCloudDuplicateGroup] = duplicateGroups.compactMap { group in
      let remaining = group.files.filter { !trashedIDs.contains($0.remoteID) }
      guard remaining.count >= 2 else { return nil }
      let reclaimable = RemoteCloudMath.saturatingMultiply(
        group.sizeBytes,
        UInt64(remaining.count - 1)
      )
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

    let nextTrashed = movedFiles + trashedFiles
    let addedTrashBytes = movedFiles.reduce(UInt64(0)) {
      RemoteCloudMath.saturatingAdd($0, $1.sizeBytes)
    }
    let nextQuota = RemoteCloudQuota(
      provider: quota.provider,
      accountEmail: quota.accountEmail,
      accountDisplayName: quota.accountDisplayName,
      usedBytes: quota.usedBytes,
      totalBytes: quota.totalBytes,
      trashBytes: RemoteCloudMath.saturatingAdd(quota.trashBytes, addedTrashBytes)
    )

    return RemoteCloudAnalysisReport(
      provider: provider,
      quota: nextQuota,
      totalScannedFiles: totalScannedFiles,
      totalScannedBytes: totalScannedBytes,
      largeFiles: nextLarge,
      staleFiles: nextStale,
      duplicateGroups: nextGroups,
      trashedFiles: nextTrashed,
      reclaimableLargeBytes: nextLarge.reduce(UInt64(0)) {
        RemoteCloudMath.saturatingAdd($0, $1.sizeBytes)
      },
      reclaimableStaleBytes: nextStale.reduce(UInt64(0)) {
        RemoteCloudMath.saturatingAdd($0, $1.sizeBytes)
      },
      reclaimableDuplicateBytes: nextGroups.reduce(UInt64(0)) {
        RemoteCloudMath.saturatingAdd($0, $1.reclaimableBytes)
      },
      trashBytes: RemoteCloudMath.saturatingAdd(trashBytes, addedTrashBytes),
      truncated: truncated,
      warnings: warnings,
      durationMs: durationMs
    )
  }

  /// 返回标记分页或条数已截断并附加去重告警说明的报告副本。
  public func withTruncationWarning(_ warning: String) -> RemoteCloudAnalysisReport {
    var nextWarnings = warnings
    if !warning.isEmpty && !nextWarnings.contains(warning) {
      nextWarnings.append(warning)
    }
    return RemoteCloudAnalysisReport(
      provider: provider,
      quota: quota,
      totalScannedFiles: totalScannedFiles,
      totalScannedBytes: totalScannedBytes,
      largeFiles: largeFiles,
      staleFiles: staleFiles,
      duplicateGroups: duplicateGroups,
      trashedFiles: trashedFiles,
      reclaimableLargeBytes: reclaimableLargeBytes,
      reclaimableStaleBytes: reclaimableStaleBytes,
      reclaimableDuplicateBytes: reclaimableDuplicateBytes,
      trashBytes: trashBytes,
      truncated: true,
      warnings: nextWarnings,
      durationMs: durationMs
    )
  }
}
