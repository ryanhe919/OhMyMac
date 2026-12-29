// 提供杂乱整理模块相似图片与四类杂乱文件的 AI 审核输入构建、缩略图边界控制及安全勾选逻辑。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 汇总杂乱整理单个 AI 审核批次中五档结论等级的数量分布。
public struct ClutterAIVerdictCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }

  /// 初始化杂乱整理 AI 审核结论计数快照。
  public init(
    safe: Int = 0,
    caution: Int = 0,
    keep: Int = 0,
    suspicious: Int = 0,
    uncertain: Int = 0
  ) {
    self.safe = safe
    self.caution = caution
    self.keep = keep
    self.suspicious = suspicious
    self.uncertain = uncertain
  }
}

/// 封装杂乱整理相似照片与文件条目到 AI 审核元数据输入的映射及隐私缩略图限流策略。
public enum ClutterAIReviewSupport {
  public static let maxThumbnailsPerBatch = 6  // 单次相似图片 AI 审核批次允许附带缩略图的最大张数
  public static let downloadsScopeKey = "clutter.downloads"  // 下载目录标签页独立 AI 审核作用域键
  public static let duplicatesScopeKey = "clutter.duplicates"  // 重复文件标签页独立 AI 审核作用域键
  public static let largeOldScopeKey = "clutter.largeOld"  // 大旧文件标签页独立 AI 审核作用域键
  public static let aiClutterScopeKey = "clutter.ai"  // AI 杂乱标签页独立 AI 审核作用域键

  /// 将核心层 AI 结论枚举映射为纯展示层语义色调。
  public static func tone(for kind: AIReviewVerdictKind) -> AIVerdictTone {
    switch kind {
    case .safeToProceed:
      return .safe
    case .reviewCarefully:
      return .caution
    case .recommendKeep:
      return .keep
    case .suspicious:
      return .suspicious
    case .uncertain:
      return .uncertain
    }
  }

  /// 生成单条 AI 结论对应的模型提供商与模型标识来源文案。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 生成当前激活 AI 提供商与生效模型的来源说明文案。
  @MainActor
  public static func activeProviderCaption(for coordinator: AIReviewCoordinator) -> String {
    "\(coordinator.config.activeProvider.displayName) · \(coordinator.activeModelID())"
  }

  /// 将单张相似照片元数据及可选已授权缩略图转换为相似图片域 AI 审核输入对象。
  public static func makeSimilarPhotoInput(
    from photo: SimilarPhotoItem,
    groupID: String,
    thumbnailJPEGData: Data? = nil
  ) -> AIReviewItemInput {
    let metadata: [String: String] = [
      "group_id": groupID,
      "resolution": photo.resolutionText,
      "format": photo.format,
      "sharpness_score": String(format: "%.2f", photo.sharpnessScore),
      "exif_score": "\(photo.exifScore)",
      "quality_score": String(format: "%.2f", photo.qualityScore),
      "is_group_primary": photo.isGroupPrimary ? "true" : "false",
      "is_protected": photo.isProtected ? "true" : "false",
      "similarity_percent": "\(photo.similarityPercent)%",
    ]
    let riskLabel =
      photo.isGroupPrimary
      ? "\(L10n.tr("clutter.similar.badge.bestShot")) (primary)"
      : L10n.tr("clutter.similar.badge.review")
    let actionSummary =
      photo.isGroupPrimary
      ? L10n.tr("clutter.similar.badge.bestShot")
      : L10n.tr("clutter.similar.action.markTrash")
    return AIReviewItemInput(
      id: photo.id,
      title: photo.fileName,
      subtitle: "\(photo.format) · \(photo.resolutionText)",
      path: photo.path,
      sizeBytes: photo.sizeBytes,
      categoryLabel: AIReviewLabels.domainDisplayName(.clutterSimilarImages),
      riskOrConfidenceLabel: riskLabel,
      actionSummary: actionSummary,
      metadata: metadata,
      thumbnailJPEGData: thumbnailJPEGData
    )
  }

  /// 为相似照片分组异步构建 AI 审核输入，仅在显式开启缩略图授权时于后台编码至多六张缩略图。
  public static func makeSimilarGroupInputs(
    from group: SimilarPhotoGroup,
    allowThumbnails: Bool,
    maxPhotosWithThumbnails: Int = ClutterAIReviewSupport.maxThumbnailsPerBatch
  ) async -> [AIReviewItemInput] {
    let orderedPhotos = group.photos.sorted { lhs, rhs in
      if lhs.isGroupPrimary != rhs.isGroupPrimary {
        return lhs.isGroupPrimary
      }
      return lhs.id < rhs.id
    }
    guard allowThumbnails else {
      return orderedPhotos.map {
        makeSimilarPhotoInput(from: $0, groupID: group.id, thumbnailJPEGData: nil)
      }
    }
    let thumbnailLimit = min(max(0, maxPhotosWithThumbnails), Self.maxThumbnailsPerBatch)
    let pathsForThumbnails = orderedPhotos.prefix(thumbnailLimit).map { ($0.id, $0.path) }
    let encodedThumbnails = await Task.detached(priority: .utility) {
      var results: [String: Data] = [:]
      for (photoID, path) in pathsForThumbnails {
        if let jpegData = AIImageThumbnailEncoder.encodeThumbnailJPEG(atPath: path) {
          results[photoID] = jpegData
        }
      }
      return results
    }.value

    return orderedPhotos.map { photo in
      makeSimilarPhotoInput(
        from: photo,
        groupID: group.id,
        thumbnailJPEGData: encodedThumbnails[photo.id]
      )
    }
  }

  /// 将大旧文件、重复文件或 AI 缓存条目转换为杂乱文件域的纯元数据 AI 审核输入对象。
  public static func makeCleanupItemInput(from item: CleanupItem) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "category_id": item.category.rawValue,
      "risk_level": item.risk.rawValue,
      "action_kind": item.action.rawValue,
      "is_group_primary": item.isGroupPrimary ? "true" : "false",
      "reason": item.reason,
    ]
    if let days = item.inactiveDays {
      metadata["inactive_days"] = "\(days)"
    }
    if let rebuildHint = item.rebuildHint, !rebuildHint.isEmpty {
      metadata["rebuild_hint"] = rebuildHint
    }
    if let groupID = item.groupID, !groupID.isEmpty {
      metadata["group_id"] = groupID
    }
    if let protection = item.protectionReason, !protection.isEmpty {
      metadata["protection_reason"] = protection
    }
    if !item.metadataNotes.isEmpty {
      metadata["metadata_notes"] = item.metadataNotes.joined(separator: "; ")
    }
    let riskLabel =
      item.isGroupPrimary
      ? "\(item.risk.displayName) (primary)"
      : item.risk.displayName
    return AIReviewItemInput(
      id: item.id,
      title: item.title,
      subtitle: item.subcategory,
      path: item.isFilesystemPath ? item.targetPath : nil,
      sizeBytes: item.sizeBytes,
      categoryLabel: "\(item.category.displayName) / \(item.subcategory)",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: item.action.displayName,
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 将单条下载目录归类条目转换为杂乱文件域的纯元数据 AI 审核输入对象。
  public static func makeDownloadItemInput(from item: DownloadClutterItem) -> AIReviewItemInput {
    var metadata: [String: String] = [
      "source_kind": item.sourceKind.rawValue,
      "source_label": item.sourceLabel,
      "item_kind": item.itemKind.rawValue,
      "is_protected": item.isProtected ? "true" : "false",
    ]
    if let days = item.inactiveDays {
      metadata["inactive_days"] = "\(days)"
    }
    if let rawURL = item.whereFromURL, let host = URL(string: rawURL)?.host, !host.isEmpty {
      metadata["download_host"] = host
    }
    let riskLabel =
      item.isProtected
      ? "\(L10n.tr("clutter.dl.protectedBadge")) (protected)"
      : item.itemKind.displayName
    return AIReviewItemInput(
      id: item.id,
      title: item.title,
      subtitle: item.sourceLabel,
      path: item.path,
      sizeBytes: item.sizeBytes,
      categoryLabel: "\(item.sourceKind.displayName) / \(item.itemKind.displayName)",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: item.isProtected ? L10n.tr("clutter.dl.protectedBadge") : "move_to_trash",
      metadata: metadata,
      thumbnailJPEGData: nil
    )
  }

  /// 统计一组 AI 审核结论在五个语义等级上的分布数量。
  public static func tally(_ verdicts: [AIReviewVerdict]) -> ClutterAIVerdictCounts {
    var safe = 0
    var caution = 0
    var keep = 0
    var suspicious = 0
    var uncertain = 0
    for verdict in verdicts {
      switch verdict.verdict {
      case .safeToProceed:
        safe += 1
      case .reviewCarefully:
        caution += 1
      case .recommendKeep:
        keep += 1
      case .suspicious:
        suspicious += 1
      case .uncertain:
        uncertain += 1
      }
    }
    return ClutterAIVerdictCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }
}

extension ClutterStore {
  /// 依据 AI 安全结论集合补充勾选相似照片，严守主图锁定、受保护项与每组至少留一护栏。
  @discardableResult
  public func applyAISafeSimilarPhotoSelection(
    safeIDs: Set<String>,
    in groups: [SimilarPhotoGroup]? = nil
  ) -> Int {
    guard !isAnyTrashing, !similarState.isScanning else { return 0 }
    guardNotice = nil
    let targetGroups = groups ?? filteredSimilarGroups
    var added = 0
    for group in targetGroups {
      for photo in group.photos
      where safeIDs.contains(photo.id) && canSelectSimilarPhoto(photo, in: group) {
        if !similarState.selectedPhotoIDs.contains(photo.id) {
          similarState.selectedPhotoIDs.insert(photo.id)
          added += 1
        }
      }
    }
    return added
  }

  /// 依据 AI 安全结论集合补充勾选下载目录条目，严守系统保护与跨标签主副本锁。
  @discardableResult
  public func applyAISafeDownloadSelection(safeIDs: Set<String>) -> Int {
    guard !isAnyTrashing else { return 0 }
    guardNotice = nil
    var added = 0
    for item in filteredDownloads
    where safeIDs.contains(item.id) && canSelectDownload(item) {
      if !selectedIDs.contains(item.id) {
        selectedIDs.insert(item.id)
        added += 1
      }
    }
    return added
  }

  /// 依据 AI 安全结论集合补充勾选重复、大旧或 AI 缓存条目，严守主副本锁、受保护与每组留一不变量。
  @discardableResult
  public func applyAISafeCleanupSelection(
    items: [CleanupItem],
    safeIDs: Set<String>
  ) -> Int {
    guard !isAnyTrashing else { return 0 }
    guardNotice = nil
    var added = 0
    for item in items
    where safeIDs.contains(item.id) && canSelectCleanupItem(item) {
      if !canSafelySelectDuplicateMember(item, among: items) {
        continue
      }
      if !selectedIDs.contains(item.id) {
        selectedIDs.insert(item.id)
        added += 1
      }
    }
    return added
  }

  /// 校验重复分组条目勾选后组内仍至少保留一份未勾选副本作为纵深防线。
  private func canSafelySelectDuplicateMember(
    _ item: CleanupItem,
    among items: [CleanupItem]
  ) -> Bool {
    guard item.category == .duplicateFiles, let groupID = item.groupID else {
      return true
    }
    let members = items.filter { $0.groupID == groupID }
    guard members.count >= 2 else { return true }
    let remainingUnselected = members.filter {
      $0.id != item.id && !selectedIDs.contains($0.id)
    }
    return !remainingUnselected.isEmpty
  }
}
