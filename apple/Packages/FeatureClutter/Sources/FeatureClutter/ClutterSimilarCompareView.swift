// 提供推荐保留主图与待复核候选照片的并排高清对比面板与逐项元数据差异对照表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 标识单行元数据对比中的优胜方，支持相等数值与双空时间戳的中立平局态。
private enum MetricComparisonWinner {
  case primary
  case candidate
  case tie
}

/// 渲染左主图、右候选图的并排高清对比视图与分辨率/体积/清晰度/拍摄时间/EXIF 对照表。
struct ClutterSimilarCompareView: View {
  @Bindable var store: ClutterStore
  let group: SimilarPhotoGroup
  let primary: SimilarPhotoItem
  let candidate: SimilarPhotoItem

  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    GlassSurfaceCard(padding: 11, cornerRadius: 16, tint: Theme.accentBlue, isHighlighted: true) {
      VStack(alignment: .leading, spacing: 8) {
        headerBar
        if let aiCoordinator {
          ClutterAIBatchBannerView(
            domain: .clutterSimilarImages,
            itemIDs: group.photos.map(\.id),
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            pendingReviewCount: pendingAIReviewCount,
            showUnconfiguredNotice: $showAIUnconfiguredNotice
          ) { safeIDs in
            store.applyAISafeSimilarPhotoSelection(safeIDs: safeIDs, in: [group])
          }
        }
        if group.redundantPhotos.count > 1 {
          candidateSwitcherBar
        }
        sideBySidePanes
        MacRule()
        metadataDiffTable
      }
    }
  }

  private var headerBar: some View {
    HStack(spacing: 8) {
      Image(systemName: "rectangle.split.2x1.fill")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
      Text(L10n.tr("clutter.similar.compare.title"))
        .font(.system(size: 13.5, weight: .semibold))
      StatusBadge(
        L10n.tr("clutter.similar.badge.similarity", candidate.similarityPercent),
        tint: Theme.accentBlue
      )
      Spacer(minLength: 8)
      if !layout.narrow {
        Text(L10n.tr("clutter.similar.compare.spaceHint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
      }
      if let aiCoordinator {
        AIReviewActionButton(
          AIReviewLabels.reviewButton,
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: aiCoordinator.config.allowSimilarImageThumbnails
            ? AIReviewLabels.privacyThumbnailOptInNotice
            : AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: aiCoordinator.isReviewing(domain: .clutterSimilarImages),
          isCompact: true,
          isDisabled: store.isAnyTrashing || store.similarState.isScanning
        ) {
          triggerCompareAIReview(coordinator: aiCoordinator)
        }
      }
      Button(L10n.tr("clutter.similar.action.closeCompare")) {
        store.closeSimilarComparison()
      }
      .buttonStyle(MacButtonStyle(.quiet))
    }
  }

  private var candidateSwitcherBar: some View {
    ScrollView(.horizontal, showsIndicators: false) {
      HStack(spacing: 6) {
        ForEach(group.redundantPhotos) { option in
          ClutterFilterChip(
            option.fileName,
            systemImage: store.similarState.selectedPhotoIDs.contains(option.id)
              ? "trash.circle.fill" : "photo",
            isSelected: option.id == candidate.id,
            tint: store.similarState.selectedPhotoIDs.contains(option.id)
              ? Theme.dangerCoral : Theme.accentBlue
          ) {
            store.openSimilarComparison(groupID: group.id, candidateID: option.id)
          }
        }
      }
    }
  }

  private var sideBySidePanes: some View {
    HStack(alignment: .top, spacing: 12) {
      comparePane(
        photo: primary,
        heading: L10n.tr("clutter.similar.compare.bestLabel"),
        isPrimaryPane: true
      )
      comparePane(
        photo: candidate,
        heading: L10n.tr("clutter.similar.compare.candidateLabel"),
        isPrimaryPane: false
      )
    }
  }

  /// 渲染单侧高清对比画布、文件名及 Quick Look / Finder / 标记清理快捷动作。
  private func comparePane(
    photo: SimilarPhotoItem,
    heading: String,
    isPrimaryPane: Bool
  ) -> some View {
    let isMarked = store.similarState.selectedPhotoIDs.contains(photo.id)
    let selectable = store.canSelectSimilarPhoto(photo, in: group)
    return VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 6) {
        Text(heading)
          .font(.system(size: 12, weight: .semibold))
          .foregroundStyle(isPrimaryPane ? Theme.safeEmerald : Theme.ink)
        Spacer(minLength: 4)
        if isPrimaryPane {
          StatusBadge(
            L10n.tr("clutter.similar.badge.bestShot"),
            systemImage: "lock.fill",
            tint: Theme.safeEmerald
          )
        } else {
          StatusBadge(
            L10n.tr("clutter.similar.badge.review"),
            tint: isMarked ? Theme.dangerCoral : Theme.brewAmber
          )
        }
        if let verdict = aiCoordinator?.verdict(for: photo.id, in: .clutterSimilarImages) {
          ClutterVerdictPopoverBadgeView(verdict: verdict, compact: true)
        }
      }

      SimilarPhotoThumbnailView(photo: photo, maxPixelSize: 960, cornerRadius: 12)
        .frame(maxWidth: .infinity)
        .frame(height: layout.narrow ? 108 : 128)
        .overlay {
          RoundedRectangle(cornerRadius: 12, style: .continuous)
            .strokeBorder(
              isPrimaryPane
                ? Theme.safeEmerald.opacity(0.65)
                : (isMarked ? Theme.dangerCoral.opacity(0.75) : Theme.edge),
              lineWidth: isPrimaryPane || isMarked ? 1.5 : 0.8
            )
        }
        .contentShape(Rectangle())
        .onTapGesture {
          store.focusSimilarPhoto(photo)
        }

      HStack(spacing: 6) {
        VStack(alignment: .leading, spacing: 2) {
          TruncatedTooltipText(photo.fileName, font: .system(size: 12.5, weight: .semibold))
          TruncatedTooltipText(
            ClutterFormatting.compactPath(photo.path),
            font: .system(size: 11),
            color: Theme.detail,
            truncationMode: .middle
          )
        }
        Spacer(minLength: 6)
        MacIconButton(L10n.tr("clutter.action.quickLook"), symbol: "eye", style: .quiet) {
          store.focusSimilarPhoto(photo)
          store.quickLookFile(at: photo.path)
        }
        MacIconButton(L10n.tr("clutter.action.revealFinder"), symbol: "folder", style: .quiet) {
          store.revealInFinder(path: photo.path)
        }
      }

      if !isPrimaryPane {
        Button {
          store.toggleSimilarPhotoSelection(photo, in: group)
        } label: {
          Label(
            isMarked
              ? L10n.tr("clutter.similar.action.keepPhoto")
              : L10n.tr("clutter.similar.action.markTrash"),
            systemImage: isMarked ? "arrow.uturn.backward.circle" : "trash"
          )
          .font(.system(size: 12, weight: .semibold))
          .frame(maxWidth: .infinity)
        }
        .buttonStyle(MacButtonStyle(isMarked ? .quiet : .destructive))
        .disabled(!selectable || store.isAnyTrashing || store.similarState.isScanning)
      }
    }
    .frame(maxWidth: .infinity)
  }

  private var metadataDiffTable: some View {
    VStack(spacing: 3) {
      diffRow(
        label: L10n.tr("clutter.similar.compare.resolution"),
        primaryValue: primary.resolutionText,
        candidateValue: candidate.resolutionText,
        winner: compareOrderable(primary.pixelCount, candidate.pixelCount)
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.size"),
        primaryValue: ClutterFormatting.formatBytes(primary.sizeBytes),
        candidateValue: ClutterFormatting.formatBytes(candidate.sizeBytes),
        winner: compareOrderable(primary.sizeBytes, candidate.sizeBytes)
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.sharpness"),
        primaryValue: ClutterFormatting.formatSharpness(primary.sharpnessScore),
        candidateValue: ClutterFormatting.formatSharpness(candidate.sharpnessScore),
        winner: compareSharpness(primary.sharpnessScore, candidate.sharpnessScore)
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.captured"),
        primaryValue: ClutterFormatting.formatEpochDate(primary.effectiveTimestamp),
        candidateValue: ClutterFormatting.formatEpochDate(candidate.effectiveTimestamp),
        winner: compareCapturedPresence(primary.capturedEpochSecs, candidate.capturedEpochSecs)
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.exif"),
        primaryValue: "\(primary.exifScore) / 100",
        candidateValue: "\(candidate.exifScore) / 100",
        winner: compareOrderable(primary.exifScore, candidate.exifScore)
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.format"),
        primaryValue: "\(primary.format) · 100%",
        candidateValue: "\(candidate.format) · \(candidate.similarityPercent)%",
        winner: .tie
      )
    }
  }

  /// 比较两个可排序指标并返回主图胜出、候选胜出或平局结果。
  private func compareOrderable<T: Comparable>(
    _ lhs: T,
    _ rhs: T
  ) -> MetricComparisonWinner {
    if lhs > rhs { return .primary }
    if rhs > lhs { return .candidate }
    return .tie
  }

  /// 在浮点容差内比较两张照片的拉普拉斯清晰度评分。
  private func compareSharpness(_ lhs: Double, _ rhs: Double) -> MetricComparisonWinner {
    if lhs - rhs > 0.05 { return .primary }
    if rhs - lhs > 0.05 { return .candidate }
    return .tie
  }

  /// 比较 EXIF 原始拍摄时间完整度，双有或双无均按平局中立展示。
  private func compareCapturedPresence(
    _ lhs: Int64?,
    _ rhs: Int64?
  ) -> MetricComparisonWinner {
    switch (lhs != nil, rhs != nil) {
    case (true, false): .primary
    case (false, true): .candidate
    default: .tie
    }
  }

  /// 渲染单行左右双栏元数据指标对比条目并仅在存在明确优胜方时高亮勾标。
  private func diffRow(
    label: String,
    primaryValue: String,
    candidateValue: String,
    winner: MetricComparisonWinner
  ) -> some View {
    HStack(spacing: 10) {
      Text(label)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.detail)
        .frame(width: layout.narrow ? 96 : 124, alignment: .leading)

      HStack(spacing: 4) {
        if winner == .primary {
          Image(systemName: "checkmark.circle.fill")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.safeEmerald)
        }
        Text(primaryValue)
          .font(
            .system(size: 11.5, weight: winner == .primary ? .semibold : .regular)
              .monospacedDigit()
          )
          .foregroundStyle(winner == .candidate ? Theme.detail : Theme.ink)
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      HStack(spacing: 4) {
        if winner == .candidate {
          Image(systemName: "checkmark.circle.fill")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.accentBlue)
        }
        Text(candidateValue)
          .font(
            .system(size: 11.5, weight: winner == .candidate ? .semibold : .regular)
              .monospacedDigit()
          )
          .foregroundStyle(winner == .primary ? Theme.detail : Theme.ink)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .padding(.vertical, 1)
  }

  /// 对当前并排对比分组发起 AI 审核，按配置决定仅传元数据或附带受限缩略图。
  private func triggerCompareAIReview(coordinator: AIReviewCoordinator) {
    guard !group.photos.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showAIUnconfiguredNotice = true
      }
      return
    }
    showAIUnconfiguredNotice = false
    pendingAIReviewCount = group.photos.count
    let allowThumbnails = coordinator.config.allowSimilarImageThumbnails
    Task {
      let inputs = await ClutterAIReviewSupport.makeSimilarGroupInputs(
        from: group,
        allowThumbnails: allowThumbnails
      )
      await coordinator.review(domain: .clutterSimilarImages, items: inputs)
      pendingAIReviewCount = 0
    }
  }
}
