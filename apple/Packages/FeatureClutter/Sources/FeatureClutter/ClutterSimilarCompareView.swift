// 提供推荐保留主图与待复核候选照片的并排高清对比面板与逐项元数据差异对照表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 渲染左主图、右候选图的并排高清对比视图与分辨率/体积/清晰度/拍摄时间/EXIF 对照表。
struct ClutterSimilarCompareView: View {
  @Bindable var store: ClutterStore
  let group: SimilarPhotoGroup
  let primary: SimilarPhotoItem
  let candidate: SimilarPhotoItem

  @Environment(\.macLayout) private var layout

  var body: some View {
    GlassSurfaceCard(padding: 11, cornerRadius: 16, tint: Theme.accentBlue, isHighlighted: true) {
      VStack(alignment: .leading, spacing: 8) {
        headerBar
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
        .disabled(!selectable || store.similarState.isTrashing)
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
        primaryBetter: primary.pixelCount >= candidate.pixelCount
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.size"),
        primaryValue: ClutterFormatting.formatBytes(primary.sizeBytes),
        candidateValue: ClutterFormatting.formatBytes(candidate.sizeBytes),
        primaryBetter: primary.sizeBytes >= candidate.sizeBytes
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.sharpness"),
        primaryValue: ClutterFormatting.formatSharpness(primary.sharpnessScore),
        candidateValue: ClutterFormatting.formatSharpness(candidate.sharpnessScore),
        primaryBetter: primary.sharpnessScore >= candidate.sharpnessScore
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.captured"),
        primaryValue: ClutterFormatting.formatEpochDate(primary.effectiveTimestamp),
        candidateValue: ClutterFormatting.formatEpochDate(candidate.effectiveTimestamp),
        primaryBetter: primary.capturedEpochSecs != nil
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.exif"),
        primaryValue: "\(primary.exifScore) / 100",
        candidateValue: "\(candidate.exifScore) / 100",
        primaryBetter: primary.exifScore >= candidate.exifScore
      )
      diffRow(
        label: L10n.tr("clutter.similar.compare.format"),
        primaryValue: "\(primary.format) · 100%",
        candidateValue: "\(candidate.format) · \(candidate.similarityPercent)%",
        primaryBetter: true
      )
    }
  }

  /// 渲染单行左右双栏元数据指标对比条目并高亮优胜侧。
  private func diffRow(
    label: String,
    primaryValue: String,
    candidateValue: String,
    primaryBetter: Bool
  ) -> some View {
    HStack(spacing: 10) {
      Text(label)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.detail)
        .frame(width: layout.narrow ? 96 : 124, alignment: .leading)

      HStack(spacing: 4) {
        if primaryBetter {
          Image(systemName: "checkmark.circle.fill")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.safeEmerald)
        }
        Text(primaryValue)
          .font(.system(size: 11.5, weight: primaryBetter ? .semibold : .regular).monospacedDigit())
          .foregroundStyle(primaryBetter ? Theme.ink : Theme.detail)
      }
      .frame(maxWidth: .infinity, alignment: .leading)

      HStack(spacing: 4) {
        if !primaryBetter {
          Image(systemName: "checkmark.circle.fill")
            .font(.system(size: 10.5))
            .foregroundStyle(Theme.accentBlue)
        }
        Text(candidateValue)
          .font(
            .system(size: 11.5, weight: !primaryBetter ? .semibold : .regular).monospacedDigit()
          )
          .foregroundStyle(!primaryBetter ? Theme.ink : Theme.detail)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .padding(.vertical, 1)
  }
}
