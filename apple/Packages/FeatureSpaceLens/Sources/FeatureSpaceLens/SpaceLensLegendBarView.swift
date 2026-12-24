// 展示目标磁盘卷的 Liquid Glass 五维空间构成进度条与颜色图例。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 描述卷空间构成条中单个分类分段的配色、标题与字节数。
private struct VolumeLegendSegment: Identifiable {
  let id: String
  let label: String
  let bytes: UInt64
  let color: Color
}

/// 在空间透镜顶部展示磁盘卷总容量、已用比例与用户/应用/系统/可清除/可用五维图例。
struct SpaceLensLegendBarView: View {
  let breakdown: SpaceVolumeBreakdown
  let isFullVolumeScan: Bool
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.macLayout) private var layout

  private var segments: [VolumeLegendSegment] {
    [
      VolumeLegendSegment(
        id: "user",
        label: L10n.tr("spaceLens.legend.user"),
        bytes: breakdown.userBytes,
        color: Theme.accentBlue
      ),
      VolumeLegendSegment(
        id: "apps",
        label: L10n.tr("spaceLens.legend.apps"),
        bytes: breakdown.appsBytes,
        color: Theme.caskViolet
      ),
      VolumeLegendSegment(
        id: "system",
        label: L10n.tr(
          isFullVolumeScan ? "spaceLens.legend.system" : "spaceLens.legend.systemAndOther"
        ),
        bytes: breakdown.systemBytes,
        color: Theme.brewAmber
      ),
      VolumeLegendSegment(
        id: "purgeable",
        label: L10n.tr("spaceLens.legend.purgeable"),
        bytes: breakdown.purgeableBytes,
        color: Theme.safeEmerald
      ),
      VolumeLegendSegment(
        id: "available",
        label: L10n.tr("spaceLens.legend.available"),
        bytes: breakdown.availableBytes,
        color: colorScheme == .dark ? Color.white.opacity(0.16) : Color.black.opacity(0.09)
      ),
    ]
  }

  var body: some View {
    GlassSurfaceCard(padding: layout.short ? 10 : 12, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: layout.short ? 7 : 9) {
        headerRow
        segmentedBar
        legendRow
      }
    }
  }

  private var headerRow: some View {
    HStack(spacing: 8) {
      Image(systemName: "internaldrive.fill")
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
      Text(L10n.tr("spaceLens.legend.title"))
        .font(.system(size: 12.5, weight: .semibold))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)
      StatusBadge(breakdown.volumePath, tint: Theme.detail, maxWidth: 140)
      Spacer(minLength: 8)
      Text(
        L10n.tr(
          "spaceLens.legend.usedOfTotal",
          SpaceLensFormatting.formatBytes(breakdown.usedBytes),
          SpaceLensFormatting.formatBytes(breakdown.totalBytes)
        )
      )
      .font(.system(size: 11.5, weight: .medium).monospacedDigit())
      .foregroundStyle(Theme.detail)
      .lineLimit(1)
    }
  }

  private var segmentedBar: some View {
    let activeSegments = segments
    let total = Double(max(breakdown.totalBytes, 1))
    return Canvas { context, size in
      let barRect = CGRect(origin: .zero, size: size)
      let trackPath = Path(roundedRect: barRect, cornerRadius: size.height * 0.5)
      context.fill(trackPath, with: .color(Theme.field))
      context.clip(to: trackPath)

      var xCursor: CGFloat = 0
      for segment in activeSegments where segment.bytes > 0 {
        let ratio = CGFloat(Double(segment.bytes) / total)
        let width = max(ratio * size.width, 2)
        let clampedWidth = min(width, max(size.width - xCursor, 0))
        if clampedWidth > 0 {
          let segRect = CGRect(x: xCursor, y: 0, width: clampedWidth, height: size.height)
          context.fill(Path(segRect), with: .color(segment.color))
          xCursor += clampedWidth
        }
      }
    }
    .frame(height: 10)
    .overlay {
      Capsule()
        .strokeBorder(Theme.edge, lineWidth: 0.6)
    }
    .accessibilityHidden(true)
  }

  private var legendRow: some View {
    let fontSize: CGFloat = layout.narrow ? 10.5 : 11
    return HStack(spacing: layout.narrow ? 6 : 14) {
      ForEach(segments) { segment in
        HStack(spacing: 4) {
          Circle()
            .fill(segment.color)
            .frame(width: 7.5, height: 7.5)
            .overlay {
              Circle().strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.5)
            }
          Text(segment.label)
            .font(.system(size: fontSize, weight: .medium))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
          Text(SpaceLensFormatting.formatBytes(segment.bytes))
            .font(.system(size: fontSize, weight: .semibold).monospacedDigit())
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
        .help("\(segment.label): \(SpaceLensFormatting.formatBytes(segment.bytes))")
      }
      Spacer(minLength: 0)
    }
  }
}
