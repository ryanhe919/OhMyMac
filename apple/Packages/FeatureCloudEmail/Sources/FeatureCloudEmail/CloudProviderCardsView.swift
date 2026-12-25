// 展示已检测云盘提供方的本地物理占用与云端占位分布概览卡片。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 以自适应液态玻璃卡片网格呈现各云盘挂载卷的本地/云端空间拆分与快速定位入口。
struct CloudProviderCardsView: View {
  let providers: [CloudProviderSummary]
  let selectedFilter: CloudProviderFilter
  let onSelectProvider: (CloudProviderKind) -> Void
  let onRevealMount: (String) -> Void

  @Environment(\.macLayout) private var layout

  var body: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : min(max(providers.count, 1), 4)
    )
    LazyVGrid(columns: columns, spacing: 10) {
      ForEach(providers) { summary in
        providerCard(summary)
      }
    }
  }

  /// 构建单个云盘提供方概览卡片，突出本地 SSD 物理块与云端占位逻辑体积对比。
  private func providerCard(_ summary: CloudProviderSummary) -> some View {
    let isSelected = selectedFilter == CloudProviderFilter.from(summary.provider)
    let tint = tintForProvider(summary.provider)
    let localFraction = computeLocalFraction(summary)

    return GlassSurfaceCard(
      padding: 12,
      cornerRadius: 15,
      tint: isSelected ? tint : nil,
      isHighlighted: isSelected
    ) {
      VStack(alignment: .leading, spacing: 9) {
        providerHeader(summary, tint: tint)
        providerUsageBar(localFraction: localFraction, tint: tint)
        providerMetricsFooter(summary)
      }
    }
    .contentShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
    .onTapGesture {
      onSelectProvider(summary.provider)
    }
  }

  /// 渲染云盘卡片顶部的提供方图标、名称计数与访达快捷按钮。
  private func providerHeader(_ summary: CloudProviderSummary, tint: Color) -> some View {
    HStack(spacing: 8) {
      Image(systemName: summary.provider.systemImage)
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 28, height: 28)
        .background(
          tint.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 1) {
        TruncatedTooltipText(
          summary.displayName,
          font: .system(size: 12.5, weight: .semibold),
          color: Theme.ink
        )
        Text(
          L10n.tr(
            "cloud.provider.cardCounts",
            Int64(summary.downloadedFileCount),
            Int64(summary.datalessFileCount)
          )
        )
        .font(.system(size: 10.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      }

      Spacer(minLength: 4)

      MacIconButton(
        L10n.tr("cloud.action.revealInFinder"),
        symbol: "folder",
        style: .quiet
      ) {
        onRevealMount(summary.mountPath)
      }
    }
  }

  /// 渲染本地物理占用占比的可视化胶囊进度条。
  private func providerUsageBar(localFraction: CGFloat, tint: Color) -> some View {
    GeometryReader { proxy in
      let localWidth = max(proxy.size.width * localFraction, localFraction > 0 ? 4 : 0)
      ZStack(alignment: .leading) {
        Capsule().fill(Theme.line)
        Capsule()
          .fill(tint)
          .frame(width: localWidth)
      }
    }
    .frame(height: 5)
  }

  /// 渲染云盘卡片底部的本地/云端体积指标与安全驱逐支持徽章。
  private func providerMetricsFooter(_ summary: CloudProviderSummary) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 6) {
        VStack(alignment: .leading, spacing: 1) {
          Text(L10n.tr("cloud.provider.localLabel"))
            .font(.system(size: 10))
            .foregroundStyle(Theme.detail)
          Text(CloudFormatting.formatBytes(summary.localPhysicalBytes))
            .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
            .foregroundStyle(Theme.ink)
        }

        Spacer(minLength: 4)

        VStack(alignment: .trailing, spacing: 1) {
          Text(L10n.tr("cloud.provider.cloudOnlyLabel"))
            .font(.system(size: 10))
            .foregroundStyle(Theme.detail)
          Text(CloudFormatting.formatBytes(summary.cloudOnlyLogicalBytes))
            .font(.system(size: 12, weight: .medium).monospacedDigit())
            .foregroundStyle(Theme.detail)
        }
      }

      HStack(spacing: 6) {
        StatusBadge(
          summary.supportsSafeEviction
            ? L10n.tr("cloud.badge.safeEvictSupported")
            : L10n.tr("cloud.badge.readOnlyAnalysis"),
          systemImage: summary.supportsSafeEviction
            ? "icloud.and.arrow.up"
            : "eye.fill",
          tint: summary.supportsSafeEviction ? Theme.safeEmerald : Theme.detail,
          maxWidth: 165
        )
        Spacer(minLength: 0)
      }
    }
  }

  /// 计算本地物理块字节在挂载卷总逻辑容量中的占比以渲染可视化进度条。
  private func computeLocalFraction(_ summary: CloudProviderSummary) -> CGFloat {
    let denominator = max(summary.totalLogicalBytes, summary.localPhysicalBytes)
    guard denominator > 0 else { return 0 }
    return min(max(CGFloat(summary.localPhysicalBytes) / CGFloat(denominator), 0), 1)
  }

  /// 按云盘提供方返回对应的主题强调色。
  private func tintForProvider(_ provider: CloudProviderKind) -> Color {
    switch provider {
    case .iCloudDrive: Theme.accentBlue
    case .googleDrive: Theme.safeEmerald
    case .oneDrive: Theme.storeIndigo
    case .dropbox: Theme.caskViolet
    case .box: Theme.brewAmber
    case .otherFileProvider: Theme.detail
    }
  }
}
