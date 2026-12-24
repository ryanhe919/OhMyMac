// 使用 Swift Charts 展示按日期汇总的历史释放空间趋势图与空状态兜底视图。

import Charts
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 渲染按日期聚合的历史空间释放趋势柱状图卡片。
public struct MyActivityChartSection: View {
  private let points: [ActivityTrendPoint]

  /// 使用按日聚合的趋势数据点集合初始化图表区块。
  public init(points: [ActivityTrendPoint]) {
    self.points = points
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      VStack(alignment: .leading, spacing: 2) {
        MacSectionTitle(L10n.tr("myActivity.chart.title"))
        Text(L10n.tr("myActivity.chart.subtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
      }

      GlassSurfaceCard(padding: 16, cornerRadius: 18) {
        if points.isEmpty {
          emptyChartState
        } else {
          trendChart
        }
      }
    }
  }

  private var trendChart: some View {
    Chart(points) { point in
      BarMark(
        x: .value(L10n.tr("myActivity.chart.axisDate"), point.label),
        y: .value(L10n.tr("myActivity.chart.axisSpace"), point.reclaimedMegabytes)
      )
      .foregroundStyle(
        LinearGradient(
          colors: [Theme.accentBlue, Theme.safeEmerald],
          startPoint: .bottom,
          endPoint: .top
        )
      )
      .cornerRadius(6)
    }
    .chartYAxis {
      AxisMarks(position: .leading) { value in
        AxisGridLine().foregroundStyle(Theme.line)
        AxisValueLabel {
          if let mb = value.as(Double.self) {
            Text(formatMegabytesAxis(mb))
              .font(.system(size: 10.5).monospacedDigit())
              .foregroundStyle(Theme.detail)
          }
        }
      }
    }
    .chartXAxis {
      AxisMarks { value in
        AxisValueLabel {
          if let label = value.as(String.self) {
            Text(label)
              .font(.system(size: 10.5).monospacedDigit())
              .foregroundStyle(Theme.detail)
          }
        }
      }
    }
    .frame(height: 184)
  }

  private var emptyChartState: some View {
    VStack(spacing: 8) {
      Image(systemName: "chart.bar.xaxis")
        .font(.system(size: 28, weight: .light))
        .foregroundStyle(Theme.detail)
      Text(L10n.tr("myActivity.chart.emptyTitle"))
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(Theme.ink)
      Text(L10n.tr("myActivity.chart.emptySubtitle"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .multilineTextAlignment(.center)
    }
    .frame(maxWidth: .infinity, minHeight: 150)
  }

  /// 将纵轴兆字节刻度格式化为紧凑容量标签。
  private func formatMegabytesAxis(_ mb: Double) -> String {
    if mb >= 1_000 {
      return String(format: "%.1f GB", mb / 1_000.0)
    }
    if mb >= 1 {
      return String(format: "%.0f MB", mb)
    }
    return "0 MB"
  }
}
