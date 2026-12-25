// 提供菜单栏监控面板专用的实时折线波形图、双通道网速走势图、分段容量进度条、多核柱状图与键值明细行组件。

import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 渲染 CPU 负载或单通道指标的平滑折线与渐变面积走势图。
struct MenuBarSparklineView: View {
  let values: [Double]
  let maxValue: Double
  let tint: Color

  /// 使用归一化数值序列、纵轴上限与语义主题色初始化单通道折线图。
  init(values: [Double], maxValue: Double = 100.0, tint: Color = Theme.accentBlue) {
    self.values = values
    self.maxValue = max(1.0, maxValue)
    self.tint = tint
  }

  var body: some View {
    Canvas { context, size in
      let points = resolvedPoints(in: size)
      guard points.count >= 2 else { return }

      var linePath = Path()
      linePath.move(to: points[0])
      for pt in points.dropFirst() {
        linePath.addLine(to: pt)
      }

      var areaPath = linePath
      areaPath.addLine(to: CGPoint(x: points[points.count - 1].x, y: size.height))
      areaPath.addLine(to: CGPoint(x: points[0].x, y: size.height))
      areaPath.closeSubpath()

      context.fill(
        areaPath,
        with: .linearGradient(
          Gradient(colors: [tint.opacity(0.28), tint.opacity(0.02)]),
          startPoint: CGPoint(x: 0, y: 0),
          endPoint: CGPoint(x: 0, y: size.height)
        )
      )
      context.stroke(
        linePath,
        with: .color(tint),
        style: StrokeStyle(lineWidth: 1.75, lineCap: .round, lineJoin: .round)
      )
    }
    .accessibilityHidden(true)
  }

  /// 将原始采样数组映射为画布坐标点集合，不足两点时生成平稳基线。
  private func resolvedPoints(in size: CGSize) -> [CGPoint] {
    let source: [Double] = values.count >= 2 ? values : [values.first ?? 0, values.first ?? 0]
    let stepX = size.width / CGFloat(max(1, source.count - 1))
    let insetY: CGFloat = 2
    let usableHeight = max(1, size.height - insetY * 2)
    return source.enumerated().map { idx, val in
      let fraction = min(max(val / maxValue, 0.0), 1.0)
      let x = CGFloat(idx) * stepX
      let y = size.height - insetY - CGFloat(fraction) * usableHeight
      return CGPoint(x: x, y: y)
    }
  }
}

/// 渲染网络下行与上行双通道实时速率对比走势图。
struct MenuBarDualSparklineView: View {
  let primaryValues: [Double]
  let secondaryValues: [Double]
  let primaryTint: Color
  let secondaryTint: Color

  /// 使用下行与上行速率采样序列及配色初始化双通道网速走势图。
  init(
    primaryValues: [Double],
    secondaryValues: [Double],
    primaryTint: Color = Theme.accentBlue,
    secondaryTint: Color = Theme.safeEmerald
  ) {
    self.primaryValues = primaryValues
    self.secondaryValues = secondaryValues
    self.primaryTint = primaryTint
    self.secondaryTint = secondaryTint
  }

  var body: some View {
    let peak = max(1_000.0, (primaryValues + secondaryValues).max() ?? 1_000.0)
    ZStack {
      MenuBarSparklineView(values: primaryValues, maxValue: peak, tint: primaryTint)
      MenuBarSparklineView(values: secondaryValues, maxValue: peak, tint: secondaryTint)
    }
  }
}

/// 描述分段进度条中的单个着色区段比例与颜色。
struct MenuBarProgressSegment: Identifiable {
  let id: String
  let fraction: Double
  let color: Color

  /// 初始化单个进度条分段的比例与语义色。
  init(id: String, fraction: Double, color: Color) {
    self.id = id
    self.fraction = min(max(fraction, 0.0), 1.0)
    self.color = color
  }
}

/// 展示磁盘已用/可清除或内存分类占比的多段圆角进度条。
struct MenuBarSegmentedBar: View {
  let segments: [MenuBarProgressSegment]
  let height: CGFloat

  /// 使用分段配置与轨道高度初始化多段进度条。
  init(segments: [MenuBarProgressSegment], height: CGFloat = 6) {
    self.segments = segments
    self.height = height
  }

  var body: some View {
    GeometryReader { proxy in
      ZStack(alignment: .leading) {
        Capsule().fill(Theme.field)
        HStack(spacing: 1) {
          ForEach(segments) { seg in
            if seg.fraction > 0.005 {
              Rectangle()
                .fill(seg.color)
                .frame(width: max(2, proxy.size.width * seg.fraction))
            }
          }
          Spacer(minLength: 0)
        }
        .clipShape(Capsule())
      }
    }
    .frame(height: height)
    .accessibilityHidden(true)
  }
}

/// 以自适应网格呈现全部逻辑处理器核心的实时负载占比（兼容 8 核至 32 核以上高核数工作站）。
struct MenuBarCoreGridView: View {
  let coreLoads: [Float]

  /// 使用各逻辑核实时占用百分比数组初始化核心柱状网格。
  init(coreLoads: [Float]) {
    self.coreLoads = coreLoads
  }

  var body: some View {
    let columnCount = resolvedColumnsCount(for: coreLoads.count)
    let columns = Array(repeating: GridItem(.flexible(), spacing: 4), count: columnCount)
    let barHeight: CGFloat = coreLoads.count > 16 ? 26 : 36

    LazyVGrid(columns: columns, spacing: 6) {
      ForEach(Array(coreLoads.enumerated()), id: \.offset) { index, load in
        let fraction = min(max(Double(load) / 100.0, 0.04), 1.0)
        VStack(spacing: 3) {
          GeometryReader { proxy in
            ZStack(alignment: .bottom) {
              RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(Theme.field)
              RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(barColor(for: load))
                .frame(height: max(3, proxy.size.height * fraction))
            }
          }
          .frame(height: barHeight)

          Text("\(index + 1)")
            .font(.system(size: 8.5, weight: .medium, design: .monospaced))
            .foregroundStyle(Theme.detail)
        }
      }
    }
  }

  /// 根据总逻辑核心数计算均衡的网格列数，确保 16 核以上机型自动换行展示而非截断。
  private func resolvedColumnsCount(for count: Int) -> Int {
    if count <= 0 { return 1 }
    if count <= 12 { return count }
    if count <= 16 { return 8 }
    return min(12, max(8, (count + 1) / 2))
  }

  /// 按单核负载百分比选择对应的语义着色。
  private func barColor(for load: Float) -> Color {
    if load >= 80 { return Theme.dangerCoral }
    if load >= 55 { return Theme.brewAmber }
    return Theme.accentBlue
  }
}

/// 渲染详情页内统一对齐的标签与等宽数值明细行。
struct MenuBarMetricRow: View {
  let label: String
  let value: String
  let valueColor: Color

  /// 初始化明细行的左侧标题、右侧数值与文字颜色。
  init(_ label: String, value: String, valueColor: Color = Theme.ink) {
    self.label = label
    self.value = value
    self.valueColor = valueColor
  }

  var body: some View {
    HStack(spacing: 8) {
      Text(label)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      Spacer(minLength: 6)
      Text(value)
        .font(.system(size: 11.5, weight: .medium))
        .monospacedDigit()
        .foregroundStyle(valueColor)
        .lineLimit(1)
        .truncationMode(.middle)
        .help(value)
    }
  }
}
