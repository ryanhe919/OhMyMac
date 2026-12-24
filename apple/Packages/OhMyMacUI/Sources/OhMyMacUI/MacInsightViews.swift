// 提供摘要洞察卡片与存储空间占比分段条组件。

import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示双行紧凑指标并支持选中高亮的玻璃质感洞察卡片。
public struct MacInsightCard: View {
  public let title: String
  public let value: String
  public let symbol: String
  public let tint: Color
  public let isSelected: Bool
  public let action: () -> Void

  @State private var hovered = false
  @Environment(\.colorScheme) private var scheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.locale) private var locale

  /// 初始化洞察卡片的标题、数值、图标、着色、选中态及点击回调。
  public init(
    title: String,
    value: String,
    symbol: String,
    tint: Color,
    isSelected: Bool = false,
    action: @escaping () -> Void
  ) {
    self.title = title
    self.value = value
    self.symbol = symbol
    self.tint = tint
    self.isSelected = isSelected
    self.action = action
  }

  public var body: some View {
    let shape = RoundedRectangle(cornerRadius: 15, style: .continuous)
    Button(action: action) {
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 5) {
          Image(systemName: symbol)
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(tint)
          Text(title)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
            .truncationMode(.tail)
        }
        Text(value)
          .font(.system(size: 16.5, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .foregroundStyle(isSelected ? tint : Theme.ink)
          .lineLimit(1)
          .minimumScaleFactor(0.8)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(.horizontal, 12)
      .padding(.vertical, 10)
      .background {
        if reduceTransparency {
          shape.fill(isSelected ? Theme.selection : Theme.soft)
        } else {
          ZStack {
            shape.fill(.ultraThinMaterial)
            shape.fill(
              isSelected
                ? tint.opacity(scheme == .dark ? 0.20 : 0.12)
                : (scheme == .dark
                  ? Color.white.opacity(hovered ? 0.07 : 0.04)
                  : Color.white.opacity(hovered ? 0.85 : 0.68))
            )
          }
        }
      }
      .overlay {
        shape.strokeBorder(
          isSelected ? tint.opacity(0.45) : Theme.edge,
          lineWidth: isSelected ? 1.0 : 0.75
        )
      }
      .contentShape(shape)
    }
    .buttonStyle(.plain)
    .onHover { hovered = $0 }
    .help(UILocalizer.tr("ui.metric.tooltip", locale: locale, title, value))
  }
}

/// 按各组成部分容量比例渲染水平分段存储构成条与可选图例。
public struct StorageCompositionBar: View {
  /// 表示存储构成条中的单个分类容量分段数据。
  public struct Segment: Identifiable, Sendable {
    public let id: String
    public let label: String
    public let bytes: UInt64
    public let color: Color

    /// 初始化单个存储构成条分段的标识、名称、字节数与颜色。
    public init(id: String, label: String, bytes: UInt64, color: Color) {
      self.id = id
      self.label = label
      self.bytes = bytes
      self.color = color
    }
  }

  public let segments: [Segment]
  public let showLegend: Bool

  /// 初始化存储构成条的分段集合及图例显示开关。
  public init(segments: [Segment], showLegend: Bool = true) {
    self.segments = segments
    self.showLegend = showLegend
  }

  private var totalBytes: UInt64 {
    max(segments.reduce(0) { $0 &+ $1.bytes }, 1)
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      GeometryReader { proxy in
        let width = max(proxy.size.width, 1)
        let nonZero = segments.filter { $0.bytes > 0 }
        HStack(spacing: 2) {
          if nonZero.isEmpty {
            Capsule().fill(Theme.field)
          } else {
            ForEach(nonZero) { seg in
              let ratio = Double(seg.bytes) / Double(totalBytes)
              RoundedRectangle(cornerRadius: 4, style: .continuous)
                .fill(seg.color)
                .frame(width: max(6, width * ratio - 2))
            }
          }
        }
      }
      .frame(height: 7)
      .clipShape(Capsule())
      .background(Theme.field, in: Capsule())

      if showLegend {
        HStack(spacing: 10) {
          ForEach(segments) { seg in
            HStack(spacing: 4) {
              Circle()
                .fill(seg.color)
                .frame(width: 6, height: 6)
              Text(
                "\(seg.label) \(ByteCountFormatter.string(fromByteCount: Int64(clamping: seg.bytes), countStyle: .file))"
              )
              .font(.system(size: 10.5, weight: .medium))
              .monospacedDigit()
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
            }
          }
          Spacer(minLength: 0)
        }
      }
    }
  }
}
