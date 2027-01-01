// 将解析后的行内 Markdown 节点构建为带代码高亮、强调与安全超链接的富文本属性串。

import SwiftUI

/// 负责将结构化行内节点渲染为适配浅深色主题与字号的富文本字符串。
public enum MarkdownAttributedBuilder {
  /// 描述单次富文本构建所使用的基础字号、字重与颜色外观参数。
  public struct RenderMetrics: Sendable {
    public let fontSize: CGFloat
    public let baseWeight: Font.Weight
    public let fontDesign: Font.Design
    public let baseColor: Color
    public let colorScheme: ColorScheme

    /// 初始化行内富文本渲染使用的字体与色彩度量参数。
    public init(
      fontSize: CGFloat,
      baseWeight: Font.Weight = .regular,
      fontDesign: Font.Design = .default,
      baseColor: Color = OhMyMacTheme.ink,
      colorScheme: ColorScheme = .light
    ) {
      self.fontSize = fontSize
      self.baseWeight = baseWeight
      self.fontDesign = fontDesign
      self.baseColor = baseColor
      self.colorScheme = colorScheme
    }
  }

  /// 记录递归构建过程中的叠加样式上下文。
  private struct StyleState {
    var isStrong = false
    var isItalic = false
    var isStrikethrough = false
    var linkURL: URL?
  }

  /// 将行内节点列表转换为可直接用于界面展示的富文本属性串。
  public static func build(
    from inlines: [MarkdownInline],
    metrics: RenderMetrics
  ) -> AttributedString {
    var result = AttributedString()
    append(inlines, state: StyleState(), metrics: metrics, into: &result)
    return result
  }

  /// 递归遍历行内节点并按当前叠加样式追加到目标富文本中。
  private static func append(
    _ inlines: [MarkdownInline],
    state: StyleState,
    metrics: RenderMetrics,
    into output: inout AttributedString
  ) {
    for node in inlines {
      switch node {
      case .text(let value):
        output.append(styledText(value, state: state, metrics: metrics))
      case .strong(let children):
        var next = state
        next.isStrong = true
        append(children, state: next, metrics: metrics, into: &output)
      case .emphasis(let children):
        var next = state
        next.isItalic = true
        append(children, state: next, metrics: metrics, into: &output)
      case .strikethrough(let children):
        var next = state
        next.isStrikethrough = true
        append(children, state: next, metrics: metrics, into: &output)
      case .code(let value):
        output.append(styledInlineCode(value, state: state, metrics: metrics))
      case .link(let label, let url):
        var next = state
        next.linkURL = url
        append(label, state: next, metrics: metrics, into: &output)
      case .mention(let handle):
        output.append(styledMention(handle, state: state, metrics: metrics))
      case .softBreak:
        output.append(AttributedString("\n"))
      }
    }
  }

  /// 构造应用了字重、斜体、删除线与超链接样式的普通文本片段。
  private static func styledText(
    _ value: String,
    state: StyleState,
    metrics: RenderMetrics
  ) -> AttributedString {
    var fragment = AttributedString(value)
    let weight = resolvedWeight(base: metrics.baseWeight, isStrong: state.isStrong)
    var font = Font.system(size: metrics.fontSize, weight: weight, design: metrics.fontDesign)
    if state.isItalic {
      font = font.italic()
    }
    fragment.font = font
    fragment.foregroundColor = state.linkURL != nil ? OhMyMacTheme.accentBlue : metrics.baseColor
    if state.isStrikethrough {
      fragment.strikethroughStyle = .single
    }
    if let url = state.linkURL {
      fragment.link = url
      fragment.underlineStyle = Text.LineStyle(
        pattern: .solid,
        color: OhMyMacTheme.accentBlue.opacity(0.45)
      )
    }
    return fragment
  }

  /// 构造带等宽字体与柔和浅深色底纹的行内代码片段。
  private static func styledInlineCode(
    _ value: String,
    state: StyleState,
    metrics: RenderMetrics
  ) -> AttributedString {
    var fragment = AttributedString(value)
    let codeSize = max(metrics.fontSize * 0.91, 10.5)
    let weight: Font.Weight = state.isStrong || metrics.baseWeight != .regular ? .semibold : .medium
    fragment.font = .system(size: codeSize, weight: weight, design: .monospaced)
    fragment.foregroundColor = codeForegroundColor(for: state, scheme: metrics.colorScheme)
    fragment.backgroundColor = codeBackgroundColor(for: metrics.colorScheme)
    if state.isStrikethrough {
      fragment.strikethroughStyle = .single
    }
    if let url = state.linkURL {
      fragment.link = url
    }
    return fragment
  }

  /// 构造带语义蓝色强调的用户名提及片段。
  private static func styledMention(
    _ handle: String,
    state: StyleState,
    metrics: RenderMetrics
  ) -> AttributedString {
    var fragment = AttributedString(handle)
    fragment.font = .system(
      size: metrics.fontSize,
      weight: .medium,
      design: metrics.fontDesign
    )
    fragment.foregroundColor = OhMyMacTheme.accentBlue
    if let url = state.linkURL {
      fragment.link = url
    }
    return fragment
  }

  /// 计算基础字重与加粗语义叠加后的最终字体粗细。
  private static func resolvedWeight(base: Font.Weight, isStrong: Bool) -> Font.Weight {
    guard isStrong else { return base }
    switch base {
    case .bold, .heavy, .black: return .bold
    default: return .semibold
    }
  }

  /// 返回适配当前浅深色外观的行内代码前景文字颜色。
  private static func codeForegroundColor(
    for state: StyleState,
    scheme: ColorScheme
  ) -> Color {
    if state.linkURL != nil {
      return OhMyMacTheme.accentBlue
    }
    return scheme == .dark
      ? Color(red: 0.85, green: 0.92, blue: 1.0)
      : Color(red: 0.11, green: 0.24, blue: 0.44)
  }

  /// 返回适配当前浅深色外观的行内代码柔和底色。
  private static func codeBackgroundColor(for scheme: ColorScheme) -> Color {
    scheme == .dark
      ? Color(red: 0.62, green: 0.78, blue: 1.0).opacity(0.14)
      : Color(red: 0.08, green: 0.24, blue: 0.52).opacity(0.085)
  }
}
