// 提供适配浅深色模式与多层级排版的原生 SwiftUI Markdown 渲染视图组件。

import SwiftUI

/// 将原始 Markdown 文本渲染为结构清晰、支持选择与安全链接点击的原生界面视图。
public struct MarkdownContentView: View, Equatable {
  private let markdown: String
  private let style: MarkdownStyle

  /// 使用原始 Markdown 文本与排版密度风格初始化渲染视图。
  public init(markdown: String, style: MarkdownStyle = .regular) {
    self.markdown = markdown
    self.style = style
  }

  /// 按原始文本与排版风格判断视图输入是否等价以跳过冗余重绘。
  public nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
    lhs.markdown == rhs.markdown && lhs.style == rhs.style
  }

  public var body: some View {
    let document = MarkdownParser.cachedDocument(for: markdown)
    MarkdownBlockStack(blocks: document.blocks, style: style)
      .frame(maxWidth: .infinity, alignment: .leading)
  }
}

/// 递归渲染块级 Markdown 节点序列并维护层级视觉间距。
struct MarkdownBlockStack: View {
  let blocks: [MarkdownBlock]
  let style: MarkdownStyle
  let listDepth: Int

  @Environment(\.colorScheme) private var colorScheme

  /// 初始化块级渲染栈及其当前嵌套列表深度。
  init(blocks: [MarkdownBlock], style: MarkdownStyle, listDepth: Int = 0) {
    self.blocks = blocks
    self.style = style
    self.listDepth = listDepth
  }

  var body: some View {
    VStack(alignment: .leading, spacing: blockSpacing) {
      ForEach(Array(blocks.enumerated()), id: \.offset) { index, block in
        renderBlock(block, isFirst: index == 0)
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private var blockSpacing: CGFloat {
    if listDepth > 0 {
      return style == .regular ? 5 : 4
    }
    return style == .regular ? 10 : 7
  }

  /// 按块级节点语义分发渲染对应的 SwiftUI 视图。
  @ViewBuilder
  private func renderBlock(_ block: MarkdownBlock, isFirst: Bool) -> some View {
    switch block {
    case .heading(let level, let inlines):
      headingView(level: level, inlines: inlines, isFirst: isFirst)
    case .paragraph(let inlines):
      paragraphView(inlines: inlines)
    case .bulletList(let items):
      bulletListView(items: items)
    case .orderedList(let start, let items):
      orderedListView(start: start, items: items)
    case .codeBlock(let language, let code):
      MarkdownCodeBlockView(language: language, code: code, style: style)
    case .blockquote(let callout, let nested):
      MarkdownBlockquoteView(callout: callout, blocks: nested, style: style)
    case .table(let headers, let alignments, let rows):
      MarkdownTableView(headers: headers, alignments: alignments, rows: rows, style: style)
    case .thematicBreak:
      MacRule()
        .padding(.vertical, style == .regular ? 4 : 2)
    }
  }

  /// 渲染带字号层级、顶部留白与可选底部分割线的标题块。
  private func headingView(
    level: Int,
    inlines: [MarkdownInline],
    isFirst: Bool
  ) -> some View {
    let spec = headingSpec(for: level)
    let metrics = MarkdownAttributedBuilder.RenderMetrics(
      fontSize: spec.fontSize,
      baseWeight: spec.weight,
      fontDesign: spec.design,
      baseColor: spec.color,
      colorScheme: colorScheme
    )
    let attributed = MarkdownAttributedBuilder.build(from: inlines, metrics: metrics)
    return VStack(alignment: .leading, spacing: spec.showRule ? 5 : 0) {
      Text(attributed)
        .lineSpacing(2)
        .fixedSize(horizontal: false, vertical: true)
        .textSelection(.enabled)
        .accessibilityAddTraits(.isHeader)
      if spec.showRule {
        MacRule()
      }
    }
    .padding(.top, isFirst ? 0 : spec.topSpacing)
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  /// 渲染支持多行折行、文本选择与安全链接点击的正文段落块。
  private func paragraphView(inlines: [MarkdownInline]) -> some View {
    let metrics = MarkdownAttributedBuilder.RenderMetrics(
      fontSize: bodyFontSize,
      baseWeight: .regular,
      baseColor: bodyColor,
      colorScheme: colorScheme
    )
    let attributed = MarkdownAttributedBuilder.build(from: inlines, metrics: metrics)
    return Text(attributed)
      .lineSpacing(bodyLineSpacing)
      .fixedSize(horizontal: false, vertical: true)
      .textSelection(.enabled)
      .frame(maxWidth: .infinity, alignment: .leading)
  }

  /// 渲染无序项目符号列表与 GitHub 任务清单列表。
  private func bulletListView(items: [MarkdownListItem]) -> some View {
    VStack(alignment: .leading, spacing: listItemSpacing) {
      ForEach(Array(items.enumerated()), id: \.offset) { _, item in
        HStack(alignment: .top, spacing: 8) {
          bulletMarker(checked: item.checked)
          listItemBody(item)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  /// 渲染带等宽数字编号与悬挂缩进的有序列表。
  private func orderedListView(start: Int, items: [MarkdownListItem]) -> some View {
    let maxNumber = start + max(items.count - 1, 0)
    let markerMinWidth: CGFloat = maxNumber >= 10 ? 24 : 18
    return VStack(alignment: .leading, spacing: listItemSpacing) {
      ForEach(Array(items.enumerated()), id: \.offset) { offset, item in
        HStack(alignment: .firstTextBaseline, spacing: 7) {
          Text("\(start + offset).")
            .font(
              .system(size: bodyFontSize - 0.5, weight: .semibold, design: .rounded)
            )
            .monospacedDigit()
            .foregroundStyle(OhMyMacTheme.accentBlue)
            .frame(minWidth: markerMinWidth, alignment: .trailing)
          listItemBody(item)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  /// 渲染单个列表项的行内文本及可选嵌套子块。
  private func listItemBody(_ item: MarkdownListItem) -> some View {
    let metrics = MarkdownAttributedBuilder.RenderMetrics(
      fontSize: bodyFontSize,
      baseWeight: .regular,
      baseColor: item.checked == true ? OhMyMacTheme.detail : bodyColor,
      colorScheme: colorScheme
    )
    let attributed = MarkdownAttributedBuilder.build(from: item.inlines, metrics: metrics)
    return VStack(alignment: .leading, spacing: style == .regular ? 5 : 4) {
      Text(attributed)
        .lineSpacing(bodyLineSpacing)
        .fixedSize(horizontal: false, vertical: true)
        .textSelection(.enabled)
        .frame(maxWidth: .infinity, alignment: .leading)

      if !item.children.isEmpty {
        MarkdownBlockStack(blocks: item.children, style: style, listDepth: listDepth + 1)
          .padding(.leading, 2)
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  /// 渲染与首行文字基线对齐的任务复选图标或层级项目符号圆点。
  @ViewBuilder
  private func bulletMarker(checked: Bool?) -> some View {
    let lineHeight: CGFloat = style == .regular ? 18 : 16
    if let checked {
      Image(systemName: checked ? "checkmark.circle.fill" : "circle")
        .font(.system(size: style == .regular ? 12 : 11, weight: .semibold))
        .foregroundStyle(checked ? OhMyMacTheme.safeEmerald : OhMyMacTheme.detail)
        .frame(width: 14, height: lineHeight, alignment: .center)
    } else if listDepth == 0 {
      Circle()
        .fill(OhMyMacTheme.accentBlue.opacity(0.82))
        .frame(width: 4.8, height: 4.8)
        .frame(width: 12, height: lineHeight, alignment: .center)
    } else if listDepth == 1 {
      Circle()
        .strokeBorder(OhMyMacTheme.detail.opacity(0.8), lineWidth: 1.1)
        .frame(width: 4.8, height: 4.8)
        .frame(width: 12, height: lineHeight, alignment: .center)
    } else {
      RoundedRectangle(cornerRadius: 1, style: .continuous)
        .fill(OhMyMacTheme.detail.opacity(0.75))
        .frame(width: 4.2, height: 4.2)
        .frame(width: 12, height: lineHeight, alignment: .center)
    }
  }

  private var bodyFontSize: CGFloat {
    style == .regular ? 12.5 : 11.8
  }

  private var bodyLineSpacing: CGFloat {
    style == .regular ? 4 : 2.5
  }

  private var listItemSpacing: CGFloat {
    style == .regular ? 6 : 4
  }

  private var bodyColor: Color {
    style == .regular ? OhMyMacTheme.ink.opacity(0.90) : OhMyMacTheme.ink.opacity(0.84)
  }

  /// 计算不同层级标题对应的字号、字重、圆角字形、顶部间距与分割线配置。
  private func headingSpec(
    for level: Int
  ) -> (
    fontSize: CGFloat,
    weight: Font.Weight,
    design: Font.Design,
    color: Color,
    topSpacing: CGFloat,
    showRule: Bool
  ) {
    let isCompact = style == .compact
    switch level {
    case 1:
      return (
        isCompact ? 13.5 : 15.5, .bold, .rounded, OhMyMacTheme.ink, isCompact ? 4 : 8, !isCompact
      )
    case 2:
      return (
        isCompact ? 12.8 : 14, .semibold, .rounded, OhMyMacTheme.ink, isCompact ? 4 : 6, !isCompact
      )
    case 3:
      return (
        isCompact ? 12.2 : 13, .semibold, .default, OhMyMacTheme.ink, isCompact ? 3 : 4, false
      )
    default:
      return (
        isCompact ? 11.8 : 12.2, .semibold, .default, OhMyMacTheme.detail, isCompact ? 2 : 3, false
      )
    }
  }
}
