// 提供 Markdown 围栏代码块、语义引用提示框与对齐表格的专用界面子组件。

import AppKit
import SwiftUI

/// 展示带语言标签、横向滚动与一键复制反馈的围栏代码块卡片。
struct MarkdownCodeBlockView: View {
  let language: String?
  let code: String
  let style: MarkdownStyle

  @State private var copied = false
  @State private var resetTask: Task<Void, Never>?
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.locale) private var locale

  var body: some View {
    let shape = RoundedRectangle(cornerRadius: style == .regular ? 10 : 8, style: .continuous)
    VStack(alignment: .leading, spacing: 0) {
      headerBar
      MacRule()
      ScrollView(.horizontal) {
        Text(code)
          .font(.system(size: style == .regular ? 11.5 : 11, design: .monospaced))
          .foregroundStyle(OhMyMacTheme.ink)
          .lineSpacing(3)
          .textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.horizontal, 12)
          .padding(.vertical, 10)
      }
      .scrollIndicators(.automatic)
    }
    .background {
      shape.fill(
        colorScheme == .dark
          ? Color.black.opacity(0.30)
          : OhMyMacTheme.field.opacity(0.82)
      )
    }
    .clipShape(shape)
    .overlay {
      shape.strokeBorder(OhMyMacTheme.edge, lineWidth: 0.75)
    }
    .onDisappear {
      resetTask?.cancel()
    }
  }

  private var headerBar: some View {
    HStack(spacing: 8) {
      if let language, !language.isEmpty {
        Text(language.uppercased())
          .font(.system(size: 10, weight: .semibold, design: .monospaced))
          .foregroundStyle(OhMyMacTheme.detail)
      } else {
        Text(UILocalizer.tr("ui.markdown.codeLabel", locale: locale))
          .font(.system(size: 10, weight: .semibold, design: .monospaced))
          .foregroundStyle(OhMyMacTheme.detail.opacity(0.8))
      }
      Spacer(minLength: 8)
      Button {
        copyCode()
      } label: {
        HStack(spacing: 4) {
          Image(systemName: copied ? "checkmark" : "doc.on.doc")
            .font(.system(size: 10, weight: .semibold))
          Text(
            UILocalizer.tr(
              copied ? "ui.markdown.copied" : "ui.markdown.copyCode",
              locale: locale
            )
          )
          .font(.system(size: 10.5, weight: .medium))
        }
        .foregroundStyle(copied ? OhMyMacTheme.safeEmerald : OhMyMacTheme.detail)
        .padding(.horizontal, 7)
        .padding(.vertical, 2.5)
        .background(
          (copied ? OhMyMacTheme.safeEmerald : Color.primary).opacity(
            colorScheme == .dark ? 0.12 : 0.06
          ),
          in: Capsule()
        )
      }
      .buttonStyle(.plain)
      .help(UILocalizer.tr("ui.markdown.copyCode", locale: locale))
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 6)
    .background(
      colorScheme == .dark
        ? Color.white.opacity(0.03)
        : Color.black.opacity(0.025)
    )
  }

  /// 将代码块原始内容复制到系统剪贴板并短暂展示已复制状态。
  private func copyCode() {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(code, forType: .string)
    copied = true
    resetTask?.cancel()
    resetTask = Task {
      try? await Task.sleep(for: .seconds(1.5))
      guard !Task.isCancelled else { return }
      copied = false
    }
  }
}

/// 展示普通引用块及 GitHub 语义告警提示框容器。
struct MarkdownBlockquoteView: View {
  let callout: MarkdownCalloutKind?
  let blocks: [MarkdownBlock]
  let style: MarkdownStyle

  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.locale) private var locale

  var body: some View {
    let accent = accentColor
    let shape = RoundedRectangle(cornerRadius: style == .regular ? 10 : 8, style: .continuous)
    HStack(alignment: .top, spacing: 0) {
      RoundedRectangle(cornerRadius: 2, style: .continuous)
        .fill(accent.opacity(callout == nil ? 0.55 : 0.85))
        .frame(width: 3)
        .padding(.vertical, 8)
        .padding(.leading, 8)

      VStack(alignment: .leading, spacing: style == .regular ? 6 : 4) {
        if let callout {
          HStack(spacing: 5) {
            Image(systemName: iconName(for: callout))
              .font(.system(size: 11, weight: .semibold))
            Text(calloutTitle(for: callout))
              .font(.system(size: 11.5, weight: .semibold))
          }
          .foregroundStyle(accent)
        }
        MarkdownBlockStack(blocks: blocks, style: style)
      }
      .padding(.horizontal, 10)
      .padding(.vertical, 8)
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .background {
      shape.fill(
        accent.opacity(
          callout == nil
            ? (colorScheme == .dark ? 0.06 : 0.045)
            : (colorScheme == .dark ? 0.12 : 0.075)
        )
      )
    }
    .overlay {
      shape.strokeBorder(accent.opacity(callout == nil ? 0.12 : 0.22), lineWidth: 0.7)
    }
  }

  private var accentColor: Color {
    guard let callout else { return OhMyMacTheme.accentBlue }
    switch callout {
    case .note: return OhMyMacTheme.accentBlue
    case .tip: return OhMyMacTheme.safeEmerald
    case .important: return OhMyMacTheme.caskViolet
    case .warning: return OhMyMacTheme.brewAmber
    case .caution: return OhMyMacTheme.dangerCoral
    }
  }

  /// 返回语义提示框对应的系统图标名称。
  private func iconName(for kind: MarkdownCalloutKind) -> String {
    switch kind {
    case .note: return "info.circle.fill"
    case .tip: return "lightbulb.fill"
    case .important: return "exclamationmark.bubble.fill"
    case .warning: return "exclamationmark.triangle.fill"
    case .caution: return "octagon.fill"
    }
  }

  /// 返回语义提示框对应的本地化标题文案。
  private func calloutTitle(for kind: MarkdownCalloutKind) -> String {
    switch kind {
    case .note: return UILocalizer.tr("ui.markdown.callout.note", locale: locale)
    case .tip: return UILocalizer.tr("ui.markdown.callout.tip", locale: locale)
    case .important: return UILocalizer.tr("ui.markdown.callout.important", locale: locale)
    case .warning: return UILocalizer.tr("ui.markdown.callout.warning", locale: locale)
    case .caution: return UILocalizer.tr("ui.markdown.callout.caution", locale: locale)
    }
  }
}

/// 展示带表头着色、交替行纹与列对齐能力的 Markdown 表格视图。
struct MarkdownTableView: View {
  let headers: [[MarkdownInline]]
  let alignments: [MarkdownTableAlignment]
  let rows: [[[MarkdownInline]]]
  let style: MarkdownStyle

  @Environment(\.colorScheme) private var colorScheme

  var body: some View {
    let shape = RoundedRectangle(cornerRadius: style == .regular ? 10 : 8, style: .continuous)
    let fontSize: CGFloat = style == .regular ? 12 : 11.5
    let headerBackground =
      colorScheme == .dark
      ? Color.white.opacity(0.065)
      : OhMyMacTheme.soft.opacity(0.95)
    ScrollView(.horizontal) {
      Grid(alignment: .leading, horizontalSpacing: 0, verticalSpacing: 0) {
        GridRow {
          ForEach(Array(headers.enumerated()), id: \.offset) { colIndex, cell in
            tableCell(
              cell,
              alignment: alignment(at: colIndex),
              fontSize: fontSize,
              weight: .semibold,
              color: OhMyMacTheme.ink,
              background: headerBackground
            )
          }
        }

        ForEach(Array(rows.enumerated()), id: \.offset) { rowIndex, row in
          MacRule()
            .gridCellUnsizedAxes(.horizontal)
          let rowBackground =
            rowIndex.isMultiple(of: 2)
            ? Color.clear
            : (colorScheme == .dark
              ? Color.white.opacity(0.025)
              : Color.black.opacity(0.02))
          GridRow {
            ForEach(Array(row.enumerated()), id: \.offset) { colIndex, cell in
              tableCell(
                cell,
                alignment: alignment(at: colIndex),
                fontSize: fontSize,
                weight: .regular,
                color: OhMyMacTheme.ink.opacity(0.88),
                background: rowBackground
              )
            }
          }
        }
      }
      .background(
        shape.fill(
          colorScheme == .dark
            ? Color.white.opacity(0.025)
            : OhMyMacTheme.paper.opacity(0.75)
        )
      )
      .clipShape(shape)
      .overlay {
        shape.strokeBorder(OhMyMacTheme.edge, lineWidth: 0.75)
      }
    }
    .scrollIndicators(.automatic)
  }

  /// 渲染单个表格单元格并应用列对齐、等宽填充与背景着色。
  private func tableCell(
    _ inlines: [MarkdownInline],
    alignment: HorizontalAlignment,
    fontSize: CGFloat,
    weight: Font.Weight,
    color: Color,
    background: Color
  ) -> some View {
    let metrics = MarkdownAttributedBuilder.RenderMetrics(
      fontSize: fontSize,
      baseWeight: weight,
      baseColor: color,
      colorScheme: colorScheme
    )
    let attributed = MarkdownAttributedBuilder.build(from: inlines, metrics: metrics)
    return Text(attributed)
      .multilineTextAlignment(textAlignment(for: alignment))
      .fixedSize(horizontal: false, vertical: true)
      .textSelection(.enabled)
      .padding(.horizontal, 12)
      .padding(.vertical, 7)
      .frame(maxWidth: .infinity, alignment: frameAlignment(for: alignment))
      .background(background)
      .gridColumnAlignment(alignment)
  }

  /// 将水平对齐方向映射为单元格外框对齐锚点。
  private func frameAlignment(for alignment: HorizontalAlignment) -> Alignment {
    switch alignment {
    case .center: return .center
    case .trailing: return .trailing
    default: return .leading
    }
  }

  /// 解析指定列索引对应的水平对齐方式。
  private func alignment(at index: Int) -> HorizontalAlignment {
    guard index < alignments.count else { return .leading }
    switch alignments[index] {
    case .leading: return .leading
    case .center: return .center
    case .trailing: return .trailing
    }
  }

  /// 将网格列水平对齐方式映射为多行文本对齐方向。
  private func textAlignment(for alignment: HorizontalAlignment) -> TextAlignment {
    switch alignment {
    case .center: return .center
    case .trailing: return .trailing
    default: return .leading
    }
  }
}
