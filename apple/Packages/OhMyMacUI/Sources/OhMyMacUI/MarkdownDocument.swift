// 定义更新日志与文档展示使用的 Markdown 结构化语法树与样式配置模型。

import Foundation

/// 描述已解析 Markdown 文档的顶层块级节点序列。
public struct MarkdownDocument: Equatable, Sendable {
  public let blocks: [MarkdownBlock]

  /// 使用解析得到的块级节点集合初始化文档模型。
  public init(blocks: [MarkdownBlock]) {
    self.blocks = blocks
  }

  /// 判断当前文档是否不包含任何可展示内容块。
  public var isEmpty: Bool { blocks.isEmpty }
}

/// 定义 Markdown 渲染组件的视觉密度风格。
public enum MarkdownStyle: Equatable, Sendable {
  case regular
  case compact
}

/// 定义支持的 GitHub 提示框语义类型。
public enum MarkdownCalloutKind: String, Equatable, Sendable, CaseIterable {
  case note
  case tip
  case important
  case warning
  case caution
}

/// 定义表格列的文本对齐方式。
public enum MarkdownTableAlignment: Equatable, Sendable {
  case leading
  case center
  case trailing
}

/// 表示列表中的单个条目及其可选任务复选框与嵌套子块。
public struct MarkdownListItem: Equatable, Sendable {
  public let inlines: [MarkdownInline]
  public let checked: Bool?
  public let children: [MarkdownBlock]

  /// 初始化列表条目的行内内容、任务勾选态与嵌套块级内容。
  public init(
    inlines: [MarkdownInline],
    checked: Bool? = nil,
    children: [MarkdownBlock] = []
  ) {
    self.inlines = inlines
    self.checked = checked
    self.children = children
  }
}

/// 表示解析后的 Markdown 块级内容元素。
public enum MarkdownBlock: Equatable, Sendable {
  case heading(level: Int, inlines: [MarkdownInline])
  case paragraph([MarkdownInline])
  case bulletList([MarkdownListItem])
  case orderedList(start: Int, items: [MarkdownListItem])
  case codeBlock(language: String?, code: String)
  case blockquote(callout: MarkdownCalloutKind?, blocks: [MarkdownBlock])
  case table(
    headers: [[MarkdownInline]],
    alignments: [MarkdownTableAlignment],
    rows: [[[MarkdownInline]]]
  )
  case thematicBreak
}

/// 表示解析后的 Markdown 行内富文本片段。
public enum MarkdownInline: Equatable, Sendable {
  case text(String)
  case strong([MarkdownInline])
  case emphasis([MarkdownInline])
  case strikethrough([MarkdownInline])
  case code(String)
  case link(label: [MarkdownInline], url: URL)
  case mention(String)
  case softBreak
}
