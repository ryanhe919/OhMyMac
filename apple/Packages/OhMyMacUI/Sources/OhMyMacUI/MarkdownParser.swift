// 提供零依赖的块级 Markdown 解析器与线程安全缓存，支持标题、列表、代码块、引用提示与表格。

import Foundation
import Synchronization

/// 将原始 Markdown 文本解析为结构化块级语法树并缓存近期解析结果。
public enum MarkdownParser {
  private static let maxCacheEntries = 16  // 内存解析结果缓存保留的最大文档条目数
  private static let maxBlockRecursionDepth = 4  // 引用块与嵌套列表允许的最大递归深度
  private static let documentCache = Mutex<MarkdownDocumentCache>(  // 文档解析缓存实例
    MarkdownDocumentCache()
  )

  /// 描述带简易淘汰策略的文档解析缓存容器。
  private struct MarkdownDocumentCache: Sendable {
    var entries: [String: MarkdownDocument] = [:]
    var order: [String] = []
  }

  /// 描述单行列表标记的解析结果。
  private struct ListLineMarker {
    let indent: Int
    let isOrdered: Bool
    let number: Int
    let checked: Bool?
    let content: String
  }

  /// 优先从缓存获取或即时解析指定 Markdown 文本对应的结构化文档。
  public static func cachedDocument(for markdown: String) -> MarkdownDocument {
    if let cached = documentCache.withLock({ $0.entries[markdown] }) {
      return cached
    }
    let parsed = parse(markdown)
    documentCache.withLock { cache in
      if cache.entries[markdown] == nil {
        cache.order.append(markdown)
        if cache.order.count > maxCacheEntries {
          let evicted = cache.order.removeFirst()
          cache.entries.removeValue(forKey: evicted)
        }
      }
      cache.entries[markdown] = parsed
    }
    return parsed
  }

  /// 将原始 Markdown 字符串完整解析为块级语法树文档。
  public static func parse(_ markdown: String) -> MarkdownDocument {
    let normalized = normalizeNewlines(markdown)
    let stripped = stripStandaloneHTMLComments(normalized)
    let lines = stripped.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    return MarkdownDocument(blocks: parseBlocks(lines, depth: 0))
  }

  /// 统一将各类换行符规范化为 LF 换行符。
  private static func normalizeNewlines(_ raw: String) -> String {
    raw
      .replacingOccurrences(of: "\r\n", with: "\n")
      .replacingOccurrences(of: "\r", with: "\n")
  }

  /// 剥离跨行或独立的 HTML 注释块以免产生空白段落。
  private static func stripStandaloneHTMLComments(_ text: String) -> String {
    guard text.contains("<!--") else { return text }
    var output = ""
    var cursor = text.startIndex
    while let start = text[cursor...].range(of: "<!--") {
      output.append(contentsOf: text[cursor..<start.lowerBound])
      if let end = text[start.upperBound...].range(of: "-->") {
        cursor = end.upperBound
      } else {
        cursor = text.endIndex
        break
      }
    }
    output.append(contentsOf: text[cursor...])
    return output
  }

  /// 顺序扫描文本行数组并归约为块级 Markdown 元素列表。
  private static func parseBlocks(_ lines: [String], depth: Int) -> [MarkdownBlock] {
    var blocks: [MarkdownBlock] = []
    var index = 0

    while index < lines.count {
      let line = lines[index]
      if line.trimmingCharacters(in: .whitespaces).isEmpty {
        index += 1
        continue
      }
      if let fenced = consumeCodeBlock(lines, from: index) {
        blocks.append(fenced.block)
        index = fenced.nextIndex
      } else if let heading = parseATXHeading(line) {
        blocks.append(heading)
        index += 1
      } else if isThematicBreak(line) {
        blocks.append(.thematicBreak)
        index += 1
      } else if isBlockquoteLine(line), depth < maxBlockRecursionDepth {
        let quote = consumeBlockquote(lines, from: index, depth: depth)
        blocks.append(quote.block)
        index = quote.nextIndex
      } else if let table = consumeTable(lines, from: index) {
        blocks.append(table.block)
        index = table.nextIndex
      } else if parseListMarker(line) != nil, depth < maxBlockRecursionDepth {
        let list = consumeList(lines, from: index, depth: depth)
        blocks.append(list.block)
        index = list.nextIndex
      } else {
        let paragraph = consumeParagraph(lines, from: index)
        blocks.append(paragraph.block)
        index = paragraph.nextIndex
      }
    }

    return blocks
  }

  /// 消费由反引号或波浪线围栏包裹的代码块。
  private static func consumeCodeBlock(
    _ lines: [String],
    from start: Int
  ) -> (block: MarkdownBlock, nextIndex: Int)? {
    guard let fence = parseCodeFenceOpen(lines[start]) else { return nil }
    var codeLines: [String] = []
    var index = start + 1
    while index < lines.count {
      if isCodeFenceClose(lines[index], marker: fence.marker, minCount: fence.count) {
        index += 1
        break
      }
      codeLines.append(lines[index])
      index += 1
    }
    let code = codeLines.joined(separator: "\n")
    return (.codeBlock(language: fence.language, code: code), index)
  }

  /// 解析围栏代码块起始行的围栏字符、长度与可选语言标识。
  private static func parseCodeFenceOpen(
    _ line: String
  ) -> (marker: Character, count: Int, language: String?)? {
    let trimmed = line.drop(while: { $0 == " " })
    guard let first = trimmed.first, first == "`" || first == "~" else { return nil }
    let count = trimmed.prefix(while: { $0 == first }).count
    guard count >= 3 else { return nil }
    let info = trimmed.dropFirst(count).trimmingCharacters(in: .whitespaces)
    if first == "`", info.contains("`") { return nil }
    let language = info.split(whereSeparator: \.isWhitespace).first.map(String.init)
    return (first, count, language)
  }

  /// 判断当前行是否闭合指定字符与长度的代码块围栏。
  private static func isCodeFenceClose(
    _ line: String,
    marker: Character,
    minCount: Int
  ) -> Bool {
    let trimmed = line.trimmingCharacters(in: .whitespaces)
    guard trimmed.count >= minCount, trimmed.allSatisfy({ $0 == marker }) else { return false }
    return true
  }

  /// 解析以 1 至 6 个井号开头的 ATX 标题行。
  private static func parseATXHeading(_ line: String) -> MarkdownBlock? {
    let trimmed = line.drop(while: { $0 == " " })
    let level = trimmed.prefix(while: { $0 == "#" }).count
    guard (1...6).contains(level) else { return nil }
    let afterHashes = trimmed.dropFirst(level)
    guard afterHashes.isEmpty || afterHashes.first == " " || afterHashes.first == "\t" else {
      return nil
    }
    var content = afterHashes.trimmingCharacters(in: .whitespaces)
    while content.hasSuffix("#") {
      let stripped = content.dropLast()
      if stripped.isEmpty || stripped.last == " " || stripped.last == "\t" {
        content = stripped.trimmingCharacters(in: .whitespaces)
      } else {
        break
      }
    }
    return .heading(level: level, inlines: MarkdownInlineParser.parse(content))
  }

  /// 判断当前行是否为标准 Markdown 水平分割线。
  private static func isThematicBreak(_ line: String) -> Bool {
    let compact = line.filter { $0 != " " && $0 != "\t" }
    guard compact.count >= 3, let marker = compact.first else { return false }
    guard marker == "-" || marker == "*" || marker == "_" else { return false }
    return compact.allSatisfy { $0 == marker }
  }

  /// 判断当前行是否属于引用块内容行。
  private static func isBlockquoteLine(_ line: String) -> Bool {
    let trimmed = line.drop(while: { $0 == " " })
    return trimmed.hasPrefix(">")
  }

  /// 消费连续引用块并识别 GitHub Alert 语义提示框头。
  private static func consumeBlockquote(
    _ lines: [String],
    from start: Int,
    depth: Int
  ) -> (block: MarkdownBlock, nextIndex: Int) {
    var innerLines: [String] = []
    var index = start
    while index < lines.count, isBlockquoteLine(lines[index]) {
      let trimmed = lines[index].drop(while: { $0 == " " })
      var body = trimmed.dropFirst()
      if body.first == " " { body = body.dropFirst() }
      innerLines.append(String(body))
      index += 1
    }

    var callout: MarkdownCalloutKind?
    if let first = innerLines.first, let detected = parseCalloutMarker(first) {
      callout = detected.kind
      if detected.remainder.isEmpty {
        innerLines.removeFirst()
      } else {
        innerLines[0] = detected.remainder
      }
    }

    let nested = parseBlocks(innerLines, depth: depth + 1)
    return (.blockquote(callout: callout, blocks: nested), index)
  }

  /// 识别引用块首行的 `[!NOTE]` 等 GitHub 语义提示标记。
  private static func parseCalloutMarker(
    _ line: String
  ) -> (kind: MarkdownCalloutKind, remainder: String)? {
    let trimmed = line.trimmingCharacters(in: .whitespaces)
    guard trimmed.hasPrefix("[!"), let close = trimmed.firstIndex(of: "]") else { return nil }
    let rawKind = String(trimmed[trimmed.index(trimmed.startIndex, offsetBy: 2)..<close])
      .lowercased()
    guard let kind = MarkdownCalloutKind(rawValue: rawKind) else { return nil }
    let remainder = String(trimmed[trimmed.index(after: close)...])
      .trimmingCharacters(in: .whitespaces)
    return (kind, remainder)
  }

  /// 消费符合 GFM 管道语法的 Markdown 表格块。
  private static func consumeTable(
    _ lines: [String],
    from start: Int
  ) -> (block: MarkdownBlock, nextIndex: Int)? {
    guard start + 1 < lines.count else { return nil }
    guard lines[start].contains("|"), lines[start + 1].contains("|") else { return nil }
    let headerCells = splitTableRow(lines[start])
    guard !headerCells.isEmpty else { return nil }
    guard let alignments = parseTableAlignments(lines[start + 1], expectedCount: headerCells.count)
    else { return nil }

    let headers = headerCells.map { MarkdownInlineParser.parse($0) }
    var rows: [[[MarkdownInline]]] = []
    var index = start + 2
    while index < lines.count {
      let rowLine = lines[index]
      if rowLine.trimmingCharacters(in: .whitespaces).isEmpty || !rowLine.contains("|") {
        break
      }
      var cells = splitTableRow(rowLine)
      while cells.count < headers.count { cells.append("") }
      if cells.count > headers.count { cells = Array(cells.prefix(headers.count)) }
      rows.append(cells.map { MarkdownInlineParser.parse($0) })
      index += 1
    }
    return (.table(headers: headers, alignments: alignments, rows: rows), index)
  }

  /// 按未转义管道符切分单行表格单元格并修剪首尾空白。
  private static func splitTableRow(_ line: String) -> [String] {
    var trimmed = line.trimmingCharacters(in: .whitespaces)
    if trimmed.hasPrefix("|") { trimmed.removeFirst() }
    if trimmed.hasSuffix("|"), !trimmed.hasSuffix("\\|") { trimmed.removeLast() }
    var cells: [String] = []
    var current = ""
    var escaped = false
    for ch in trimmed {
      if escaped {
        current.append(ch)
        escaped = false
      } else if ch == "\\" {
        escaped = true
      } else if ch == "|" {
        cells.append(current.trimmingCharacters(in: .whitespaces))
        current.removeAll(keepingCapacity: true)
      } else {
        current.append(ch)
      }
    }
    cells.append(current.trimmingCharacters(in: .whitespaces))
    return cells
  }

  /// 校验表格分隔行并提取各列对齐方向。
  private static func parseTableAlignments(
    _ line: String,
    expectedCount: Int
  ) -> [MarkdownTableAlignment]? {
    let rawCells = splitTableRow(line)
    guard rawCells.count == expectedCount else { return nil }
    var alignments: [MarkdownTableAlignment] = []
    for cell in rawCells {
      let compact = cell.trimmingCharacters(in: .whitespaces)
      guard !compact.isEmpty else { return nil }
      let leftColon = compact.hasPrefix(":")
      let rightColon = compact.hasSuffix(":")
      let core = compact.trimmingCharacters(in: CharacterSet(charactersIn: ":"))
      guard !core.isEmpty, core.allSatisfy({ $0 == "-" }) else { return nil }
      if leftColon && rightColon {
        alignments.append(.center)
      } else if rightColon {
        alignments.append(.trailing)
      } else {
        alignments.append(.leading)
      }
    }
    return alignments
  }

  /// 消费连续同类型列表条目及其缩进子列表或续行内容。
  private static func consumeList(
    _ lines: [String],
    from start: Int,
    depth: Int
  ) -> (block: MarkdownBlock, nextIndex: Int) {
    guard let firstMarker = parseListMarker(lines[start]) else {
      return (.paragraph(MarkdownInlineParser.parse(lines[start])), start + 1)
    }
    let baseIndent = firstMarker.indent
    let isOrdered = firstMarker.isOrdered
    let startNumber = firstMarker.number
    var items: [MarkdownListItem] = []
    var index = start

    while index < lines.count {
      if lines[index].trimmingCharacters(in: .whitespaces).isEmpty {
        guard let nextNonEmpty = nextNonBlankIndex(in: lines, from: index + 1),
          let nextMarker = parseListMarker(lines[nextNonEmpty]),
          nextMarker.indent == baseIndent,
          nextMarker.isOrdered == isOrdered
        else { break }
        index = nextNonEmpty
        continue
      }
      guard let marker = parseListMarker(lines[index]),
        marker.indent == baseIndent,
        marker.isOrdered == isOrdered
      else { break }
      let consumed = consumeSingleListItem(
        lines,
        from: index,
        marker: marker,
        baseIndent: baseIndent,
        depth: depth
      )
      items.append(consumed.item)
      index = consumed.nextIndex
    }

    let block: MarkdownBlock =
      isOrdered ? .orderedList(start: startNumber, items: items) : .bulletList(items)
    return (block, index)
  }

  /// 消费单个列表项正文、缩进续行及嵌套子列表块。
  private static func consumeSingleListItem(
    _ lines: [String],
    from start: Int,
    marker: ListLineMarker,
    baseIndent: Int,
    depth: Int
  ) -> (item: MarkdownListItem, nextIndex: Int) {
    var textLines = [marker.content]
    var childLines: [String] = []
    var index = start + 1

    while index < lines.count {
      let line = lines[index]
      if line.trimmingCharacters(in: .whitespaces).isEmpty {
        guard let nextNonEmpty = nextNonBlankIndex(in: lines, from: index + 1) else { break }
        let nextIndent = leadingSpaceCount(lines[nextNonEmpty])
        if nextIndent > baseIndent {
          childLines.append("")
          index += 1
          continue
        }
        break
      }
      let indent = leadingSpaceCount(line)
      if indent <= baseIndent {
        break
      }
      if parseListMarker(line) != nil || !childLines.isEmpty
        || parseCodeFenceOpen(line) != nil || isBlockquoteLine(line)
      {
        childLines.append(dropLeadingSpaces(line, maxCount: baseIndent + 2))
      } else {
        textLines.append(line.trimmingCharacters(in: .whitespaces))
      }
      index += 1
    }

    let inlines = MarkdownInlineParser.parse(textLines.joined(separator: "\n"))
    let children = childLines.isEmpty ? [] : parseBlocks(childLines, depth: depth + 1)
    let item = MarkdownListItem(inlines: inlines, checked: marker.checked, children: children)
    return (item, index)
  }

  /// 解析行首无序列表、有序列表或任务复选框标记。
  private static func parseListMarker(_ line: String) -> ListLineMarker? {
    let indent = leadingSpaceCount(line)
    let trimmed = String(line.drop(while: { $0 == " " || $0 == "\t" }))
    if let bullet = parseUnorderedListMarker(trimmed, indent: indent) {
      return bullet
    }
    return parseOrderedListMarker(trimmed, indent: indent)
  }

  /// 解析以 `-`、`*`、`+` 或 `•` 开头的无序及任务列表标记。
  private static func parseUnorderedListMarker(
    _ trimmed: String,
    indent: Int
  ) -> ListLineMarker? {
    guard let first = trimmed.first, first == "-" || first == "*" || first == "+" || first == "•"
    else { return nil }
    let afterBullet = trimmed.dropFirst()
    guard afterBullet.first == " " || afterBullet.first == "\t" else { return nil }
    let rest = String(afterBullet.drop(while: { $0 == " " || $0 == "\t" }))
    if rest.hasPrefix("[ ] ") {
      return ListLineMarker(
        indent: indent,
        isOrdered: false,
        number: 1,
        checked: false,
        content: String(rest.dropFirst(4))
      )
    }
    if rest.hasPrefix("[x] ") || rest.hasPrefix("[X] ") {
      return ListLineMarker(
        indent: indent,
        isOrdered: false,
        number: 1,
        checked: true,
        content: String(rest.dropFirst(4))
      )
    }
    return ListLineMarker(indent: indent, isOrdered: false, number: 1, checked: nil, content: rest)
  }

  /// 解析以数字加点号或右括号开头的有序列表标记。
  private static func parseOrderedListMarker(
    _ trimmed: String,
    indent: Int
  ) -> ListLineMarker? {
    let digits = trimmed.prefix(while: \.isNumber)
    guard !digits.isEmpty, digits.count <= 6, let number = Int(digits) else { return nil }
    let afterDigits = trimmed.dropFirst(digits.count)
    guard let punctuation = afterDigits.first, punctuation == "." || punctuation == ")" else {
      return nil
    }
    let afterPunct = afterDigits.dropFirst()
    guard afterPunct.first == " " || afterPunct.first == "\t" else { return nil }
    let content = String(afterPunct.drop(while: { $0 == " " || $0 == "\t" }))
    return ListLineMarker(
      indent: indent,
      isOrdered: true,
      number: number,
      checked: nil,
      content: content
    )
  }

  /// 消费连续普通段落行直至遇到空行或新的块级元素起始行。
  private static func consumeParagraph(
    _ lines: [String],
    from start: Int
  ) -> (block: MarkdownBlock, nextIndex: Int) {
    var collected = [lines[start].trimmingCharacters(in: .whitespaces)]
    var index = start + 1
    while index < lines.count {
      let line = lines[index]
      if line.trimmingCharacters(in: .whitespaces).isEmpty { break }
      if isBlockInterrupt(lines, at: index) { break }
      collected.append(line.trimmingCharacters(in: .whitespaces))
      index += 1
    }
    return (.paragraph(MarkdownInlineParser.parse(collected.joined(separator: "\n"))), index)
  }

  /// 判断当前行是否应当中断正在累积的普通段落。
  private static func isBlockInterrupt(_ lines: [String], at index: Int) -> Bool {
    let line = lines[index]
    return parseCodeFenceOpen(line) != nil
      || parseATXHeading(line) != nil
      || isThematicBreak(line)
      || isBlockquoteLine(line)
      || parseListMarker(line) != nil
      || consumeTable(lines, from: index) != nil
  }

  /// 返回从指定位置起首个非空白行的索引。
  private static func nextNonBlankIndex(in lines: [String], from start: Int) -> Int? {
    var index = start
    while index < lines.count {
      if !lines[index].trimmingCharacters(in: .whitespaces).isEmpty {
        return index
      }
      index += 1
    }
    return nil
  }

  /// 计算行首缩进空格数量并将制表符按两个空格折算。
  private static func leadingSpaceCount(_ line: String) -> Int {
    var count = 0
    for ch in line {
      if ch == " " {
        count += 1
      } else if ch == "\t" {
        count += 2
      } else {
        break
      }
    }
    return count
  }

  /// 按上限移除行首缩进空格以还原嵌套块内容。
  private static func dropLeadingSpaces(_ line: String, maxCount: Int) -> String {
    var remaining = maxCount
    var cursor = line.startIndex
    while cursor < line.endIndex, remaining > 0 {
      if line[cursor] == " " {
        remaining -= 1
        cursor = line.index(after: cursor)
      } else if line[cursor] == "\t" {
        remaining = max(0, remaining - 2)
        cursor = line.index(after: cursor)
      } else {
        break
      }
    }
    return String(line[cursor...])
  }
}
